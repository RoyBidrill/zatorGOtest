package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/firewall"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/netcheck"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/sweep"
)

var (
	gvSeederMu sync.Mutex
	gvSeeder   *googlevideo.Seeder
)

// GooglevideoAutoLocksEnabled сообщает, включены ли POP-автолоки профиля P2.
func (a *App) GooglevideoAutoLocksEnabled() bool {
	if a == nil {
		return true
	}
	_, err := os.Stat(a.Paths.AutoLockedDisabledFlag())
	return err != nil
}

// SetGooglevideoAutoLocksEnabled включает или выключает POP-автолоки без перезапуска nfqws2.
func (a *App) SetGooglevideoAutoLocksEnabled(enabled bool) error {
	if a == nil {
		return nil
	}
	flag := a.Paths.AutoLockedDisabledFlag()
	if enabled {
		if err := os.Remove(flag); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(flag), 0o755); err != nil {
			return err
		}
		if err := fsutil.AtomicWriteFile(flag, []byte("1\n"), 0o644); err != nil {
			return err
		}
	}
	gvSeederMu.Lock()
	s := gvSeeder
	gvSeederMu.Unlock()
	if s != nil {
		s.SetEnabled(enabled)
	}
	return nil
}

// GooglevideoSeedStatus — статус фонового автопробоя для Domains UI.
func (a *App) GooglevideoSeedStatus() googlevideo.SeedStatus {
	if !a.GooglevideoAutoLocksEnabled() {
		return googlevideo.SeedStatus{State: "disabled"}
	}
	gvSeederMu.Lock()
	s := gvSeeder
	gvSeederMu.Unlock()
	if s == nil {
		return googlevideo.SeedStatus{State: "disabled"}
	}
	return s.Status()
}

// StartGooglevideoSeeder поднимает фоновый seed новых sn-* → auto_locked.
func (a *App) StartGooglevideoSeeder(ctx context.Context) {
	gvSeederMu.Lock()
	defer gvSeederMu.Unlock()
	if gvSeeder != nil {
		return
	}
	seeder := googlevideo.NewSeeder(googlevideo.SeederConfig{
		LivePath:  paths.LiveAutoLockedTSV(),
		StatePath: a.Paths.AutoLockedTSV,
		Enabled:   a.GooglevideoAutoLocksEnabled,
		ListHosts: func() ([]string, error) {
			_, _ = a.SyncGooglevideoHosts()
			return a.GooglevideoHosts().List()
		},
		ProbeBatch:      a.probeGooglevideoCandidates,
		DefaultStrat:    41,
		MaxStrat:        44,
		TailMax:         8,
		PreferredStrats: []int{16},
		Interval:        45 * time.Second,
		RetryInterval:   time.Hour,
		OnSeeded: func(hostKey string, strategy int) {
			_ = hostKey
			_ = strategy
			a.touchAutoLockedReloadStamp(false)
			a.EnsureGooglevideoMidstream(context.Background())
		},
	})
	gvSeeder = seeder
	if !a.GooglevideoAutoLocksEnabled() {
		seeder.SetEnabled(false)
	}
	seeder.Start(ctx)
}

// probeGooglevideoCandidates запускает одну ограниченную изолированную сессию
// profile 2. Проба использует тот же nfqws2-конфиг/WSSIZE, что и SuperSweep,
// но собственные очередь, lock-файлы и временный рабочий каталог.
func (a *App) probeGooglevideoCandidates(ctx context.Context, fqdn string, candidates []int, onTry func(int)) (strategy int, detail string, retErr error) {
	if a == nil || len(candidates) == 0 {
		return 0, "", fmt.Errorf("googlevideo seed probe is not configured")
	}
	cfg, err := config.Load(a.Paths.ZapretConfig)
	if err != nil {
		return 0, "", fmt.Errorf("read zapret2 config: %w", err)
	}
	resolveCtx, resolveCancel := context.WithTimeout(ctx, 20*time.Second)
	media, err := netcheck.ResolveYouTubeMedia(resolveCtx, netcheck.DefaultYouTubeVideoID, netcheck.DefaultOptions())
	resolveCancel()
	if err != nil {
		return 0, "", fmt.Errorf("resolve YouTube media for Googlevideo probe: %w", err)
	}
	workDir, err := os.MkdirTemp("/tmp", "z2r-gv-seed-")
	if err != nil {
		return 0, "", fmt.Errorf("create isolated Googlevideo probe directory: %w", err)
	}
	probeStarted := false
	defer func() {
		if !probeStarted || retErr == nil {
			_ = os.RemoveAll(workDir)
		}
	}()
	if err := os.Chmod(workDir, 0o755); err != nil {
		return 0, "", fmt.Errorf("prepare isolated Googlevideo probe directory: %w", err)
	}
	orchestraDir := filepath.Join(workDir, "orchestra")
	probeStore := orchestra.NewStore(orchestraDir)
	probeStore.MaxStrategy = cfg.ProfileMaxStrategyOrDefault
	probe, err := sweep.NewNfqwsProbe(sweep.NfqwsProbeConfig{
		Paths:        a.Paths,
		WorkDir:      workDir,
		OrchestraDir: orchestraDir,
		Config:       cfg,
	})
	if err != nil {
		return 0, "", err
	}
	opts := netcheck.DefaultOptions()
	opts.WaitBoth = true
	opts.DialContext = netcheck.BindPortRangeDialer(firewall.SuperSweepPortFirst, firewall.SuperSweepPortLast)
	coord, err := sweep.New(sweep.Config{
		Dir:         filepath.Join(paths.RuntimeTempDir(a.Paths.ZatorRoot), "supersweep"),
		Store:       orchestra.NewStore(a.Paths.StateOrchestraDir()),
		ProbeStore:  probeStore,
		Probe:       probe,
		Checker:     netcheck.NewChecker(opts),
		MaxStrategy: cfg.ProfileMaxStrategyOrDefault,
	})
	if err != nil {
		return 0, "", err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	probeStarted = true
	return coord.ProbeGooglevideoCandidates(probeCtx, fqdn, candidates, media, onTry)
}

// StopGooglevideoSeeder останавливает seed-воркер.
func (a *App) StopGooglevideoSeeder() {
	gvSeederMu.Lock()
	s := gvSeeder
	gvSeeder = nil
	gvSeederMu.Unlock()
	if s != nil {
		s.Stop()
	}
}

// touchAutoLockedReloadStamp сигналит Lua (slm_merge_auto_locked_from_disk), что TSV обновился.
// При replace=true Lua сбрасывает удалённые auto-локи из памяти без перезапуска nfqws2.
func (a *App) touchAutoLockedReloadStamp(replace bool) {
	stampPath := paths.LiveAutoLockedReloadStamp()
	_ = os.MkdirAll(filepath.Dir(stampPath), 0o755)
	body := fmt.Sprintf("%d\n", time.Now().UnixNano())
	if replace {
		body = fmt.Sprintf("replace:%d\n", time.Now().UnixNano())
	}
	_ = fsutil.AtomicWriteFile(stampPath, []byte(body), 0o644)
}

// RemoveAutoLock удаляет автолок профиля askey из state- и live-файлов auto_locked.tsv.
func (a *App) RemoveAutoLock(askey, scope, host string) (bool, error) {
	if a == nil || strings.TrimSpace(askey) == "" {
		return false, nil
	}
	normHost, ok := googlevideo.ValidAutoLockHostKey(host)
	if !ok {
		return false, fmt.Errorf("некорректный hostkey: %q", host)
	}
	if scope == "" {
		scope = orchestra.ScopeDefault
	}
	rmState, err1 := googlevideo.RemoveAutoLock(a.Paths.AutoLockedTSV, askey, scope, normHost)
	if err1 != nil {
		return false, err1
	}
	rmLive, err2 := googlevideo.RemoveAutoLock(paths.LiveAutoLockedTSV(), askey, scope, normHost)
	if err2 != nil {
		return rmState, err2
	}
	if rmState || rmLive {
		a.touchAutoLockedReloadStamp(true)
		if askey == "2" {
			gvSeederMu.Lock()
			s := gvSeeder
			gvSeederMu.Unlock()
			if s != nil {
				s.DeferHosts(normHost)
			}
		}
		return true, nil
	}
	return false, nil
}

// ClearAutoLocks удаляет автолоки (пустой askey — по всем профилям, пустой scope — по всем scope).
func (a *App) ClearAutoLocks(askey, scope string) (int, error) {
	if a == nil {
		return 0, nil
	}
	rmState, err1 := googlevideo.ClearAutoLocksFiltered(a.Paths.AutoLockedTSV, askey, scope)
	if err1 != nil {
		return 0, err1
	}
	rmLive, err2 := googlevideo.ClearAutoLocksFiltered(paths.LiveAutoLockedTSV(), askey, scope)
	if err2 != nil {
		return len(rmState), err2
	}
	type lockKey struct{ a, s, h string }
	seen := map[lockKey]struct{}{}
	gvSeen := map[string]struct{}{}
	var gvKeys []string
	for _, r := range append(rmState, rmLive...) {
		seen[lockKey{r.Askey, r.Scope, r.Host}] = struct{}{}
		if r.Askey == "2" {
			if _, dup := gvSeen[r.Host]; !dup {
				gvSeen[r.Host] = struct{}{}
				gvKeys = append(gvKeys, r.Host)
			}
		}
	}
	if len(seen) > 0 {
		a.touchAutoLockedReloadStamp(true)
		if len(gvKeys) > 0 {
			gvSeederMu.Lock()
			s := gvSeeder
			gvSeederMu.Unlock()
			if s != nil {
				s.DeferHosts(gvKeys...)
			}
		}
	}
	return len(seen), nil
}

// RemoveGooglevideoAutoLock удаляет POP-автолок профиля 2 из state- и live-файлов auto_locked.tsv.
func (a *App) RemoveGooglevideoAutoLock(scope, host string) (bool, error) {
	return a.RemoveAutoLock("2", scope, host)
}

// ClearGooglevideoAutoLocks удаляет все POP-автолоки профиля 2 (или одного scope).
func (a *App) ClearGooglevideoAutoLocks(scope string) (int, error) {
	return a.ClearAutoLocks("2", scope)
}

// BlockAndResetAutoLock исключает стратегию для домена (auto_blocked.tsv) и сбрасывает текущий автолок,
// чтобы авторотация на лету подобрала следующую стратегию без перезапуска nfqws2.
func (a *App) BlockAndResetAutoLock(askey, scope, host string, strategy int) (bool, error) {
	if a == nil {
		return false, nil
	}
	askey = strings.TrimSpace(askey)
	scope = strings.TrimSpace(scope)
	if scope == "" {
		scope = orchestra.ScopeDefault
	}
	normHost, hostOK := googlevideo.ValidAutoLockHostKey(host)
	if askey == "" {
		return false, fmt.Errorf("askey обязателен")
	}
	if !hostOK {
		return false, fmt.Errorf("некорректное имя хоста: %q", host)
	}
	if strategy < 0 {
		return false, fmt.Errorf("некорректный номер стратегии: %d", strategy)
	}

	block := googlevideo.AutoBlock{
		Askey:    askey,
		Scope:    scope,
		Host:     normHost,
		Strategy: strategy,
	}
	if a.Paths.AutoBlockedTSV != "" {
		if err := googlevideo.AddAutoBlock(a.Paths.AutoBlockedTSV, block); err != nil {
			return false, err
		}
	}
	liveBlocked := paths.LiveAutoBlockedTSV()
	if err := googlevideo.AddAutoBlock(liveBlocked, block); err != nil {
		return false, err
	}
	fsutil.EnsureWritableByUser(liveBlocked, a.nfqwsUser(), "nobody", "daemon")

	removed, err := a.RemoveAutoLock(askey, scope, normHost)
	if err != nil {
		return false, err
	}
	if !removed {
		a.touchAutoLockedReloadStamp(true)
	}
	return removed, nil
}

// ClearAutoBlocks удаляет пользовательские исключения стратегий из state- и live-файлов auto_blocked.tsv.
func (a *App) ClearAutoBlocks(askey, scope, host string, strategy int) (int, error) {
	if a == nil {
		return 0, nil
	}
	removed := 0
	if a.Paths.AutoBlockedTSV != "" {
		n, err := googlevideo.ClearAutoBlocksFiltered(a.Paths.AutoBlockedTSV, askey, scope, host, strategy)
		if err != nil {
			return 0, err
		}
		removed = n
	}
	liveBlocked := paths.LiveAutoBlockedTSV()
	n, err := googlevideo.ClearAutoBlocksFiltered(liveBlocked, askey, scope, host, strategy)
	if err != nil {
		return 0, err
	}
	if n > removed {
		removed = n
	}
	if removed > 0 {
		fsutil.EnsureWritableByUser(liveBlocked, a.nfqwsUser(), "nobody", "daemon")
		a.touchAutoLockedReloadStamp(true)
	}
	return removed, nil
}

// EnsureGooglevideoMidstream — sync hosts + ipv4 для WSSIZE mark/ipset + custom.d hook.
func (a *App) EnsureGooglevideoMidstream(ctx context.Context) {
	if a == nil {
		return
	}
	_, _ = a.SyncGooglevideoHosts()
	_, _ = a.RefreshGooglevideoIPv4(ctx, false)
	cfg, err := config.Load(a.Paths.ZapretConfig)
	if err != nil {
		return
	}
	// Не форсим ENABLE, если пользователь выключил — только sync ARGS/SKIP и hook.
	_, _ = cfg.SyncWssizeRampVars()
	cfg.StripWssizeShellIf()
	_ = cfg.Save()
	_ = a.SyncCustomDHooks(cfg)
}
