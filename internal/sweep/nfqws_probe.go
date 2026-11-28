package sweep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/firewall"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/zapret"
)

const (
	defaultQueueFile    = "/proc/net/netfilter/nfnetlink_queue"
	defaultProcRoot     = "/proc"
	defaultStartTimeout = 5 * time.Second
)

// Жёстко прошитый в Lua путь к orchestra (см. assets/lua/locked.lua).
const productionOrchestraLuaPath = "/opt/zator/state/orchestra"

var (
	probeStrategyArg      = regexp.MustCompile(`:strategy=[0-9]+(?:$|:)`)
	probeLockedLoadSkipRe = regexp.MustCompile(`(?m)(^local function load_locked_tables\(\)\r?\n\s*local now = os\.time\(\)\r?\n)\s*if now and \(now - last_load\) < cache_ttl then return end`)
)

// ProbeSpec задаёт профили и параметры изолированного пробника nfqws2.
type ProbeSpec struct {
	Profiles      []int
	UseWssize     *bool
	ProfileHosts  map[int][]string
	WssizeSeedIPs []string
}

// MultiProbe — опциональное расширение Probe для многопрофильной изоляции и пополнения WSSIZE-набора.
type MultiProbe interface {
	Probe
	StartMulti(ctx context.Context, spec ProbeSpec) error
	AddWssizeIPs(ctx context.Context, ips []string) error
}

var _ MultiProbe = (*NfqwsProbe)(nil)

// NfqwsProbeConfig — параметры изолированного пробника nfqws2.
type NfqwsProbeConfig struct {
	Paths paths.Paths

	// WorkDir — каталог pid/args/lua (по умолчанию /tmp/zator/supersweep-probe).
	WorkDir string
	// OrchestraDir — приватное хранилище локов ProbeStore
	// (по умолчанию WorkDir/orchestra).
	OrchestraDir string

	// Binary — путь к nfqws2 (по умолчанию ZapretRoot/nfq2/nfqws2).
	Binary string
	// Config — живой config zapret2; из него берутся NFQWS2_OPT и FWTYPE.
	Config *config.Config
	// Runner — iptables/nft (по умолчанию firewall.ExecRunner).
	Runner firewall.Runner

	// UID/GID процесса nfqws2 (по умолчанию ResolveProbeUser / SuperSweepProbeUID).
	UID, GID uint32
	// User — имя для nfqws2 --user= (обязано существовать в passwd).
	User string

	// StartDelay — пауза после старта nfqws2, если /proc/.../nfnetlink_queue недоступен
	// (по умолчанию 300 мс).
	StartDelay time.Duration
	// StartTimeout — максимальное ожидание привязки очереди NFQUEUE 65535 (по умолчанию 5 с).
	StartTimeout time.Duration
	// PortRangeFile подменяет /proc/.../ip_local_port_range (тесты).
	PortRangeFile string
	// QueueFile подменяет /proc/net/netfilter/nfnetlink_queue (тесты).
	QueueFile string
	// ProcRoot подменяет /proc (тесты).
	ProcRoot string

	// NewCmd подменяет создание процесса (тесты).
	NewCmd func(ctx context.Context, name string, args []string) *exec.Cmd

	// resolveUser подменяет ResolveProbeUser в тестах.
	resolveUser func() (name string, uid, gid uint32)
}

// NfqwsProbe — изолированный nfqws2 + транспорт SuperSweep.
type NfqwsProbe struct {
	cfg NfqwsProbeConfig

	mu             sync.Mutex
	ss             *firewall.SuperSweep
	cmd            *exec.Cmd
	pid            int
	profile        int
	spec           ProbeSpec
	wsCfg          firewall.WssizeConfig
	addedWssizeIPs map[string]struct{}
	useWssize      bool
	started        bool
}

// NewNfqwsProbe создаёт пробник. Config обязателен.
func NewNfqwsProbe(cfg NfqwsProbeConfig) (*NfqwsProbe, error) {
	if cfg.Config == nil {
		return nil, fmt.Errorf("%w: не задан Config", ErrConfig)
	}
	if cfg.WorkDir == "" {
		cfg.WorkDir = filepath.Join(paths.RuntimeTempDir(cfg.Paths.ZatorRoot), "supersweep-probe")
	}
	if cfg.OrchestraDir == "" {
		cfg.OrchestraDir = filepath.Join(cfg.WorkDir, "orchestra")
	}
	if cfg.Binary == "" {
		cfg.Binary = zapret.Nfqws2Path(cfg.Paths.ZapretRoot)
	}
	if cfg.Runner == nil {
		cfg.Runner = firewall.ExecRunner{}
	}
	resolve := cfg.resolveUser
	if resolve == nil {
		resolve = firewall.ResolveProbeUser
	}
	if cfg.User == "" || cfg.UID == 0 {
		name, uid, gid := resolve()
		if name == "" || uid == 0 {
			return nil, fmt.Errorf("%w: нет пользователя для probe (нужны nobody или zator-ss в passwd)", ErrProbe)
		}
		if cfg.User == "" {
			cfg.User = name
		}
		if cfg.UID == 0 {
			cfg.UID = uid
		}
		if cfg.GID == 0 {
			cfg.GID = gid
		}
	}
	if cfg.GID == 0 {
		cfg.GID = cfg.UID
	}
	if cfg.User == "" {
		return nil, fmt.Errorf("%w: пустое --user для nfqws2", ErrProbe)
	}
	if cfg.StartDelay <= 0 {
		cfg.StartDelay = 300 * time.Millisecond
	}
	if cfg.StartTimeout <= 0 {
		cfg.StartTimeout = defaultStartTimeout
	}
	if cfg.QueueFile == "" {
		cfg.QueueFile = defaultQueueFile
	}
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = defaultProcRoot
	}
	return &NfqwsProbe{cfg: cfg}, nil
}

// OrchestraDir возвращает каталог приватных локов.
func (p *NfqwsProbe) OrchestraDir() string { return p.cfg.OrchestraDir }

// WorkDir возвращает рабочий каталог пробника.
func (p *NfqwsProbe) WorkDir() string { return p.cfg.WorkDir }

// LogPath возвращает путь к журналу stderr/stdout пробного nfqws2.
func (p *NfqwsProbe) LogPath() string { return filepath.Join(p.cfg.WorkDir, "nfqws2.log") }

func (p *NfqwsProbe) pidPath() string { return filepath.Join(p.cfg.WorkDir, "nfqws2.pid") }

func (p *NfqwsProbe) useQueueFile() bool {
	return p.cfg.NewCmd == nil || p.cfg.QueueFile != defaultQueueFile
}

func (p *NfqwsProbe) checkProcOrphans() bool {
	return p.cfg.NewCmd == nil || p.cfg.ProcRoot != defaultProcRoot || p.cfg.QueueFile != defaultQueueFile
}

// Start реализует Probe: поднимает nfqws2 (отдельная очередь) и правила изоляции для одного профиля.
func (p *NfqwsProbe) Start(ctx context.Context, profile int) error {
	return p.StartMulti(ctx, ProbeSpec{Profiles: []int{profile}})
}

// StartMulti поднимает изолированный nfqws2 для одного или нескольких профилей и устанавливает правила транспорта.
func (p *NfqwsProbe) StartMulti(ctx context.Context, spec ProbeSpec) error {
	normSpec, err := normalizeProbeSpec(spec)
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	// Cleanup никогда не через sweep-ctx: cancel иначе оставляет Z2R_SS_*.
	if err := p.stopLocked(context.Background()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.spec = normSpec
	p.profile = normSpec.Profiles[0]

	wsCfg, useWssize, err := p.resolveWssizeConfig(normSpec)
	if err != nil {
		return err
	}
	p.useWssize = useWssize

	if err := os.MkdirAll(p.cfg.OrchestraDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(p.cfg.OrchestraDir, "scopes"), 0o755); err != nil {
		return err
	}
	for _, name := range []string{"locked.tsv", "locked.manual.tsv", "auto_locked.tsv"} {
		filePath := filepath.Join(p.cfg.OrchestraDir, name)
		if _, err := os.Stat(filePath); err != nil {
			if err := fsutil.AtomicWriteFile(filePath, nil, 0o644); err != nil {
				return err
			}
		}
	}

	luaDir := filepath.Join(p.cfg.WorkDir, "lua")
	if err := os.MkdirAll(luaDir, 0o755); err != nil {
		return err
	}
	if err := p.writeProbeLua(luaDir); err != nil {
		return err
	}

	argsPath := filepath.Join(p.cfg.WorkDir, "nfqws2.args")
	args, err := p.buildArgs(luaDir)
	if err != nil {
		return err
	}
	if err := writeArgsFile(argsPath, args); err != nil {
		return err
	}

	bin := p.cfg.Binary
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("%w: nfqws2: %v", ErrProbe, err)
	}
	if p.useQueueFile() {
		if err := p.checkQueueFree(); err != nil {
			return err
		}
	}

	// nfqws2 понимает @path только как содержимое для --lua-init=@file / --blob=,
	// а не как список argv. Аргументы передаём напрямую (файл — для отладки).
	// Не привязываем к sweep-ctx: иначе cancel убивает nfqws до Stop/firewall cleanup.
	cmdArgs := args
	var cmd *exec.Cmd
	if p.cfg.NewCmd != nil {
		cmd = p.cfg.NewCmd(ctx, bin, cmdArgs)
	} else {
		cmd = exec.Command(bin, cmdArgs...)
	}
	_ = argsPath
	if cmd == nil {
		return fmt.Errorf("%w: пустая команда nfqws2", ErrProbe)
	}
	logFile, err := os.OpenFile(p.LogPath(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("%w: лог nfqws2: %v", ErrProbe, err)
	}
	applyProbeCredential(cmd, p.cfg.UID, p.cfg.GID)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("%w: запуск nfqws2: %v", ErrProbe, err)
	}
	_ = logFile.Close()
	p.cmd = cmd
	p.pid = cmd.Process.Pid
	_ = fsutil.AtomicWriteFile(p.pidPath(), []byte(fmt.Sprintf("%d\n", p.pid)), 0o644)

	if err := p.waitProbeReady(ctx, cmd.Process); err != nil {
		_ = p.stopLocked(context.Background())
		return err
	}

	ssCfg, err := firewall.SuperSweepConfigFromGetter(p.cfg.Config.Get)
	if err != nil {
		_ = p.stopLocked(context.Background())
		return fmt.Errorf("%w: %v", ErrProbe, err)
	}
	if ssCfg.Backend == "" {
		_ = p.stopLocked(context.Background())
		return fmt.Errorf("%w: не задан FWTYPE", ErrProbe)
	}
	ssCfg.ProbeUID = p.cfg.UID
	ssCfg.TrafficUID = firewall.ResolveTrafficUID()
	if useWssize {
		wsCfg.Backend = ssCfg.Backend
		wsCfg.Marks = ssCfg.Marks
		wsCfg.NftTable = ssCfg.NftTable
		wsCfg.Postnat = ssCfg.Postnat
		if err := firewall.NewWssize(wsCfg, p.cfg.Runner).EnsureSet(ctx, normSpec.WssizeSeedIPs); err != nil {
			_ = p.stopLocked(context.Background())
			return fmt.Errorf("%w: WSSIZE set: %v", ErrProbe, err)
		}
		p.wsCfg = wsCfg
		p.addedWssizeIPs = make(map[string]struct{}, len(normSpec.WssizeSeedIPs))
		for _, raw := range normSpec.WssizeSeedIPs {
			if a, perr := netip.ParseAddr(strings.TrimSpace(raw)); perr == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() {
				p.addedWssizeIPs[a.String()] = struct{}{}
			}
		}
		ssCfg.Wssize = &wsCfg
	}
	if p.cfg.PortRangeFile != "" {
		ssCfg.PortRangeFile = p.cfg.PortRangeFile
	}
	ss, err := firewall.NewSuperSweep(ssCfg, p.cfg.Runner)
	if err != nil {
		_ = p.stopLocked(context.Background())
		return fmt.Errorf("%w: %v", ErrProbe, err)
	}
	if err := ss.Start(ctx); err != nil {
		_ = p.stopLocked(context.Background())
		return fmt.Errorf("%w: firewall: %v", ErrProbe, err)
	}
	p.ss = ss
	p.started = true
	return nil
}

// AddWssizeIPs добавляет обнаруженные IPv4 Googlevideo в набор z2r_googlevideo4 во время активного WSSIZE-прогона.
func (p *NfqwsProbe) AddWssizeIPs(ctx context.Context, ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || !p.useWssize {
		return nil
	}
	if p.addedWssizeIPs == nil {
		p.addedWssizeIPs = make(map[string]struct{})
	}
	var fresh []string
	for _, raw := range ips {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		ip := a.String()
		if _, dup := p.addedWssizeIPs[ip]; dup {
			continue
		}
		p.addedWssizeIPs[ip] = struct{}{}
		fresh = append(fresh, ip)
	}
	if len(fresh) == 0 {
		return nil
	}
	if err := firewall.NewWssize(p.wsCfg, p.cfg.Runner).AddIPs(ctx, fresh); err != nil {
		for _, ip := range fresh {
			delete(p.addedWssizeIPs, ip)
		}
		return err
	}
	return nil
}

// Healthy реализует Probe.
func (p *NfqwsProbe) Healthy(ctx context.Context) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || p.cmd == nil || p.cmd.Process == nil {
		return false
	}
	if p.cmd.ProcessState != nil && p.cmd.ProcessState.Exited() {
		return false
	}
	// Signal(0) на unix считает zombie «живым» — проверяем состояние явно.
	if !probeProcessRunning(p.cmd.Process) {
		return false
	}
	if hasProbeFatalLogError(p.LogPath()) {
		return false
	}
	if p.ss == nil {
		return false
	}
	return p.ss.Check(ctx) == nil
}

// Reinstall восстанавливает только iptables-транспорт пробника. На Keenetic
// ndm может удалить его правила, пока процесс nfqws2 продолжает работать.
func (p *NfqwsProbe) Reinstall(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.started || p.cmd == nil || p.cmd.Process == nil || p.ss == nil {
		return firewall.ErrTransportInactive
	}
	if !probeProcessRunning(p.cmd.Process) {
		return fmt.Errorf("%w: процесс nfqws2 завершился", ErrProbe)
	}
	if err := p.ss.Reinstall(ctx); err != nil {
		return fmt.Errorf("%w: восстановление firewall: %v", ErrProbe, err)
	}
	return nil
}

// Stop реализует Probe.
func (p *NfqwsProbe) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopLocked(context.Background())
}

func (p *NfqwsProbe) stopLocked(_ context.Context) error {
	// Пин SNI-пула прогона снимаем первым: глобальный sni_pool.pin не трогаем.
	_ = os.Remove(filepath.Join(p.cfg.OrchestraDir, orchestra.SNIPoolPinFileName))
	// Всегда Background: canceled sweep-ctx обрывает iptables mid-cleanup.
	cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var errs []string
	if p.ss != nil {
		var last error
		for i := 0; i < 5; i++ {
			last = p.ss.ForceCleanup(cleanCtx)
			if last == nil {
				break
			}
			if !errors.Is(last, firewall.ErrCleanupIncomplete) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if last != nil {
			errs = append(errs, "firewall: "+last.Error())
		}
		p.ss = nil
	} else if p.cfg.Config != nil {
		// Сироты после потери in-memory SuperSweep (incomplete Stop / crash).
		if ssCfg, err := firewall.SuperSweepConfigFromGetter(p.cfg.Config.Get); err == nil && ssCfg.Backend != "" {
			if wsCfg, werr := firewall.WssizeConfigFromGetter(p.cfg.Config.Get, p.cfg.Paths.ZatorRoot); werr == nil && wsCfg.Active() {
				ssCfg.Wssize = &wsCfg
			}
			ssCfg.ProbeUID = p.cfg.UID
			ssCfg.TrafficUID = firewall.ResolveTrafficUID()
			if p.cfg.PortRangeFile != "" {
				ssCfg.PortRangeFile = p.cfg.PortRangeFile
			}
			if ss, err := firewall.NewSuperSweep(ssCfg, p.cfg.Runner); err == nil {
				var last error
				for i := 0; i < 5; i++ {
					last = ss.ForceCleanup(cleanCtx)
					if last == nil {
						break
					}
					if !errors.Is(last, firewall.ErrCleanupIncomplete) {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
				if last != nil {
					errs = append(errs, "orphan-firewall: "+last.Error())
				}
			}
		}
	}
	if p.cmd != nil && p.cmd.Process != nil {
		_ = killProcessGroup(p.pid)
		done := make(chan struct{})
		go func() {
			_ = p.cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = p.cmd.Process.Kill()
			<-done
		}
	}
	if p.checkProcOrphans() {
		if err := p.cleanupOrphanProcesses(p.pid); err != nil {
			errs = append(errs, "orphan-nfqws2: "+err.Error())
		}
	}
	trackedPID := p.pid
	p.cmd = nil
	p.pid = 0
	p.started = false
	p.useWssize = false
	p.wsCfg = firewall.WssizeConfig{}
	p.addedWssizeIPs = nil
	if pid, perr := strconv.Atoi(readFirstLine(p.pidPath())); perr != nil || pid <= 0 || pid == trackedPID || !pidRunning(p.cfg.ProcRoot, pid) {
		_ = os.Remove(p.pidPath())
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %s", ErrProbe, strings.Join(errs, "; "))
	}
	return nil
}

func (p *NfqwsProbe) writeProbeLua(luaDir string) error {
	srcDir := p.cfg.Paths.LuaDir
	probeOrch := filepath.ToSlash(p.cfg.OrchestraDir)
	extraStratsSlash := filepath.ToSlash(p.cfg.Paths.ExtraStratsDir)
	for _, name := range []string{"locked.lua", "strategy-lock-manager.lua", "sni-pool.lua"} {
		src := filepath.Join(srcDir, name)
		data, err := os.ReadFile(src)
		if err != nil {
			// Без файла — пропускаем (тесты без полного lua).
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		out := strings.ReplaceAll(string(data), productionOrchestraLuaPath, probeOrch)
		out = strings.ReplaceAll(out, "/tmp/auto_locked.tsv", filepath.ToSlash(filepath.Join(p.cfg.OrchestraDir, "auto_locked.tsv")))
		out = strings.ReplaceAll(out, "/tmp/z2r-auto-locked.reload", filepath.ToSlash(filepath.Join(p.cfg.OrchestraDir, "auto_locked.reload")))
		if extraStratsSlash != "" && extraStratsSlash != "/opt/zator/extra_strats" {
			out = strings.ReplaceAll(out, "/opt/zator/extra_strats/sni_", extraStratsSlash+"/sni_")
		}
		// На случай кастомных корней: замена state/orchestra и cache/orchestra путей.
		for _, old := range []string{
			filepath.ToSlash(filepath.Join(p.cfg.Paths.ExtraStratsDir, "cache", "orchestra")),
			filepath.ToSlash(p.cfg.Paths.StateOrchestraDir()),
		} {
			if old != "" && old != probeOrch {
				out = strings.ReplaceAll(out, old, probeOrch)
			}
		}
		if name == "locked.lua" {
			// В изолированном прогоне снимаем TTL-пропуск только у load_locked_tables,
			// чтобы смена стратегии в locked.tsv/scopes подхватывалась мгновенно,
			// а кэширование тяжёлых хостлистов через cache_ttl = 2 сохранялось.
			out = probeLockedLoadSkipRe.ReplaceAllString(out, "${1}  -- probe: reload tmpfs lock tables immediately (cache_ttl stays active for hostlists)")
		}
		if err := fsutil.AtomicWriteFile(filepath.Join(luaDir, name), []byte(out), 0o644); err != nil {
			return err
		}
	}
	// locked.lua / sni-pool.lua resolve profile settings beside their private lock files.
	// Snapshot menu-16 overrides and SNI pool files so isolated runs see the same config
	// without touching global sni_pool.pin.
	for _, name := range []string{
		"blob_override.tsv", "mode_override.tsv", "sni_override.tsv", "clonesize.tsv",
		orchestra.SNIPoolFileName, orchestra.SNIPoolPolicyFileName,
	} {
		src := filepath.Join(p.cfg.Paths.StateOrchestraDir(), name)
		dst := filepath.Join(p.cfg.OrchestraDir, name)
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			if removeErr := os.Remove(dst); removeErr != nil && !os.IsNotExist(removeErr) {
				return removeErr
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: read %s: %v", ErrProbe, src, err)
		}
		if err := fsutil.AtomicWriteFile(dst, data, 0o644); err != nil {
			return fmt.Errorf("%w: snapshot %s: %v", ErrProbe, name, err)
		}
	}
	if fileExists(filepath.Join(luaDir, "sni-pool.lua")) {
		p.RefreshSNIPin()
	}
	return nil
}

// RefreshSNIPin обновляет timestamp-файл sni_pool.pin только внутри изолированного каталога пробника.
func (p *NfqwsProbe) RefreshSNIPin() {
	if p == nil || p.cfg.OrchestraDir == "" {
		return
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10) + "\n"
	_ = fsutil.AtomicWriteFile(filepath.Join(p.cfg.OrchestraDir, orchestra.SNIPoolPinFileName), []byte(ts), 0o644)
}

func normalizeProbeSpec(spec ProbeSpec) (ProbeSpec, error) {
	if len(spec.Profiles) == 0 {
		return ProbeSpec{}, fmt.Errorf("%w: пустой список профилей", ErrProbe)
	}
	seen := make(map[int]bool, len(spec.Profiles))
	profiles := make([]int, 0, len(spec.Profiles))
	for _, prof := range spec.Profiles {
		if prof < 1 || prof > 4 {
			return ProbeSpec{}, fmt.Errorf("%w: некорректный профиль %d", ErrProbe, prof)
		}
		if !seen[prof] {
			seen[prof] = true
			profiles = append(profiles, prof)
		}
	}
	var useWsCopy *bool
	if spec.UseWssize != nil {
		v := *spec.UseWssize
		useWsCopy = &v
	}
	hostsCopy := make(map[int][]string, len(spec.ProfileHosts))
	for k, list := range spec.ProfileHosts {
		hostsCopy[k] = append([]string(nil), list...)
	}
	return ProbeSpec{
		Profiles:      profiles,
		UseWssize:     useWsCopy,
		ProfileHosts:  hostsCopy,
		WssizeSeedIPs: append([]string(nil), spec.WssizeSeedIPs...),
	}, nil
}

func specHasProfile(profiles []int, target int) bool {
	for _, p := range profiles {
		if p == target {
			return true
		}
	}
	return false
}

func (p *NfqwsProbe) resolveWssizeConfig(spec ProbeSpec) (firewall.WssizeConfig, bool, error) {
	if !specHasProfile(spec.Profiles, 2) {
		return firewall.WssizeConfig{}, false, nil
	}
	ws, err := firewall.WssizeConfigFromGetter(p.cfg.Config.Get, p.cfg.Paths.ZatorRoot)
	if err != nil {
		return firewall.WssizeConfig{}, false, fmt.Errorf("%w: WSSIZE config: %v", ErrProbe, err)
	}
	use := ws.Active()
	if spec.UseWssize != nil {
		use = *spec.UseWssize
	}
	if !use {
		return ws, false, nil
	}
	ws.Enable = true
	ws.NFQWS2Enable = true
	if strings.TrimSpace(p.cfg.Config.GetDefault("Z2R_WSSIZE_RAMP_MODE", "")) == "" {
		ws.Mode = firewall.WssizeLite
	}
	return ws, true, nil
}

func (p *NfqwsProbe) wssizeRampParams() (string, error) {
	mode := strings.ToLower(strings.TrimSpace(p.cfg.Config.GetDefault("Z2R_WSSIZE_RAMP_MODE", "lite")))
	if mode == "" {
		mode = "lite"
	}
	wsize := strings.TrimSpace(p.cfg.Config.GetDefault("Z2R_WSSIZE_RAMP_WSIZE", "1"))
	if wsize == "" {
		wsize = "1"
	}
	scale := strings.TrimSpace(p.cfg.Config.GetDefault("Z2R_WSSIZE_RAMP_SCALE", "1"))
	if scale == "" {
		scale = "1"
	}
	open := strings.TrimSpace(p.cfg.Config.GetDefault("Z2R_WSSIZE_RAMP_OPEN", "1"))
	if open == "" {
		open = "1"
	}
	wsizeN, wsizeErr := strconv.Atoi(wsize)
	scaleN, scaleErr := strconv.Atoi(scale)
	openN, openErr := strconv.Atoi(open)
	if (mode != "lite" && mode != "full") || wsizeErr != nil || scaleErr != nil || openErr != nil || wsizeN < 0 || wsizeN > 65535 || scaleN < 0 || scaleN > 14 || openN < 1 {
		return "", fmt.Errorf("%w: invalid WSSIZE ramp parameters", ErrProbe)
	}
	return "mode=" + mode + ":wsize=" + wsize + ":scale=" + scale + ":open=" + open, nil
}

func (p *NfqwsProbe) extractProfileStrategyArgs(profile int) ([]string, error) {
	block, ok := p.cfg.Config.AutoStandardBlock(strconv.Itoa(profile))
	if !ok {
		return nil, fmt.Errorf("%w: не найден стандартный профиль %d", ErrProbe, profile)
	}
	var out []string
	for _, rawLine := range block.Lines {
		for _, arg := range strings.Fields(strings.TrimSpace(rawLine)) {
			if strings.HasPrefix(arg, "--import=") ||
				(strings.HasPrefix(arg, "--lua-desync=") && probeStrategyArg.MatchString(arg)) ||
				arg == "--in-range=x" || strings.HasPrefix(arg, "--payload=tls_client_hello,discord_ip_discovery") {
				out = append(out, arg)
			}
		}
	}
	return out, nil
}

func defaultProfileDomains(profile int, overrides map[int][]string) string {
	var defaults []string
	switch profile {
	case 1:
		defaults = []string{"youtube.com"}
	case 2:
		defaults = []string{"googlevideo.com"}
	case 4:
		defaults = []string{"discord.com"}
	}
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
		if h == "" || strings.ContainsAny(h, " \t\r\n,;/\"'`$\\|&<>()") || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, d := range defaults {
		add(d)
	}
	for _, d := range overrides[profile] {
		add(d)
	}
	return strings.Join(out, ",")
}

func (p *NfqwsProbe) buildCombinedWssizeBlock(ws firewall.WssizeConfig, stratArgs []string) ([]string, error) {
	wsParams, err := p.wssizeRampParams()
	if err != nil {
		return nil, err
	}
	block := []string{
		"--filter-l3=ipv4", "--filter-tcp=443",
		fmt.Sprintf("--filter-mark=0x%08x/0x%08x", ws.Marks.Wssize, ws.Marks.Wssize),
		"--payload=tls_client_hello,http_req,http_reply,unknown,tls_server_hello",
		"--out-range=-s34228", "--out-range=a", "--in-range=a", "--payload=all,empty",
		"--lua-desync=wssize_ramp:" + wsParams,
		"--in-range=-s32768",
		"--lua-desync=circular_locked:key=2:allow_nohost=1:payload=tls_client_hello",
	}
	return append(block, stratArgs...), nil
}

func buildPlainProfileBlock(profile int, hostlistDomains string, stratArgs []string) []string {
	block := []string{"--filter-tcp=443", "--filter-l7=tls"}
	if hostlistDomains != "" {
		block = append(block, "--hostlist-domains="+hostlistDomains)
	}
	block = append(block,
		"--payload=tls_client_hello,http_req,http_reply,unknown,tls_server_hello",
		"--out-range=-s34228", "--in-range=-s32768",
		fmt.Sprintf("--lua-desync=circular_locked:key=%d:allow_nohost=1", profile),
	)
	return append(block, stratArgs...)
}

func (p *NfqwsProbe) buildArgs(luaDir string) ([]string, error) {
	userName := p.cfg.User
	if userName == "" {
		userName = fmt.Sprintf("%d", p.cfg.UID)
	}
	zapretLua := filepath.ToSlash(filepath.Join(p.cfg.Paths.ZapretRoot, "lua"))
	raw, ok := p.cfg.Config.NFQWS2Opt()
	if !ok {
		return nil, fmt.Errorf("%w: пустой NFQWS2_OPT", ErrProbe)
	}

	spec := p.spec
	if len(spec.Profiles) == 0 && p.profile > 0 {
		spec.Profiles = []int{p.profile}
	}
	spec, err := normalizeProbeSpec(spec)
	if err != nil {
		return nil, err
	}
	wsCfg, useWssize, err := p.resolveWssizeConfig(spec)
	if err != nil {
		return nil, err
	}

	var opt []string
	if fileExists(filepath.Join(luaDir, "sni-pool.lua")) {
		opt = append(opt, "--lua-init=@"+filepath.ToSlash(filepath.Join(luaDir, "sni-pool.lua")))
	}
	opt = append(opt,
		"--lua-init=@"+filepath.ToSlash(filepath.Join(luaDir, "locked.lua")),
		"--lua-init=@"+filepath.ToSlash(filepath.Join(p.cfg.Paths.LuaDir, "fake-adapt.lua")),
	)
	if useWssize {
		opt = append(opt, "--lua-init=@"+filepath.ToSlash(filepath.Join(p.cfg.Paths.LuaDir, "wssize-ramp.lua")))
	}

	lines := strings.Split(raw, "\n")
	template, foundTemplate := false, false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if !template && line == "--template=z2r_tcp_tls_common" {
			template, foundTemplate = true, true
		}
		if !template {
			if strings.HasPrefix(line, "--blob=") {
				opt = append(opt, line)
			}
			continue
		}
		opt = append(opt, line)
		if line == "--new" {
			break
		}
	}
	if !foundTemplate || len(opt) == 0 || opt[len(opt)-1] != "--new" {
		return nil, fmt.Errorf("%w: не найден общий TLS-шаблон", ErrProbe)
	}

	var blocks [][]string
	if len(spec.Profiles) == 1 {
		prof := spec.Profiles[0]
		stratArgs, err := p.extractProfileStrategyArgs(prof)
		if err != nil {
			return nil, err
		}
		if prof == 2 && useWssize {
			wsBlock, err := p.buildCombinedWssizeBlock(wsCfg, stratArgs)
			if err != nil {
				return nil, err
			}
			blocks = append(blocks, wsBlock)
			blocks = append(blocks, buildPlainProfileBlock(2, "", stratArgs))
		} else {
			blocks = append(blocks, buildPlainProfileBlock(prof, "", stratArgs))
		}
	} else {
		// Порядок приоритетов маршрутизации в nfqws2:
		// 1) П2 (WSSIZE mark -> googlevideo.com), 2) П1 (youtube.com), 3) П4 (discord.com), 4) П3 (catch-all).
		for _, prof := range []int{2, 1, 4, 3} {
			if !specHasProfile(spec.Profiles, prof) {
				continue
			}
			stratArgs, err := p.extractProfileStrategyArgs(prof)
			if err != nil {
				return nil, err
			}
			if prof == 2 {
				if useWssize {
					wsBlock, err := p.buildCombinedWssizeBlock(wsCfg, stratArgs)
					if err != nil {
						return nil, err
					}
					blocks = append(blocks, wsBlock)
				}
				hosts := defaultProfileDomains(2, spec.ProfileHosts)
				blocks = append(blocks, buildPlainProfileBlock(2, hosts, stratArgs))
				continue
			}
			hosts := defaultProfileDomains(prof, spec.ProfileHosts)
			blocks = append(blocks, buildPlainProfileBlock(prof, hosts, stratArgs))
		}
	}

	for i, blk := range blocks {
		if i > 0 {
			opt = append(opt, "--new")
		}
		opt = append(opt, blk...)
	}

	probeConfig := config.Parse(p.cfg.Config.String())
	if err := probeConfig.SetNFQWS2Opt(strings.Join(opt, "\n")); err != nil {
		return nil, fmt.Errorf("%w: build isolated NFQWS2_OPT: %v", ErrProbe, err)
	}
	out := probeConfig.BuildNfqws2RuntimeArgs(zapretLua, userName, fmt.Sprintf("--qnum=%d", firewall.SuperSweepQueue))
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: пустой NFQWS2_OPT", ErrProbe)
	}
	return out, nil
}

func writeArgsFile(path string, args []string) error {
	var b strings.Builder
	for _, a := range args {
		b.WriteString(a)
		b.WriteByte('\n')
	}
	return fsutil.AtomicWriteFile(path, []byte(b.String()), 0o644)
}

func (p *NfqwsProbe) checkQueueFree() error {
	data, err := os.ReadFile(p.cfg.QueueFile)
	if err != nil {
		return nil
	}
	ownerPID, ok := parseQueueOwnerPID(data, firewall.SuperSweepQueue)
	if !ok {
		return nil
	}
	procName := "unknown"
	if cmdline, cerr := os.ReadFile(filepath.Join(p.cfg.ProcRoot, strconv.Itoa(ownerPID), "cmdline")); cerr == nil {
		procName = probeCmdlineSummary(cmdline)
	}
	return fmt.Errorf("%w: очередь NFQUEUE %d занята сторонним процессом PID %d (%s) — не распознан как пробник Zator и не остановлен; освободите очередь и повторите запуск", ErrProbe, firewall.SuperSweepQueue, ownerPID, procName)
}

func (p *NfqwsProbe) waitProbeReady(ctx context.Context, proc *os.Process) error {
	qReadable := false
	if p.useQueueFile() {
		if _, err := os.ReadFile(p.cfg.QueueFile); err == nil {
			qReadable = true
		}
	}
	if !qReadable {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.cfg.StartDelay):
		}
		if !probeProcessRunning(proc) {
			return p.probeExitedErr()
		}
		return nil
	}
	deadline := time.Now().Add(p.cfg.StartTimeout)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if !probeProcessRunning(proc) {
			return p.probeExitedErr()
		}
		if qdata, err := os.ReadFile(p.cfg.QueueFile); err == nil {
			if ownerPID, ok := parseQueueOwnerPID(qdata, firewall.SuperSweepQueue); ok && ownerPID == proc.Pid {
				return nil
			}
		}
		if time.Now().After(deadline) {
			tail := readLogTail(p.LogPath(), 240)
			if tail != "" {
				return fmt.Errorf("%w: nfqws2 не занял очередь NFQUEUE %d за %s (%s)", ErrProbe, firewall.SuperSweepQueue, p.cfg.StartTimeout, tail)
			}
			return fmt.Errorf("%w: nfqws2 не занял очередь NFQUEUE %d за %s (проверьте %s)", ErrProbe, firewall.SuperSweepQueue, p.cfg.StartTimeout, p.LogPath())
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (p *NfqwsProbe) probeExitedErr() error {
	tail := readLogTail(p.LogPath(), 240)
	if tail != "" {
		return fmt.Errorf("%w: nfqws2 завершился сразу после старта (--qnum=%d, --user=%s): %s", ErrProbe, firewall.SuperSweepQueue, p.cfg.User, tail)
	}
	return fmt.Errorf("%w: nfqws2 завершился сразу после старта (проверьте --qnum=%d, --user=%s и лог %s)", ErrProbe, firewall.SuperSweepQueue, p.cfg.User, p.LogPath())
}

func (p *NfqwsProbe) cleanupOrphanProcesses(selfPID int) error {
	var targets []int
	seen := make(map[int]bool)
	addCandidate := func(pid int) {
		if pid <= 0 || pid == selfPID || seen[pid] {
			return
		}
		seen[pid] = true
		if !pidRunning(p.cfg.ProcRoot, pid) {
			return
		}
		cmdline, err := os.ReadFile(filepath.Join(p.cfg.ProcRoot, strconv.Itoa(pid), "cmdline"))
		if err != nil {
			return
		}
		if isOwnedProbeCmdline(cmdline, firewall.SuperSweepQueue, p.cfg.WorkDir) {
			targets = append(targets, pid)
		}
	}
	if pid, err := strconv.Atoi(readFirstLine(p.pidPath())); err == nil {
		addCandidate(pid)
	}
	if qdata, err := os.ReadFile(p.cfg.QueueFile); err == nil {
		if qpid, ok := parseQueueOwnerPID(qdata, firewall.SuperSweepQueue); ok {
			addCandidate(qpid)
		}
	}
	var errs []string
	for _, pid := range targets {
		if err := terminateOrphanPID(p.cfg.ProcRoot, pid); err != nil {
			errs = append(errs, fmt.Sprintf("pid %d: %v", pid, err))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func parseQueueOwnerPID(data []byte, qnum int) (int, bool) {
	want := strconv.Itoa(qnum)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != want {
			continue
		}
		pid, err := strconv.Atoi(fields[1])
		if err == nil && pid > 0 {
			return pid, true
		}
	}
	return 0, false
}

func splitCmdline(cmdline []byte) []string {
	var args []string
	for _, part := range strings.Split(string(cmdline), "\x00") {
		if part != "" {
			args = append(args, part)
		}
	}
	return args
}

// isOwnedProbeCmdline подтверждает, что процесс является изолированным пробником Zator,
// только при совпадении всех 3 признаков: бинарник nfqws2, флаг --qnum=<qnum>
// и хотя бы один --lua-init=@... в каталоге пробника Zator.
func isOwnedProbeCmdline(cmdline []byte, qnum int, workDir string) bool {
	argv := splitCmdline(cmdline)
	if len(argv) == 0 {
		return false
	}
	binNorm := strings.ReplaceAll(argv[0], "\\", "/")
	if path.Base(binNorm) != "nfqws2" {
		return false
	}
	wantQnumFlag := "--qnum=" + strconv.Itoa(qnum)
	wantQnumVal := strconv.Itoa(qnum)
	hasQnum := false
	for i := 1; i < len(argv); i++ {
		if argv[i] == wantQnumFlag {
			hasQnum = true
			break
		}
		if argv[i] == "--qnum" && i+1 < len(argv) && argv[i+1] == wantQnumVal {
			hasQnum = true
			break
		}
	}
	if !hasQnum {
		return false
	}
	workPrefix := ""
	if cleaned := strings.TrimRight(filepath.ToSlash(workDir), "/"); cleaned != "" && cleaned != "." && cleaned != "/" {
		workPrefix = cleaned + "/"
	}
	hasProbeLua := false
	for _, a := range argv[1:] {
		if !strings.HasPrefix(a, "--lua-init=@") {
			continue
		}
		luaPath := strings.ReplaceAll(strings.TrimPrefix(a, "--lua-init=@"), "\\", "/")
		if (workPrefix != "" && strings.Contains(luaPath, workPrefix)) ||
			strings.Contains(luaPath, "/supersweep-probe/lua/") ||
			strings.Contains(luaPath, "/z2r-gv-seed-") {
			hasProbeLua = true
			break
		}
	}
	return hasProbeLua
}

func probeCmdlineSummary(cmdline []byte) string {
	argv := splitCmdline(cmdline)
	if len(argv) == 0 {
		return "unknown"
	}
	base := path.Base(strings.ReplaceAll(argv[0], "\\", "/"))
	if s := strings.TrimSpace(cleanField(base)); s != "" {
		return s
	}
	return "unknown"
}

func hasProbeFatalLogError(logPath string) bool {
	if logPath == "" {
		return false
	}
	f, err := os.Open(logPath)
	if err != nil {
		return false
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 16384 {
		_, _ = f.Seek(-16384, io.SeekEnd)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return false
	}
	s := string(data)
	return strings.Contains(s, "LUA ERROR") || strings.Contains(s, "desync ERROR")
}

func readLogTail(logPath string, maxRunes int) string {
	if logPath == "" {
		return ""
	}
	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 4096 {
		_, _ = f.Seek(-4096, io.SeekEnd)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	var lines []string
	for _, ln := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(cleanField(ln)); t != "" {
			lines = append(lines, t)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	msg := strings.Join(strings.Fields(strings.Join(lines, " | ")), " ")
	if maxRunes <= 0 || utf8.RuneCountInString(msg) <= maxRunes {
		return msg
	}
	runes := []rune(msg)
	return "..." + string(runes[len(runes)-(maxRunes-3):])
}
