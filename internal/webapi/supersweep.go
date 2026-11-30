package webapi

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AloofLibra/zator/internal/firewall"
	"github.com/AloofLibra/zator/internal/netcheck"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/sweep"
)

// sweepDir — каталог прогресса суперавтопрогона.
func (s *Server) sweepDir() string {
	return filepath.Join(paths.RuntimeTempDir(s.paths.ZatorRoot), "supersweep")
}

// probeDir — рабочий каталог изолированного nfqws2.
func (s *Server) probeDir() string {
	return filepath.Join(paths.RuntimeTempDir(s.paths.ZatorRoot), "supersweep-probe")
}

// sweepRunningLocked — true, если sweeper уже создан и Running (без ленивого New).
// Вызывать под runtimeMu или без — берёт sweepMu сам.
func (s *Server) sweepRunningLocked() bool {
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()
	return s.sweeper != nil && s.sweeper.Running()
}

// sweeperOrDefault возвращает Sweeper; по умолчанию лениво создаёт
// *sweep.Coordinator с изолированным NfqwsProbe и приватным ProbeStore.
func (s *Server) sweeperOrDefault() (Sweeper, error) {
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()
	if s.sweeper != nil {
		return s.sweeper, nil
	}
	return s.newSweeperLocked()
}

// sweeperForStart пересоздаёт *sweep.Coordinator перед новым стартом, чтобы
// подхватить свежий config zapret2 (FWTYPE, WSSIZE, стратегии, блобы).
func (s *Server) sweeperForStart() (Sweeper, error) {
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()
	if s.sweeper == nil || (!s.sweeperInjected && !s.sweeper.Running()) {
		return s.newSweeperLocked()
	}
	return s.sweeper, nil
}

func (s *Server) newSweeperLocked() (Sweeper, error) {
	cfgLive, installed := s.readConfig()
	if !installed {
		return nil, s.notInstalledErr()
	}

	probeStore := orchestra.NewStore(filepath.Join(s.probeDir(), "orchestra"))
	probeStore.MaxStrategy = s.maxStrategy

	probe, err := sweep.NewNfqwsProbe(sweep.NfqwsProbeConfig{
		Paths:        s.paths,
		WorkDir:      s.probeDir(),
		OrchestraDir: probeStore.Dir(),
		Config:       cfgLive,
	})
	if err != nil {
		return nil, err
	}

	opts := netcheck.DefaultOptions()
	opts.DialContext = netcheck.BindPortRangeDialer(
		firewall.SuperSweepPortFirst, firewall.SuperSweepPortLast)
	mediaResolver := func(ctx context.Context, videoID string) (netcheck.YouTubeMedia, error) {
		// Innertube runs outside the test port range; only media GETs enter probe.
		return netcheck.ResolveYouTubeMedia(ctx, videoID, netcheck.DefaultOptions())
	}
	checker := netcheck.NewChecker(opts)
	checker.Paths = s.paths
	checker.MediaResolver = mediaResolver

	wsOpts := netcheck.WithWssizeMediaTimeouts(opts)
	wsChecker := netcheck.NewChecker(wsOpts)
	wsChecker.Paths = s.paths
	wsChecker.MediaResolver = mediaResolver

	if base, ok := s.checker.(*netcheck.Checker); ok {
		checker.RedirectorURL = base.RedirectorURL
		checker.DNS = base.DNS
		checker.H3Env = base.H3Env
		wsChecker.RedirectorURL = base.RedirectorURL
		wsChecker.DNS = base.DNS
		wsChecker.H3Env = base.H3Env
	}

	var coord *sweep.Coordinator
	cfg := sweep.Config{
		Dir:           s.sweepDir(),
		ArchiveDir:    paths.RuntimeTempDir(s.paths.ZatorRoot),
		Paths:         s.paths,
		Store:         s.store,
		ProbeStore:    probeStore,
		Probe:         probe,
		Checker:       checker,
		WssizeChecker: wsChecker,
		WssizeDefault: func() bool {
			ws, err := firewall.WssizeConfigFromGetter(cfgLive.Get, s.paths.ZatorRoot)
			return err == nil && ws.Active()
		},
		ResolveMedia: func(ctx context.Context) (netcheck.YouTubeMedia, error) {
			return checker.MediaResolver(ctx, netcheck.DefaultYouTubeVideoID)
		},
		MaxStrategy: s.maxStrategy,
		GVURL:       func(ctx context.Context) string { return "https://" + checker.ClusterDomain(ctx) },
		Logf: func(format string, args ...any) {
			log.Printf("supersweep: "+format, args...)
		},
		OnComplete: func(rep sweep.Report, err error) {
			if err != nil {
				log.Printf("supersweep: остановлен с ошибкой: %v", err)
				return
			}
			if rep.State == sweep.StateDone && len(rep.Applied) > 0 {
				if rep.DomainOnly {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					added, restarted, notice := s.ensureDomainRouted(ctx, rep)
					cancel()
					if coord != nil {
						coord.UpdatePostApplyNote(rep.Started, added, restarted, notice)
					}
				}
				s.notifyTelemetry()
			}
		},
	}
	coord, err = sweep.New(cfg)
	if err != nil {
		return nil, err
	}
	s.sweeper = coord
	return coord, nil
}

// writeSupersweep — GET settings.cgi?setting=supersweep (read-only).
func (s *Server) writeSupersweep(w http.ResponseWriter) {
	sw, err := s.sweeperOrDefault()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "Суперавтопрогон недоступен: "+err.Error())
		return
	}
	rep, err := sw.Report()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Не удалось прочитать отчёт: "+err.Error())
		return
	}
	data, err := rep.JSON()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}

// postSupersweep — POST setting=supersweep&value=start|status|cancel.
func (s *Server) postSupersweep(_ *http.Request, p params) (map[string]any, error) {
	return s.supersweepAction(p)
}

// supersweepAction is the shared operation behind HTTP and the local CLI.
func (s *Server) supersweepAction(p params) (map[string]any, error) {
	action := strings.ToLower(p.Get("value"))
	if action == "" {
		action = strings.ToLower(p.Get("action"))
	}
	// status — read-only, без runtimeMu (не блокировать Overview).
	if action == "status" {
		sw, err := s.sweeperOrDefault()
		if err != nil {
			return nil, errf(http.StatusServiceUnavailable, "Суперавтопрогон недоступен: "+err.Error())
		}
		rep, err := sw.Report()
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось прочитать отчёт: "+err.Error())
		}
		return map[string]any{"ok": true, "report": rep, "running": sw.Running()}, nil
	}

	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()

	var (
		sw  Sweeper
		err error
	)
	if action == "start" {
		sw, err = s.sweeperForStart()
	} else {
		sw, err = s.sweeperOrDefault()
	}
	if err != nil {
		return nil, errf(http.StatusServiceUnavailable, "Суперавтопрогон недоступен: "+err.Error())
	}
	switch action {
	case "start":
		if s.blockcheckRunningLocked() {
			return nil, errf(http.StatusConflict, "Выполняется Blockcheck2: дождитесь окончания или отмените его")
		}
		scope, err := scopeParam(p)
		if err != nil {
			return nil, err
		}
		sp := sweep.DefaultParams()
		sp.Scope = scope
		if raw := p.Get("quick_profile"); raw != "" {
			profile, convErr := strconv.Atoi(raw)
			if convErr != nil || profile < 1 || profile > 5 {
				return nil, errf(http.StatusBadRequest, "Некорректный профиль быстрого подбора")
			}
			sp.QuickProfile = profile
			sp.QuickAddress = p.Raw("address")
		}
		if raw := strings.ToLower(p.Get("domain_only")); raw != "" {
			val, ok := parseBoolFlagParam(raw)
			if !ok {
				return nil, errf(http.StatusBadRequest, "Параметр domain_only должен быть 0 или 1")
			}
			sp.DomainOnly = val
		}
		if sp.DomainOnly {
			if sp.QuickProfile == 5 {
				return nil, errf(http.StatusBadRequest, "Быстрый подбор только для домена недоступен для UDP-профиля 5 (YouTube + RKN QUIC)")
			}
			if sp.QuickProfile < 1 || sp.QuickProfile > 4 {
				return nil, errf(http.StatusBadRequest, "Режим «только для домена» требует выбора профиля (1..4)")
			}
			if strings.TrimSpace(sp.QuickAddress) == "" {
				return nil, errf(http.StatusBadRequest, "Укажите домен для быстрого подбора")
			}
			sp.StopOnFirst = true
			sp.AddToCustom = true
		}
		if raw := strings.ToLower(p.Get("stop_on_first")); raw != "" {
			val, ok := parseBoolFlagParam(raw)
			if !ok {
				return nil, errf(http.StatusBadRequest, "Параметр stop_on_first должен быть 0 или 1")
			}
			sp.StopOnFirst = val
		}
		if raw := strings.ToLower(p.Get("add_to_custom")); raw != "" {
			val, ok := parseBoolFlagParam(raw)
			if !ok {
				return nil, errf(http.StatusBadRequest, "Параметр add_to_custom должен быть 0 или 1")
			}
			sp.AddToCustom = val
		}
		if raw := strings.ToLower(p.Get("use_wssize")); raw != "" {
			val, ok := parseBoolFlagParam(raw)
			if !ok {
				return nil, errf(http.StatusBadRequest, "Параметр use_wssize должен быть 0 или 1")
			}
			sp.UseWssize = &val
		}
		if raw := strings.ToLower(p.Get("random_order")); raw != "" {
			val, ok := parseBoolFlagParam(raw)
			if !ok {
				return nil, errf(http.StatusBadRequest, "Параметр random_order должен быть 0 или 1")
			}
			sp.RandomOrder = val
		}
		if inc := strings.ToLower(p.Get("include_quic")); inc == "1" || inc == "true" {
			sp.IncludeQUIC = true
		}
		if rq := p.Get("quic_rounds"); rq != "" {
			n, convErr := strconv.Atoi(rq)
			if convErr != nil || n < 1 || n > 5 {
				return nil, errf(http.StatusBadRequest, "Число раундов QUIC должно быть от 1 до 5")
			}
			sp.QUICRounds = n
		}
		if v := p.Get("tls_pref"); v != "" {
			sp.TLSPref = netcheck.ParseTLSPref(v)
		}
		if raw := p.Raw("domain"); strings.TrimSpace(raw) != "" {
			sp.Domains = strings.FieldsFunc(raw, func(r rune) bool {
				return r == '\n' || r == '\r' || r == ',' || r == ';' || r == ' ' || r == '\t'
			})
		}
		// Прогон живёт дольше HTTP-запроса — контекст запроса не используем.
		if err := sw.Start(context.Background(), sp); err != nil {
			switch {
			case errors.Is(err, sweep.ErrBusy):
				return nil, errf(http.StatusConflict, "Суперавтопрогон уже выполняется")
			case errors.Is(err, sweep.ErrNoDomains):
				return nil, errf(http.StatusBadRequest, "Нет корректных доменов РКН")
			case errors.Is(err, sweep.ErrDNSSpoofed):
				return nil, errf(http.StatusConflict, "Системный DNS подменён или сломан: прогон не начат")
			case errors.Is(err, orchestra.ErrInvalid):
				return nil, errf(http.StatusBadRequest, err.Error())
			}
			return nil, errf(http.StatusInternalServerError, "Не удалось запустить суперавтопрогон: "+err.Error())
		}
		return map[string]any{"ok": true, "started": true}, nil
	case "cancel":
		if err := sw.Cancel(); err != nil {
			if errors.Is(err, sweep.ErrNotRunning) {
				return nil, errf(http.StatusConflict, "Суперавтопрогон не запущен")
			}
			return nil, errf(http.StatusInternalServerError, "Не удалось отменить суперавтопрогон: "+err.Error())
		}
		return map[string]any{"ok": true, "cancelled": true}, nil
	}
	return nil, errf(http.StatusBadRequest, "Некорректное действие: "+action)
}

// ensureDomainRouted проверяет после быстрого подбора домена, попадает ли он
// в трафик zapret2; при необходимости добавляет в TCP_Custom.txt и перезапускает сервис.
func (s *Server) ensureDomainRouted(ctx context.Context, rep sweep.Report) (customAdded, restarted bool, notice string) {
	var target string
	for _, a := range rep.Applied {
		if a.Kind == "domain" && strings.TrimSpace(a.Target) != "" {
			target = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a.Target), "."))
			break
		}
	}
	if target == "" {
		return false, false, ""
	}
	cfg, _ := s.readConfig()
	if cfg.FallbackText() == "включен" {
		return false, false, fmt.Sprintf("Режим Fallback включён: трафик %s уже обрабатывается общим правилом, список TCP_Custom не изменялся.", target)
	}
	if cfg.HostlistAuto() {
		return false, false, fmt.Sprintf("Включён авто-hostlist: ручное добавление %s в TCP_Custom.txt отключено.", target)
	}

	added, earlyNotice := s.checkOrAddDomainCustom(target, rep.AddToCustom)
	if !added {
		return false, false, earlyNotice
	}
	restarted = s.restartIfRunning(ctx)
	if restarted {
		return true, true, fmt.Sprintf("Домен %s добавлен в TCP_Custom.txt; zapret2 перезапущен.", target)
	}
	return true, false, fmt.Sprintf("Домен %s добавлен в TCP_Custom.txt (перезапустите zapret2 для активации правила).", target)
}

func (s *Server) checkOrAddDomainCustom(target string, addToCustom bool) (added bool, notice string) {
	s.listMu.Lock()
	defer s.listMu.Unlock()

	if matchesHostFile(filepath.Join(s.paths.ListsDir, "netrogat.txt"), target) {
		return false, fmt.Sprintf("Домен %s находится в списке исключений (netrogat.txt): в TCP_Custom.txt не добавлен.", target)
	}
	if matchesSubstringFile(filepath.Join(s.paths.ListsDir, "netrogat_substrings.txt"), target) {
		return false, fmt.Sprintf("Домен %s исключён по подстроке (netrogat_substrings.txt): в TCP_Custom.txt не добавлен.", target)
	}

	if target == "googlevideo.com" || strings.HasSuffix(target, ".googlevideo.com") ||
		matchesHostFile(s.paths.GooglevideoHostsFile(), target) {
		return false, fmt.Sprintf("Домен %s уже покрыт правилом Googlevideo.", target)
	}
	for _, listName := range []string{"TCP_RKN_list.txt", "TCP_Custom.txt", "TCP_YT_list.txt", "TCP_Discord.txt"} {
		if matchesHostFile(filepath.Join(s.paths.ExtraStratsDir, listName), target) {
			return false, fmt.Sprintf("Домен %s уже покрыт списком %s.", target, listName)
		}
	}
	if matchesSubstringFile(filepath.Join(s.paths.ExtraStratsDir, "TCP_RKN_domains_by_substring.txt"), target) {
		return false, fmt.Sprintf("Домен %s уже покрыт подстрокой из TCP_RKN_domains_by_substring.txt.", target)
	}

	if !addToCustom {
		return false, fmt.Sprintf("Стратегия для %s применена, но домен отсутствует в списках zapret2 (добавьте в TCP_Custom.txt при необходимости).", target)
	}

	customPath := filepath.Join(s.paths.ExtraStratsDir, "TCP_Custom.txt")
	lines, err := readListLines(customPath)
	if err != nil {
		return false, fmt.Sprintf("Не удалось прочитать TCP_Custom.txt: %v", err)
	}
	if !containsEntry(lines, target) {
		lines = append(lines, target)
		if err := writeListLines(customPath, lines); err != nil {
			return false, fmt.Sprintf("Не удалось добавить %s в TCP_Custom.txt: %v", target, err)
		}
	}
	return true, ""
}

func matchesHostFile(path, target string) bool {
	lines, err := readListLines(path)
	if err != nil {
		return false
	}
	for _, entry := range listEntries(lines) {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(entry, "*."), "."))
		if host == "" {
			continue
		}
		if target == host || strings.HasSuffix(target, "."+host) {
			return true
		}
	}
	return false
}

func matchesSubstringFile(path, target string) bool {
	lines, err := readListLines(path)
	if err != nil {
		return false
	}
	for _, sub := range listEntries(lines) {
		s := strings.ToLower(strings.TrimSpace(sub))
		if s != "" && strings.Contains(target, s) {
			return true
		}
	}
	return false
}
