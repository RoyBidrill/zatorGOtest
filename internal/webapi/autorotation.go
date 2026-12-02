package webapi

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/metrics"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/service"
	"github.com/AloofLibra/zator/internal/validator"
)

type autorotationLockItem struct {
	Host     string `json:"host"`
	Strategy int    `json:"strategy"`
	Scope    string `json:"scope"`
	Askey    string `json:"askey"`
	Profile  int    `json:"profile"`
	Source   string `json:"source"`
}

func (s *Server) validatorDir() string {
	if s != nil && strings.TrimSpace(s.validatorQueueDir) != "" {
		return s.validatorQueueDir
	}
	return validator.DefaultQueueDir
}

// GET|POST /api/autorotation
func (s *Server) handleAutorotation(w http.ResponseWriter, r *http.Request, p params) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.autorotationPayload(r.Context(), p))
		return
	}
	res, err := s.autorotationAction(p)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) allAutoLocks() []autorotationLockItem {
	live, _ := googlevideo.ParseAutoLockedTSV(paths.LiveAutoLockedTSV())
	backup, _ := googlevideo.ParseAutoLockedTSV(s.paths.AutoLockedTSV)
	merged := googlevideo.MergeAutoLocked(live, backup)
	sort.Slice(merged, func(i, j int) bool {
		pi, ei := strconv.Atoi(merged[i].Askey)
		pj, ej := strconv.Atoi(merged[j].Askey)
		if ei == nil && ej == nil && pi != pj {
			return pi < pj
		}
		if merged[i].Askey != merged[j].Askey {
			return merged[i].Askey < merged[j].Askey
		}
		if merged[i].Host != merged[j].Host {
			return merged[i].Host < merged[j].Host
		}
		return merged[i].Scope < merged[j].Scope
	})
	out := make([]autorotationLockItem, 0, len(merged))
	for _, l := range merged {
		prof, _ := strconv.Atoi(l.Askey)
		src := l.Source
		if src == "" {
			src = googlevideo.SourceLearned
		}
		out = append(out, autorotationLockItem{
			Host:     l.Host,
			Strategy: l.Strategy,
			Scope:    l.Scope,
			Askey:    l.Askey,
			Profile:  prof,
			Source:   src,
		})
	}
	return out
}

func (s *Server) autorotationPayload(ctx context.Context, p params) map[string]any {
	cfg, _ := s.readConfig()
	autoMode := cfg != nil && cfg.AutoModeText() == "включен"
	activeProfiles := []int{}
	autoModeProfiles := []int{}
	directCheck := true
	bgProbeEnabled := true
	if cfg != nil {
		activeProfiles = nonNilInts(cfg.ActiveAutoProfiles())
		autoModeProfiles = nonNilInts(cfg.AutoModeProfiles())
		directCheck = cfg.AutoDirectCheck()
		bgProbeEnabled = cfg.AutoBgProbe()
	}

	ms := s.metricsSettingsPayload(cfg)
	ready := autoMode && ms.EffectiveMode == metrics.ModeFull && ms.LuaReady

	zapret2Running := false
	if st, err := s.svc.Status(ctx, service.UnitZapret2); err == nil {
		zapret2Running = st.Running
	}
	validatorRunning := s.app != nil && s.app.ValidatorRunning()
	if !validatorRunning && s.svc != nil {
		if vst, err := s.svc.Status(ctx, service.UnitValidator); err == nil {
			validatorRunning = vst.Running
		}
	}

	locks := s.allAutoLocks()
	autoEvents := []metrics.DPIAutoEvent{}
	probes := []validator.HistoryEntry{}
	counters := map[string]uint64{}
	dpiAvailable := false
	dpiStale := false
	var updatedAt int64
	postNAT := metricsClientIPPostNAT(cfg)

	if ready {
		if s.metrics != nil {
			touchLease := p.Get("touch") != "0"
			snap := s.metrics.ReadDPISnapshot(ms.LuaReady, touchLease, postNAT)
			dpiAvailable = snap.Available
			dpiStale = snap.Stale
			updatedAt = snap.UpdatedAt
			if snap.Counters != nil {
				counters = snap.Counters
			}
			if len(snap.AutoEvents) > 0 {
				autoEvents = snap.AutoEvents
			}
		}
		if h := validator.ReadHistory(s.validatorDir()); len(h) > 0 {
			probes = h
		}
	}

	bgProbe := s.app.BgProbeSnapshot()
	bgProbe.Enabled = bgProbeEnabled

	return map[string]any{
		"ok":                      true,
		"ready":                   ready,
		"auto_mode":               autoMode,
		"active_profiles":         activeProfiles,
		"auto_mode_profiles":      autoModeProfiles,
		"auto_save":               true,
		"auto_locks_enabled":      true,
		"gv_pop_locks_enabled":    s.app.GooglevideoAutoLocksEnabled(),
		"direct_check":            directCheck,
		"bg_probe_enabled":        bgProbeEnabled,
		"bg_probe":                bgProbe,
		"metrics_mode":            ms.EffectiveMode,
		"metrics_configured_mode": ms.Mode,
		"lua_ready":               ms.LuaReady,
		"zapret2_running":         zapret2Running,
		"validator_running":       validatorRunning,
		"dpi_available":           dpiAvailable,
		"stale":                   dpiStale,
		"updated_at":              updatedAt,
		"counters":                counters,
		"locks":                   locks,
		"blocked":                 s.allAutoBlocks(),
		"auto_events":             autoEvents,
		"probes":                  probes,
	}
}

type autorotationBlockItem struct {
	Askey    string `json:"askey"`
	Profile  int    `json:"profile"`
	Scope    string `json:"scope"`
	Host     string `json:"host"`
	Strategy int    `json:"strategy"`
}

func (s *Server) allAutoBlocks() []autorotationBlockItem {
	var stateList, liveList []googlevideo.AutoBlock
	if s.paths.AutoBlockedTSV != "" {
		stateList, _ = googlevideo.ParseAutoBlockedTSV(s.paths.AutoBlockedTSV)
	}
	liveList, _ = googlevideo.ParseAutoBlockedTSV(paths.LiveAutoBlockedTSV())
	merged := googlevideo.MergeAutoBlocked(stateList, liveList)

	items := make([]autorotationBlockItem, 0, len(merged))
	for _, b := range merged {
		prof, _ := strconv.Atoi(b.Askey)
		items = append(items, autorotationBlockItem{
			Askey:    b.Askey,
			Profile:  prof,
			Scope:    b.Scope,
			Host:     b.Host,
			Strategy: b.Strategy,
		})
	}
	return items
}

func parseProfileAskey(raw string) (string, error) {
	id, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || id < 1 || id > config.MaxProfile {
		return "", errf(http.StatusBadRequest, "Некорректный профиль (askey)")
	}
	return strconv.Itoa(id), nil
}

func parseBgProbeEnabledParam(p params) (bool, error) {
	raw := strings.TrimSpace(strings.ToLower(p.Get("enabled")))
	if raw == "" {
		raw = strings.TrimSpace(strings.ToLower(p.Get("value")))
	}
	switch raw {
	case "1", "true", "on", "yes":
		return true, nil
	case "0", "false", "off", "no":
		return false, nil
	default:
		return false, errf(http.StatusBadRequest, "Некорректное значение enabled: "+raw)
	}
}

func (s *Server) autorotationAction(p params) (map[string]any, error) {
	action := strings.TrimSpace(p.Get("action"))
	switch action {
	case "set_bg_probe":
		on, err := parseBgProbeEnabledParam(p)
		if err != nil {
			return nil, err
		}
		if err := s.editConfigs(func(c *config.Config) error {
			return c.SetAutoBgProbeMarker(on)
		}); err != nil {
			return nil, err
		}
		s.app.SetBgProbeEnabled(on)
		snap := s.app.BgProbeSnapshot()
		snap.Enabled = on
		return map[string]any{
			"ok":               true,
			"bg_probe_enabled": on,
			"bg_probe":         snap,
		}, nil

	case "remove_lock":
		askey, err := parseProfileAskey(p.Get("askey"))
		if err != nil {
			return nil, err
		}
		scope := strings.TrimSpace(p.Get("scope"))
		if scope == "" {
			scope = orchestra.ScopeDefault
		} else if !orchestra.ValidScope(scope) {
			return nil, errf(http.StatusBadRequest, "Некорректный scope")
		}
		host, ok := googlevideo.ValidAutoLockHostKey(p.Get("host"))
		if !ok {
			return nil, errf(http.StatusBadRequest, "Некорректное имя домена")
		}
		removed, err := s.app.RemoveAutoLock(askey, scope, host)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось сбросить автолок: "+err.Error())
		}
		if scope == orchestra.ScopeDefault {
			s.app.CancelBgProbe(askey, host)
		}
		return map[string]any{"ok": true, "removed": removed}, nil

	case "clear_locks":
		rawAskey := strings.TrimSpace(p.Get("askey"))
		askey := ""
		if rawAskey != "" {
			var err error
			askey, err = parseProfileAskey(rawAskey)
			if err != nil {
				return nil, err
			}
		}
		scope := strings.TrimSpace(p.Get("scope"))
		if scope != "" && !orchestra.ValidScope(scope) {
			return nil, errf(http.StatusBadRequest, "Некорректный scope")
		}
		removedCount, err := s.app.ClearAutoLocks(askey, scope)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось очистить автолоки: "+err.Error())
		}
		if scope == "" || scope == orchestra.ScopeDefault {
			s.app.CancelBgProbe(askey, "")
		}
		return map[string]any{"ok": true, "removed": removedCount}, nil
	case "block_strategy":
		askey, err := parseProfileAskey(p.Get("askey"))
		if err != nil {
			return nil, err
		}
		scope := strings.TrimSpace(p.Get("scope"))
		if scope == "" {
			scope = orchestra.ScopeDefault
		} else if !orchestra.ValidScope(scope) {
			return nil, errf(http.StatusBadRequest, "Некорректный scope")
		}
		host, ok := googlevideo.ValidAutoLockHostKey(p.Get("host"))
		if !ok {
			return nil, errf(http.StatusBadRequest, "Некорректное имя домена")
		}
		strat, err := strconv.Atoi(strings.TrimSpace(p.Get("strategy")))
		if err != nil || strat < 0 {
			return nil, errf(http.StatusBadRequest, "Некорректный номер стратегии")
		}
		removed, err := s.app.BlockAndResetAutoLock(askey, scope, host, strat)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось исключить стратегию: "+err.Error())
		}
		if scope == orchestra.ScopeDefault {
			s.app.CancelBgProbe(askey, host)
			if askey == "1" || askey == "3" || askey == "4" {
				cfg, _ := s.readConfig()
				if cfg == nil || cfg.AutoBgProbe() {
					maxStrat := 44
					if cfg != nil {
						if blk, ok := cfg.AutoBlock(askey); ok && blk.MaxStrategy() > 0 {
							maxStrat = blk.MaxStrategy()
						}
					}
					s.app.EnqueueBgProbe(validator.BgProbeTask{
						AsKey:        askey,
						HostKey:      host,
						Host:         host,
						MaxStrategy:  maxStrat,
						HintStrategy: strat + 1,
					})
				}
			}
		}
		return map[string]any{"ok": true, "removed": removed}, nil
	case "clear_blocks":
		rawAskey := strings.TrimSpace(p.Get("askey"))
		askey := ""
		if rawAskey != "" {
			parsed, err := parseProfileAskey(rawAskey)
			if err != nil {
				return nil, err
			}
			askey = parsed
		}
		scope := strings.TrimSpace(p.Get("scope"))
		if scope != "" && !orchestra.ValidScope(scope) {
			return nil, errf(http.StatusBadRequest, "Некорректный scope")
		}
		rawHost := strings.TrimSpace(p.Get("host"))
		host := ""
		if rawHost != "" {
			parsedHost, ok := googlevideo.ValidAutoLockHostKey(rawHost)
			if !ok {
				return nil, errf(http.StatusBadRequest, "Некорректное имя домена")
			}
			host = parsedHost
		}
		strat := -1
		if rawStrat := strings.TrimSpace(p.Get("strategy")); rawStrat != "" {
			parsedStrat, err := strconv.Atoi(rawStrat)
			if err != nil || parsedStrat < 0 {
				return nil, errf(http.StatusBadRequest, "Некорректный номер стратегии")
			}
			strat = parsedStrat
		}
		removedCount, err := s.app.ClearAutoBlocks(askey, scope, host, strat)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось очистить исключения: "+err.Error())
		}
		return map[string]any{"ok": true, "removed": removedCount}, nil
	}
	return nil, errf(http.StatusBadRequest, "Неизвестное действие: "+action)
}
