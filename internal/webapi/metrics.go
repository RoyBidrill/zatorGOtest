package webapi

import (
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/app"
	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/metrics"
	"github.com/AloofLibra/zator/internal/netiface"
)

func (s *Server) metricsQNum(cfg *config.Config) int {
	if s != nil && s.paths.ZapretRoot != "" {
		argsFile := filepath.Join(s.paths.ZapretRoot, "nfqws2.args")
		if toks, err := config.ReadNfqws2ArgsFile(argsFile); err == nil {
			for i, tok := range toks {
				if strings.HasPrefix(tok, "--qnum=") {
					if n, err := strconv.Atoi(strings.TrimPrefix(tok, "--qnum=")); err == nil && n > 0 {
						return n
					}
				} else if tok == "--qnum" && i+1 < len(toks) {
					if n, err := strconv.Atoi(toks[i+1]); err == nil && n > 0 {
						return n
					}
				}
			}
		}
	}
	if cfg != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(cfg.GetDefault("QNUM", config.DefaultQNum))); err == nil && n > 0 {
			return n
		}
	}
	n, err := strconv.Atoi(config.DefaultQNum)
	if err != nil || n <= 0 {
		return 300
	}
	return n
}

func (s *Server) metricsLuaReady(cfg *config.Config) bool {
	if s == nil {
		return false
	}
	hasMetricsTap := func(tok string) bool {
		return strings.Contains(tok, "metrics-tap.lua")
	}
	if s.paths.ZapretRoot != "" {
		argsFile := filepath.Join(s.paths.ZapretRoot, "nfqws2.args")
		if toks, err := config.ReadNfqws2ArgsFile(argsFile); err == nil {
			for _, tok := range toks {
				if hasMetricsTap(tok) {
					return true
				}
			}
			return false
		}
	}
	if cfg != nil {
		opt, _ := cfg.NFQWS2Opt()
		return hasMetricsTap(opt)
	}
	return false
}

func (s *Server) metricsSettingsPayload(cfg *config.Config) metrics.Settings {
	if s == nil || s.metrics == nil {
		return metrics.Settings{}
	}
	return s.metrics.Settings(s.metricsLuaReady(cfg))
}

func metricsClientIPPostNAT(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.FWType()), "nftables") {
		return false
	}
	v, ok := cfg.Get("POSTNAT")
	v = strings.TrimSpace(strings.Trim(strings.TrimSpace(v), `"'`))
	return !(ok && v == "0")
}

// GET /api/metrics (/cgi-bin/metrics.cgi) — единый срез системных, сетевых и DPI-метрик.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, p params) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}
	iface := p.Get("iface")
	if iface != "" && !netiface.ValidName(iface) {
		writeError(w, http.StatusBadRequest, "Некорректное имя интерфейса")
		return
	}
	cfg, _ := s.readConfig()
	var wan, lan string
	if cfg != nil {
		wan, _ = cfg.GetIface(config.IfaceWAN)
		lan, _ = cfg.GetIface(config.IfaceLAN)
	}
	touchLease := p.Get("lease") != "0"
	snap := s.metrics.Collect(r.Context(), metrics.CollectOptions{
		Iface:           iface,
		WAN:             wan,
		LAN:             lan,
		QNum:            s.metricsQNum(cfg),
		LuaReady:        s.metricsLuaReady(cfg),
		ZapretRunning:   s.zapretRunning(r.Context()),
		TouchLease:      touchLease,
		ClientIPPostNAT: metricsClientIPPostNAT(cfg),
	})
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) postMetrics(_ *http.Request, p params) (map[string]any, error) {
	cfg, _ := s.readConfig()

	s.appCfgMu.Lock()
	defer s.appCfgMu.Unlock()

	newMode := s.app.Config.MetricsMode
	if p.Has("mode") || p.Has("value") {
		rawMode := p.Get("mode")
		if !p.Has("mode") {
			rawMode = p.Get("value")
		}
		rawMode = strings.ToLower(strings.TrimSpace(rawMode))
		if rawMode == "auto" {
			rawMode = app.MetricsModeAuto
		}
		switch rawMode {
		case app.MetricsModeAuto, app.MetricsModeOff, app.MetricsModeBasic, app.MetricsModeFull:
			newMode = rawMode
		default:
			return nil, errf(http.StatusBadRequest, "Некорректный режим метрик (ожидается auto|off|basic|full)")
		}
	}

	newInterval := s.app.Config.MetricsIntervalSec
	if p.Has("interval_sec") {
		rawInt := p.Get("interval_sec")
		if rawInt == "" || strings.EqualFold(rawInt, "auto") {
			newInterval = 0
		} else {
			n, err := strconv.Atoi(rawInt)
			if err != nil || n < 0 || n > 60 {
				return nil, errf(http.StatusBadRequest, "Интервал должен быть 0 (авто) или от 1 до 60 сек")
			}
			newInterval = n
		}
	}

	newBg := s.app.Config.MetricsBgHistory
	if p.Has("bg_history") {
		switch strings.ToLower(p.Get("bg_history")) {
		case "1", "true", "yes", "on":
			newBg = true
		case "0", "false", "no", "off", "":
			newBg = false
		default:
			return nil, errf(http.StatusBadRequest, "Некорректное значение bg_history")
		}
	}

	prevMode := s.app.Config.MetricsMode
	prevInterval := s.app.Config.MetricsIntervalSec
	prevBg := s.app.Config.MetricsBgHistory

	s.app.Config.MetricsMode = newMode
	s.app.Config.MetricsIntervalSec = newInterval
	s.app.Config.MetricsBgHistory = newBg

	if err := s.app.Config.Validate(); err != nil {
		s.app.Config.MetricsMode = prevMode
		s.app.Config.MetricsIntervalSec = prevInterval
		s.app.Config.MetricsBgHistory = prevBg
		return nil, errf(http.StatusBadRequest, err.Error())
	}
	if err := s.app.Save(); err != nil {
		s.app.Config.MetricsMode = prevMode
		s.app.Config.MetricsIntervalSec = prevInterval
		s.app.Config.MetricsBgHistory = prevBg
		return nil, err
	}

	_ = s.metrics.UpdateSettings(newMode, newInterval, newBg)
	luaReady := s.metricsLuaReady(cfg)
	settings := s.metrics.Settings(luaReady)

	return map[string]any{
		"ok":                   true,
		"settings":             settings,
		"mode":                 settings.Mode,
		"effective_mode":       settings.EffectiveMode,
		"default_mode":         settings.DefaultMode,
		"interval_sec":         settings.IntervalSec,
		"default_interval_sec": settings.DefaultIntervalSec,
		"bg_history":           settings.BgHistory,
		"lua_ready":            settings.LuaReady,
		"restart_required":     settings.RestartRequired,
		"auth_required":        settings.AuthRequired,
	}, nil
}
