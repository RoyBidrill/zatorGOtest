package webapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/AloofLibra/zator/internal/blockcheck"
	"github.com/AloofLibra/zator/internal/service"
)

const maxDownloadSummaryBytes = 1 << 20

// blockcheckStatusResponse объединяет статус blockcheck2 с флагом активности SuperSweep.
type blockcheckStatusResponse struct {
	blockcheck.Status
	SweepRunning bool `json:"sweep_running"`
}

func (s *Server) blockcheckRunningLocked() bool {
	s.bcMu.Lock()
	defer s.bcMu.Unlock()
	return s.bc != nil && s.bc.Running()
}

func (s *Server) blockcheckOrDefault() Blockchecker {
	s.bcMu.Lock()
	defer s.bcMu.Unlock()
	if s.bc != nil {
		return s.bc
	}
	return s.newBlockcheckLocked()
}

func (s *Server) newBlockcheckLocked() Blockchecker {
	mgr := blockcheck.New(blockcheck.Config{
		Paths:   s.paths,
		Service: s.svc,
		BeforeStop: func(context.Context) {
			if s.app != nil {
				s.app.PersistAutoLocked()
				s.app.SetNfqwsWantRunning(false)
				s.app.StopNfqwsWatchdog()
			}
		},
		RestartZapret: func(ctx context.Context) error {
			if s.app != nil && s.svc != nil {
				return s.app.RestartZapretTransactional(ctx, func(c context.Context) error {
					return s.svc.Restart(c, service.UnitZapret2)
				})
			}
			if s.svc == nil {
				return errors.New("служба zapret2 недоступна")
			}
			return s.svc.Restart(ctx, service.UnitZapret2)
		},
		AfterRestore: func(_ context.Context, restoreErr error) {
			if s.app == nil {
				return
			}
			if restoreErr != nil {
				s.app.WriteServiceWarnings([]string{"blockcheck2 restore: " + restoreErr.Error()})
				if service.IsNfqws2Running() {
					s.app.StartNfqwsWatchdog()
				}
				return
			}
			var warns []string
			if st, d := s.app.FwEnsureStatus(); st == "fail" && d != "" {
				warns = append(warns, "fw ensure: "+d)
			}
			s.app.StartNfqwsWatchdog()
			s.app.StartWebUIWatchdog()
			if len(warns) > 0 {
				s.app.WriteServiceWarnings(warns)
			} else {
				s.app.ClearServiceWarnings()
			}
		},
	})
	s.bc = mgr
	return mgr
}

// GET/POST /api/blockcheck (/cgi-bin/blockcheck.cgi).
func (s *Server) handleBlockcheck(w http.ResponseWriter, r *http.Request, p params) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	action := strings.ToLower(p.Get("action"))
	if action == "" {
		action = strings.ToLower(p.Get("value"))
	}

	if r.Method == http.MethodGet {
		bc := s.blockcheckOrDefault()
		if action == "download" {
			summaryPath := bc.SummaryPath()
			info, err := os.Stat(summaryPath)
			if err != nil || !info.Mode().IsRegular() {
				writeError(w, http.StatusNotFound, "Файл SUMMARY еще не создан")
				return
			}
			f, err := os.Open(summaryPath)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "Не удалось открыть SUMMARY: "+err.Error())
				return
			}
			data, rerr := io.ReadAll(io.LimitReader(f, maxDownloadSummaryBytes))
			_ = f.Close()
			if rerr != nil {
				writeError(w, http.StatusInternalServerError, "Не удалось прочитать SUMMARY: "+rerr.Error())
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="blockcheck2_summary.txt"`)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
		resp := blockcheckStatusResponse{
			Status:       bc.Status(),
			SweepRunning: s.sweepRunningLocked(),
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	if action == "install" {
		s.runtimeMu.Lock()
		sweepBusy := s.sweepRunningLocked()
		bc := s.blockcheckOrDefault()
		bcBusy := bc.Running()
		s.runtimeMu.Unlock()

		if sweepBusy {
			writeError(w, http.StatusConflict, "Выполняется суперавтопрогон: дождитесь окончания или отмените supersweep")
			return
		}
		if bcBusy {
			writeError(w, http.StatusConflict, "Blockcheck2 уже выполняется")
			return
		}
		installCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		res, err := bc.Install(installCtx)
		if err != nil {
			if errors.Is(err, blockcheck.ErrBusy) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeError(w, http.StatusBadGateway, "Не удалось установить Blockcheck2: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":               true,
			"script_installed": res.ScriptInstalled,
			"standard_files":   res.StandardFiles,
			"source":           res.Source,
			"ref":              res.Ref,
			"offline":          res.Offline,
			"warning":          res.Warning,
		})
		return
	}

	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()

	bc := s.blockcheckOrDefault()
	switch action {
	case "start":
		if s.sweepRunningLocked() {
			writeError(w, http.StatusConflict, "Выполняется суперавтопрогон: дождитесь окончания или отмените supersweep")
			return
		}
		if bc.Running() {
			writeError(w, http.StatusConflict, "Blockcheck2 уже выполняется")
			return
		}
		bp := blockcheck.DefaultParams()
		if t := p.Get("target"); t != "" {
			bp.Target = t
		}
		if preset := p.Get("preset"); preset != "" {
			bp.Preset = preset
		}
		anyProtoParam := p.Has("http") || p.Has("tls12") || p.Has("tls13") || p.Has("http3")
		if anyProtoParam {
			var ok bool
			if bp.EnableHTTP, ok = parseBoolFlagParam(p.Get("http")); !ok {
				writeError(w, http.StatusBadRequest, "Некорректный параметр http")
				return
			}
			if bp.EnableTLS12, ok = parseBoolFlagParam(p.Get("tls12")); !ok {
				writeError(w, http.StatusBadRequest, "Некорректный параметр tls12")
				return
			}
			if bp.EnableTLS13, ok = parseBoolFlagParam(p.Get("tls13")); !ok {
				writeError(w, http.StatusBadRequest, "Некорректный параметр tls13")
				return
			}
			if bp.EnableHTTP3, ok = parseBoolFlagParam(p.Get("http3")); !ok {
				writeError(w, http.StatusBadRequest, "Некорректный параметр http3")
				return
			}
		}

		// Запуск живёт в фоне дольше HTTP-запроса.
		if err := bc.Start(context.Background(), bp); err != nil {
			switch {
			case errors.Is(err, blockcheck.ErrInvalidParams):
				writeError(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, blockcheck.ErrBusy):
				writeError(w, http.StatusConflict, err.Error())
			case errors.Is(err, blockcheck.ErrScriptMissing),
				errors.Is(err, blockcheck.ErrZ4RMissing),
				errors.Is(err, blockcheck.ErrStandardMissing),
				errors.Is(err, blockcheck.ErrBashMissing):
				writeError(w, http.StatusServiceUnavailable, err.Error())
			default:
				writeError(w, http.StatusInternalServerError, "Не удалось запустить Blockcheck2: "+err.Error())
			}
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true})
	case "cancel":
		if err := bc.Cancel(); err != nil {
			if errors.Is(err, blockcheck.ErrNotRunning) {
				writeError(w, http.StatusConflict, "Blockcheck2 не запущен")
				return
			}
			writeError(w, http.StatusInternalServerError, "Не удалось остановить Blockcheck2: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cancelled": true})
	default:
		writeError(w, http.StatusBadRequest, "Некорректное действие: "+action)
	}
}

func parseBoolFlagParam(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false":
		return false, true
	case "1", "true":
		return true, true
	default:
		return false, false
	}
}
