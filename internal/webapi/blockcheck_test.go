package webapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/AloofLibra/zator/internal/blockcheck"
)

type fakeBlockchecker struct {
	mu          sync.Mutex
	running     bool
	cancelled   bool
	waited      bool
	lastParams  blockcheck.Params
	startErr    error
	installRes  blockcheck.InstallResult
	installErr  error
	summaryPath string
	summaryText string
}

func (f *fakeBlockchecker) Start(_ context.Context, p blockcheck.Params) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	if f.running {
		return blockcheck.ErrBusy
	}
	if p.Target == "bad;cmd" {
		return blockcheck.ErrInvalidParams
	}
	f.running = true
	f.cancelled = false
	f.lastParams = p
	return nil
}

func (f *fakeBlockchecker) Install(_ context.Context) (blockcheck.InstallResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.installErr != nil {
		return blockcheck.InstallResult{}, f.installErr
	}
	if f.installRes.ScriptInstalled || f.installRes.StandardFiles > 0 {
		return f.installRes, nil
	}
	return blockcheck.InstallResult{
		ScriptInstalled: true,
		StandardFiles:   12,
		Source:          "https://github.com/bol-van/zapret2",
		Ref:             "master",
	}, nil
}

func (f *fakeBlockchecker) Cancel() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.running {
		return blockcheck.ErrNotRunning
	}
	f.cancelled = true
	f.running = false
	return nil
}

func (f *fakeBlockchecker) Wait() (blockcheck.Status, error) {
	f.mu.Lock()
	f.waited = true
	f.mu.Unlock()
	return f.Status(), nil
}

func (f *fakeBlockchecker) Status() blockcheck.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := blockcheck.StateIdle
	if f.running {
		st = blockcheck.StateRunning
	} else if f.cancelled {
		st = blockcheck.StateCancelled
	}
	return blockcheck.Status{
		State:       st,
		Running:     f.running,
		Installed:   true,
		Z4RReady:    true,
		SummaryPath: f.summaryPath,
		Summary:     f.summaryText,
		Target:      f.lastParams.Target,
		Preset:      f.lastParams.Preset,
		EnableTLS12: f.lastParams.EnableTLS12,
		EnableTLS13: f.lastParams.EnableTLS13,
		EnableHTTP:  f.lastParams.EnableHTTP,
		EnableHTTP3: f.lastParams.EnableHTTP3,
		LogTail:     []string{"line 1"},
	}
}

func (f *fakeBlockchecker) Running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func (f *fakeBlockchecker) SummaryPath() string {
	return f.summaryPath
}

func newEnvWithBlockcheck(t *testing.T, bc *fakeBlockchecker) *env {
	t.Helper()
	e := newEnv(t, envOpts{})
	srv, err := New(Options{
		App:        e.app,
		Service:    e.svc,
		Checker:    e.checker,
		Sweeper:    e.sweeper,
		Blockcheck: bc,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.ts.Close()
	e.srv = srv
	e.ts = httptest.NewServer(srv.Handler())
	return e
}

func TestBlockcheckEndpointsAndMutualExclusion(t *testing.T) {
	summaryPath := filepath.Join(t.TempDir(), "blockcheck2_summary.txt")
	summaryBody := "* SUMMARY\nipv4 example.com : nfqws2 --lua-desync=fake\n"
	bc := &fakeBlockchecker{summaryPath: summaryPath, summaryText: summaryBody}
	e := newEnvWithBlockcheck(t, bc)

	// GET статус когда простаивает.
	resp, out := e.get("/api/blockcheck")
	wantOK := func(r *http.Response, expected int) {
		if r.StatusCode != expected {
			t.Fatalf("status=%d want %d body=%v", r.StatusCode, expected, out)
		}
	}
	wantOK(resp, http.StatusOK)
	if out["running"] != false || out["sweep_running"] != false {
		t.Fatalf("unexpected initial status: %v", out)
	}

	// Download до создания файла -> 404.
	resp, _ = e.get("/api/blockcheck?action=download")
	wantStatus(t, resp, http.StatusNotFound)

	// Старт blockcheck2 с параметрами.
	resp, out = e.post("/api/blockcheck",
		"action", "start", "target", "rutracker.org", "preset", "standard",
		"http", "1", "tls12", "1", "tls13", "0", "http3", "1")
	wantStatus(t, resp, http.StatusOK)
	if out["started"] != true || !bc.Running() {
		t.Fatalf("expected started=true: %v", out)
	}
	if bc.lastParams.Preset != "standard" || !bc.lastParams.EnableHTTP || !bc.lastParams.EnableTLS12 || bc.lastParams.EnableTLS13 || !bc.lastParams.EnableHTTP3 {
		t.Fatalf("parsed params mismatch: %+v", bc.lastParams)
	}

	// Взаимная блокировка 409 с /api/service (start/stop/restart) и supersweep.
	for _, svcAction := range []string{"start", "stop", "restart"} {
		resp, out = e.post("/api/service", "action", svcAction)
		wantError(t, resp, out, http.StatusConflict, "Служба занята Blockcheck2")
	}
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start")
	wantError(t, resp, out, http.StatusConflict, "Выполняется Blockcheck2: дождитесь окончания или отмените его")

	// Запрет повторного старта blockcheck2 -> 409.
	resp, out = e.post("/api/blockcheck", "action", "start")
	wantError(t, resp, out, http.StatusConflict, "Blockcheck2 уже выполняется")

	// Cancel -> 200, повторный cancel -> 409.
	resp, out = e.post("/api/blockcheck", "action", "cancel")
	wantStatus(t, resp, http.StatusOK)
	if out["cancelled"] != true || bc.Running() {
		t.Fatalf("expected cancel: %v", out)
	}
	resp, out = e.post("/api/blockcheck", "action", "cancel")
	wantError(t, resp, out, http.StatusConflict, "Blockcheck2 не запущен")

	// Если запущен supersweep -> blockcheck start вернет 409.
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start")
	wantStatus(t, resp, http.StatusOK)
	resp, out = e.post("/cgi-bin/blockcheck.cgi", "action", "start")
	wantError(t, resp, out, http.StatusConflict, "Выполняется суперавтопрогон: дождитесь окончания или отмените supersweep")
	_ = e.sweeper.Cancel()

	// Скачивание существующего SUMMARY через download action.
	if err := os.WriteFile(summaryPath, []byte(summaryBody), 0o644); err != nil {
		t.Fatal(err)
	}
	dlResp, dlBody := e.do(http.MethodGet, "/api/blockcheck?action=download", nil, nil)
	wantStatus(t, dlResp, http.StatusOK)
	if !strings.Contains(dlResp.Header.Get("Content-Disposition"), "blockcheck2_summary.txt") || string(dlBody) != summaryBody {
		t.Fatalf("download mismatch: hdr=%q body=%q", dlResp.Header.Get("Content-Disposition"), string(dlBody))
	}

	// Некорректный bool флаг -> 400.
	resp, _ = e.post("/api/blockcheck", "action", "start", "http", "maybe")
	wantStatus(t, resp, http.StatusBadRequest)

	// Install возвращает результат установки.
	resp, out = e.post("/api/blockcheck", "action", "install")
	wantStatus(t, resp, http.StatusOK)
	if out["script_installed"] != true || out["standard_files"] != float64(12) {
		t.Fatalf("unexpected install output: %v", out)
	}

	// Запрет install во время активного supersweep -> 409.
	resp, _ = e.post("/api/settings", "setting", "supersweep", "value", "start")
	wantStatus(t, resp, http.StatusOK)
	resp, out = e.post("/api/blockcheck", "action", "install")
	wantError(t, resp, out, http.StatusConflict, "Выполняется суперавтопрогон: дождитесь окончания или отмените supersweep")
	_ = e.sweeper.Cancel()

	// ErrStandardMissing при старте -> 503.
	bc.mu.Lock()
	bc.startErr = blockcheck.ErrStandardMissing
	bc.mu.Unlock()
	resp, out = e.post("/api/blockcheck", "action", "start", "preset", "standard")
	wantError(t, resp, out, http.StatusServiceUnavailable, blockcheck.ErrStandardMissing.Error())
	bc.mu.Lock()
	bc.startErr = nil
	bc.mu.Unlock()
}

func TestServerCloseCancelsActiveBlockcheck(t *testing.T) {
	bc := &fakeBlockchecker{running: true}
	e := newEnvWithBlockcheck(t, bc)
	e.srv.Close()
	if bc.Running() || !bc.cancelled || !bc.waited {
		t.Fatalf("Server.Close did not cancel & wait active blockcheck: %+v", bc)
	}
}
