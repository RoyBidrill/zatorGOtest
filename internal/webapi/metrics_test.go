package webapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/app"
	"github.com/AloofLibra/zator/internal/paths"
)

func TestMetricsRequiresAuthWhenEnabled(t *testing.T) {
	t.Setenv("Z2R_METRICS_TMPDIR", t.TempDir())
	e := newEnv(t, envOpts{})
	if err := e.app.SetPassword("s3cret12"); err != nil {
		t.Fatal(err)
	}
	if err := e.app.Save(); err != nil {
		t.Fatal(err)
	}

	resp, out := e.get("/api/metrics")
	wantError(t, resp, out, http.StatusUnauthorized, "Требуется авторизация")

	form := url.Values{"password": {"s3cret12"}}
	resp, raw := e.do(http.MethodPost, "/api/login", form, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %d %s", resp.StatusCode, raw)
	}
	var cookie string
	for _, c := range resp.Cookies() {
		if c.Name == CookieName {
			cookie = c.String()
		}
	}
	if cookie == "" {
		t.Fatalf("missing %s cookie after login", CookieName)
	}

	resp, raw = e.do(http.MethodGet, "/api/metrics", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/metrics: %d %s", resp.StatusCode, raw)
	}
	var snap map[string]any
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if _, ok := snap["effective_mode"]; !ok {
		t.Fatalf("snapshot missing effective_mode: %v", snap)
	}
}

func TestMetricsModeOffBasicFullAndLuaSnapshot(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("Z2R_METRICS_TMPDIR", tmpDir)
	e := newEnv(t, envOpts{})
	e.app.Config.AuthEnabled = false

	// 1. Выключенный режим.
	resp, out := e.post("/api/settings", "setting", "metrics", "mode", "off")
	wantStatus(t, resp, http.StatusOK)
	if out["effective_mode"] != app.MetricsModeOff {
		t.Fatalf("off mode response = %v", out)
	}
	resp, snap := e.get("/api/metrics")
	wantStatus(t, resp, http.StatusOK)
	if snap["effective_mode"] != app.MetricsModeOff || snap["dpi"] != nil {
		t.Fatalf("off metrics snapshot unexpected: %v", snap)
	}

	// 2. Валидация параметров.
	resp, _ = e.get("/api/metrics?iface=../eth0")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/settings", "setting", "metrics", "mode", "bogus")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/settings", "setting", "metrics", "interval_sec", "99")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/settings", "setting", "metrics", "bg_history", "maybe")
	wantStatus(t, resp, http.StatusBadRequest)

	// 3. Базовый режим + сохранение в zator.json + выдача в /api/state и /api/settings.
	resp, out = e.post("/api/settings", "setting", "metrics", "mode", "basic", "interval_sec", "2", "bg_history", "1")
	wantStatus(t, resp, http.StatusOK)
	if out["effective_mode"] != app.MetricsModeBasic || out["bg_history"] != true {
		t.Fatalf("basic mode response = %v", out)
	}
	t.Setenv(paths.EnvZatorRoot, e.app.Paths.ZatorRoot)
	t.Setenv(paths.EnvZapretRoot, e.app.Paths.ZapretRoot)
	loaded, err := app.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Config.MetricsMode != app.MetricsModeBasic || loaded.Config.MetricsIntervalSec != 2 || !loaded.Config.MetricsBgHistory {
		t.Fatalf("persisted metrics config = %+v", loaded.Config)
	}
	resp, stGet := e.get("/api/settings?setting=metrics")
	wantStatus(t, resp, http.StatusOK)
	if stGet["effective_mode"] != app.MetricsModeBasic || stGet["lua_ready"] != true {
		t.Fatalf("GET settings metrics = %v", stGet)
	}
	resp, state := e.get("/api/state")
	wantStatus(t, resp, http.StatusOK)
	stateMetrics, ok := state["metrics"].(map[string]any)
	if !ok || stateMetrics["effective_mode"] != app.MetricsModeBasic {
		t.Fatalf("/api/state missing metrics section: %v", state["metrics"])
	}

	// 4. Полный режим и чтение Lua snapshot.tsv из tmpfs.
	resp, out = e.post("/api/settings", "setting", "metrics", "mode", "full", "bg_history", "0")
	wantStatus(t, resp, http.StatusOK)
	if out["effective_mode"] != app.MetricsModeFull || out["bg_history"] != false {
		t.Fatalf("full mode response = %v", out)
	}

	nowSec := time.Now().Unix()
	tsv := fmt.Sprintf("# v=1 ts=%d seq=1\nc\trst_drop\t4\ns\tlast_sni\tvideo.example\np\t1\t10\t9\t1\t3\nd\t%d\tyoutube.com\t1\ttls\t3\tdesync\trst_drop\n", nowSec, nowSec)
	if err := os.WriteFile(filepath.Join(tmpDir, "snapshot.tsv"), []byte(tsv), 0o644); err != nil {
		t.Fatal(err)
	}

	resp, fullSnap := e.get("/api/metrics")
	wantStatus(t, resp, http.StatusOK)
	if fullSnap["effective_mode"] != app.MetricsModeFull {
		t.Fatalf("full effective_mode = %v", fullSnap["effective_mode"])
	}
	dpi, ok := fullSnap["dpi"].(map[string]any)
	if !ok || dpi["available"] != true || dpi["last_sni"] != "video.example" {
		t.Fatalf("unexpected dpi payload: %v", fullSnap["dpi"])
	}
	counters, _ := dpi["counters"].(map[string]any)
	if counters["rst_drop"] != float64(4) {
		t.Fatalf("dpi counters = %v", counters)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "enabled")); err != nil {
		t.Fatalf("expected tmpfs enabled marker: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "lease")); err != nil {
		t.Fatalf("expected tmpfs lease marker: %v", err)
	}

	// 5. Возврат в off очищает tmpfs-файлы.
	resp, _ = e.post("/api/settings", "setting", "metrics", "mode", "off")
	wantStatus(t, resp, http.StatusOK)
	for _, name := range []string{"enabled", "lease", "snapshot.tsv"} {
		if _, err := os.Stat(filepath.Join(tmpDir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed on off mode, err=%v", name, err)
		}
	}
}

func TestMetricsAndLoginConcurrent(t *testing.T) {
	t.Setenv("Z2R_METRICS_TMPDIR", t.TempDir())
	e := newEnv(t, envOpts{})
	if err := e.app.SetPassword("s3cret12"); err != nil {
		t.Fatal(err)
	}
	if err := e.app.Save(); err != nil {
		t.Fatal(err)
	}

	reqBasic, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/api/metrics", nil)
	reqBasic.SetBasicAuth("zator", "s3cret12")
	authHdr := map[string]string{"Authorization": reqBasic.Header.Get("Authorization")}

	var wg sync.WaitGroup
	errCh := make(chan error, 24)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				resp, raw := e.do(http.MethodPost, "/api/login", url.Values{"password": {"s3cret12"}}, nil)
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("login %d.%d: %d %s", id, j, resp.StatusCode, raw)
					return
				}
			}
		}(i)

		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			modes := []string{"basic", "full"}
			for j := 0; j < 4; j++ {
				m := modes[(id+j)%2]
				form := url.Values{"setting": {"metrics"}, "mode": {m}, "bg_history": {"0"}}
				resp, raw := e.do(http.MethodPost, "/api/settings", form, authHdr)
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("postMetrics %d.%d: %d %s", id, j, resp.StatusCode, raw)
					return
				}
				resp2, raw2 := e.do(http.MethodGet, "/api/metrics", nil, authHdr)
				if resp2.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("getMetrics %d.%d: %d %s", id, j, resp2.StatusCode, raw2)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	t.Setenv(paths.EnvZatorRoot, e.app.Paths.ZatorRoot)
	t.Setenv(paths.EnvZapretRoot, e.app.Paths.ZapretRoot)
	if _, err := app.Load(); err != nil {
		t.Fatalf("zator.json corrupted after concurrent writes: %v", err)
	}
}
