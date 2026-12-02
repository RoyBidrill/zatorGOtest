package webapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/metrics"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/validator"
)

func TestAutorotationGatedAndReady(t *testing.T) {
	root := t.TempDir()
	metricsTmp := filepath.Join(root, "metrics")
	if err := os.MkdirAll(metricsTmp, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("Z2R_METRICS_TMPDIR", metricsTmp)
	t.Setenv(paths.EnvAutoLockedLive, filepath.Join(root, "auto_locked.tsv"))

	e := newEnv(t, envOpts{})
	e.srv.validatorQueueDir = filepath.Join(root, "valq")
	if err := os.MkdirAll(e.srv.validatorQueueDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// По умолчанию: AUTO_MODE=0 и lite-режим метрик — ready должен быть false, а lease не должен создаваться.
	resp, body := e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if ready, _ := body["ready"].(bool); ready {
		t.Fatalf("expected ready=false when gated, got %+v", body)
	}
	if _, err := os.Stat(filepath.Join(metricsTmp, "lease")); !os.IsNotExist(err) {
		t.Fatalf("expected no lease file while gated, err=%v", err)
	}

	// Включаем AUTO_MODE=1, metrics full и прописываем metrics-tap.lua в nfqws2.args.
	cfg, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.SetAutoModeFlag(true); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.app.Paths.ZapretRoot, "nfqws2.args"), []byte("--lua-init=@/opt/zator/lua/metrics-tap.lua\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.srv.metrics.UpdateSettings(metrics.ModeFull, 2, false)

	// Подкладываем Lua-снимок с событием a\t, автолок и историю валидатора.
	snapText := strings.Join([]string{
		"# ts=1700000200",
		"c\tauto_rotate\t4",
		"a\t1700000199\tyoutube.com\t3\t12\t13\trotate\tstall\t1",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(metricsTmp, "snapshot.tsv"), []byte(snapText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := googlevideo.UpsertAutoLock(paths.LiveAutoLockedTSV(), googlevideo.AutoLock{
		Askey: "3", Host: "youtube.com", Strategy: 13, Scope: "default", Source: googlevideo.SourceLearned,
	}); err != nil {
		t.Fatal(err)
	}
	histLine := "1700000198\t3\tyoutube.com\tyoutube.com\t13\tFAIL\t420\tTLS handshake timeout\n"
	if err := os.WriteFile(filepath.Join(e.srv.validatorQueueDir, validator.HistoryFileName), []byte(histLine), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("Z2R_VALIDATION_QUEUE", e.srv.validatorQueueDir)
	t.Setenv("Z2R_VALIDATOR_CONCURRENCY", "1")
	vctx, vcancel := context.WithCancel(context.Background())
	defer vcancel()
	e.app.StartEmbeddedValidator(vctx, nil)

	resp, body = e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if ready, _ := body["ready"].(bool); !ready {
		t.Fatalf("expected ready=true, got %+v", body)
	}
	if vr, _ := body["validator_running"].(bool); !vr {
		t.Fatalf("expected validator_running=true when embedded validator is running, got %+v", body)
	}
	if _, err := os.Stat(filepath.Join(metricsTmp, "lease")); err != nil {
		t.Fatalf("expected lease file in full ready mode, got %v", err)
	}
	locks, _ := body["locks"].([]any)
	events, _ := body["auto_events"].([]any)
	probes, _ := body["probes"].([]any)
	if len(locks) != 1 || len(events) != 1 || len(probes) != 1 {
		t.Fatalf("expected 1 lock, 1 auto_event, 1 probe; got locks=%d events=%d probes=%d body=%+v", len(locks), len(events), len(probes), body)
	}
}

func TestAutorotationRemoveAndClearLocks(t *testing.T) {
	root := t.TempDir()
	t.Setenv("Z2R_METRICS_TMPDIR", filepath.Join(root, "metrics"))
	t.Setenv(paths.EnvAutoLockedLive, filepath.Join(root, "auto_locked.tsv"))

	e := newEnv(t, envOpts{})
	for _, l := range []googlevideo.AutoLock{
		{Askey: "2", Host: "rr1.googlevideo.com", Strategy: 41, Scope: "default"},
		{Askey: "3", Host: "youtube.com", Strategy: 13, Scope: "default"},
		{Askey: "3", Host: "discord.com", Strategy: 14, Scope: "mark:10"},
	} {
		if err := googlevideo.UpsertAutoLock(paths.LiveAutoLockedTSV(), l); err != nil {
			t.Fatal(err)
		}
		if err := googlevideo.UpsertAutoLock(e.app.Paths.AutoLockedTSV, l); err != nil {
			t.Fatal(err)
		}
	}

	// Ошибки валидации параметров -> 400.
	resp, _ := e.post("/api/autorotation", "action", "remove_lock", "askey", "99", "host", "youtube.com")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/autorotation", "action", "remove_lock", "askey", "3", "host", "bad host!")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/autorotation", "action", "clear_locks", "scope", "bad-scope")
	wantStatus(t, resp, http.StatusBadRequest)

	// Точечное удаление одного автолока.
	resp, res := e.post("/api/autorotation", "action", "remove_lock", "askey", "3", "scope", "default", "host", "youtube.com")
	wantStatus(t, resp, http.StatusOK)
	if removed, _ := res["removed"].(bool); !removed {
		t.Fatalf("expected removed=true, got %+v", res)
	}

	// Очистка только профиля 2.
	resp, res = e.post("/api/autorotation", "action", "clear_locks", "askey", "2")
	wantStatus(t, resp, http.StatusOK)
	if cnt, _ := res["removed"].(float64); cnt != 1 {
		t.Fatalf("expected removed=1 for askey=2, got %+v", res)
	}

	// Оставшийся автолок — discord.com в профиле 3.
	resp, body := e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	locks, _ := body["locks"].([]any)
	if len(locks) != 1 {
		t.Fatalf("expected 1 remaining lock, got %+v", locks)
	}

	// Полная очистка по всем профилям.
	resp, res = e.post("/api/autorotation", "action", "clear_locks")
	wantStatus(t, resp, http.StatusOK)
	if cnt, _ := res["removed"].(float64); cnt != 1 {
		t.Fatalf("expected removed=1 on global clear, got %+v", res)
	}
}

func TestAutorotationDirectLocksAndPersistenceFlags(t *testing.T) {
	root := t.TempDir()
	t.Setenv("Z2R_METRICS_TMPDIR", filepath.Join(root, "metrics"))
	livePath := filepath.Join(root, "auto_locked.tsv")
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	e := newEnv(t, envOpts{})
	if err := os.WriteFile(livePath, []byte("3\tdirect.example\t0\tdirect\n3\tbypass.example\t12\tquality\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	resp, body := e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if body["auto_save"] != true || body["auto_locks_enabled"] != true {
		t.Fatalf("expected always-on auto_save and auto_locks_enabled, got %+v", body)
	}
	if body["direct_check"] != true {
		t.Fatalf("expected default direct_check=true, got %+v", body)
	}
	locks, _ := body["locks"].([]any)
	if len(locks) != 2 {
		t.Fatalf("expected 2 locks including strategy=0, got %+v", locks)
	}
}

func TestAutorotationBlockStrategyAndClearBlocks(t *testing.T) {
	root := t.TempDir()
	t.Setenv("Z2R_METRICS_TMPDIR", filepath.Join(root, "metrics"))
	t.Setenv(paths.EnvAutoLockedLive, filepath.Join(root, "auto_locked.tsv"))
	t.Setenv(paths.EnvAutoBlockedLive, filepath.Join(root, "auto_blocked.tsv"))

	e := newEnv(t, envOpts{})
	lock := googlevideo.AutoLock{Askey: "3", Host: "x.com", Strategy: 1, Scope: "default"}
	if err := googlevideo.UpsertAutoLock(paths.LiveAutoLockedTSV(), lock); err != nil {
		t.Fatal(err)
	}
	if err := googlevideo.UpsertAutoLock(e.app.Paths.AutoLockedTSV, lock); err != nil {
		t.Fatal(err)
	}

	// Валидация параметров -> 400.
	resp, _ := e.post("/api/autorotation", "action", "block_strategy", "askey", "99", "host", "x.com", "strategy", "1")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/autorotation", "action", "block_strategy", "askey", "3", "host", "bad host!", "strategy", "1")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/autorotation", "action", "block_strategy", "askey", "3", "host", "x.com", "strategy", "-1")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/api/autorotation", "action", "clear_blocks", "scope", "bad-scope")
	wantStatus(t, resp, http.StatusBadRequest)

	// Исключение стратегии #1: сохраняется в live + state, а существующий автолок сбрасывается.
	resp, res := e.post("/api/autorotation", "action", "block_strategy", "askey", "3", "scope", "default", "host", "x.com", "strategy", "1")
	wantStatus(t, resp, http.StatusOK)
	if removed, _ := res["removed"].(bool); !removed {
		t.Fatalf("expected active lock removed=true, got %+v", res)
	}

	// Повторное исключение уже другой стратегии (#2) на том же домене (лока уже нет -> removed=false).
	resp, res = e.post("/api/autorotation", "action", "block_strategy", "askey", "3", "host", "x.com", "strategy", "2")
	wantStatus(t, resp, http.StatusOK)
	if removed, _ := res["removed"].(bool); removed {
		t.Fatalf("expected removed=false when lock already gone, got %+v", res)
	}

	resp, body := e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if locks, _ := body["locks"].([]any); len(locks) != 0 {
		t.Fatalf("expected 0 locks after block_strategy, got %+v", locks)
	}
	blocked, _ := body["blocked"].([]any)
	if len(blocked) != 2 {
		t.Fatalf("expected 2 blocked entries, got %+v", blocked)
	}

	liveBlocked, err := googlevideo.ParseAutoBlockedTSV(paths.LiveAutoBlockedTSV())
	if err != nil {
		t.Fatal(err)
	}
	stateBlocked, err := googlevideo.ParseAutoBlockedTSV(e.app.Paths.AutoBlockedTSV)
	if err != nil {
		t.Fatal(err)
	}
	if len(liveBlocked) != 2 || len(stateBlocked) != 2 {
		t.Fatalf("expected 2 entries in both live and state files; live=%+v state=%+v", liveBlocked, stateBlocked)
	}

	// Точечное снятие одного исключения (#1).
	resp, res = e.post("/api/autorotation", "action", "clear_blocks", "askey", "3", "scope", "default", "host", "x.com", "strategy", "1")
	wantStatus(t, resp, http.StatusOK)
	if cnt, _ := res["removed"].(float64); cnt != 1 {
		t.Fatalf("expected removed=1 for single block clear, got %+v", res)
	}

	// Полная очистка оставшихся исключений.
	resp, res = e.post("/api/autorotation", "action", "clear_blocks")
	wantStatus(t, resp, http.StatusOK)
	if cnt, _ := res["removed"].(float64); cnt != 1 {
		t.Fatalf("expected removed=1 for global clear_blocks, got %+v", res)
	}

	resp, body = e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if blocked, _ := body["blocked"].([]any); len(blocked) != 0 {
		t.Fatalf("expected 0 blocked entries after clear_blocks, got %+v", blocked)
	}
}

func TestAutorotationBgProbeToggleAPI(t *testing.T) {
	root := t.TempDir()
	queueDir := filepath.Join(root, "queue")
	t.Setenv("Z2R_VALIDATION_QUEUE", queueDir)

	e := newEnv(t, envOpts{})
	if err := os.WriteFile(e.app.Paths.ZapretConfig, []byte("#Z2R_AUTO_MODE=1\n#Z2R_AUTO_PROFILES=3,4,9\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	resp, body := e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if body["bg_probe_enabled"] != true {
		t.Fatalf("expected default bg_probe_enabled=true, got %+v", body["bg_probe_enabled"])
	}
	snap, _ := body["bg_probe"].(map[string]any)
	if snap["enabled"] != true {
		t.Fatalf("expected bg_probe.enabled=true, got %+v", snap)
	}

	// Некорректное значение -> 400.
	resp, _ = e.post("/api/autorotation", "action", "set_bg_probe", "enabled", "maybe")
	wantStatus(t, resp, http.StatusBadRequest)

	// Выключение -> 200, маркер в конфиге + bgprobe.disabled.
	resp, res := e.post("/api/autorotation", "action", "set_bg_probe", "enabled", "0")
	wantStatus(t, resp, http.StatusOK)
	if res["bg_probe_enabled"] != false {
		t.Fatalf("expected bg_probe_enabled=false, got %+v", res)
	}
	rawCfg, err := os.ReadFile(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawCfg), "#Z2R_AUTO_BG_PROBE=0") {
		t.Fatalf("expected #Z2R_AUTO_BG_PROBE=0 in config, got:\n%s", string(rawCfg))
	}
	if _, err := os.Stat(filepath.Join(queueDir, "bgprobe.disabled")); err != nil {
		t.Fatalf("expected bgprobe.disabled created: %v", err)
	}

	resp, body = e.get("/api/autorotation")
	wantStatus(t, resp, http.StatusOK)
	if body["bg_probe_enabled"] != false {
		t.Fatalf("expected GET bg_probe_enabled=false after toggle, got %+v", body["bg_probe_enabled"])
	}

	// Обратное включение -> 200, маркер =1 и bgprobe.disabled удалён.
	resp, res = e.post("/api/autorotation", "action", "set_bg_probe", "enabled", "1")
	wantStatus(t, resp, http.StatusOK)
	if res["bg_probe_enabled"] != true {
		t.Fatalf("expected bg_probe_enabled=true, got %+v", res)
	}
	if _, err := os.Stat(filepath.Join(queueDir, "bgprobe.disabled")); !os.IsNotExist(err) {
		t.Fatalf("expected bgprobe.disabled removed on re-enable, got err=%v", err)
	}
}
