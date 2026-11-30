package webapi

import (
	"archive/tar"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/paths"
)

func domainItems(t *testing.T, e *env, list string) []map[string]any {
	t.Helper()
	resp, out := e.get("/cgi-bin/domains.cgi?list=" + list)
	wantStatus(t, resp, http.StatusOK)
	var items []map[string]any
	for _, it := range out["items"].([]any) {
		items = append(items, it.(map[string]any))
	}
	return items
}

func TestDomainsGooglevideo(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "clear")
	wantOK(t, resp, out)

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "add",
		"domain", "https://rr1---sn-2oi5h5-54.googlevideo.com/video")
	wantOK(t, resp, out)
	if out["duplicate"] == true {
		t.Fatal("first add should not be duplicate")
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "add",
		"domain", "rr1---sn-2oi5h5-54.googlevideo.com")
	wantOK(t, resp, out)
	if out["duplicate"] != true {
		t.Fatal("second add should be duplicate")
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "add",
		"domain", "example.com")
	wantError(t, resp, out, 400, "Нужен media CDN host rrN---sn-….googlevideo.com: example.com")

	items := domainItems(t, e, "googlevideo")
	if len(items) != 1 || items[0]["value"] != "rr1---sn-2oi5h5-54.googlevideo.com" {
		t.Fatalf("items=%v", items)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "import",
		"domain", "rr2---sn-abc.googlevideo.com\nbad.com\nrr1---sn-2oi5h5-54.googlevideo.com")
	wantOK(t, resp, out)
	if out["added"] != float64(1) {
		t.Fatalf("added=%v", out["added"])
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "refresh")
	wantOK(t, resp, out)

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "remove",
		"domain", "rr1---sn-2oi5h5-54.googlevideo.com")
	wantOK(t, resp, out)
	if len(domainItems(t, e, "googlevideo")) != 1 {
		t.Fatal("expected one host left")
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "clear")
	wantOK(t, resp, out)
	if len(domainItems(t, e, "googlevideo")) != 0 {
		t.Fatal("expected empty")
	}
}

func TestDomainsGooglevideoAutoLockRemoveAndClear(t *testing.T) {
	livePath := filepath.Join(t.TempDir(), "auto_locked.tsv")
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	e := newEnv(t, envOpts{})
	rows := []googlevideo.AutoLock{
		{Askey: "2", Scope: "default", Host: "sn-pop1", Strategy: 41, Source: googlevideo.SourceLearned},
		{Askey: "2", Scope: "work", Host: "sn-pop1", Strategy: 16, Source: googlevideo.SourceSeed},
		{Askey: "2", Scope: "default", Host: "sn-pop2", Strategy: 41, Source: googlevideo.SourceSeed},
		{Askey: "tls", Scope: "default", Host: "example.com", Strategy: 5, Source: googlevideo.SourceLearned},
	}
	for _, r := range rows {
		if err := googlevideo.UpsertAutoLock(e.app.Paths.AutoLockedTSV, r); err != nil {
			t.Fatal(err)
		}
		if err := googlevideo.UpsertAutoLock(livePath, r); err != nil {
			t.Fatal(err)
		}
	}

	resp, out := e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "remove_auto_lock", "host", "../bad")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "remove_auto_lock", "host", "sn-pop1", "scope", "bad!")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "clear_auto_locks", "lock_scope", "bad!")
	wantStatus(t, resp, http.StatusBadRequest)

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "remove_auto_lock", "host", "sn-pop1", "scope", "default")
	wantOK(t, resp, out)
	if out["removed"] != true {
		t.Fatalf("expected removed=true, got %v", out["removed"])
	}
	stampRaw, err := os.ReadFile(paths.LiveAutoLockedReloadStamp())
	if err != nil || !strings.HasPrefix(string(stampRaw), "replace:") {
		t.Fatalf("expected replace reload stamp, got %q err=%v", string(stampRaw), err)
	}

	resp, gv := e.get("/cgi-bin/domains.cgi?list=googlevideo")
	wantStatus(t, resp, http.StatusOK)
	locks, _ := gv["auto_locks"].([]any)
	if len(locks) != 2 {
		t.Fatalf("expected 2 P2 auto_locks left (work sn-pop1, default sn-pop2), got %v", locks)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "clear_auto_locks")
	wantOK(t, resp, out)
	if out["removed"] != float64(2) {
		t.Fatalf("expected removed=2 hostkeys, got %v", out["removed"])
	}

	resp, gv = e.get("/cgi-bin/domains.cgi?list=googlevideo")
	wantStatus(t, resp, http.StatusOK)
	if locks, _ = gv["auto_locks"].([]any); len(locks) != 0 {
		t.Fatalf("expected 0 P2 auto_locks after clear, got %v", locks)
	}

	// Не-P2 записи (askey=tls) в state/live файлах должны остаться нетронутыми.
	for _, p := range []string{e.app.Paths.AutoLockedTSV, livePath} {
		left, err := googlevideo.ParseAutoLockedTSV(p)
		if err != nil || len(left) != 1 || left[0].Askey != "tls" || left[0].Host != "example.com" {
			t.Fatalf("file %s corrupted after P2 clear: left=%+v err=%v", p, left, err)
		}
	}
}

func TestDomainsGooglevideoAutoLocksToggle(t *testing.T) {
	e := newEnv(t, envOpts{})

	resp, gv := e.get("/cgi-bin/domains.cgi?list=googlevideo")
	wantStatus(t, resp, http.StatusOK)
	if gv["auto_locks_enabled"] != true {
		t.Fatalf("expected auto_locks_enabled=true by default, got %v", gv["auto_locks_enabled"])
	}

	resp, _ = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "set_auto_locks_enabled", "value", "2")
	wantStatus(t, resp, http.StatusBadRequest)

	resp, out := e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "set_auto_locks_enabled", "value", "0")
	wantOK(t, resp, out)
	if out["auto_locks_enabled"] != false {
		t.Fatalf("expected auto_locks_enabled=false, got %v", out["auto_locks_enabled"])
	}
	if _, err := os.Stat(e.app.Paths.AutoLockedDisabledFlag()); err != nil {
		t.Fatalf("expected disabled flag file created, err=%v", err)
	}

	resp, gv = e.get("/cgi-bin/domains.cgi?list=googlevideo")
	wantStatus(t, resp, http.StatusOK)
	if gv["auto_locks_enabled"] != false {
		t.Fatalf("expected auto_locks_enabled=false on GET, got %v", gv["auto_locks_enabled"])
	}
	if seed, _ := gv["seed"].(map[string]any); seed["state"] != "disabled" {
		t.Fatalf("expected seed.state=disabled when auto_locks_enabled=false, got %v", gv["seed"])
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "googlevideo", "action", "set_auto_locks_enabled", "value", "1")
	wantOK(t, resp, out)
	if out["auto_locks_enabled"] != true {
		t.Fatalf("expected auto_locks_enabled=true, got %v", out["auto_locks_enabled"])
	}
	if _, err := os.Stat(e.app.Paths.AutoLockedDisabledFlag()); !os.IsNotExist(err) {
		t.Fatalf("expected disabled flag removed, err=%v", err)
	}
	resp, gv = e.get("/cgi-bin/domains.cgi?list=googlevideo")
	wantStatus(t, resp, http.StatusOK)
	if gv["auto_locks_enabled"] != true {
		t.Fatalf("expected auto_locks_enabled=true on GET after re-enable, got %v", gv["auto_locks_enabled"])
	}
}

func TestIndexGooglevideoLocalRowsNormalizesDnsmasqCNAME(t *testing.T) {
	rows := indexGooglevideoLocalRows([]googlevideo.LocalRow{{
		Host: "rr1.sn-h5gtov-n8vl.googlevideo.com", IP: "188.244.8.76", Observed: 10,
	}})
	row, ok := rows["rr1---sn-h5gtov-n8vl.googlevideo.com"]
	if !ok || row.IP != "188.244.8.76" {
		t.Fatalf("CNAME row not indexed under media URL host: %+v", rows)
	}
}

func TestDomainsNetrogat(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "clear")
	wantOK(t, resp, out)

	resp, out = e.get("/cgi-bin/domains.cgi?list=netrogat")
	wantStatus(t, resp, 200)
	if out["kind"] != "domain" || out["is_custom_rkn"] != false || out["max_strategy"] != float64(0) {
		t.Errorf("meta = %v", out)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "add", "domain", "HTTPS://Pinterest.com/path")
	wantOK(t, resp, out)
	if out["duplicate"] != false {
		t.Errorf("duplicate = %v", out["duplicate"])
	}
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "add", "domain", "pinterest.com")
	wantOK(t, resp, out)
	if out["duplicate"] != true {
		t.Errorf("duplicate = %v", out["duplicate"])
	}
	if items := domainItems(t, e, "netrogat"); len(items) != 1 || items[0]["value"] != "pinterest.com" {
		t.Errorf("items = %v", items)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "rename", "domain", "pinterest.com", "new_domain", "avito.ru")
	wantOK(t, resp, out)
	if out["domain"] != "avito.ru" {
		t.Errorf("rename = %v", out)
	}
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "rename", "domain", "nope.ru", "new_domain", "a.ru")
	wantError(t, resp, out, 400, "Записи нет в списке")

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "import", "domain", "a.com\nb.com, a.com\nbad_domain\n#c\nc.org")
	wantOK(t, resp, out)
	if out["added"] != float64(3) || out["duplicates"] != float64(1) || out["skipped"] != float64(1) {
		t.Errorf("import = %v", out)
	}
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "rename", "domain", "a.com", "new_domain", "b.com")
	wantError(t, resp, out, 409, "Запись b.com уже есть в списке")

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "remove", "domain", "a.com")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "clear")
	wantOK(t, resp, out)
	if out["cleared"] != float64(3) {
		t.Errorf("clear = %v", out)
	}
	if len(domainItems(t, e, "netrogat")) != 0 {
		t.Error("список не очищен")
	}

	// Ошибки.
	resp, out = e.get("/cgi-bin/domains.cgi?list=zzz")
	wantError(t, resp, out, 400, "Неизвестный список")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "add")
	wantError(t, resp, out, 400, "Не указан домен")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "add", "domain", "not a domain")
	wantError(t, resp, out, 400, "Некорректный домен: not a domain")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "boom")
	wantError(t, resp, out, 400, "Неизвестное действие: boom")
	resp, out = e.json(http.MethodDelete, "/cgi-bin/domains.cgi?list=netrogat", nil)
	wantError(t, resp, out, 405, "Метод не поддерживается")
}

func TestDomainsSubstring(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/domains.cgi", "list", "substring", "action", "add", "domain", "Tube")
	wantOK(t, resp, out)
	if items := domainItems(t, e, "substring"); len(items) != 1 || items[0]["value"] != "Tube" {
		t.Errorf("items = %v", items) // подстроки не нормализуются
	}
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "substring", "action", "add", "domain", "  ")
	wantError(t, resp, out, 400, "Пустая подстрока")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat_substring", "action", "add", "domain", "cdn")
	wantOK(t, resp, out)

	// hostlist=авто блокирует ручное изменение RKN-списков, но не исключений.
	e.post("/cgi-bin/settings.cgi", "setting", "hostlist_state", "value", "1")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "substring", "action", "add", "domain", "xx")
	wantError(t, resp, out, 409, autoHostlistMsg)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "import", "domain", "a.com")
	wantError(t, resp, out, 409, autoHostlistMsg)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "substring", "action", "remove", "domain", "Tube")
	wantError(t, resp, out, 409, autoHostlistMsg)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "substring", "action", "clear")
	wantError(t, resp, out, 409, autoHostlistMsg)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "add", "domain", "ok.com")
	wantOK(t, resp, out)
}

func TestDomainsCustomRKN(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "add", "domain", "meduza.io")
	wantOK(t, resp, out)
	chk, ok := out["check"].(map[string]any)
	if !ok || len(chk["results"].([]any)) != 1 {
		t.Fatalf("check = %v", out["check"])
	}
	if len(e.checker.targets) != 1 || e.checker.targets[0] != "https://meduza.io/" {
		t.Errorf("targets = %v", e.checker.targets)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "meduza.io", "strategy", "5")
	wantOK(t, resp, out)
	if out["strategy"] != float64(5) || out["check"] == nil {
		t.Errorf("set_strategy = %v", out)
	}
	items := domainItems(t, e, "custom_rkn")
	if len(items) != 1 || items[0]["strategy"] != float64(5) {
		t.Errorf("items = %v", items)
	}
	_, meta := e.get("/cgi-bin/domains.cgi?list=custom_rkn")
	if meta["max_strategy"] != float64(44) || meta["is_custom_rkn"] != true {
		t.Errorf("meta = %v", meta)
	}
	if data, _ := os.ReadFile(e.app.Paths.LockedTSV); !strings.Contains(string(data), "meduza.io") {
		t.Errorf("locked.tsv = %q", data)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "meduza.io", "strategy", "45")
	wantError(t, resp, out, 400, "Стратегия вне диапазона (1..44)")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "meduza.io", "strategy", "0")
	wantError(t, resp, out, 400, "Стратегия вне диапазона (1..44)")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "meduza.io", "strategy", "x")
	wantError(t, resp, out, 400, "Некорректная стратегия")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "other.io", "strategy", "1")
	wantError(t, resp, out, 400, "Домена нет в списке")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "set_strategy", "domain", "a.com", "strategy", "1")
	wantError(t, resp, out, 400, "Стратегия применяется только к TCP_Custom")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "check", "domain", "a.com")
	wantError(t, resp, out, 400, "Проверка применяется только к TCP_Custom")

	// rename переносит лок.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "rename", "domain", "meduza.io", "new_domain", "dw.com")
	wantOK(t, resp, out)
	items = domainItems(t, e, "custom_rkn")
	if len(items) != 1 || items[0]["value"] != "dw.com" || items[0]["strategy"] != float64(5) {
		t.Errorf("после rename: %v", items)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "check", "domain", "dw.com")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "clear_strategy", "domain", "dw.com")
	wantOK(t, resp, out)
	if items = domainItems(t, e, "custom_rkn"); items[0]["strategy"] != float64(0) {
		t.Errorf("clear_strategy: %v", items)
	}

	// Самолечение: домен, оставшийся только в locked.tsv, возвращается в список.
	if err := e.srv.Store().SetLock("default", "lost.example.org", "tls", 3); err != nil {
		t.Fatal(err)
	}
	items = domainItems(t, e, "custom_rkn")
	if len(items) != 2 || items[1]["value"] != "lost.example.org" || items[1]["strategy"] != float64(3) {
		t.Errorf("restore: %v", items)
	}

	// remove чистит локи.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "remove", "domain", "lost.example.org")
	wantOK(t, resp, out)
	if st, _ := e.srv.Store().GetLock("default", "lost.example.org", "tls"); !st.IsAuto() {
		t.Errorf("лок остался: %v", st)
	}
}

func TestRenameLocksRollbackOnSetLockError(t *testing.T) {
	e := newEnv(t, envOpts{})
	store := e.srv.Store()
	if err := store.SetLock("default", "old.example", "tls", 3); err != nil {
		t.Fatal(err)
	}
	if err := store.SetLock("mark:1", "old.example", "tls", 5); err != nil {
		t.Fatal(err)
	}
	// Конфликт на mark:1/next — SetLock упадёт после успешного default.
	markPath, err := store.ScopePath("mark:1")
	if err != nil {
		t.Fatal(err)
	}
	conflict := "new.example\ttls\t1\nnew.example\ttls\t2\nold.example\ttls\t5\n"
	if err := os.WriteFile(markPath, []byte(conflict), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := e.srv.renameLocks("old.example", "new.example"); err == nil {
		t.Fatal("ожидалась ошибка SetLock")
	}
	if st, _ := store.GetLock("default", "old.example", "tls"); st != 3 {
		t.Errorf("old default lock = %v, want 3", st)
	}
	if st, _ := store.GetLock("mark:1", "old.example", "tls"); st != 5 {
		t.Errorf("old mark lock = %v, want 5", st)
	}
	if st, _ := store.GetLock("default", "new.example", "tls"); !st.IsAuto() {
		t.Errorf("new default lock не откатан: %v", st)
	}
}

func TestDomainsCustomRKNUDP(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "add", "domain", "x.com")
	wantOK(t, resp, out)
	beforeTargets := len(e.checker.targets)

	// Проверка max_udp_strategy и исходного udp_strategy == nil.
	resp, meta := e.get("/cgi-bin/domains.cgi?list=custom_rkn")
	wantStatus(t, resp, http.StatusOK)
	if meta["max_udp_strategy"] != float64(32) {
		t.Fatalf("max_udp_strategy = %v, want 32", meta["max_udp_strategy"])
	}
	rawItems := meta["items"].([]any)
	if len(rawItems) != 1 || rawItems[0].(map[string]any)["udp_strategy"] != nil {
		t.Fatalf("initial item = %v, want udp_strategy=nil", rawItems)
	}

	// Установка UDP-стратегии 12 не должна вызывать TLS checkDomain.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "x.com", "proto", "udp", "strategy", "12")
	wantOK(t, resp, out)
	if out["proto"] != "udp" || out["udp_strategy"] != float64(12) {
		t.Fatalf("set_strategy udp 12 = %v", out)
	}
	if len(e.checker.targets) != beforeTargets {
		t.Errorf("UDP set_strategy unexpectedly ran TLS checkDomain: %v", e.checker.targets)
	}

	// 0 = отключить QUIC-desync для домена.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "x.com", "proto", "udp", "strategy", "0")
	wantOK(t, resp, out)
	items := domainItems(t, e, "custom_rkn")
	if items[0]["udp_strategy"] != float64(0) {
		t.Fatalf("udp_strategy after 0 = %v, want 0", items[0])
	}

	// Вне диапазона -> 400.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "x.com", "proto", "udp", "strategy", "33")
	wantError(t, resp, out, 400, "Стратегия вне диапазона (0..32)")
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "x.com", "proto", "http", "strategy", "1")
	wantError(t, resp, out, 400, "Некорректный протокол: http")

	// Задаём оба протокола (tls=5, udp=18) -> rename -> clear_strategy(udp) -> remove.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "x.com", "strategy", "5")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "x.com", "proto", "udp", "strategy", "18")
	wantOK(t, resp, out)

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "rename", "domain", "x.com", "new_domain", "twitter.com")
	wantOK(t, resp, out)
	items = domainItems(t, e, "custom_rkn")
	if len(items) != 1 || items[0]["value"] != "twitter.com" || items[0]["strategy"] != float64(5) || items[0]["udp_strategy"] != float64(18) {
		t.Fatalf("after rename = %v", items)
	}

	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "clear_strategy", "domain", "twitter.com", "proto", "udp")
	wantOK(t, resp, out)
	items = domainItems(t, e, "custom_rkn")
	if items[0]["udp_strategy"] != nil || items[0]["strategy"] != float64(5) {
		t.Fatalf("after clear_strategy udp = %v", items)
	}

	// Самолечение: домен с одним только UDP-локом восстанавливается в списке.
	if err := e.srv.Store().SetLock("default", "only-udp.example", "udp", 7); err != nil {
		t.Fatal(err)
	}
	items = domainItems(t, e, "custom_rkn")
	if len(items) != 2 || items[1]["value"] != "only-udp.example" || items[1]["udp_strategy"] != float64(7) {
		t.Fatalf("restore udp-only domain = %v", items)
	}

	// remove чистит оба протокола.
	if err := e.srv.Store().SetLock("default", "only-udp.example", "tls", 4); err != nil {
		t.Fatal(err)
	}
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "remove", "domain", "only-udp.example")
	wantOK(t, resp, out)
	if st, _ := e.srv.Store().GetLock("default", "only-udp.example", "udp"); !st.IsAuto() {
		t.Errorf("udp lock left after remove: %v", st)
	}
	if st, _ := e.srv.Store().GetLock("default", "only-udp.example", "tls"); !st.IsAuto() {
		t.Errorf("tls lock left after remove: %v", st)
	}

	// clear чистит оба протокола.
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "set_strategy", "domain", "twitter.com", "proto", "udp", "strategy", "9")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/domains.cgi", "list", "custom_rkn", "action", "clear")
	wantOK(t, resp, out)
	if st, _ := e.srv.Store().GetLock("default", "twitter.com", "udp"); !st.IsAuto() {
		t.Errorf("udp lock left after clear: %v", st)
	}
}

func buildTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	return buf.Bytes()
}

func TestBackups(t *testing.T) {
	e := newEnv(t, envOpts{})
	// Что-нибудь для списков.
	e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "add", "domain", "avito.ru")

	resp, out := e.get("/cgi-bin/backups.cgi")
	wantStatus(t, resp, 200)
	if len(out["items"].([]any)) != 0 {
		t.Errorf("items = %v", out["items"])
	}

	resp, out = e.post("/cgi-bin/backups.cgi", "action", "create")
	wantOK(t, resp, out)
	name := out["name"].(string)
	if !backupNameRe.MatchString(name) {
		t.Fatalf("name = %q", name)
	}
	_, out = e.get("/cgi-bin/backups.cgi")
	items := out["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != name || items[0].(map[string]any)["date"] == "" {
		t.Errorf("items = %v", items)
	}

	// Скачивание: tar с config и lists/.
	resp2, data := e.do(http.MethodGet, "/cgi-bin/backups.cgi?action=download&name="+name, nil, nil)
	if resp2.StatusCode != 200 || resp2.Header.Get("Content-Type") != "application/x-tar" ||
		!strings.Contains(resp2.Header.Get("Content-Disposition"), name) {
		t.Fatalf("download: %d %v", resp2.StatusCode, resp2.Header)
	}
	tr := tar.NewReader(bytes.NewReader(data))
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[h.Name] = true
	}
	if !seen["config"] || !seen["lists/netrogat.txt"] {
		t.Errorf("архив: %v", seen)
	}

	resp, out = e.get("/cgi-bin/backups.cgi?action=download&name=../../etc/passwd")
	wantError(t, resp, out, 404, "Бэкап не найден")
	resp, out = e.get("/cgi-bin/backups.cgi?action=download")
	wantError(t, resp, out, 400, "Не указано имя файла")

	// Upload.
	good := buildTar(t, map[string]string{"config": "X=1\n"})
	resp3, body := e.do(http.MethodPost, "/cgi-bin/backups.cgi?action=upload&name=z2r_backup_20200101_000000.tar",
		nil, nil)
	_ = body
	wantError2(t, resp3, body, 400, "Пустой файл")

	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/cgi-bin/backups.cgi?action=upload&name=z2r_backup_20200101_000000.tar", bytes.NewReader(good))
	req.Header.Set("Content-Type", "application/x-tar")
	r, err := e.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(string(b), `"name":"z2r_backup_20200101_000000.tar"`) {
		t.Fatalf("upload: %d %s", r.StatusCode, b)
	}
	if _, err := os.Stat(filepath.Join(e.app.Paths.BackupDir, "z2r_backup_20200101_000000.tar")); err != nil {
		t.Error(err)
	}

	bad := []byte("not a tar archive")
	req, _ = http.NewRequest(http.MethodPost, e.ts.URL+"/cgi-bin/backups.cgi?action=upload&name=x.tar", bytes.NewReader(bad))
	r, _ = e.ts.Client().Do(req)
	b, _ = io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 400 || !strings.Contains(string(b), "Файл не является архивом бэкапа") {
		t.Errorf("bad upload: %d %s", r.StatusCode, b)
	}
	other := buildTar(t, map[string]string{"random.txt": "x"})
	req, _ = http.NewRequest(http.MethodPost, e.ts.URL+"/cgi-bin/backups.cgi?action=upload&name=x.tar", bytes.NewReader(other))
	r, _ = e.ts.Client().Do(req)
	r.Body.Close()
	if r.StatusCode != 400 {
		t.Errorf("tar без config/lists: %d", r.StatusCode)
	}

	// Restore (webui layout).
	e.post("/cgi-bin/domains.cgi", "list", "netrogat", "action", "clear")
	resp, out = e.post("/cgi-bin/backups.cgi", "action", "restore", "name", name, "mode", "full")
	wantOK(t, resp, out)
	if out["files"] == nil || out["files"].(float64) < 1 {
		t.Errorf("restore files = %v", out["files"])
	}
	_, listOut := e.get("/cgi-bin/domains.cgi?list=netrogat")
	itemsList, _ := listOut["items"].([]any)
	found := false
	for _, it := range itemsList {
		if it.(map[string]any)["value"] == "avito.ru" {
			found = true
		}
	}
	if !found {
		t.Errorf("после restore netrogat без avito.ru: %v", listOut["items"])
	}
	resp, out = e.post("/cgi-bin/backups.cgi", "action", "restore", "name", "missing.tar")
	wantError(t, resp, out, 404, "Бэкап не найден")

	// Delete.
	resp, out = e.post("/cgi-bin/backups.cgi", "action", "delete", "name", name)
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/backups.cgi", "action", "delete", "name", name)
	wantError(t, resp, out, 404, "Бэкап не найден")
	resp, out = e.post("/cgi-bin/backups.cgi", "action", "delete")
	wantError(t, resp, out, 400, "Не указано имя файла")
	resp, out = e.post("/cgi-bin/backups.cgi", "action", "explode")
	wantError(t, resp, out, 400, "Неизвестное действие")
}

func wantError2(t *testing.T, resp *http.Response, body []byte, status int, msg string) {
	t.Helper()
	if resp.StatusCode != status || !strings.Contains(string(body), msg) {
		t.Fatalf("status=%d body=%s, want %d %q", resp.StatusCode, body, status, msg)
	}
}
