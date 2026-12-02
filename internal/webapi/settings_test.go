package webapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/netcheck"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/platform"
	"github.com/AloofLibra/zator/internal/provider"
	"github.com/AloofLibra/zator/internal/sweep"
	"github.com/AloofLibra/zator/internal/telemetry"
)

func settingGetMap(t *testing.T, e *env, setting string) map[string]any {
	t.Helper()
	path := "/cgi-bin/settings.cgi"
	if setting != "" {
		path += "?setting=" + setting
	}
	resp, out := e.get(path)
	wantStatus(t, resp, http.StatusOK)
	return out
}

func liveConfig(t *testing.T, e *env) *config.Config {
	t.Helper()
	c, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSettingsGetDefaults(t *testing.T) {
	t.Setenv("Z2R_OFFLINE", "1")
	e := newEnv(t, envOpts{})
	tests := []struct {
		setting string
		key     string
		want    any
	}{
		{"auto_mode", "state", "выключен"},
		{"auto_mode", "enabled", false},
		{"hostlist", "state", "по листам"},
		{"hostlist", "auto", false},
		{"rst_guard", "enabled", true},
		{"rst_guard", "lua_available", true},
		{"reasm", "enabled", false},
		{"fallback", "state", "выключен"},
		{"fallback", "enabled", false},
		{"udp-games", "enabled", false},
		{"dns_desync", "enabled", false},
		{"wg_state", "state", "0"},
		{"wg_state", "enabled", false},
		{"provider", "provider", "Не определён"},
		{"fwtype", "value", "iptables"},
		{"wssize_ramp", "enabled", true},
		{"wssize_ramp", "mode", "lite"},
		{"wssize_ramp", "googlevideo_local_collection", "disabled"},
		{"supersweep", "state", "idle"},
		{"update_check", "update_available", false},
		{"recommendations", "status", "unknown_provider"},
	}
	for _, tc := range tests {
		t.Run(tc.setting+"/"+tc.key, func(t *testing.T) {
			out := settingGetMap(t, e, tc.setting)
			if out[tc.key] != tc.want {
				t.Errorf("%s = %v, want %v (%v)", tc.key, out[tc.key], tc.want, out)
			}
		})
	}

	ports := settingGetMap(t, e, "ports")
	tcp := ports["tcp"].(map[string]any)
	if tcp["base"] != "80,443,2053,2083,2087,2096,8443" || len(tcp["user"].([]any)) != 0 {
		t.Errorf("ports tcp = %v", tcp)
	}

	wg := settingGetMap(t, e, "wg_blob")
	if wg["current_blob"] != "wg_initial_fake_2.bin" || wg["current_repeats"] != "10" {
		t.Errorf("wg_blob = %v", wg)
	}
	if bl := wg["available_blobs"].([]any); len(bl) < 2 {
		t.Errorf("wg available = %v", bl)
	}

	tls := settingGetMap(t, e, "")
	for _, k := range []string{"current_mode", "current_blob", "available_blobs", "profile_blobs", "profile_modes", "profile_snis", "profile_sizes"} {
		if _, ok := tls[k]; !ok {
			t.Errorf("tls_blob: нет %s", k)
		}
	}
	if modes := tls["profile_modes"].(map[string]any); modes["1"] != "classic" {
		t.Errorf("profile_modes = %v", modes)
	}
	if alias := settingGetMap(t, e, "tls_blob"); alias["current_mode"] == nil {
		t.Errorf("tls_blob GET alias = %v", alias)
	}
}

func TestRemovedQUIC443SettingIsRejected(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, _ := e.get("/cgi-bin/settings.cgi?setting=quic443")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, _ = e.post("/cgi-bin/settings.cgi", "setting", "quic443_state", "value", "1")
	wantStatus(t, resp, http.StatusBadRequest)
}

func TestSettingsToggles(t *testing.T) {
	e := newEnv(t, envOpts{})

	// hostlist
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "hostlist_state", "value", "1")
	wantOK(t, resp, out)
	if out["state"] != "авто" || out["restarted"] != false {
		t.Errorf("hostlist = %v", out)
	}
	if !strings.Contains(e.zapretConfig(), "MODE_FILTER=autohostlist") {
		t.Error("MODE_FILTER не обновлён")
	}
	// config.default не должен изменяться при изменении пользовательских настроек.
	def, _ := os.ReadFile(filepath.Join(e.app.Paths.ConfigDir, "config.default"))
	if strings.Contains(string(def), "MODE_FILTER=autohostlist") {
		t.Error("config.default не должен изменяться через editConfigs")
	}
	resp, state := e.get("/cgi-bin/state.cgi")
	wantStatus(t, resp, http.StatusOK)
	if ver, _ := state["version"].(map[string]any); ver["config_update_pending"] == true {
		t.Errorf("config_update_pending = true после editConfigs: %v", ver)
	}

	// wg, reasm, dns, udp_games
	cases := []struct {
		setting string
		check   func(c *config.Config) bool
	}{
		{"wg_state", func(c *config.Config) bool { return c.WireGuardText() == "включено" }},
		{"reasm_state", func(c *config.Config) bool { return c.ReasmText() == "включено" }},
		{"udp_games_state", func(c *config.Config) bool { return c.UDPGamesText() == "Включен" }},
		{"fallback_state", func(c *config.Config) bool { return c.FallbackText() == "включен" }},
	}
	for _, tc := range cases {
		resp, out := e.post("/cgi-bin/settings.cgi", "setting", tc.setting, "value", "1")
		wantOK(t, resp, out)
		if !tc.check(liveConfig(t, e)) {
			t.Errorf("%s=1: состояние не применилось", tc.setting)
		}
		resp, out = e.post("/cgi-bin/settings.cgi", "setting", tc.setting, "value", "0")
		wantOK(t, resp, out)
		if tc.check(liveConfig(t, e)) {
			t.Errorf("%s=0: состояние не снялось", tc.setting)
		}
	}

	// dns_desync: по умолчанию выключен (иначе allow_nohost ломает весь DNS).
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "dns_desync_state", "value", "1")
	wantOK(t, resp, out)
	if liveConfig(t, e).DNSDesyncText() != "Включен" {
		t.Error("dns on не применился")
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "dns_desync_state", "value", "0")
	wantOK(t, resp, out)
	if out["state"] != "Выключен" || liveConfig(t, e).DNSDesyncText() != "Выключен" {
		t.Errorf("dns off: %v", out)
	}

	// rst_guard
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "rst_guard_state", "value", "0")
	wantOK(t, resp, out)
	if out["state"] != "выключен" {
		t.Errorf("rst off: %v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "rst_guard_state", "value", "1")
	wantOK(t, resp, out)
	if out["state"] != "включен" {
		t.Errorf("rst on: %v", out)
	}
}

func TestSettingsValidationErrors(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "hostlist_state", "value", "2")
	wantError(t, resp, out, 400, "Некорректное значение: 2")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "nonsense", "value", "1")
	wantError(t, resp, out, 400, "Неизвестная настройка")
	resp, out = e.post("/cgi-bin/settings.cgi", "value", "1")
	wantError(t, resp, out, 400, "Неизвестная настройка")

	// Взаимная блокировка авторотации и безразбора.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_state", "value", "1")
	wantOK(t, resp, out)
	if out["state"] != "включен" {
		t.Errorf("auto state = %v", out["state"])
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fallback_state", "value", "1")
	wantError(t, resp, out, 409, "Безразборный режим недоступен при включённой авторотации TCP/HTTP. Сначала выключите авторотацию.")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_state", "value", "0")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fallback_state", "value", "1")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_state", "value", "1")
	wantError(t, resp, out, 409, "Авторотация недоступна при включённом безразборном режиме. Сначала выключите безразборный режим.")

	// rst_guard без Lua-файла.
	_ = os.Remove(filepath.Join(e.app.Paths.LuaDir, "rst-guard.lua"))
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "rst_guard_state", "value", "1")
	if resp.StatusCode != 500 || !strings.Contains(out["error"].(string), "rst-guard.lua") {
		t.Errorf("rst_guard без lua: %d %v", resp.StatusCode, out)
	}
}

func TestSettingsAutoModeSwitchesBlocks(t *testing.T) {
	e := newEnv(t, envOpts{})
	before := e.zapretConfig()
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_state", "value", "1")
	wantOK(t, resp, out)
	on := e.zapretConfig()
	if on == before || !strings.Contains(on, "#Z2R_AUTO_MODE=1") {
		t.Fatal("конфиг не изменился")
	}
	c := liveConfig(t, e)
	std, _ := c.FindBlock(config.BlockAutoStandard)
	if strings.Contains(strings.Join(std.Lines, "\n"), "\n--filter-tcp=443,2053") {
		t.Error("стандартные блоки остались активными")
	}
	blk, _ := c.AutoBlock("3")
	if !strings.Contains(blk.Text(), "--filter-tcp=443") || strings.Contains(blk.Text(), "--skip --filter-tcp") {
		t.Errorf("блок AUTO_3 не включён:\n%s", blk.Text())
	}
	// Возврат даёт исходный конфиг.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_state", "value", "0")
	wantOK(t, resp, out)
	if e.zapretConfig() != before {
		t.Error("выключение авторотации не вернуло исходный config")
	}
}

func TestSettingsAutoModeProfilesAPI(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.svc.running = true

	resp, out := e.get("/cgi-bin/settings.cgi?setting=auto_mode_state")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET auto_mode_state status=%d body=%v", resp.StatusCode, out)
	}
	if out["auto_save"] != true {
		t.Errorf("auto_save = %v, want true", out["auto_save"])
	}
	if out["direct_check"] != true {
		t.Errorf("direct_check = %v, want true", out["direct_check"])
	}
	if got := fmt.Sprint(out["profiles"]); got != "[3 4 9]" {
		t.Errorf("default profiles = %s, want [3 4 9]", got)
	}

	// Отключение direct_check при выключенной авторотации не должно рестартить сервис.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_direct", "value", "0")
	wantOK(t, resp, out)
	if out["direct_check"] != false || out["restarted"] != false {
		t.Errorf("auto_mode_direct=0 got %v", out)
	}
	if !strings.Contains(e.zapretConfig(), "#Z2R_AUTO_DIRECT=0") {
		t.Errorf("config missing #Z2R_AUTO_DIRECT=0")
	}

	// Обратное включение direct_check.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_direct", "value", "1")
	wantOK(t, resp, out)
	if out["direct_check"] != true {
		t.Errorf("auto_mode_direct=1 got %v", out)
	}

	// Сохранение профилей при выключенной авторотации не должно рестартить сервис.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_profiles", "profiles", "1,3,4")
	wantOK(t, resp, out)
	if out["restarted"] != false {
		t.Errorf("restarted while auto_mode off = %v, want false", out["restarted"])
	}
	if got := fmt.Sprint(out["profiles"]); got != "[1 3 4]" {
		t.Errorf("saved profiles = %s, want [1 3 4]", got)
	}
	if len(e.svc.called()) != 0 {
		t.Errorf("unexpected service restart: %v", e.svc.called())
	}

	// Включение авторотации применяет выбранные профили и делает рестарт.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_state", "value", "1")
	wantOK(t, resp, out)
	if out["restarted"] != true {
		t.Errorf("restarted on enable = %v, want true", out["restarted"])
	}
	if got := fmt.Sprint(out["active_profiles"]); got != "[1 3 4]" {
		t.Errorf("active_profiles = %s, want [1 3 4]", got)
	}

	// Пустой или некорректный список отклоняется с 400.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_profiles", "profiles", "99")
	wantError(t, resp, out, http.StatusBadRequest, "Некорректный список профилей авторотации")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "auto_mode_profiles", "profiles", "")
	wantError(t, resp, out, http.StatusBadRequest, "Выберите хотя бы один профиль для авторотации")
}

func TestSettingsRestartWhenRunning(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.svc.running = true
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "rst_guard_state", "value", "0")
	wantOK(t, resp, out)
	if out["restarted"] != true {
		t.Errorf("restarted = %v", out["restarted"])
	}
	// restart=0 откладывает рестарт.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "rst_guard_state", "value", "1", "restart", "0")
	wantOK(t, resp, out)
	if out["restarted"] != false {
		t.Errorf("restarted = %v", out["restarted"])
	}
	if got := strings.Join(e.svc.called(), ","); got != "restart" {
		t.Errorf("calls = %s", got)
	}
}

func TestSettingsPorts(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "ports_add", "proto", "tcp", "value", "8080,9000-9100,bad,443")
	wantOK(t, resp, out)
	if out["added"] != "8080,9000-9100" || out["skipped"] != "443,bad" {
		t.Errorf("ports_add = %v", out)
	}
	ports := settingGetMap(t, e, "ports")["tcp"].(map[string]any)
	if ports["full"] != "8080,9000-9100,80,443,2053,2083,2087,2096,8443" {
		t.Errorf("full = %v", ports["full"])
	}
	if u := ports["user"].([]any); len(u) != 2 || u[0] != "8080" {
		t.Errorf("user = %v", u)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ports_remove", "proto", "tcp", "value", "8080")
	wantOK(t, resp, out)
	if got := liveConfig(t, e).PortsFor("tcp").Full; got != "9000-9100,80,443,2053,2083,2087,2096,8443" {
		t.Errorf("после remove = %s", got)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ports_remove", "proto", "tcp", "value", "1234")
	wantError(t, resp, out, 400, "Порт не найден среди добавленных: 1234")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ports_remove", "proto", "tcp", "value", "443")
	wantError(t, resp, out, 400, "Порт не найден среди добавленных: 443")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ports_remove", "proto", "udp", "value", "1026-65531")
	wantError(t, resp, out, 400, "Диапазон 1026-65531 управляется переключателем игрового UDP на вкладке Настройки")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ports_add", "proto", "icmp", "value", "1")
	wantError(t, resp, out, 400, "Некорректный протокол: icmp")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ports_add", "proto", "udp", "value", "443")
	wantError(t, resp, out, 400, "Ничего не добавлено (некорректные значения или дубликаты): 443")
}

func TestSettingsProvider(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "provider_set", "name", "MTS", "city", "Moscow")
	wantOK(t, resp, out)
	if out["provider"] != "MTS - Moscow" {
		t.Errorf("provider = %v", out)
	}
	if got := settingGetMap(t, e, "provider")["provider"]; got != "MTS - Moscow" {
		t.Errorf("GET provider = %v", got)
	}
	_, st := e.get("/cgi-bin/status.cgi")
	if st["provider"] != "MTS - Moscow" {
		t.Errorf("status provider = %v", st["provider"])
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "provider_set", "name", "  ")
	wantError(t, resp, out, 400, "Укажите название провайдера")
}

func TestSettingsTelemetryConsent(t *testing.T) {
	t.Setenv(telemetry.EnvStatsToken, "")
	t.Setenv(telemetry.EnvStatsEndpoint, "")
	e := newEnv(t, envOpts{})

	got := settingGetMap(t, e, "telemetry")
	if got["decided"] != false || got["enabled"] != false || got["configured"] != false {
		t.Fatalf("default telemetry = %v", got)
	}
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "telemetry_consent", "value", "yes")
	wantError(t, resp, out, http.StatusBadRequest, "Некорректное значение: yes")

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "telemetry_consent", "value", "1")
	wantOK(t, resp, out)
	if out["enabled"] != true || out["sent"] != false || out["configured"] != false {
		t.Fatalf("enable telemetry without sender = %v", out)
	}
	saved, err := telemetry.New(e.app.Paths).LoadSettings()
	if err != nil || !saved.Decided || !saved.Enabled || !telemetry.ValidUUID(saved.UUID) {
		t.Fatalf("saved consent = %+v, %v", saved, err)
	}
	if got := settingGetMap(t, e, "telemetry"); got["enabled"] != true {
		t.Fatalf("GET after enable = %v", got)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "telemetry_consent", "value", "0")
	wantOK(t, resp, out)
	if out["enabled"] != false {
		t.Fatalf("disable telemetry = %v", out)
	}
	after, err := telemetry.New(e.app.Paths).LoadSettings()
	if err != nil || after.Enabled || after.UUID != saved.UUID {
		t.Fatalf("disabled settings = %+v, %v", after, err)
	}
}

func TestSettingsTelemetryConsentSendsInitialSnapshot(t *testing.T) {
	var received bool
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		received = r.Form.Get("token") == "test-token" && telemetry.ValidUUID(r.Form.Get("uuid"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer sender.Close()
	t.Setenv(telemetry.EnvStatsToken, "test-token")
	t.Setenv(telemetry.EnvStatsEndpoint, sender.URL)
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "telemetry_consent", "value", "1")
	wantOK(t, resp, out)
	if out["configured"] != true || out["sent"] != true || !received {
		t.Fatalf("initial telemetry send = %v, received=%v", out, received)
	}
}

func TestSettingsChangesSendTelemetryOnlyAfterConsent(t *testing.T) {
	received := make(chan bool, 3)
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		received <- r.Form.Get("token") == "test-token"
		w.WriteHeader(http.StatusNoContent)
	}))
	defer sender.Close()
	t.Setenv(telemetry.EnvStatsToken, "test-token")
	t.Setenv(telemetry.EnvStatsEndpoint, sender.URL)
	e := newEnv(t, envOpts{})

	resp, out := e.post("/api/set-lock", "profile", "1", "strategy", "7")
	wantOK(t, resp, out)
	select {
	case <-received:
		t.Fatal("statistics sent before explicit consent")
	default:
	}

	resp, out = e.post("/api/settings", "setting", "telemetry_consent", "value", "1")
	wantOK(t, resp, out)
	if out["sent"] != true {
		t.Fatalf("initial snapshot not sent: %v", out)
	}
	if ok := <-received; !ok {
		t.Fatal("initial snapshot missing token")
	}

	resp, out = e.post("/api/set-lock", "profile", "1", "strategy", "8")
	wantOK(t, resp, out)
	select {
	case ok := <-received:
		if !ok {
			t.Fatal("lock update missing token")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lock update did not send a snapshot")
	}
}

func TestSettingsProviderRedetect(t *testing.T) {
	const ipwhoOK = `{"success":true,"city":"Moscow","connection":{"asn":8359,"isp":"PJSC MTS"}}`
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits[r.URL.Path]++
		switch r.URL.Path {
		case "/ipwho":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(ipwhoOK))
		default:
			http.Error(w, "no", 500)
		}
	}))
	t.Cleanup(srv.Close)

	e := newEnv(t, envOpts{})
	d := provider.New(e.app.Paths)
	d.HTTP = srv.Client()
	d.IPWhoURL = srv.URL + "/ipwho"
	d.IPInfoURL = srv.URL + "/ipinfo"
	d.IPAPIURL = srv.URL + "/ipapi"
	d.ASNRemoteURL = ""
	e.srv.provider = d

	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "provider_redetect")
	wantOK(t, resp, out)
	if out["provider"] != "MTS - Moscow" {
		t.Errorf("redetect = %v", out)
	}
	if out["source"] != "ipwho.is" || out["asn"] != float64(8359) {
		t.Errorf("meta = %v", out)
	}
	if got := settingGetMap(t, e, "provider")["provider"]; got != "MTS - Moscow" {
		t.Errorf("GET provider = %v", got)
	}
	_, st := e.get("/cgi-bin/status.cgi")
	if st["provider"] != "MTS - Moscow" {
		t.Errorf("status provider = %v", st["provider"])
	}
	if hits["/ipwho"] == 0 {
		t.Error("ipwho.is не вызывался")
	}
}

func TestSettingsBlobsAndWG(t *testing.T) {
	e := newEnv(t, envOpts{})

	// TLS-блоб: файл, затем возврат на встроенный.
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "tls_blob", "value", "tls_clienthello_5.bin")
	wantOK(t, resp, out)
	if liveConfig(t, e).TLSBlobFile() != "tls_clienthello_5.bin" {
		t.Errorf("blob file = %s", liveConfig(t, e).TLSBlobFile())
	}
	if m := liveConfig(t, e).TLSBlobModeValue(); m != "maxru" {
		t.Errorf("mode = %s", m)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "tls_blob", "value", "fake_default_tls")
	wantOK(t, resp, out)
	if m := liveConfig(t, e).TLSBlobModeValue(); m != "fake_default_tls" {
		t.Errorf("mode = %s", m)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "tls_blob", "value", "../../etc/passwd")
	wantError(t, resp, out, 400, "Некорректное значение блоба: ../../etc/passwd")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "tls_blob", "value", "tls_missing.bin")
	wantError(t, resp, out, 400, "Файл блоба не существует: tls_missing.bin")

	// WG.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wg_blob", "value", "wg_initial_fake_1.bin")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wg_repeats", "value", "7")
	wantOK(t, resp, out)
	file, rep := liveConfig(t, e).WireGuardBlob()
	if file != "wg_initial_fake_1.bin" || rep != "7" {
		t.Errorf("WG = %s %s", file, rep)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wg_repeats", "value", "1")
	wantError(t, resp, out, 400, "Значение repeats должно быть от 2 до 99")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wg_repeats", "value", "x")
	wantError(t, resp, out, 400, "Некорректное значение repeats")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wg_blob", "value", "evil.bin")
	wantError(t, resp, out, 400, "Некорректное значение блоба: evil.bin")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wg_blob", "value", "wg_initial_fake_9.bin")
	wantError(t, resp, out, 400, "Файл блоба не существует: wg_initial_fake_9.bin")
}

func TestSettingsProfileOverrides(t *testing.T) {
	e := newEnv(t, envOpts{})

	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "fake_mode", "profile", "1", "value", "clone")
	wantOK(t, resp, out)
	if out["restarted"] != false || out["restart_required"] != false {
		t.Errorf("fake_mode = %v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "clone_size", "profile", "1", "value", "964")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "tls_blob_profile", "profile", "2", "value", "tls_clienthello_5.bin")
	wantOK(t, resp, out)
	if out["restart_required"] != true {
		t.Errorf("tls_blob_profile = %v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "tls_blob_profile", "profile", "8", "value", "fake_default_tls")
	wantOK(t, resp, out)
	if out["restart_required"] != false {
		t.Errorf("tls_blob_profile builtin = %v", out)
	}

	tls := settingGetMap(t, e, "")
	if tls["profile_modes"].(map[string]any)["1"] != "clone" ||
		tls["profile_sizes"].(map[string]any)["1"] != "964" ||
		tls["profile_blobs"].(map[string]any)["2"] != "tls_clienthello_5.bin" ||
		tls["profile_blobs"].(map[string]any)["8"] != "fake_default_tls" {
		t.Errorf("overrides = %v", tls)
	}
	if !strings.Contains(e.zapretConfig(), "--blob=z2r_prof_2:@/opt/zator/files/fake/tls_clienthello_5.bin") {
		t.Error("слот z2r_prof_2 не обновлён")
	}

	// Сброс.
	e.post("/cgi-bin/settings.cgi", "setting", "fake_mode", "profile", "1", "value", "classic")
	e.post("/cgi-bin/settings.cgi", "setting", "clone_size", "profile", "1", "value", "global")
	e.post("/cgi-bin/settings.cgi", "setting", "tls_blob_profile", "profile", "2", "value", "")
	tls = settingGetMap(t, e, "")
	if tls["profile_modes"].(map[string]any)["1"] != "classic" || tls["profile_sizes"].(map[string]any)["1"] != "" ||
		tls["profile_blobs"].(map[string]any)["2"] != "" {
		t.Errorf("после сброса: %v", tls)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fake_mode", "profile", "5", "value", "clone")
	wantError(t, resp, out, 400, "Некорректный профиль")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "clone_size", "profile", "1", "value", "10")
	wantStatus(t, resp, 400)
}

func TestSettingsWssizeFwtypeClientScope(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "wssize_ramp", "value", "1", "mode", "lite", "scale", "3")
	wantOK(t, resp, out)
	w := settingGetMap(t, e, "wssize_ramp")
	if w["enabled"] != true || w["mode"] != "lite" || w["scale"] != float64(3) {
		t.Errorf("wssize = %v", w)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "wssize_ramp", "value", "1", "scale", "99")
	wantStatus(t, resp, 400)

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fwtype", "value", "nftables")
	wantOK(t, resp, out)
	if liveConfig(t, e).FWType() != "nftables" {
		t.Error("fwtype не применён")
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fwtype", "value", "pf")
	wantError(t, resp, out, 400, "Некорректное значение: pf")

	// client_scope с пустой маской безопасно выключается.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "client_scope", "client_scope_enable", "1", "client_scope_mark_mask", "")
	wantOK(t, resp, out)
	if out["enabled"] != false || out["warning"] == "" {
		t.Errorf("client_scope = %v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "client_scope", "client_scope_enable", "1", "client_scope_mark_mask", "zz")
	wantStatus(t, resp, 400)
}

func TestSNIOverrideRoundTrip(t *testing.T) {
	e := newEnv(t, envOpts{})
	if err := e.srv.store.SetOverride(orchestra.OverrideSNI, "1", "old.example"); err != nil {
		t.Fatal(err)
	}
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "sni_override", "profile", "2", "value", "new.example")
	wantOK(t, resp, out)
	if out["restart_required"] != false {
		t.Fatalf("SNI override unexpectedly requires restart: %v", out)
	}
	tls := settingGetMap(t, e, "")
	snis := tls["profile_snis"].(map[string]any)
	if snis["1"] != "old.example" || snis["2"] != "new.example" {
		t.Fatalf("profile_snis = %v", snis)
	}
	raw, err := os.ReadFile(filepath.Join(e.srv.paths.StateOrchestraDir(), orchestra.SNIOverrideFileName))
	if err != nil || string(raw) != "1\told.example\n2\tnew.example\n" {
		t.Fatalf("persisted SNI overrides = %q, %v", raw, err)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "sni_override", "profile", "2", "value", "Bad.Example")
	wantStatus(t, resp, 400)

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "sni_override", "profile", "2", "value", "")
	wantOK(t, resp, out)
	snis = settingGetMap(t, e, "")["profile_snis"].(map[string]any)
	if snis["1"] != "old.example" || snis["2"] != "" {
		t.Fatalf("profile_snis after clear = %v", snis)
	}
}

func TestSupersweepEndpoints(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "start", "quick_profile", "4", "address", "discord.com", "tls_pref", "13")
	wantOK(t, resp, out)
	if !e.sweeper.started || e.sweeper.params.QuickProfile != 4 || e.sweeper.params.QuickAddress != "discord.com" || e.sweeper.params.TLSPref != netcheck.Pref13 {
		t.Errorf("quick sweep params = %+v", e.sweeper.params)
	}
	_ = e.sweeper.Cancel()
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "start", "domain", "example.com\nfoo.org")
	wantOK(t, resp, out)
	if !e.sweeper.started || len(e.sweeper.params.Domains) != 2 {
		t.Errorf("sweeper = %+v", e.sweeper)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "start")
	wantError(t, resp, out, 409, "Суперавтопрогон уже выполняется")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "status")
	wantOK(t, resp, out)
	if out["running"] != true {
		t.Errorf("status = %v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "cancel")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "cancel")
	wantError(t, resp, out, 409, "Суперавтопрогон не запущен")
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "supersweep", "value", "explode")
	wantStatus(t, resp, 400)

	// Новые параметры use_wssize и random_order.
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "2", "address", "googlevideo.com", "use_wssize", "0", "random_order", "1")
	wantOK(t, resp, out)
	if e.sweeper.params.UseWssize == nil || *e.sweeper.params.UseWssize || !e.sweeper.params.RandomOrder {
		t.Errorf("use_wssize/random_order params = %+v", e.sweeper.params)
	}
	_ = e.sweeper.Cancel()
	resp, _ = e.post("/api/settings", "setting", "supersweep", "value", "start", "use_wssize", "bad")
	wantStatus(t, resp, 400)
	resp, _ = e.post("/api/settings", "setting", "supersweep", "value", "start", "random_order", "bad")
	wantStatus(t, resp, 400)

	// Быстрый подбор только для домена: значения по умолчанию и запрет для P5.
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "3", "address", "api.x.com", "domain_only", "1")
	wantOK(t, resp, out)
	if !e.sweeper.params.DomainOnly || !e.sweeper.params.StopOnFirst || !e.sweeper.params.AddToCustom {
		t.Errorf("domain_only defaults = %+v", e.sweeper.params)
	}
	_ = e.sweeper.Cancel()
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "3", "address", "api.x.com", "domain_only", "1", "stop_on_first", "0", "add_to_custom", "0")
	wantOK(t, resp, out)
	if !e.sweeper.params.DomainOnly || e.sweeper.params.StopOnFirst || e.sweeper.params.AddToCustom {
		t.Errorf("domain_only overrides = %+v", e.sweeper.params)
	}
	_ = e.sweeper.Cancel()
	resp, _ = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "5", "address", "youtube.com", "domain_only", "1")
	wantStatus(t, resp, 400)
	resp, _ = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "3", "domain_only", "1")
	wantStatus(t, resp, 400)
	resp, _ = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "3", "address", "api.x.com", "domain_only", "bad")
	wantStatus(t, resp, 400)
}

func TestSupersweepDomainRoutingPostApply(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.svc.running = true
	repFor := func(dom string, add bool) sweep.Report {
		return sweep.Report{
			State:       sweep.StateDone,
			DomainOnly:  true,
			AddToCustom: add,
			Applied:     []sweep.AppliedRow{{Kind: "domain", Target: dom, Strategy: 5}},
		}
	}

	// 1. Новый домен не покрыт списками -> добавляется в TCP_Custom.txt и делается рестарт.
	added, restarted, notice := e.srv.ensureDomainRouted(context.Background(), repFor("new.example.org", true))
	if !added || !restarted || !strings.Contains(notice, "TCP_Custom.txt") || !strings.Contains(notice, "перезапущен") {
		t.Fatalf("new domain routing = added:%v restarted:%v notice:%q", added, restarted, notice)
	}
	customData, err := os.ReadFile(filepath.Join(e.app.Paths.ExtraStratsDir, "TCP_Custom.txt"))
	if err != nil || !strings.Contains(string(customData), "new.example.org") {
		t.Fatalf("TCP_Custom.txt missing domain: %q err=%v", customData, err)
	}

	// 2. Повторный вызов видит домен уже в TCP_Custom.txt -> без добавления и рестарта.
	added, restarted, notice = e.srv.ensureDomainRouted(context.Background(), repFor("sub.new.example.org", true))
	if added || restarted || !strings.Contains(notice, "TCP_Custom.txt") {
		t.Fatalf("already covered subdomain = added:%v restarted:%v notice:%q", added, restarted, notice)
	}

	// 3. Домен в netrogat.txt -> не добавляется.
	_ = os.WriteFile(filepath.Join(e.app.Paths.ListsDir, "netrogat.txt"), []byte("excluded.org\n"), 0o644)
	added, restarted, notice = e.srv.ensureDomainRouted(context.Background(), repFor("api.excluded.org", true))
	if added || restarted || !strings.Contains(notice, "netrogat.txt") {
		t.Fatalf("excluded domain = added:%v restarted:%v notice:%q", added, restarted, notice)
	}

	// 4. AddToCustom == false для непокрытого домена -> только notice.
	added, restarted, notice = e.srv.ensureDomainRouted(context.Background(), repFor("manual.example.net", false))
	if added || restarted || !strings.Contains(notice, "отсутствует в списках") {
		t.Fatalf("add_to_custom=false = added:%v restarted:%v notice:%q", added, restarted, notice)
	}

	// 5. Fallback включён -> TCP_Custom.txt не трогаем.
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "fallback_state", "value", "1")
	wantOK(t, resp, out)
	added, restarted, notice = e.srv.ensureDomainRouted(context.Background(), repFor("fb.example.net", true))
	if added || restarted || !strings.Contains(notice, "Fallback") {
		t.Fatalf("fallback enabled = added:%v restarted:%v notice:%q", added, restarted, notice)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fallback_state", "value", "0")
	wantOK(t, resp, out)

	// 6. Auto-hostlist включён -> TCP_Custom.txt не трогаем.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "hostlist_state", "value", "1")
	wantOK(t, resp, out)
	added, restarted, notice = e.srv.ensureDomainRouted(context.Background(), repFor("auto.example.net", true))
	if added || restarted || !strings.Contains(notice, "авто-hostlist") {
		t.Fatalf("hostlist auto = added:%v restarted:%v notice:%q", added, restarted, notice)
	}
}

func TestSettings160QuicBlobsH3CurlAndConntrack(t *testing.T) {
	e := newEnv(t, envOpts{})
	// Create a QUIC blob candidate and verify GET tls_blob exposes quic_blobs and profile 5.
	_ = os.WriteFile(filepath.Join(e.app.Paths.FakeDir, "quic_custom_1.bin"), []byte("quic"), 0o644)

	resp, out := e.post("/api/settings", "setting", "tls_blob_profile", "profile", "5", "value", "quic_custom_1.bin")
	wantOK(t, resp, out)
	if out["restart_required"] != true {
		t.Errorf("expected restart_required=true on slot change, got %v", out)
	}

	// Verify blob_override.tsv holds slot name `z2r_prof_5` (1.6.0 fix) AND blob_files.tsv holds filename.
	bov, err := os.ReadFile(filepath.Join(e.app.Paths.StateOrchestraDir(), orchestra.BlobOverrideFileName))
	if err != nil || !strings.Contains(string(bov), "5\tz2r_prof_5\n") {
		t.Fatalf("blob_override.tsv missing 5\\tz2r_prof_5: %q err=%v", bov, err)
	}
	bfiles, err := os.ReadFile(e.app.Paths.BlobFilesTSV())
	if err != nil || !strings.Contains(string(bfiles), "z2r_prof_5\tquic_custom_1.bin\n") {
		t.Fatalf("blob_files.tsv missing z2r_prof_5 mapping: %q err=%v", bfiles, err)
	}
	if !strings.Contains(e.zapretConfig(), "--blob=z2r_prof_5:@/opt/zator/files/fake/quic_custom_1.bin") {
		t.Error("config missing updated z2r_prof_5 blob")
	}

	// fake_default_tls must be rejected for profile 5.
	resp, out = e.post("/api/settings", "setting", "tls_blob_profile", "profile", "5", "value", "fake_default_tls")
	wantStatus(t, resp, 400)

	// GET tls_blob lists quic_blobs and profile_blobs["5"].
	tls := settingGetMap(t, e, "tls_blob")
	pBlobs := tls["profile_blobs"].(map[string]any)
	if pBlobs["5"] != "quic_custom_1.bin" {
		t.Errorf("profile_blobs[5] = %v, want quic_custom_1.bin", pBlobs["5"])
	}
	qBlobs := tls["quic_blobs"].([]any)
	foundQB := false
	for _, x := range qBlobs {
		if x == "quic_custom_1.bin" {
			foundQB = true
		}
	}
	if !foundQB {
		t.Errorf("quic_blobs missing quic_custom_1.bin: %v", qBlobs)
	}

	// SuperSweep accepts quick_profile=5, include_quic=1, quic_rounds=3.
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start", "quick_profile", "5", "quic_rounds", "4")
	wantOK(t, resp, out)
	if e.sweeper.params.QuickProfile != 5 || e.sweeper.params.QUICRounds != 4 {
		t.Errorf("quick_profile=5 params = %+v", e.sweeper.params)
	}
	_ = e.sweeper.Cancel()
	resp, out = e.post("/api/settings", "setting", "supersweep", "value", "start", "include_quic", "1", "quic_rounds", "2")
	wantOK(t, resp, out)
	if !e.sweeper.params.IncludeQUIC || e.sweeper.params.QUICRounds != 2 {
		t.Errorf("include_quic params = %+v", e.sweeper.params)
	}
	_ = e.sweeper.Cancel()

	// GET h3_curl returns status object cleanly without error.
	h3 := settingGetMap(t, e, "h3_curl")
	if _, ok := h3["found"]; !ok {
		t.Errorf("h3_curl missing found field: %v", h3)
	}

	// nfqws2ErrorsGet suppresses benign conntrack noise cleanly.
	errLogPath := filepath.Join(os.TempDir(), "nfqws2_1.err")
	prevErr, prevStat := os.ReadFile(errLogPath)
	_ = os.WriteFile(errLogPath, []byte("circular_locked: conntrack is missing\nfatal startup error\n"), 0o644)
	t.Cleanup(func() {
		if prevStat == nil {
			_ = os.WriteFile(errLogPath, prevErr, 0o644)
		} else {
			_ = os.Remove(errLogPath)
		}
	})
	errsMap := settingGetMap(t, e, "nfqws2_errors")
	if errsMap["path"] == errLogPath {
		if errsMap["suppressed_conntrack"] != float64(1) || strings.Contains(errsMap["content"].(string), "conntrack is missing") {
			t.Errorf("expected 1 suppressed conntrack line, got %v", errsMap)
		}
	}
}

func TestSettingsWssizeRefreshIPs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# googlevideo IPv4; generated=2026-11-25T10:00:00Z; max_age=604800s\n8.8.8.8\n8.8.4.4\n1.1.1.1\n"))
	}))
	defer srv.Close()
	t.Setenv(googlevideo.EnvListURL, srv.URL)

	e := newEnv(t, envOpts{})
	resp, out := e.post("/api/settings", "setting", "wssize_ramp", "refresh_ips", "1")
	wantOK(t, resp, out)
	if out["restarted"] != false || out["ipv4_count"] != float64(3) || out["ipv4_status"] != "fetched" {
		t.Fatalf("unexpected refresh response: %v", out)
	}
	w := settingGetMap(t, e, "wssize_ramp")
	if w["googlevideo_ips"] != float64(3) || w["googlevideo_feed_enabled"] != true || w["googlevideo_generated"] != "2026-11-25T10:00:00Z" {
		t.Fatalf("wssize_ramp = %v", w)
	}
}

type waitingSweeper struct {
	running   bool
	cancelled bool
	waited    bool
	errMsg    string
}

func (w *waitingSweeper) Start(_ context.Context, _ sweep.Params) error {
	w.running = true
	return nil
}
func (w *waitingSweeper) Cancel() error {
	w.cancelled = true
	w.running = false
	return nil
}
func (w *waitingSweeper) Wait() (sweep.Report, error) {
	w.waited = true
	return sweep.Report{State: sweep.StateCancelled, Error: w.errMsg}, nil
}
func (w *waitingSweeper) Report() (sweep.Report, error) {
	return sweep.Report{Available: true, State: sweep.StateCancelled, Source: sweep.SourceLive, Error: w.errMsg}, nil
}
func (w *waitingSweeper) Running() bool { return w.running }

func TestWebapiSupersweepCloseAndError(t *testing.T) {
	e := newEnv(t, envOpts{})
	ws := &waitingSweeper{running: true, errMsg: "NFQUEUE 65535 busy (PID 42)"}
	srv, err := New(Options{App: e.app, Service: e.svc, Checker: e.checker, Sweeper: ws})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	e.ts.Close()
	e.ts = httptest.NewServer(srv.Handler())

	_, out := e.get("/api/settings?setting=supersweep")
	if out["error"] != "NFQUEUE 65535 busy (PID 42)" {
		t.Fatalf("expected error in supersweep GET payload, got %v", out)
	}

	srv.Close()
	if !ws.cancelled || !ws.waited || ws.running {
		t.Fatalf("Server.Close did not stop active sweeper: %+v", ws)
	}
}

func TestReadFileTail(t *testing.T) {
	dir := t.TempDir()
	small := filepath.Join(dir, "small.log")
	_ = os.WriteFile(small, []byte("hello"), 0o644)
	if got, err := readFileTail(small, 100); err != nil || string(got) != "hello" {
		t.Fatalf("small tail = %q, err=%v", got, err)
	}

	large := filepath.Join(dir, "large.log")
	_ = os.WriteFile(large, []byte("0123456789ABCDEF"), 0o644)
	if got, err := readFileTail(large, 6); err != nil || string(got) != "ABCDEF" {
		t.Fatalf("large tail = %q, err=%v", got, err)
	}
	if _, err := readFileTail(filepath.Join(dir, "missing.log"), 6); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestFWTypeSwitchStopsPreviousFirewallBeforeSave(t *testing.T) {
	e := newEnv(t, envOpts{})
	var calls []string
	var nextErr error
	e.srv.stopFW = func(context.Context) error {
		calls = append(calls, liveConfig(t, e).FWType())
		return nextErr
	}

	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "fwtype", "value", "nftables")
	wantOK(t, resp, out)
	if len(calls) != 1 || calls[0] != "iptables" {
		t.Fatalf("stopFW calls on iptables->nftables = %v, want [iptables]", calls)
	}
	if liveConfig(t, e).FWType() != "nftables" {
		t.Fatalf("FWTYPE = %q, want nftables", liveConfig(t, e).FWType())
	}
	if _, hasWarn := out["warning"]; hasWarn {
		t.Fatalf("unexpected warning: %v", out["warning"])
	}

	// Same backend must not stop firewall again.
	calls = nil
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fwtype", "value", "nftables")
	wantOK(t, resp, out)
	if len(calls) != 0 {
		t.Fatalf("unexpected stopFW calls on same fwtype: %v", calls)
	}

	// Failure in stopFW still allows switching away from a broken backend with warning.
	nextErr = os.ErrPermission
	calls = nil
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "fwtype", "value", "iptables")
	wantOK(t, resp, out)
	if len(calls) != 1 || calls[0] != "nftables" {
		t.Fatalf("stopFW calls on nftables->iptables = %v, want [nftables]", calls)
	}
	if liveConfig(t, e).FWType() != "iptables" {
		t.Fatalf("FWTYPE = %q, want iptables", liveConfig(t, e).FWType())
	}
	if warn, _ := out["warning"].(string); !strings.Contains(warn, "permission") {
		t.Fatalf("expected warning with stopFW error, got %v", out["warning"])
	}

	// postConfigRaw switching FWTYPE also stops previous backend while old FWTYPE is on disk.
	nextErr = nil
	calls = nil
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "config_raw", "value", "NFQWS2_OPT=\"\n--qnum=300\n\"\nFWTYPE=nftables\n")
	wantOK(t, resp, out)
	if len(calls) != 1 || calls[0] != "iptables" {
		t.Fatalf("stopFW calls on config_raw switch = %v, want [iptables]", calls)
	}
	if liveConfig(t, e).FWType() != "nftables" {
		t.Fatalf("config_raw FWTYPE = %q, want nftables", liveConfig(t, e).FWType())
	}
}

func TestVersionConfigUpdatePending(t *testing.T) {
	e := newEnv(t, envOpts{})
	livePath := e.app.Paths.ZapretConfig
	defPath := filepath.Join(e.app.Paths.ConfigDir, "config.default")
	getPending := func() bool {
		t.Helper()
		resp, out := e.get("/cgi-bin/state.cgi")
		wantStatus(t, resp, http.StatusOK)
		ver := out["version"].(map[string]any)
		v, _ := ver["config_update_pending"].(bool)
		return v
	}

	baseTime := time.Date(2026, 11, 29, 16, 55, 29, 0, time.UTC)

	// (a) Одинаковая секунда, но mtime шаблона позже на 200 мс -> false.
	writeCfg := func(path, header string, mt time.Time) {
		t.Helper()
		content := header + "NFQWS2_OPT=\"\n--qnum=300\n\"\n"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg(livePath, "# Last modified: 2026-11-29 16:55:29 UTC\n", baseTime.Add(100*time.Millisecond))
	writeCfg(defPath, "# Last modified: 2026-11-29 16:55:29 UTC\n", baseTime.Add(300*time.Millisecond))
	if getPending() {
		t.Fatal("sub-second mtime difference should not mark template pending")
	}

	// (b) Одинаковый # Last modified: при более новом mtime шаблона (+10с) -> false.
	writeCfg(livePath, "# Last modified: 2026-11-29 16:55:29 UTC\n", baseTime)
	writeCfg(defPath, "# Last modified: 2026-11-29 16:55:29 UTC\n", baseTime.Add(10*time.Second))
	if getPending() {
		t.Fatal("same # Last modified header should not mark template pending")
	}

	// (c) Более новый # Last modified: + mtime шаблона позже (>1с) -> true.
	writeCfg(livePath, "# Last modified: 2026-11-22 22:11:39 UTC\n", baseTime)
	writeCfg(defPath, "# Last modified: 2026-11-29 16:55:29 UTC\n", baseTime.Add(5*time.Second))
	if !getPending() {
		t.Fatal("newer template header and mtime should mark template pending")
	}

	// (d) Сохранение postConfigRaw после (c) (обновили живой конфиг, даже без нового заголовка? С заголовком или без: если без заголовка и mtime новее -> false).
	// Ставим время шаблона в прошлое относительно "сейчас", как при реальной правке через UI.
	past := time.Now().UTC().Add(-10 * time.Second).Truncate(time.Second)
	writeCfg(defPath, "# Last modified: 2026-11-29 16:55:29 UTC\n", past)
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "config_raw", "value", "# custom\nNFQWS2_OPT=\"\n--qnum=300\n\"\n")
	wantOK(t, resp, out)
	if getPending() {
		t.Fatal("postConfigRaw should clear config_update_pending when live mtime is newer")
	}

	// (e) Без заголовков и mtime шаблона позже (>1с) -> true.
	writeCfg(livePath, "", baseTime)
	writeCfg(defPath, "", baseTime.Add(5*time.Second))
	if !getPending() {
		t.Fatal("missing headers with newer template mtime should mark template pending")
	}
}

func TestKeeneticBindfixGetAndPost(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.app.Platform = platform.Platform{
		Kind:       platform.KindEntware,
		InitSystem: platform.InitEntware,
		Hardware:   platform.HardwareKeenetic,
	}

	resp, out := e.get("/cgi-bin/settings.cgi?setting=keenetic_bindfix")
	wantStatus(t, resp, http.StatusOK)
	if out["mode"] != "auto" || out["keenetic"] != true {
		t.Fatalf("default keenetic_bindfix = %+v", out)
	}

	resp, _ = e.post("/cgi-bin/settings.cgi", "setting", "keenetic_bindfix", "value", "invalid", "restart", "0")
	wantStatus(t, resp, http.StatusBadRequest)

	for _, wantMode := range []string{"0", "1", "auto"} {
		resp, out = e.post("/cgi-bin/settings.cgi", "setting", "keenetic_bindfix", "value", wantMode, "restart", "0")
		wantOK(t, resp, out)
		if out["mode"] != wantMode || out["value"] != wantMode {
			t.Fatalf("after set %s: got %+v", wantMode, out)
		}
	}
	if !strings.Contains(e.zapretConfig(), "Z2R_KEENETIC_BINDFIX=auto") {
		t.Fatalf("config missing Z2R_KEENETIC_BINDFIX=auto:\n%s", e.zapretConfig())
	}
}
