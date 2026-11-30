package webapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/backup"
	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/metrics"
	"github.com/AloofLibra/zator/internal/netiface"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/platform"
	"github.com/AloofLibra/zator/internal/uiembed"
)

func TestParity160EndToEndWorkflow(t *testing.T) {
	e := newEnv(t, envOpts{})
	e.svc.running = true

	// Seed a valid QUIC blob candidate and a project SNI set.
	if err := os.WriteFile(filepath.Join(e.app.Paths.FakeDir, "quic_custom.bin"), []byte("QUICBLOB"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(e.app.Paths.SNIZatorTxt()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.app.Paths.SNIZatorTxt(), []byte("# set: google\nwww.google.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Upload custom blob binary via raw POST /api/blobs?action=upload.
	resp, out := e.uploadBinary("/api/blobs?action=upload&name=e2e-fake.bin", []byte("E2EFAKEBLOB"))
	wantOK(t, resp, out)
	if out["created"] != float64(1) {
		t.Fatalf("expected created=1, got %v", out)
	}

	// 2. Add single custom strategy + batch import from blockcheck2, then apply.
	resp, out = e.post("/api/custom", "action", "add", "block", "tpl", "value", "fake:blob=e2e_fake:repeats=2", "comment", "first")
	wantOK(t, resp, out)
	impText := strings.Join([]string{
		"curl_test_https_tls12 ipv4 example.org : nfqws2 --blob=tlsgoogle:@/tmp/t.bin --lua-desync=fake:blob=tlsgoogle:repeats=3:strategy=99",
		"curl_test_https_tls12 ipv4 old.org : nfqws --dpi-desync=fake",
	}, "\n")
	resp, out = e.post("/api/custom", "action", "import", "block", "tpl", "text", impText)
	wantOK(t, resp, out)
	if out["added"] != float64(1) || out["failed"] != float64(1) {
		t.Fatalf("import mismatch: %v", out)
	}
	if notes, _ := out["notes"].([]any); len(notes) == 0 {
		t.Fatalf("expected blob remap note in import output: %v", out)
	}

	resp, out = e.post("/api/custom", "action", "apply")
	wantOK(t, resp, out)
	if out["restarted"] != true || out["apply_required"] != false {
		t.Fatalf("apply output = %v", out)
	}
	cfgText := e.zapretConfig()
	if !strings.Contains(cfgText, "--blob=e2e_fake:@") || !strings.Contains(cfgText, "--lua-desync=fake:blob=e2e_fake:repeats=2:strategy=") {
		t.Fatalf("applied custom blob/strategy missing in config:\n%s", cfgText)
	}

	// 3. Lock profile 1 to the 2nd custom strategy assigned number, delete 1st, re-apply -> lock must remap.
	resp, listOut := e.get("/api/custom?block=tpl")
	wantStatus(t, resp, http.StatusOK)
	items := listOut["strategies"].([]any)
	if len(items) != 2 {
		t.Fatalf("expected 2 custom strategies, got %v", items)
	}
	assigned2Str, _ := items[1].(map[string]any)["assigned"].(string)
	assigned2, err := strconv.Atoi(assigned2Str)
	if err != nil || assigned2 <= 40 {
		t.Fatalf("unexpected assigned2=%q", assigned2Str)
	}

	resp, out = e.post("/api/set-lock", "profile", "1", "strategy", assigned2Str)
	wantOK(t, resp, out)
	resp, out = e.post("/api/custom", "action", "delete", "id", "1")
	wantOK(t, resp, out)
	resp, out = e.post("/api/custom", "action", "apply")
	wantOK(t, resp, out)
	if out["moved"] == nil || int(out["moved"].(float64)) < 1 {
		t.Fatalf("expected moved >= 1 lock remap, got %v", out)
	}
	wantNew := orchestra.Strategy(assigned2 - 1)
	if got, gErr := e.srv.Store().GetLock(orchestra.ScopeDefault, "1", "tls"); gErr != nil || got != wantNew {
		t.Fatalf("remapped profile 1 lock = %v (%v), want %v", got, gErr, wantNew)
	}

	// 4. Profile 5 QUIC blob validation + persistence into blob_override & blob_files.
	resp, _ = e.post("/api/settings", "setting", "tls_blob_profile", "profile", "5", "value", "fake_default_tls")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, out = e.post("/api/settings", "setting", "tls_blob_profile", "profile", "5", "value", "quic_custom.bin")
	wantOK(t, resp, out)

	// 5. Simulate config upgrade from config.default and re-apply 1.6.0 overlays.
	defCfg, err := uiembed.ConfigDefault()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.app.Paths.ZapretConfig, defCfg, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := e.app.ReapplyConfigOverlays(cfg)
	if err != nil || !changed {
		t.Fatalf("ReapplyConfigOverlays changed=%v err=%v", changed, err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	upgraded := e.zapretConfig()
	for _, wantSub := range []string{
		"sni-pool.lua",
		"--blob=z2r_prof_5:@",
		"quic_custom.bin",
		"--blob=e2e_fake:@",
		"#Z2R_CUSTOM_TPL_BEGIN",
	} {
		if !strings.Contains(upgraded, wantSub) {
			t.Errorf("upgraded config missing %q:\n%s", wantSub, upgraded)
		}
	}

	// 6. SNI set write, assign, in-use delete protection, clear, and delete.
	resp, out = e.post("/api/blobs", "action", "sni_set_write", "name", "mye2e", "list", "cdn1.example.org\ncdn2.example.org")
	wantOK(t, resp, out)
	resp, out = e.post("/api/blobs", "action", "sni_pool_assign", "profile", "1", "value", "mye2e")
	wantOK(t, resp, out)
	resp, _ = e.post("/api/blobs", "action", "sni_set_delete", "name", "mye2e")
	wantStatus(t, resp, http.StatusBadRequest)
	resp, out = e.post("/api/blobs", "action", "sni_pool_clear", "profile", "1")
	wantOK(t, resp, out)
	resp, out = e.post("/api/blobs", "action", "sni_set_delete", "name", "mye2e")
	wantOK(t, resp, out)

	// 7. Verify nfqws2_errors suppressed_conntrack field & clean config_dirty=false.
	resp, errOut := e.get("/api/settings?setting=nfqws2_errors")
	wantStatus(t, resp, http.StatusOK)
	if _, ok := errOut["suppressed_conntrack"]; !ok {
		t.Errorf("expected suppressed_conntrack field in nfqws2_errors payload: %v", errOut)
	}
	resp, blobsOut := e.get("/api/blobs")
	wantStatus(t, resp, http.StatusOK)
	if blobsOut["config_dirty"] != false {
		t.Errorf("expected config_dirty=false after overlays reapply, got %v", blobsOut["config_dirty"])
	}
}

func TestParity161MultiWANAndBindfix(t *testing.T) {
	sysRoot := t.TempDir()
	for _, n := range []string{"br0", "ppp0", "eth3", "nwg0"} {
		dir := filepath.Join(sysRoot, "sys", "class", "net", n)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "type"), []byte("1\n"), 0o644)
		if n == "br0" {
			_ = os.MkdirAll(filepath.Join(dir, "bridge"), 0o755)
		}
	}

	det := netiface.Detector{
		Root: sysRoot,
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "-4 route show table all"):
				return []byte("default via 10.0.0.1 dev ppp0\ndefault via 192.168.10.1 dev eth3 table 101\n"), nil
			case strings.Contains(joined, "-4 route show default"):
				return []byte("default via 10.0.0.1 dev ppp0\n"), nil
			case strings.Contains(joined, "-6 route show table all"), strings.Contains(joined, "-6 route show default"):
				return []byte("default dev ppp0\n"), nil
			case strings.Contains(joined, "link show"):
				return []byte("2: ppp0: <POINTOPOINT>\n    link/ppp\n3: eth3: <BROADCAST>\n    link/ether\n4: nwg0: <POINTOPOINT>\n    link/none\n"), nil
			case strings.Contains(joined, "rule show"):
				return []byte("0: from all lookup local\n32766: from all fwmark 0x1 lookup 101\n"), nil
			default:
				return nil, nil
			}
		},
	}

	e := newEnv(t, envOpts{})
	e.app.Platform = platform.Platform{
		Kind:       platform.KindEntware,
		InitSystem: platform.InitEntware,
		Hardware:   platform.HardwareKeenetic,
	}
	e.app.IfaceDetector = &det

	defCfg, err := uiembed.ConfigDefault()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.app.Paths.ZapretConfig, defCfg, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. ApplyZapretRuntime синхронизирует Entware/zapret init + автоопределяет multi-WAN и IFACE_WAN6.
	if _, err := e.app.ApplyZapretRuntime(); err != nil {
		t.Fatalf("ApplyZapretRuntime: %v", err)
	}
	initBytes, err := os.ReadFile(filepath.Join(e.app.Paths.ZapretRoot, "init.d", "sysv", "zapret2"))
	if err != nil || !strings.Contains(string(initBytes), "z2r_bindfix_wanted") {
		t.Fatalf("expected synced Keenetic init override, err=%v", err)
	}
	cfgAfterRuntime, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	if lan, _ := cfgAfterRuntime.GetIface(config.IfaceLAN); lan != "br0" {
		t.Fatalf("runtime IFACE_LAN = %q, want br0", lan)
	}
	if wan, _ := cfgAfterRuntime.GetIface(config.IfaceWAN); wan != "ppp0 eth3" {
		t.Fatalf("runtime IFACE_WAN = %q, want %q", wan, "ppp0 eth3")
	}
	if wan6, _ := cfgAfterRuntime.GetIface(config.IfaceWAN6); wan6 != "ppp0" {
		t.Fatalf("runtime IFACE_WAN6 = %q, want ppp0", wan6)
	}

	// 2. WebAPI: ручной multi-WAN -> очистка WAN6 -> redetect (merge без сужения ручного nwg0) -> bindfix.
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "set", "lan", "br0", "wan", "nwg0 ppp0", "wan6", "ppp0", "restart", "0")
	wantOK(t, resp, out)
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "set", "lan", "br0", "wan", "nwg0 ppp0", "wan6_clear", "1", "restart", "0")
	wantOK(t, resp, out)
	if out["wan6"] != "" {
		t.Fatalf("expected cleared wan6, got %v", out["wan6"])
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "redetect", "restart", "0")
	wantOK(t, resp, out)
	if out["wan"] != "nwg0 ppp0 eth3" || out["wan6"] != "ppp0" {
		t.Fatalf("redetect merge mismatch: %+v", out)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "keenetic_bindfix", "value", "0", "restart", "0")
	wantOK(t, resp, out)
	if out["effective"] != false || out["mode"] != "0" {
		t.Fatalf("bindfix=0 output: %+v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "keenetic_bindfix", "value", "1", "restart", "0")
	wantOK(t, resp, out)
	if out["effective"] != true || out["mode"] != "1" {
		t.Fatalf("bindfix=1 output: %+v", out)
	}
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "keenetic_bindfix", "value", "auto", "restart", "0")
	wantOK(t, resp, out)
	if out["effective"] != true || out["mode"] != "auto" {
		t.Fatalf("bindfix=auto output: %+v", out)
	}

	// 3. WebAPI /api/metrics и metrics.Manager корректно отдают multi-WAN список.
	resp, mOut := e.get("/api/metrics")
	wantStatus(t, resp, http.StatusOK)
	netMap, _ := mOut["network"].(map[string]any)
	wansRaw, _ := netMap["wans"].([]any)
	if len(wansRaw) != 3 || wansRaw[0] != "nwg0" || wansRaw[1] != "ppp0" || wansRaw[2] != "eth3" {
		t.Fatalf("/api/metrics network.wans = %#v", netMap)
	}

	// 4. Smart backup restore сохраняет POLICY_* и Z2R_KEENETIC_BINDFIX поверх config.default,
	// после чего ApplyZapretRuntime повторно подтягивает multi-WAN без потери настроек.
	cfgLive, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	_ = cfgLive.Set("POLICY_NAME", "ZapretPolicy")
	_ = cfgLive.Set("POLICY_MARK", "0x2")
	_ = cfgLive.Set("POLICY_EXCLUDE", "1")
	_ = cfgLive.SetKeeneticBindfix("1")
	if err := cfgLive.Save(); err != nil {
		t.Fatal(err)
	}

	bm := backup.New(e.app.Paths)
	bkInfo, err := bm.Create(backup.CreateOptions{})
	if err != nil {
		t.Fatalf("backup create: %v", err)
	}
	if err := os.WriteFile(e.app.Paths.ZapretConfig, defCfg, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := bm.Restore(bkInfo.Name, backup.RestoreOptions{Mode: backup.ModeSmart}); err != nil {
		t.Fatalf("backup smart restore: %v", err)
	}
	restoredCfg, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"POLICY_NAME":          "ZapretPolicy",
		"POLICY_MARK":          "0x2",
		"POLICY_EXCLUDE":       "1",
		"Z2R_KEENETIC_BINDFIX": "1",
	} {
		if got, _ := restoredCfg.Get(k); got != want {
			t.Fatalf("smart restore %s = %q, want %q", k, got, want)
		}
	}
	if _, err := e.app.ApplyZapretRuntime(); err != nil {
		t.Fatalf("ApplyZapretRuntime after smart restore: %v", err)
	}
	afterSmartRuntime, err := config.Load(e.app.Paths.ZapretConfig)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := afterSmartRuntime.GetIface(config.IfaceWAN); got != "ppp0 eth3" {
		t.Fatalf("runtime after smart restore IFACE_WAN = %q, want %q", got, "ppp0 eth3")
	}
	if got, _ := afterSmartRuntime.Get("Z2R_KEENETIC_BINDFIX"); got != "1" {
		t.Fatalf("runtime after smart restore Z2R_KEENETIC_BINDFIX = %q, want 1", got)
	}

	mRoot := t.TempDir()
	now := time.Unix(1700002000, 0)
	mgr := metrics.NewManager(metrics.Config{
		Paths:    e.app.Paths,
		Platform: e.app.Platform,
		Mode:     metrics.ModeBasic,
		ProcRoot: filepath.Join(mRoot, "proc"),
		SysRoot:  filepath.Join(mRoot, "sys"),
		Now:      func() time.Time { return now },
	})
	defer mgr.Close()
	snap := mgr.Collect(context.Background(), metrics.CollectOptions{WAN: "ppp0 eth3", LAN: "br0"})
	if len(snap.Network.WANs) != 2 || snap.Network.WANs[0] != "ppp0" || snap.Network.WANs[1] != "eth3" {
		t.Fatalf("metrics.Manager Network.WANs = %v", snap.Network.WANs)
	}
}
