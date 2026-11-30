package webapi

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/netiface"
	"github.com/AloofLibra/zator/internal/platform"
)

func TestIfacesGetAndSet(t *testing.T) {
	e := newEnv(t, envOpts{})
	cfgPath := e.app.Paths.ZapretConfig
	if err := os.WriteFile(cfgPath, []byte(`#IFACE_LAN=eth0
#IFACE_WAN=eth1
FWTYPE=iptables
FLOWOFFLOAD=donttouch
`), 0o644); err != nil {
		t.Fatal(err)
	}

	resp, out := e.get("/cgi-bin/settings.cgi?setting=ifaces")
	wantStatus(t, resp, http.StatusOK)
	if out["needs_autodetect"] != true {
		t.Fatalf("needs_autodetect=%v out=%v", out["needs_autodetect"], out)
	}

	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "set", "lan", "br0", "wan", "eth3", "restart", "0")
	wantOK(t, resp, out)
	if out["lan"] != "br0" || out["wan"] != "eth3" {
		t.Fatalf("after set: %v", out)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "IFACE_LAN=br0") || !strings.Contains(text, "IFACE_WAN=eth3") {
		t.Fatalf("config not updated:\n%s", text)
	}
	if strings.Contains(text, "#IFACE_LAN=eth0") {
		t.Fatal("commented LAN template remains")
	}
}

func TestIfacesMultiWANRedetectAndWan6Clear(t *testing.T) {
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

	// 1. Заглушка ANY/NONE отклоняется с 400 Bad Request.
	resp, _ := e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "set", "lan", "br0", "wan", "ppp0 ANY", "restart", "0")
	wantStatus(t, resp, http.StatusBadRequest)

	// 2. Сохраняем ручной IFACE_WAN + IFACE_WAN6.
	resp, out := e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "set", "lan", "br0", "wan", "nwg0 ppp0", "wan6", "ppp0", "restart", "0")
	wantOK(t, resp, out)
	if out["wan"] != "nwg0 ppp0" || out["wan6"] != "ppp0" || out["keenetic"] != true {
		t.Fatalf("unexpected set output: %+v", out)
	}
	bf, _ := out["bindfix"].(map[string]any)
	if bf == nil || bf["effective"] != true {
		t.Fatalf("expected effective bindfix=true, got %+v", bf)
	}

	// 3. Очистка IFACE_WAN6 через wan6_clear=1.
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "set", "lan", "br0", "wan", "nwg0 ppp0", "wan6_clear", "1", "restart", "0")
	wantOK(t, resp, out)
	if out["wan6"] != "" {
		t.Fatalf("expected cleared wan6, got %v", out["wan6"])
	}

	// 4. Redetect на Keenetic делает merge (сохраняет ручной nwg0, добавляет eth3 и IPv6 ppp0).
	resp, out = e.post("/cgi-bin/settings.cgi", "setting", "ifaces", "action", "redetect", "restart", "0")
	wantOK(t, resp, out)
	if out["wan"] != "nwg0 ppp0 eth3" || out["wan6"] != "ppp0" || out["lan"] != "br0" {
		t.Fatalf("redetect merge mismatch: %+v", out)
	}
}
