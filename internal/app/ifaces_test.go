package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/netiface"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/platform"
)

func TestEnsureNetworkIfacesSetsFromRoute(t *testing.T) {
	// Unit-тест только SetIfaces / NeedsIfaceAutodetect — Detect требует /proc.
	c := config.Parse(`#IFACE_LAN=eth0
#IFACE_WAN=eth1
`)
	if !c.NeedsIfaceAutodetect() {
		t.Fatal("expected needs autodetect")
	}
	if err := c.SetIfaces("br0", "eth3"); err != nil {
		t.Fatal(err)
	}
	if c.NeedsIfaceAutodetect() {
		t.Fatal("after set should not need")
	}
	lan, _ := c.Get(config.IfaceLAN)
	wan, _ := c.Get(config.IfaceWAN)
	if lan != "br0" || wan != "eth3" {
		t.Fatalf("lan=%q wan=%q", lan, wan)
	}
}

func TestApplyDetectedIfacesOpenWRTSkip(t *testing.T) {
	root := t.TempDir()
	zator := filepath.Join(root, "zator")
	zapret := filepath.Join(root, "zapret2")
	_ = os.MkdirAll(zapret, 0o755)
	cfgPath := filepath.Join(zapret, "config")
	if err := os.WriteFile(cfgPath, []byte("#IFACE_LAN=eth0\n#IFACE_WAN=eth1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewWith(paths.New(zator, zapret), platform.Platform{Kind: platform.KindOpenWRT})
	a.Paths.ZapretConfig = cfgPath
	_, _, err := a.ApplyDetectedIfaces()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// OpenWrt: ensureNetworkIfaces no-op → всё ещё needs detect
	if !c.NeedsIfaceAutodetect() {
		t.Fatal("OpenWrt should leave IFACE commented")
	}
}

func makeFakeSysClassNet(t *testing.T, root string, names ...string) {
	t.Helper()
	for _, n := range names {
		dir := filepath.Join(root, "sys", "class", "net", n)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "type"), []byte("1\n"), 0o644)
		if strings.HasPrefix(n, "br") {
			_ = os.MkdirAll(filepath.Join(dir, "bridge"), 0o755)
		}
	}
}

func TestEnsureNetworkIfacesKeeneticMerge(t *testing.T) {
	sysRoot := t.TempDir()
	makeFakeSysClassNet(t, sysRoot, "br0", "ppp0", "eth3", "nwg0")

	det := netiface.Detector{
		Root: sysRoot,
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "-4 route show table all"):
				return []byte("default via 10.0.0.1 dev ppp0\ndefault via 192.168.10.1 dev eth3 table 101\n"), nil
			case strings.Contains(joined, "-4 route show default"):
				return []byte("default via 10.0.0.1 dev ppp0\n"), nil
			case strings.Contains(joined, "-6 route show table all"):
				return []byte("default dev ppp0\n"), nil
			case strings.Contains(joined, "-6 route show default"):
				return []byte("default dev ppp0\n"), nil
			case strings.Contains(joined, "link show"):
				return []byte("2: ppp0: <POINTOPOINT> mtu 1492\n    link/ppp\n3: eth3: <BROADCAST> mtu 1500\n    link/ether 00:11:22:33:44:55\n4: nwg0: <POINTOPOINT> mtu 1420\n    link/none\n"), nil
			default:
				return nil, errors.New("unexpected ip call: " + joined)
			}
		},
	}

	root := t.TempDir()
	plat := platform.Platform{Kind: platform.KindEntware, InitSystem: platform.InitEntware, Hardware: platform.HardwareKeenetic}
	a := NewWith(paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2")), plat)
	a.IfaceDetector = &det

	// 1. Шаблонные eth0/eth1 -> заменяются на br0 + multi-WAN IPv4/IPv6 (без эхо eth1!).
	c := config.Parse("IFACE_LAN=eth0\nIFACE_WAN=eth1\n")
	changed, err := a.ensureNetworkIfaces(c)
	if err != nil || !changed {
		t.Fatalf("case 1: (%v, %v), want (true, nil)", changed, err)
	}
	if got, _ := c.GetIface(config.IfaceLAN); got != "br0" {
		t.Fatalf("LAN = %q, want br0", got)
	}
	if got, _ := c.GetIface(config.IfaceWAN); got != "ppp0 eth3" {
		t.Fatalf("WAN = %q, want %q", got, "ppp0 eth3")
	}
	if got, _ := c.GetIface(config.IfaceWAN6); got != "ppp0" {
		t.Fatalf("WAN6 = %q, want ppp0", got)
	}

	// 2. Существующий ручной интерфейс сохраняется (merge cur + auto без сужения).
	c2 := config.Parse("IFACE_LAN=br0\nIFACE_WAN=\"nwg0 ppp0\"\n")
	changed, err = a.ensureNetworkIfaces(c2)
	if err != nil || !changed {
		t.Fatalf("case 2: (%v, %v), want (true, nil)", changed, err)
	}
	if got, _ := c2.GetIface(config.IfaceWAN); got != "nwg0 ppp0 eth3" {
		t.Fatalf("merged WAN = %q, want %q", got, "nwg0 ppp0 eth3")
	}
	// Идемпотентность: повторный прогон при тех же WAN ничего не меняет.
	changed, err = a.ensureNetworkIfaces(c2)
	if err != nil || changed {
		t.Fatalf("case 2 idempotent: (%v, %v), want (false, nil)", changed, err)
	}

	// 3. При временном сбое ip route живой конфиг на Keenetic не ломается.
	aFail := NewWith(a.Paths, plat)
	aFail.IfaceDetector = &netiface.Detector{
		Root: sysRoot,
		Run: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, errors.New("ip temporarily unavailable")
		},
	}
	c3 := config.Parse("IFACE_LAN=br0\nIFACE_WAN=eth3\n")
	changed, err = aFail.ensureNetworkIfaces(c3)
	if err != nil || changed {
		t.Fatalf("case 3 (live config tolerance): (%v, %v), want (false, nil)", changed, err)
	}
}
