package netiface

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	ok := []string{"eth3", "br0", "eth2.1", "br-lan", "wg0"}
	for _, n := range ok {
		if !ValidName(n) {
			t.Errorf("ValidName(%q) = false", n)
		}
	}
	bad := []string{"", "eth 3", "eth;3", "../x", "a/b", "ANY", "any", "NONE", "none"}
	for _, n := range bad {
		if ValidName(n) {
			t.Errorf("ValidName(%q) = true", n)
		}
	}
}

func TestValidList(t *testing.T) {
	if !ValidList("eth3") || !ValidList("eth3 ppp1") {
		t.Fatal("expected valid lists")
	}
	if ValidList("") || ValidList("eth3;rm") || ValidList("ppp0 ANY") || ValidList("NONE") {
		t.Fatal("expected invalid lists")
	}
}

func TestDefaultRouteDev(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc", "net")
	if err := os.MkdirAll(proc, 0o755); err != nil {
		t.Fatal(err)
	}
	// Keenetic-like: default via eth3 metric 1000
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth3\t00000000\t01002C2E\t0003\t0\t0\t1000\t00000000\t0\t0\t0\n" +
		"br0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	if err := os.WriteFile(filepath.Join(proc, "route"), []byte(route), 0o644); err != nil {
		t.Fatal(err)
	}
	d := Detector{Root: root}
	got, err := d.DefaultRouteDev()
	if err != nil {
		t.Fatal(err)
	}
	if got != "eth3" {
		t.Fatalf("DefaultRouteDev = %q, want eth3", got)
	}
}

func TestDetectWANLANPrefersBr0(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc", "net")
	sys := filepath.Join(root, "sys", "class", "net")
	if err := os.MkdirAll(proc, 0o755); err != nil {
		t.Fatal(err)
	}
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth3\t00000000\t01002C2E\t0003\t0\t0\t1000\t00000000\t0\t0\t0\n"
	if err := os.WriteFile(filepath.Join(proc, "route"), []byte(route), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"eth3", "br0", "ra0", "lo"} {
		dir := filepath.Join(sys, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
	}
	d := Detector{Root: root}
	wan, lan, src, err := d.DetectWANLAN()
	if err != nil {
		t.Fatal(err)
	}
	if wan != "eth3" {
		t.Fatalf("wan=%q", wan)
	}
	if lan != "br0" {
		t.Fatalf("lan=%q src=%s", lan, src)
	}
	if src != "bridge" {
		t.Fatalf("source=%q", src)
	}
}

func TestListFiltersNoise(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "sys", "class", "net")
	proc := filepath.Join(root, "proc", "net")
	_ = os.MkdirAll(proc, 0o755)
	_ = os.WriteFile(filepath.Join(proc, "route"), []byte(
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"+
			"eth3\t00000000\t01002C2E\t0003\t0\t0\t1000\t00000000\t0\t0\t0\n"), 0o644)
	for _, name := range []string{"eth3", "br0", "ra0", "apcli0", "dummy0", "lo"} {
		dir := filepath.Join(sys, name)
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
	}
	list, err := (Detector{Root: root}).List()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, i := range list {
		names[i.Name] = true
	}
	if !names["eth3"] || !names["br0"] {
		t.Fatalf("missing eth3/br0: %v", names)
	}
	if names["ra0"] || names["apcli0"] || names["dummy0"] || names["lo"] {
		t.Fatalf("noise not filtered: %v", names)
	}
}

func TestDetectMultiWANPBRAndTunnelFiltering(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "sys", "class", "net")
	for _, iface := range []struct {
		name, typ string
	}{
		{"ppp0", "512"},
		{"ppp1", "512"},
		{"wg0", "65534"}, // виртуальный туннель ARPHRD_NONE через sysfs
		{"br0", "1"},
	} {
		dir := filepath.Join(sys, iface.name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "type"), []byte(iface.typ+"\n"), 0o644)
	}

	d := Detector{
		Root: root,
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			switch cmd {
			case "-4 route show default":
				return []byte("default dev ppp0 scope link  metric 1000 \n"), nil
			case "-4 route show table all":
				return []byte(
					"default dev nwg1 table 4096 scope link  metric 1000 \n" +
						"default dev wg0 table 4097 scope link  metric 1000 \n" +
						"default dev ppp1 table 4102 scope link  metric 1000 \n" +
						"default dev ppp0 table 4100 scope link  metric 1000 \n" +
						"default dev ppp0 scope link  metric 1000 \n" +
						"10.0.0.0/8 dev br0 scope link \n",
				), nil
			case "-6 route show default":
				return []byte("default dev ppp0  metric 1024 \n"), nil
			case "-6 route show table all":
				return []byte("unreachable default dev lo  metric -1  error -101\n"), nil
			case "-o link show dev nwg1":
				return []byte("44: nwg1: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1324 link/[65534] \n"), nil
			case "-o link show dev ppp0":
				return []byte("39: ppp0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> link/ppp \n"), nil
			case "-o link show dev ppp1":
				return []byte("42: ppp1: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> link/ppp \n"), nil
			default:
				return nil, fmt.Errorf("unexpected ip args: %s", cmd)
			}
		},
	}

	wan4, wan6, lan, src, err := d.DetectWANLANEx()
	if err != nil {
		t.Fatal(err)
	}
	if wan4 != "ppp0 ppp1" {
		t.Fatalf("wan4 = %q, want %q", wan4, "ppp0 ppp1")
	}
	if wan6 != "ppp0" {
		t.Fatalf("wan6 = %q, want %q", wan6, "ppp0")
	}
	if lan != "br0" || src != "bridge" {
		t.Fatalf("lan=%q src=%q", lan, src)
	}

	list, err := d.List()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, i := range list {
		kinds[i.Name] = i.Kind
	}
	if kinds["ppp0"] != "wan_candidate" || kinds["ppp1"] != "wan_candidate" {
		t.Fatalf("both ppp0 and ppp1 must be wan_candidate: %+v", kinds)
	}
}

func TestMergeWANAndNormalize(t *testing.T) {
	if got := MergeWAN("ppp0 wg0 ANY none", "ppp0 ppp1 ANY"); got != "ppp0 wg0 ppp1" {
		t.Fatalf("MergeWAN = %q", got)
	}
	if got := MergeWAN("", "ppp0 ppp1 ppp0"); got != "ppp0 ppp1" {
		t.Fatalf("MergeWAN empty cur = %q", got)
	}
	if got := NormalizeList("  ppp0   ppp1  ppp0 "); got != "ppp0 ppp1" {
		t.Fatalf("NormalizeList = %q", got)
	}
}

func TestHasPBRFwmarkRulesAndEvalBindfix(t *testing.T) {
	dPBR := Detector{
		Root: t.TempDir(),
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "-4" {
				return []byte("100: from all fwmark 0xffffa00 lookup main\n1152: from all fwmark 0xffffaad lookup 4102\n"), nil
			}
			return []byte(""), nil
		},
	}
	if !dPBR.HasPBRFwmarkRules() {
		t.Fatal("expected PBR fwmark rule detected")
	}

	dMainOnly := Detector{
		Root: t.TempDir(),
		Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			return []byte("100: from all fwmark 0xffffa00 lookup main\n101: from all fwmark 0xffffa01 lookup 254\n"), nil
		},
	}
	if dMainOnly.HasPBRFwmarkRules() {
		t.Fatal("main/254 lookup must not count as PBR")
	}

	cases := []struct {
		mode string
		wan  string
		pbr  bool
		want bool
	}{
		{"auto", "ppp0 ppp1", false, true},
		{"auto", "ppp0", true, true},
		{"auto", "ppp0", false, false},
		{"1", "ppp0", false, true},
		{"on", "ppp0", false, true},
		{"0", "ppp0 ppp1", true, false},
		{"off", "ppp0 ppp1", true, false},
	}
	for _, tc := range cases {
		got := EvalBindfix(tc.mode, tc.wan, tc.pbr)
		if got.Effective != tc.want {
			t.Errorf("EvalBindfix(%q, %q, %v) = %+v, want effective=%v", tc.mode, tc.wan, tc.pbr, got, tc.want)
		}
	}
	if st := EvalBindfix("auto", "ppp0 ppp1", true); !reflect.DeepEqual(st.WANCount, 2) || !st.PBRRules {
		t.Fatalf("unexpected EvalBindfix details: %+v", st)
	}
}

func TestListSkipsNonDirAndKernelNoiseIfaces(t *testing.T) {
	root := t.TempDir()
	sysNet := filepath.Join(root, "sys", "class", "net")
	if err := os.MkdirAll(sysNet, 0o755); err != nil {
		t.Fatal(err)
	}
	// Регулярный файл sysfs вроде bonding_masters не должен попадать в List().
	if err := os.WriteFile(filepath.Join(sysNet, "bonding_masters"), []byte("bond0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lo", "eth0", "br0", "ppp0", "erspan0", "ip6gre0", "tunl0", "ip_vti0"} {
		dir := filepath.Join(sysNet, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "type"), []byte("1\n"), 0o644)
	}
	list, err := (Detector{Root: root}).List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var got []string
	for _, inf := range list {
		got = append(got, inf.Name)
	}
	want := []string{"br0", "eth0", "ppp0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("List() = %v, want %v", got, want)
	}
}
