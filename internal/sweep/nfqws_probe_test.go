package sweep

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/firewall"
	"github.com/AloofLibra/zator/internal/paths"
)

func TestNfqwsProbeBuildArgs(t *testing.T) {
	p := paths.New(t.TempDir(), t.TempDir())
	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_ENABLE=1
Z2R_WSSIZE_RAMP_ENABLE=1
Z2R_WSSIZE_RAMP_MODE=full
Z2R_WSSIZE_RAMP_WSIZE=1
Z2R_WSSIZE_RAMP_SCALE=2
Z2R_WSSIZE_RAMP_OPEN=1
NFQWS2_OPT="
--blob=fake_default_tls:@/opt/zator/files/fake/tls.bin
--template=z2r_tcp_tls_common
--out-range=-s34228
--payload=tls_client_hello
--lua-desync=fake:blob=fake_default_tls:strategy=1
--new
#Z2R_AUTO_STANDARD_BEGIN
--filter-mark=0x04000000/0x04000000
--lua-desync=wssize_ramp${Z2R_WSSIZE_RAMP_ARGS}
--new
#Z2R_AUTO_STANDARD_1_BEGIN
--filter-tcp=443 --hostlist=/profile1.txt
--lua-desync=circular_locked:key=1
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_1_END
--new
#Z2R_AUTO_STANDARD_2_BEGIN
--filter-tcp=443 --hostlist-domains=googlevideo.com
--lua-desync=circular_quality:key=2
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_2_END
--new
#Z2R_AUTO_STANDARD_3_BEGIN
--filter-tcp=443 --hostlist=/profile3.txt
--lua-desync=circular_locked:key=3
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_3_END
"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths: p, Config: cfg, Runner: firewall.NewRecordingRunner(),
		User: "nobody", UID: 65534, GID: 65534,
	})
	if err != nil {
		t.Fatal(err)
	}
	probe.profile = 2
	luaDir := filepath.Join(probe.WorkDir(), "lua")
	args, err := probe.buildArgs(luaDir)
	if err != nil {
		t.Fatal(err)
	}
	if !containsArg(args, "--qnum=65535") {
		t.Fatalf("qnum: %v", args)
	}
	if !containsArg(args, "--user=nobody") {
		t.Fatalf("user: %v", args)
	}
	if !containsArg(args, "--fwmark=0x40000000") {
		t.Fatalf("fwmark: %v", args)
	}
	if !containsArg(args, "--filter-mark=0x04000000/0x04000000") || !containsArg(args, "--lua-desync=wssize_ramp:mode=full:wsize=1:scale=2:open=1") {
		t.Fatalf("WSSIZE probe options must match the primary queue: %v", args)
	}
	if !containsArg(args, "--lua-desync=circular_locked:key=2:allow_nohost=1:payload=tls_client_hello") {
		t.Fatalf("combined WSSIZE block must include circular_locked:key=2: %v", args)
	}
	// Проверяем, что wssize_ramp и circular_locked:key=2 в одном --new блоке (без --new между ними).
	wsIdx, lockIdx := argIndex(args, "--lua-desync=wssize_ramp:mode=full:wsize=1:scale=2:open=1"), argIndex(args, "--lua-desync=circular_locked:key=2:allow_nohost=1:payload=tls_client_hello")
	if wsIdx < 0 || lockIdx <= wsIdx {
		t.Fatalf("unexpected index order ws=%d lock=%d: %v", wsIdx, lockIdx, args)
	}
	for i := wsIdx; i < lockIdx; i++ {
		if args[i] == "--new" {
			t.Fatalf("WSSIZE block must NOT be split by --new before circular_locked: %v", args)
		}
	}
	for _, forbidden := range []string{"--hostlist=/profile1.txt", "--hostlist=/profile3.txt", "--lua-desync=circular_quality:key=2", "--lua-init=@/opt/zator/lua/client-scope-config.lua"} {
		if containsArg(args, forbidden) {
			t.Fatalf("unrelated runtime option leaked into isolated probe: %s", forbidden)
		}
	}
	lib := "--lua-init=@" + filepath.ToSlash(filepath.Join(p.ZapretRoot, "lua", "zapret-lib.lua"))
	if !containsArg(args, lib) {
		t.Fatalf("zapret-lib: %v", args)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--qnum=") && a != "--qnum=65535" {
			t.Fatalf("лишний qnum: %s", a)
		}
		if strings.HasPrefix(a, "--user=") && a != "--user=nobody" {
			t.Fatalf("лишний user: %s", a)
		}
	}
	locked := "--lua-init=@" + filepath.ToSlash(filepath.Join(luaDir, "locked.lua"))
	if !containsArg(args, locked) || !containsArg(args, "--lua-init=@"+filepath.ToSlash(filepath.Join(p.LuaDir, "fake-adapt.lua"))) || !containsArg(args, "--lua-init=@"+filepath.ToSlash(filepath.Join(p.LuaDir, "wssize-ramp.lua"))) {
		t.Fatalf("lua paths: %v", args)
	}
}

func TestNfqwsProbeWriteProbeLua(t *testing.T) {
	p := paths.New(t.TempDir(), t.TempDir())
	if err := os.MkdirAll(p.LuaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.StateOrchestraDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p.StateDir, "supersweep-probe", "orchestra"), 0o755); err != nil {
		t.Fatal(err)
	}
	src := `local LOCKED_PATH = "/opt/zator/state/orchestra/locked.tsv"
local cache_ttl = 2
local function load_locked_tables()
  local now = os.time()
  if now and (now - last_load) < cache_ttl then return end
end
local X = "/opt/zator/state/orchestra/foo"
`
	if err := os.WriteFile(filepath.Join(p.LuaDir, "locked.lua"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	managerSrc := `local SLM_AUTO_LOCKED_PATH = "/tmp/auto_locked.tsv"
local SLM_AUTO_LOCKED_RELOAD_STAMP = "/tmp/z2r-auto-locked.reload"
`
	if err := os.WriteFile(filepath.Join(p.LuaDir, "strategy-lock-manager.lua"), []byte(managerSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"blob_override.tsv": "1\tcustom1\n2\tcustom2\n3\tcustom3\n4\tcustom4\n8\tcustom8\n",
		"mode_override.tsv": "1\tclone\n2\tclone\n3\tclone\n4\tclone\n8\tclone\n",
		"sni_override.tsv":  "1\twww.google.com\n2\twww.google.com\n3\twww.google.com\n4\twww.google.com\n8\twww.google.com\n",
		"clonesize.tsv":     "1\t964\n2\t964\n3\t964\n4\t964\n8\t964\n",
	} {
		if err := os.WriteFile(filepath.Join(p.StateOrchestraDir(), name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_OPT="
--new
"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths: p, Config: cfg, Runner: firewall.NewRecordingRunner(),
		User: "nobody", UID: 65534, GID: 65534,
	})
	if err != nil {
		t.Fatal(err)
	}
	luaDir := filepath.Join(probe.WorkDir(), "lua")
	if err := os.MkdirAll(luaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := probe.writeProbeLua(luaDir); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(luaDir, "locked.lua"))
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.ToSlash(probe.OrchestraDir())
	if !strings.Contains(string(got), want+"/locked.tsv") {
		t.Fatalf("path not rewritten: %s", got)
	}
	if strings.Contains(string(got), productionOrchestraLuaPath) {
		t.Fatal("production path still present")
	}
	if !strings.Contains(string(got), "local cache_ttl = 2") {
		t.Fatalf("probe locked.lua must keep cache_ttl = 2 for hostlists: %s", got)
	}
	if strings.Contains(string(got), "if now and (now - last_load) < cache_ttl then return end") ||
		!strings.Contains(string(got), "probe: reload tmpfs lock tables immediately") {
		t.Fatalf("probe locked.lua load_locked_tables skip guard was not patched: %s", got)
	}
	manager, err := os.ReadFile(filepath.Join(luaDir, "strategy-lock-manager.lua"))
	if err != nil {
		t.Fatal(err)
	}
	privateAutoPath := filepath.ToSlash(filepath.Join(probe.OrchestraDir(), "auto_locked.tsv"))
	if !strings.Contains(string(manager), `SLM_AUTO_LOCKED_PATH = "`+privateAutoPath+`"`) || strings.Contains(string(manager), `SLM_AUTO_LOCKED_PATH = "/tmp/auto_locked.tsv"`) {
		t.Fatalf("isolated probe auto-lock path was not redirected: %s", manager)
	}
	for name, want := range map[string]string{
		"blob_override.tsv": "1\tcustom1\n2\tcustom2\n3\tcustom3\n4\tcustom4\n8\tcustom8\n",
		"mode_override.tsv": "1\tclone\n2\tclone\n3\tclone\n4\tclone\n8\tclone\n",
		"sni_override.tsv":  "1\twww.google.com\n2\twww.google.com\n3\twww.google.com\n4\twww.google.com\n8\twww.google.com\n",
		"clonesize.tsv":     "1\t964\n2\t964\n3\t964\n4\t964\n8\t964\n",
	} {
		got, err := os.ReadFile(filepath.Join(probe.OrchestraDir(), name))
		if err != nil || string(got) != want {
			t.Fatalf("override snapshot %s = %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestNewNfqwsProbeDefaults(t *testing.T) {
	p := paths.New(t.TempDir(), t.TempDir())
	_, err := NewNfqwsProbe(NfqwsProbeConfig{Paths: p})
	if err == nil {
		t.Fatal("ожидалась ошибка без Config")
	}
	cfg := config.Parse(`FWTYPE=nftables
NFQWS2_OPT="
--new
"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths: p, Config: cfg,
		User: "nobody", UID: 65534, GID: 65534,
		resolveUser: func() (string, uint32, uint32) { return "nobody", 65534, 65534 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if probe.WorkDir() != filepath.Join(paths.RuntimeTempDir(p.ZatorRoot), "supersweep-probe") {
		t.Errorf("WorkDir = %s", probe.WorkDir())
	}
	if probe.OrchestraDir() != filepath.Join(probe.WorkDir(), "orchestra") {
		t.Errorf("OrchestraDir = %s", probe.OrchestraDir())
	}
	if probe.cfg.UID == 0 || probe.cfg.User == "" {
		t.Errorf("UID/User empty: uid=%d user=%q", probe.cfg.UID, probe.cfg.User)
	}
}

func TestNewNfqwsProbeRequiresPasswdUser(t *testing.T) {
	p := paths.New(t.TempDir(), t.TempDir())
	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_OPT="
--new
"
`)
	_, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths: p, Config: cfg,
		resolveUser: func() (string, uint32, uint32) { return "", 0, 0 },
	})
	if err == nil {
		t.Fatal("ожидалась ошибка без passwd-user")
	}
}

func TestResolveProbeUserFallback(t *testing.T) {
	name, uid, _ := firewall.ResolveProbeUser()
	// На Windows passwd-user часто нет — пустой результат ожидаем.
	if name != "" && uid == 0 {
		t.Fatalf("ResolveProbeUser inconsistent: %q %d", name, uid)
	}
	if name == "" && uid != 0 {
		t.Fatalf("ResolveProbeUser inconsistent: %q %d", name, uid)
	}
}

func containsArg(args []string, want string) bool {
	return argIndex(args, want) >= 0
}

func argIndex(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}

func TestNfqwsProbeBuildArgsWssizeOverrideAndMultiProfile(t *testing.T) {
	p := paths.New(t.TempDir(), t.TempDir())
	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_ENABLE=1
Z2R_WSSIZE_RAMP_ENABLE=0
NFQWS2_OPT="
--blob=fake_default_tls:@/opt/zator/files/fake/tls.bin
--template=z2r_tcp_tls_common
--out-range=-s34228
--payload=tls_client_hello
--lua-desync=fake:blob=fake_default_tls:strategy=1
--new
#Z2R_AUTO_STANDARD_1_BEGIN
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_1_END
--new
#Z2R_AUTO_STANDARD_2_BEGIN
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_2_END
--new
#Z2R_AUTO_STANDARD_3_BEGIN
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_3_END
--new
#Z2R_AUTO_STANDARD_4_BEGIN
--lua-desync=fake:blob=fake_default_tls:strategy=1
#Z2R_AUTO_STANDARD_4_END
"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths: p, Config: cfg, Runner: firewall.NewRecordingRunner(),
		User: "nobody", UID: 65534, GID: 65534,
	})
	if err != nil {
		t.Fatal(err)
	}
	luaDir := filepath.Join(probe.WorkDir(), "lua")

	// UseWssize=true в multi-profile включает wssize_ramp (даже если в конфиге ENABLE=0) и задаёт порядок 2 -> 1 -> 4 -> 3.
	useTrue := true
	probe.spec = ProbeSpec{
		Profiles:     []int{1, 2, 4, 3},
		UseWssize:    &useTrue,
		ProfileHosts: map[int][]string{1: {"youtu.be"}},
	}
	args, err := probe.buildArgs(luaDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.ValidateNfqws2Args(args); err != nil {
		t.Fatalf("multi-profile args invalid: %v\n%v", err, args)
	}
	if !containsArg(args, "--lua-desync=wssize_ramp:mode=lite:wsize=1:scale=1:open=1") {
		t.Fatalf("expected forced wssize_ramp lite defaults: %v", args)
	}
	idx2 := argIndex(args, "--lua-desync=circular_locked:key=2:allow_nohost=1")
	idx1 := argIndex(args, "--hostlist-domains=youtube.com,youtu.be")
	idx4 := argIndex(args, "--hostlist-domains=discord.com")
	idx3 := argIndex(args, "--lua-desync=circular_locked:key=3:allow_nohost=1")
	if idx2 < 0 || idx1 <= idx2 || idx4 <= idx1 || idx3 <= idx4 {
		t.Fatalf("unexpected multi-profile block order (2=%d 1=%d 4=%d 3=%d): %v", idx2, idx1, idx4, idx3, args)
	}

	// UseWssize=false выключает wssize_ramp даже при ENABLE=1 в конфиге.
	_ = cfg.Set("Z2R_WSSIZE_RAMP_ENABLE", "1")
	useFalse := false
	probe.spec = ProbeSpec{Profiles: []int{2}, UseWssize: &useFalse}
	argsOff, err := probe.buildArgs(luaDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range argsOff {
		if strings.Contains(a, "wssize_ramp") || strings.Contains(a, "--filter-mark=") {
			t.Fatalf("unexpected WSSIZE arg when disabled: %s", a)
		}
	}
}

func TestWriteProbeLuaIsolatesSNIPoolAndPin(t *testing.T) {
	root := t.TempDir()
	p := paths.New(root, filepath.Join(root, "zapret2"))
	for _, dir := range []string{p.LuaDir, p.StateOrchestraDir(), p.ExtraStratsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(p.LuaDir, "locked.lua"), []byte(`local L="/opt/zator/state/orchestra/locked.tsv"`), 0o644)
	_ = os.WriteFile(filepath.Join(p.LuaDir, "sni-pool.lua"), []byte(`local SP="/opt/zator/state/orchestra/sni_pool.tsv"
local PIN="/opt/zator/state/orchestra/sni_pool.pin"
local SZ="/opt/zator/extra_strats/sni_zator.txt"`), 0o644)
	_ = os.WriteFile(p.SNIPoolTSV(), []byte("1\t@google\n"), 0o644)
	_ = os.WriteFile(p.SNIPoolPolicyTSV(), []byte("1\trr\n"), 0o644)

	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_OPT="
--template=z2r_tcp_tls_common
--new
#Z2R_AUTO_STANDARD_1_BEGIN
--filter-tcp=443 --hostlist=/profile1.txt
--lua-desync=circular_locked:key=1
--import=z2r_tcp_tls_common
#Z2R_AUTO_STANDARD_1_END
--new
"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths: p, Config: cfg, Runner: firewall.NewRecordingRunner(),
		User: "nobody", UID: 65534, GID: 65534,
	})
	if err != nil {
		t.Fatal(err)
	}
	luaDir := filepath.Join(probe.WorkDir(), "lua")
	_ = os.MkdirAll(luaDir, 0o755)
	if err := probe.writeProbeLua(luaDir); err != nil {
		t.Fatal(err)
	}
	probeLua, err := os.ReadFile(filepath.Join(luaDir, "sni-pool.lua"))
	if err != nil {
		t.Fatal(err)
	}
	wantOrch := filepath.ToSlash(probe.OrchestraDir())
	if !strings.Contains(string(probeLua), wantOrch+"/sni_pool.pin") {
		t.Fatalf("sni_pool.pin path not rewritten to probe dir:\n%s", probeLua)
	}
	if _, err := os.Stat(filepath.Join(probe.OrchestraDir(), "sni_pool.pin")); err != nil {
		t.Fatalf("expected private probe sni_pool.pin: %v", err)
	}
	if _, err := os.Stat(p.SNIPoolPin()); !os.IsNotExist(err) {
		t.Fatalf("global sni_pool.pin must not be touched by probe, err=%v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(probe.OrchestraDir(), "sni_pool.tsv")); string(got) != "1\t@google\n" {
		t.Fatalf("sni_pool.tsv snapshot mismatch: %q", got)
	}
	probe.profile = 1
	args, err := probe.buildArgs(luaDir)
	if err != nil {
		t.Fatal(err)
	}
	wantInit := "--lua-init=@" + filepath.ToSlash(filepath.Join(luaDir, "sni-pool.lua"))
	if !containsArg(args, wantInit) {
		t.Fatalf("missing sni-pool --lua-init in args: %v", args)
	}
	if err := probe.Stop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(probe.OrchestraDir(), "sni_pool.pin")); !os.IsNotExist(err) {
		t.Fatalf("probe sni_pool.pin should be cleaned up on Stop, err=%v", err)
	}
}

func TestParseQueueOwnerPID(t *testing.T) {
	raw := "65535 864764     0 2 65531     0     0     1285  1\n" +
		"  300 1047190     0 2 65531     0     0   670354  1\n"
	if pid, ok := parseQueueOwnerPID([]byte(raw), 65535); !ok || pid != 864764 {
		t.Fatalf("qnum=65535 got (%d, %v), want (864764, true)", pid, ok)
	}
	if pid, ok := parseQueueOwnerPID([]byte(raw), 300); !ok || pid != 1047190 {
		t.Fatalf("qnum=300 got (%d, %v), want (1047190, true)", pid, ok)
	}
	if _, ok := parseQueueOwnerPID([]byte(raw), 1234); ok {
		t.Fatal("unexpected match for absent queue")
	}
	if _, ok := parseQueueOwnerPID([]byte("65535 -1 0\n"), 65535); ok {
		t.Fatal("negative pid must be rejected")
	}
}

func TestIsOwnedProbeCmdline(t *testing.T) {
	zCmd := func(args ...string) []byte {
		return []byte(strings.Join(args, "\x00") + "\x00")
	}
	workDir := "/tmp/zator/c5afee7f/supersweep-probe"
	tests := []struct {
		name    string
		cmdline []byte
		want    bool
	}{
		{
			name:    "supersweep probe exact",
			cmdline: zCmd("/opt/zapret2/nfq2/nfqws2", "--user=nobody", "--qnum=65535", "--lua-init=@/tmp/zator/c5afee7f/supersweep-probe/lua/locked.lua"),
			want:    true,
		},
		{
			name:    "two-arg qnum and gv-seed path",
			cmdline: zCmd("/opt/zapret2/nfq2/nfqws2", "--qnum", "65535", "--lua-init=@/tmp/z2r-gv-seed-123/lua/locked.lua"),
			want:    true,
		},
		{
			name:    "production nfqws2 on qnum 300",
			cmdline: zCmd("/opt/zapret2/nfq2/nfqws2", "--user=nobody", "--qnum=300", "--lua-init=@/opt/zator/lua/locked.lua"),
			want:    false,
		},
		{
			name:    "foreign nfqws2 on qnum 65535 without probe lua dir",
			cmdline: zCmd("/opt/zapret2/nfq2/nfqws2", "--qnum=65535", "--lua-init=@/etc/custom/locked.lua"),
			want:    false,
		},
		{
			name:    "non-nfqws2 binary even with matching args",
			cmdline: zCmd("/usr/bin/python3", "--qnum=65535", "--lua-init=@/tmp/zator/c5afee7f/supersweep-probe/lua/locked.lua"),
			want:    false,
		},
		{
			name:    "nfqws2 with wrong qnum even with probe lua",
			cmdline: zCmd("/opt/zapret2/nfq2/nfqws2", "--qnum=300", "--lua-init=@/tmp/zator/c5afee7f/supersweep-probe/lua/locked.lua"),
			want:    false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isOwnedProbeCmdline(tc.cmdline, 65535, workDir); got != tc.want {
				t.Fatalf("isOwnedProbeCmdline = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReadLogTailAndFatalError(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "nfqws2.log")
	content := strings.Repeat("info line ok\n", 400) + "LUA ERROR: test failure\ndetail line\n"
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasProbeFatalLogError(logPath) {
		t.Fatal("expected LUA ERROR to be detected")
	}
	tail := readLogTail(logPath, 60)
	if !strings.Contains(tail, "detail line") || len([]rune(tail)) > 60 {
		t.Fatalf("unexpected tail: %q", tail)
	}

	cleanPath := filepath.Join(dir, "clean.log")
	_ = os.WriteFile(cleanPath, []byte("started queue 65535\n"), 0o644)
	if hasProbeFatalLogError(cleanPath) {
		t.Fatal("clean log must not report fatal error")
	}
}

func TestNfqwsProbeStartFailsWhenQueueOccupiedByForeignProcess(t *testing.T) {
	root := t.TempDir()
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))
	_ = os.MkdirAll(p.LuaDir, 0o755)
	bin := filepath.Join(root, "nfqws2-dummy")
	_ = os.WriteFile(bin, []byte("x"), 0o755)
	procRoot := filepath.Join(root, "proc")
	_ = os.MkdirAll(filepath.Join(procRoot, "424242"), 0o755)
	_ = os.WriteFile(filepath.Join(procRoot, "424242", "cmdline"), []byte("/usr/bin/custom-nfq\x00--qnum=65535\x00"), 0o644)
	qfile := filepath.Join(root, "nfnetlink_queue")
	_ = os.WriteFile(qfile, []byte("65535 424242 0 2 65531 0 0 1 1\n"), 0o644)

	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_OPT="
--template=z2r_tcp_tls_common
--new
#Z2R_AUTO_STANDARD_1_BEGIN
--lua-desync=fake:strategy=1
#Z2R_AUTO_STANDARD_1_END
--new
"
`)
	launched := false
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths:     p,
		Config:    cfg,
		Binary:    bin,
		Runner:    firewall.NewRecordingRunner("iptables"),
		User:      "nobody",
		UID:       65534,
		GID:       65534,
		QueueFile: qfile,
		ProcRoot:  procRoot,
		NewCmd: func(ctx context.Context, name string, args []string) *exec.Cmd {
			launched = true
			return exec.Command(name, args...)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = probe.Start(context.Background(), 1)
	if !errors.Is(err, ErrProbe) || !strings.Contains(err.Error(), "424242") || !strings.Contains(err.Error(), "custom-nfq") {
		t.Fatalf("expected foreign queue error with PID and name, got: %v", err)
	}
	if launched {
		t.Fatal("probe process must not be launched while queue 65535 is held by a foreign process")
	}
}

func TestNfqwsProbeStartCapturesStderrToLog(t *testing.T) {
	root := t.TempDir()
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))
	_ = os.MkdirAll(p.LuaDir, 0o755)
	bin := filepath.Join(root, "nfqws2-dummy")
	_ = os.WriteFile(bin, []byte("x"), 0o755)
	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_OPT="
--template=z2r_tcp_tls_common
--new
#Z2R_AUTO_STANDARD_1_BEGIN
--lua-desync=fake:strategy=1
#Z2R_AUTO_STANDARD_1_END
--new
"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths:        p,
		Config:       cfg,
		Binary:       bin,
		Runner:       firewall.NewRecordingRunner("iptables"),
		User:         "nobody",
		UID:          65534,
		GID:          65534,
		StartDelay:   150 * time.Millisecond,
		StartTimeout: 500 * time.Millisecond,
		NewCmd: func(ctx context.Context, _ string, _ []string) *exec.Cmd {
			if runtime.GOOS == "windows" {
				return exec.Command("cmd", "/c", "echo nfq_bind_queue: Permission denied 1>&2 & exit 1")
			}
			return exec.Command("sh", "-c", "echo 'nfq_bind_queue: Permission denied' >&2; exit 1")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = probe.Start(context.Background(), 1)
	_ = probe.Stop()
	logData, readErr := os.ReadFile(probe.LogPath())
	if readErr != nil || !strings.Contains(string(logData), "nfq_bind_queue: Permission denied") {
		t.Fatalf("expected stderr captured in %s, got %q (readErr=%v)", probe.LogPath(), logData, readErr)
	}
	if runtime.GOOS != "windows" {
		if !errors.Is(err, ErrProbe) || !strings.Contains(err.Error(), "nfq_bind_queue: Permission denied") {
			t.Fatalf("expected immediate exit error to include log tail, got: %v", err)
		}
	}
	if exitMsg := probe.probeExitedErr(); !strings.Contains(exitMsg.Error(), "nfq_bind_queue: Permission denied") {
		t.Fatalf("probeExitedErr missing log tail: %v", exitMsg)
	}
}

func TestNfqwsProbeAddWssizeIPsDedupeAndLightweight(t *testing.T) {
	runner := firewall.NewRecordingRunner("iptables", "ipset")
	p := paths.New(t.TempDir(), t.TempDir())
	cfg := config.Parse(`FWTYPE=iptables
NFQWS2_OPT="--new"
`)
	probe, err := NewNfqwsProbe(NfqwsProbeConfig{
		Paths:  p,
		Config: cfg,
		Runner: runner,
		User:   "nobody",
		UID:    65534,
		GID:    65534,
	})
	if err != nil {
		t.Fatal(err)
	}
	probe.started = true
	probe.useWssize = true
	probe.wsCfg = firewall.WssizeConfig{
		Enable:       true,
		NFQWS2Enable: true,
		Backend:      firewall.BackendIptables,
		Marks:        firewall.DefaultMarks(),
		SetName:      firewall.WssizeSetName,
		// Несуществующий IPFile доказывает, что AddWssizeIPs не перечитывает полный список.
		IPFile: filepath.Join(t.TempDir(), "missing-googlevideo-ipv4.txt"),
	}
	probe.addedWssizeIPs = map[string]struct{}{"142.250.74.14": {}}

	// Дубликаты, приватные и невалидные адреса не должны вызывать runner.
	if err := probe.AddWssizeIPs(context.Background(), []string{
		"142.250.74.14", "192.168.1.1", "10.0.0.1", "2001:db8::1", "bad-ip",
	}); err != nil {
		t.Fatalf("AddWssizeIPs dup/invalid: %v", err)
	}
	if len(runner.Lines()) != 0 {
		t.Fatalf("expected zero runner calls for duplicate/non-global IPs, got %v", runner.Lines())
	}

	// Новый глобальный IPv4 добавляется через AddIPs; повторные дубликаты игнорируются.
	if err := probe.AddWssizeIPs(context.Background(), []string{
		"142.250.74.15", "142.250.74.15", "142.250.74.14",
	}); err != nil {
		t.Fatalf("AddWssizeIPs fresh: %v", err)
	}
	calls := runner.Calls()
	if len(calls) < 2 || !strings.Contains(calls[1].Stdin, "add z2r_googlevideo4 142.250.74.15 -exist") {
		t.Fatalf("expected fresh IP added via ipset stdin, calls: %#v", calls)
	}
	callsAfterFirst := len(runner.Lines())
	if err := probe.AddWssizeIPs(context.Background(), []string{"142.250.74.15"}); err != nil {
		t.Fatalf("AddWssizeIPs repeat: %v", err)
	}
	if len(runner.Lines()) != callsAfterFirst {
		t.Fatalf("expected zero runner calls for cached IP on second call, got %d -> %d", callsAfterFirst, len(runner.Lines()))
	}
}
