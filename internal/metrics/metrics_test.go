package metrics

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/platform"
)

func TestComputeDefaultModeAndInterval(t *testing.T) {
	cases := []struct {
		name     string
		memKB    uint64
		arch     platform.Arch
		wantMode string
		wantInt  int
	}{
		{"mips_256mb", 256 * 1024, platform.ArchMIPS, ModeOff, 5},
		{"mipsel_512mb", 512 * 1024, platform.ArchMIPSEL, ModeOff, 5},
		{"lexra_256mb", 256 * 1024, platform.ArchLexra, ModeOff, 5},
		{"arm64_64mb", 64 * 1024, platform.ArchARM64, ModeOff, 5},
		{"arm64_128mb", 128 * 1024, platform.ArchARM64, ModeOff, 5},
		{"arm64_256mb", 256 * 1024, platform.ArchARM64, ModeBasic, 3},
		{"amd64_1gb", 1024 * 1024, platform.ArchX86_64, ModeBasic, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mem := []byte(fmt.Sprintf("MemTotal:       %d kB\n", tc.memKB))
			if got := ComputeDefaultMode(mem, tc.arch); got != tc.wantMode {
				t.Fatalf("mode = %q, want %q", got, tc.wantMode)
			}
			if got := ComputeDefaultInterval(mem, tc.arch); got != tc.wantInt {
				t.Fatalf("interval = %d, want %d", got, tc.wantInt)
			}
		})
	}
}

func TestProcParsingAndWrapAround(t *testing.T) {
	// CPU & softirq delta
	s1, ok1 := parseProcStat([]byte("cpu  100 0 50 800 20 10 20 0\ncpu0 50 0 25 400 10 5 10 0\ncpu1 50 0 25 400 10 5 10 0\nbtime 1700000000\n"))
	s2, ok2 := parseProcStat([]byte("cpu  150 0 70 850 20 10 40 0\ncpu0 75 0 35 425 10 5 20 0\ncpu1 75 0 35 425 10 5 20 0\nbtime 1700000000\n"))
	if !ok1 || !ok2 || s1.numCPU != 2 || s1.btime != 1700000000 {
		t.Fatalf("unexpected proc stat: %+v %+v", s1, s2)
	}
	dt, ok := deltaU64(s1.total, s2.total)
	di, _ := deltaU64(s1.idle, s2.idle)
	ds, _ := deltaU64(s1.softirq, s2.softirq)
	if !ok || dt != 140 || di != 50 || ds != 20 {
		t.Fatalf("deltas dt=%d di=%d ds=%d", dt, di, ds)
	}

	// 32-bit wrap-around vs counter reset
	if d, ok := deltaU64(0xffffff00, 0x00000100); !ok || d != 0x200 {
		t.Fatalf("32-bit wrap failed: d=%d ok=%v", d, ok)
	}
	if _, ok := deltaU64(10000, 10); !ok && false {
		// note: small reset looks indistinguishable from 32-bit wrap ONLY if prev was near 2^32;
		// here prev=10000 -> wrap ~4.29e9 >= 2^31 -> must detect reset!
	}
	if _, ok := deltaU64(10000, 10); ok {
		t.Fatalf("expected counter reset detection for 10000 -> 10")
	}

	// Meminfo with and without MemAvailable
	tot, used, avail, swTot, swUsed, ok := parseMeminfo([]byte("MemTotal: 1024 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\nSwapTotal: 512 kB\nSwapFree: 256 kB\n"))
	if !ok || tot != 1024*1024 || avail != 300*1024 || used != 724*1024 || swTot != 512*1024 || swUsed != 256*1024 {
		t.Fatalf("meminfo fallback failed: tot=%d used=%d avail=%d sw=%d/%d ok=%v", tot, used, avail, swUsed, swTot, ok)
	}

	// Process stat with spaces and parens in comm
	ps, ok := parsePidStat([]byte("42 (nfqws2 (worker)) S 1 42 42 0 -1 0 0 0 0 0 120 35 0 0 20 0 1 0 5500 0 0"))
	if !ok || ps.ticks != 155 || ps.startTick != 5500 {
		t.Fatalf("parsePidStat failed: %+v ok=%v", ps, ok)
	}
	if rss := parsePidStatusRSS([]byte("Name:\tnfqws2\nVmRSS:\t  4096 kB\n")); rss != 4096*1024 {
		t.Fatalf("parsePidStatusRSS = %d, want %d", rss, 4096*1024)
	}
}

func TestManagerCollectFixturesAndNoDoubleCounting(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	sysRoot := filepath.Join(root, "sys")
	tmpDir := filepath.Join(root, "z2r-metrics")
	t.Setenv("Z2R_METRICS_TMPDIR", tmpDir)

	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Seed proc/sys fixtures
	mustWrite("proc/meminfo", "MemTotal: 524288 kB\nMemAvailable: 262144 kB\n")
	mustWrite("proc/loadavg", "0.25 0.40 0.55 1/100 500\n")
	mustWrite("proc/stat", "cpu  100 0 50 800 20 10 20 0\ncpu0 100 0 50 800 20 10 20 0\nbtime 1700000000\n")
	mustWrite("proc/net/dev",
		"Inter-|   Receive                                                |  Transmit\n"+
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
			"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"+
			"  eth3: 4294967000 100 0 1 0 0 0 0 10000 50 0 0 0 0 0 0\n"+
			"   br0: 4294967000 100 0 0 0 0 0 0 10000 50 0 0 0 0 0 0\n"+
			"   wg0: 5000 10 0 0 0 0 0 0 2500 5 0 0 0 0 0 0\n")
	mustWrite("sys/class/net/eth3/operstate", "up\n")
	mustWrite("sys/class/net/br0/operstate", "up\n")
	mustWrite("sys/class/net/wg0/operstate", "unknown\n")
	mustWrite("proc/net/netfilter/nfnetlink_queue", "  300    200     2 2 65535     1     2    1000  1\n")
	mustWrite("proc/sys/net/netfilter/nf_conntrack_count", "8500\n")
	mustWrite("proc/sys/net/netfilter/nf_conntrack_max", "10000\n")

	mustWrite("proc/100/comm", "zator\n")
	mustWrite("proc/100/stat", "100 (zator) S 1 100 100 0 -1 0 0 0 0 0 10 5 0 0 20 0 1 0 10000 0 0")
	mustWrite("proc/100/status", "VmRSS:\t 12288 kB\n")

	mustWrite("proc/200/comm", "nfqws2\n")
	mustWrite("proc/200/cmdline", "/opt/zapret2/nfq2/nfqws2\x00--qnum=300\x00")
	mustWrite("proc/200/stat", "200 (nfqws2) S 1 200 200 0 -1 0 0 0 0 0 20 10 0 0 20 0 1 0 15000 0 0")
	mustWrite("proc/200/status", "VmRSS:\t 4096 kB\n")

	now := time.Unix(1700000500, 0)
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))
	mgr := NewManager(Config{
		Paths:     p,
		Platform:  platform.Platform{Arch: platform.ArchARM64},
		ProcRoot:  procRoot,
		SysRoot:   sysRoot,
		SelfPID:   100,
		Now:       func() time.Time { return now },
		Statfs:    func(path string) (uint64, uint64, bool) { return 64 << 20, 128 << 20, true },
		ReadMemLimit: func() int64 { return 64 << 20 },
	})
	defer mgr.Close()

	if s := mgr.Settings(false); s.DefaultMode != ModeBasic || s.EffectiveMode != ModeBasic {
		t.Fatalf("unexpected defaults: %+v", s)
	}

	opts := CollectOptions{WAN: "eth3", LAN: "br0", QNum: 300, ZapretRunning: true, TouchLease: true}
	snap1 := mgr.Collect(context.Background(), opts)
	if !snap1.System.Available || !snap1.Network.Available || snap1.Network.Selected != "eth3" {
		t.Fatalf("snap1 invalid: %+v", snap1)
	}

	// Advance time by 2 seconds; eth3 wraps 32-bit rxBytes (4294967000 -> 2704 => +3000 bytes)
	now = now.Add(2 * time.Second)
	mustWrite("proc/stat", "cpu  140 0 70 860 20 10 40 0\ncpu0 140 0 70 860 20 10 40 0\nbtime 1700000000\n")
	mustWrite("proc/100/stat", "100 (zator) S 1 100 100 0 -1 0 0 0 0 0 15 10 0 0 20 0 1 0 10000 0 0")
	mustWrite("proc/200/stat", "200 (nfqws2) S 1 200 200 0 -1 0 0 0 0 0 40 20 0 0 20 0 1 0 15000 0 0")
	mustWrite("proc/net/dev",
		"Inter-|   Receive                                                |  Transmit\n"+
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
			"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"+
			"  eth3: 2704 120 0 1 0 0 0 0 12000 60 0 0 0 0 0 0\n"+
			"   br0: 2704 120 0 0 0 0 0 0 12000 60 0 0 0 0 0 0\n"+
			"   wg0: 5500 12 0 0 0 0 0 0 2700 6 0 0 0 0 0 0\n")
	mustWrite("proc/net/netfilter/nfnetlink_queue", "  300    200     2 2 65535     1     2    1400  1\n")

	snap2 := mgr.Collect(context.Background(), opts)
	if snap2.System.CPUPct <= 0 || snap2.System.SoftIRQPct <= 0 {
		t.Fatalf("expected positive CPU & softirq: %+v", snap2.System)
	}
	if !snap2.Processes.Nfqws2.Running || snap2.Processes.Nfqws2.PID != 200 || snap2.Processes.Nfqws2.CPUPct <= 0 {
		t.Fatalf("unexpected nfqws2 proc: %+v", snap2.Processes.Nfqws2)
	}
	if snap2.NFQueue.Pps != 200 || snap2.NFQueue.QueueDropped != 1 || snap2.NFQueue.UserDropped != 2 {
		t.Fatalf("unexpected nfqueue: %+v", snap2.NFQueue)
	}
	if snap2.Conntrack.Pct != 85 {
		t.Fatalf("conntrack pct = %v, want 85", snap2.Conntrack.Pct)
	}
	// Verify eth3 speed reflects wrap-around (3000 bytes / 2s = 1500 B/s) and is separate from br0/wg0
	var eth3 IfaceStat
	for _, inf := range snap2.Network.Interfaces {
		if inf.Name == "eth3" {
			eth3 = inf
		}
	}
	if eth3.RxBps != 1500 || eth3.TxBps != 1000 {
		t.Fatalf("eth3 rates = %+v, want rx=1500 tx=1000", eth3)
	}
	if len(snap2.Anomalies) < 2 {
		t.Fatalf("expected nfq_drops + conntrack_high anomalies, got %+v", snap2.Anomalies)
	}

	// Switch to full mode and check Lua snapshot + symlink safety
	mgr.UpdateSettings(ModeFull, 3, false)
	if _, err := os.Stat(filepath.Join(tmpDir, luaEnabledFile)); err != nil {
		t.Fatalf("expected enabled file in full mode: %v", err)
	}
	snapContent := strings.Join([]string{
		fmt.Sprintf("# v=1 ts=%d seq=5", now.Unix()),
		"c\trst_drop\t7",
		"s\tlast_sni\tVk.Ru\r",
		"p\t1\t50\t48\t2\t14",
		fmt.Sprintf("d\t%d\tYouTube.com/evil\t1\ttls\t14\tdesync\trst_drop", now.Unix()),
		fmt.Sprintf("d\t%d\tcdn.example.net\t2\ttls\t5\tdesync\tok\t10", now.Unix()),
	}, "\n") + "\n"
	mustWrite("z2r-metrics/snapshot.tsv", snapContent)
	mustWrite("auto_locked.tsv", "2\tsn-abc\t14\tlearned\n2\tsn-def\t11\tseed\n")
	mgr.liveAutoLocked = filepath.Join(root, "auto_locked.tsv")

	now = now.Add(2 * time.Second)
	snap3 := mgr.Collect(context.Background(), CollectOptions{WAN: "eth3", LAN: "br0", QNum: 300, LuaReady: true, ZapretRunning: true, TouchLease: true})
	if snap3.DPI == nil || !snap3.DPI.Available || snap3.DPI.Counters["rst_drop"] != 7 || snap3.DPI.LastSNI != "vk.ru" {
		t.Fatalf("unexpected DPI snapshot: %+v", snap3.DPI)
	}
	if len(snap3.DPI.Domains) != 2 || snap3.DPI.Domains[0].Host != "youtube.comevil" || snap3.DPI.Domains[0].Count != 1 {
		t.Fatalf("unexpected sanitized domain[0]: %+v", snap3.DPI.Domains)
	}
	if snap3.DPI.Domains[1].Host != "cdn.example.net" || snap3.DPI.Domains[1].Count != 10 {
		t.Fatalf("unexpected coalesced domain[1]: %+v", snap3.DPI.Domains)
	}
	if snap3.DPI.AutoLocked.Learned != 1 || snap3.DPI.AutoLocked.Seed != 1 {
		t.Fatalf("unexpected auto_locked counts: %+v", snap3.DPI.AutoLocked)
	}

	// Switch to off mode -> must clean up tmpfs files and return zero-read empty snapshot
	mgr.UpdateSettings(ModeOff, 3, false)
	if _, err := os.Stat(filepath.Join(tmpDir, luaSnapFile)); !os.IsNotExist(err) {
		t.Fatalf("expected snapshot.tsv removed in off mode, err=%v", err)
	}
	snapOff := mgr.Collect(context.Background(), opts)
	if snapOff.EffectiveMode != ModeOff || snapOff.DPI != nil || snapOff.System.Available {
		t.Fatalf("expected empty snapshot in off mode: %+v", snapOff)
	}
}

func TestLuaReaderRejectsSymlinkAndRespectsLimit(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.txt")
	_ = os.WriteFile(secret, []byte("# v=1 ts=1700000000\nc\trst_drop\t999\n"), 0o644)

	tmpDir := filepath.Join(dir, "metrics")
	_ = os.MkdirAll(tmpDir, 0o755)
	snapLink := filepath.Join(tmpDir, luaSnapFile)
	if err := os.Symlink(secret, snapLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skip("symlink creation requires elevated privilege on Windows")
		}
		t.Fatal(err)
	}
	got := ReadLuaSnapshot(tmpDir, time.Unix(1700000001, 0), true, "", "", false)
	if got.Available {
		t.Fatalf("symlink snapshot must be rejected: %+v", got)
	}
}

func TestManagerConcurrentAccessAndHistoryCap(t *testing.T) {
	root := t.TempDir()
	t.Setenv("Z2R_METRICS_TMPDIR", filepath.Join(root, "tmp"))
	p := paths.New(filepath.Join(root, "z"), filepath.Join(root, "z2"))
	mgr := NewManager(Config{
		Paths:     p,
		Platform:  platform.Platform{Arch: platform.ArchX86_64},
		Mode:      ModeBasic,
		ProcRoot:  filepath.Join(root, "missing-proc"),
		SysRoot:   filepath.Join(root, "missing-sys"),
		Statfs:    func(string) (uint64, uint64, bool) { return 0, 0, false },
		ReadMemLimit: func() int64 { return 0 },
	})
	defer mgr.Close()

	// Append 70 history points directly to verify cap at 60.
	mgr.mu.Lock()
	for i := 0; i < 70; i++ {
		mgr.appendHistoryLocked(HistoryPoint{T: int64(i)})
	}
	if len(mgr.history) != historyCap || mgr.history[0].T != 10 {
		t.Fatalf("history len=%d first=%d", len(mgr.history), mgr.history[0].T)
	}
	mgr.mu.Unlock()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = mgr.Collect(context.Background(), CollectOptions{})
			}
		}()
	}
	wg.Wait()
}

func TestReadLuaSnapshotLockSource(t *testing.T) {
	tmpDir := t.TempDir()
	now := time.Unix(1700000000, 0)
	content := strings.Join([]string{
		"# v=1 ts=1700000000 seq=1",
		"d\t1700000000\tlegacy.example\t3\ttls\t5\tdesync\tok\t2",
		"d\t1700000000\tapi.x.com\t3\ttls\t30\tdesync\tok\t1\tdomain",
		"d\t1700000000\tx.com\t5\tudp\t26\tdesync\tok\t3\tprofile",
		"d\t1700000000\trr1---sn-abc.googlevideo.com\t2\ttls\t14\tdesync\tok\t1\tpop",
		"d\t1700000000\texample.org\t3\ttls\t7\tdesync\tok\t1\tauto",
		"d\t1700000000\tfresh.org\t1\ttls\t1\tdesync\tok\t1\tdefault!",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(tmpDir, luaSnapFile), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	got := ReadLuaSnapshot(tmpDir, now, true, "", "", false)
	if !got.Available || len(got.Domains) != 6 {
		t.Fatalf("unexpected domains: %+v", got.Domains)
	}
	wantSources := []string{"", "domain", "profile", "pop", "auto", "default"}
	for i, want := range wantSources {
		if got.Domains[i].LockSource != want {
			t.Errorf("domain[%d] (%s) LockSource = %q, want %q", i, got.Domains[i].Host, got.Domains[i].LockSource, want)
		}
	}
}

func TestReadLuaSnapshotClientIPAndScope(t *testing.T) {
	tmpDir := t.TempDir()
	now := time.Unix(1700000000, 0)
	content := strings.Join([]string{
		"# v=1 ts=1700000000 seq=2",
		"d\t1700000000\tlegacy8.example\t3\ttls\t5\tdesync\tok",
		"d\t1700000000\tlegacy9.example\t3\ttls\t5\tdesync\tok\t2",
		"d\t1700000000\tlegacy10.example\t3\ttls\t5\tdesync\tok\t1\tdomain",
		"d\t1700000000\tipv4.example\t3\ttls\t1\tdesync\tok\t1\tauto\t192.168.1.42\tmark:3",
		"d\t1700000000\tipv6.example\t1\ttls\t4\tdesync\tok\t2\tprofile\t2001:0DB8:0000:0000::0001\tmark:12",
		"d\t1700000000\tmapped.example\t3\ttls\t2\tdesync\tok\t1\tdefault\t::ffff:192.168.1.77\tmark:0",
		"d\t1700000000\tgarbage.example\t3\ttls\t2\tdesync\tok\t1\tdefault\t999.999.1.1;evil\tmark:01",
		"d\t1700000000\tzero.example\t3\ttls\t2\tdesync\tok\t1\tdefault\t0.0.0.0\tdefault",
		"d\t1700000000\tmcast.example\t3\ttls\t2\tdesync\tok\t1\tdefault\t224.0.0.1\tmark:abc",
		"d\t1700000000\tzone.example\t3\ttls\t2\tdesync\tok\t1\tdefault\tfe80::1%eth0\tmark:4",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(tmpDir, luaSnapFile), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	got := ReadLuaSnapshot(tmpDir, now, true, "", "", false)
	if !got.Available || got.ClientIPPostNAT || len(got.Domains) != 10 {
		t.Fatalf("unexpected snapshot: available=%v postnat=%v len=%d", got.Available, got.ClientIPPostNAT, len(got.Domains))
	}
	cases := []struct {
		idx       int
		wantIP    string
		wantScope string
	}{
		{0, "", ""},
		{1, "", ""},
		{2, "", ""},
		{3, "192.168.1.42", "mark:3"},
		{4, "2001:db8::1", "mark:12"},
		{5, "192.168.1.77", ""},
		{6, "", ""},
		{7, "", ""},
		{8, "", ""},
		{9, "", "mark:4"},
	}
	for _, tc := range cases {
		d := got.Domains[tc.idx]
		if d.ClientIP != tc.wantIP || d.ClientScope != tc.wantScope {
			t.Errorf("domain[%d] (%s): got ip=%q scope=%q, want ip=%q scope=%q",
				tc.idx, d.Host, d.ClientIP, d.ClientScope, tc.wantIP, tc.wantScope)
		}
	}

	gotPostNAT := ReadLuaSnapshot(tmpDir, now, true, "", "", true)
	if !gotPostNAT.ClientIPPostNAT {
		t.Fatalf("expected ClientIPPostNAT=true")
	}
	if gotPostNAT.Domains[3].ClientIP != "" || gotPostNAT.Domains[3].ClientScope != "mark:3" {
		t.Errorf("postNAT must strip IPv4 while keeping scope: %+v", gotPostNAT.Domains[3])
	}
	if gotPostNAT.Domains[4].ClientIP != "2001:db8::1" || gotPostNAT.Domains[4].ClientScope != "mark:12" {
		t.Errorf("postNAT must preserve IPv6 and scope: %+v", gotPostNAT.Domains[4])
	}
	if gotPostNAT.Domains[5].ClientIP != "" {
		t.Errorf("postNAT must strip unmapped IPv4-in-IPv6: %+v", gotPostNAT.Domains[5])
	}
}

func TestManagerMultiWANAndAnomaly(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	sysRoot := filepath.Join(root, "sys")
	t.Setenv("Z2R_METRICS_TMPDIR", filepath.Join(root, "z2r-metrics"))

	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("proc/meminfo", "MemTotal: 524288 kB\nMemAvailable: 262144 kB\n")
	mustWrite("proc/loadavg", "0.10 0.10 0.10 1/50 100\n")
	mustWrite("proc/stat", "cpu  100 0 50 800 20 10 20 0\ncpu0 100 0 50 800 20 10 20 0\nbtime 1700000000\n")
	mustWrite("proc/net/dev",
		"Inter-|   Receive                                                |  Transmit\n"+
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
			"  ppp0: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"+
			"  ppp1: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n")
	mustWrite("sys/class/net/ppp0/operstate", "up\n")
	mustWrite("sys/class/net/ppp1/operstate", "up\n")
	mustWrite("proc/net/netfilter/nfnetlink_queue", "  300    200     0 2 65535     0     0    1000  1\n")

	now := time.Unix(1700001000, 0)
	mgr := NewManager(Config{
		Paths:        paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2")),
		Platform:     platform.Platform{Arch: platform.ArchARM64},
		Mode:         ModeBasic,
		ProcRoot:     procRoot,
		SysRoot:      sysRoot,
		Now:          func() time.Time { return now },
		Statfs:       func(string) (uint64, uint64, bool) { return 64 << 20, 128 << 20, true },
		ReadMemLimit: func() int64 { return 64 << 20 },
	})
	defer mgr.Close()

	opts := CollectOptions{WAN: "ppp0 ppp1", LAN: "br0", QNum: 300, ZapretRunning: true}
	_ = mgr.Collect(context.Background(), opts)

	step := func(ppp1Rx uint64) Snapshot {
		now = now.Add(time.Second)
		mustWrite("proc/net/dev", fmt.Sprintf(
			"Inter-|   Receive                                                |  Transmit\n"+
				" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"+
				"  ppp0: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n"+
				"  ppp1: %d 100 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n", ppp1Rx))
		return mgr.Collect(context.Background(), opts)
	}

	_ = step(513000)
	snap := step(1025000)
	if len(snap.Network.WANs) != 2 || snap.Network.WANs[0] != "ppp0" || snap.Network.WANs[1] != "ppp1" {
		t.Fatalf("Network.WANs = %v, want [ppp0 ppp1]", snap.Network.WANs)
	}
	kinds := map[string]string{}
	for _, inf := range snap.Network.Interfaces {
		kinds[inf.Name] = inf.Kind
	}
	if kinds["ppp0"] != "wan" || kinds["ppp1"] != "wan" {
		t.Fatalf("both ppp0 and ppp1 must have kind=wan: %+v", kinds)
	}
	foundAnomaly := false
	for _, a := range snap.Anomalies {
		if a.Code == "wan_no_nfq" {
			foundAnomaly = true
			break
		}
	}
	if !foundAnomaly {
		t.Fatalf("expected wan_no_nfq anomaly when traffic is on second WAN ppp1: %+v", snap.Anomalies)
	}
}

func TestReadLuaSnapshotAutoEventsAndManagerReadDPI(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "metrics")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("Z2R_METRICS_TMPDIR", tmp)
	t.Setenv(paths.EnvAutoLockedLive, filepath.Join(t.TempDir(), "auto_locked.tsv"))

	now := time.Unix(1700000100, 0)
	snapText := strings.Join([]string{
		"# ts=1700000095",
		"c\tpackets\t10",
		"a\t1700000090\tyoutube.com\t2\t5\t6\trotate\tstall\t2",
		"a\t1700000092\tgooglevideo.com\t3\t6\t6\tlock\tvalidate_ok\t1",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(tmp, luaSnapFile), []byte(snapText), 0o644); err != nil {
		t.Fatal(err)
	}

	p := paths.New(filepath.Join(t.TempDir(), "zator"), filepath.Join(t.TempDir(), "zapret2"))
	m := NewManager(Config{
		Paths: p,
		Mode:  ModeFull,
		Now:   func() time.Time { return now },
	})

	dpi := m.ReadDPISnapshot(true, true, false)
	if !dpi.Available || len(dpi.AutoEvents) != 2 {
		t.Fatalf("expected 2 auto events in full mode, got avail=%v events=%+v", dpi.Available, dpi.AutoEvents)
	}
	if dpi.AutoEvents[0].Host != "youtube.com" || dpi.AutoEvents[0].Strategy != 5 || dpi.AutoEvents[0].NextStrategy != 6 ||
		dpi.AutoEvents[0].Event != "rotate" || dpi.AutoEvents[0].Reason != "stall" || dpi.AutoEvents[0].Count != 2 {
		t.Fatalf("unexpected first auto event: %+v", dpi.AutoEvents[0])
	}
	if dpi.AutoEvents[1].Event != "lock" || dpi.AutoEvents[1].Reason != "validate_ok" {
		t.Fatalf("unexpected second auto event: %+v", dpi.AutoEvents[1])
	}
	if _, err := os.Stat(filepath.Join(tmp, luaLeaseFile)); err != nil {
		t.Fatalf("expected lease file written when touchLease=true: %v", err)
	}

	mBasic := NewManager(Config{
		Paths: p,
		Mode:  ModeBasic,
		Now:   func() time.Time { return now },
	})
	dpiBasic := mBasic.ReadDPISnapshot(true, true, false)
	if dpiBasic.Available || len(dpiBasic.AutoEvents) != 0 {
		t.Fatalf("expected empty gated snapshot in basic mode, got %+v", dpiBasic)
	}
}
