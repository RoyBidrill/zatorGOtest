package blockcheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/service"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_BLOCKCHECK_HELPER") != "1" {
		return
	}
	mode := os.Getenv("HELPER_MODE")
	progFile := os.Getenv("BC2_PROGRESS_FILE")
	if progFile != "" {
		_ = os.WriteFile(progFile, []byte("5 10\n"), 0o644)
	}
	switch {
	case mode == "hang":
		fmt.Println("started blockcheck hang helper")
		if ready := os.Getenv("HELPER_READY_FILE"); ready != "" {
			_ = os.WriteFile(ready, []byte("ready\n"), 0o644)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case mode == "long_and_huge":
		// Длинная строка (> 300 KiB без '\n'), чтобы проверить отсутствие deadlock io.Pipe,
		// плюс > 4.2 MiB вывода, чтобы проверить обрезку лога в tmpfs и перехват * SUMMARY.
		fmt.Println(strings.Repeat("A", 320<<10))
		chunk := strings.Repeat("B", 1000) + "\n"
		for i := 0; i < 4500; i++ {
			fmt.Print(chunk)
		}
		fmt.Println("* SUMMARY")
		fmt.Println("ipv4 huge.example : nfqws2 --lua-desync=fake:blob=fake_default_tls")
		fmt.Println("* COMMON")
		os.Exit(0)
	}
	fmt.Println("DOMAINS=" + os.Getenv("DOMAINS"))
	fmt.Println("PRESET=" + os.Getenv("TEST"))
	fmt.Println("* SUMMARY")
	fmt.Println("ipv4 example.com : nfqws2 --lua-desync=fake:blob=fake_default_tls")
	fmt.Println("* COMMON")
	os.Exit(0)
}

type fakeService struct {
	mu      sync.Mutex
	running bool
	ops     []string
}

func (f *fakeService) isRunning() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func (f *fakeService) Start(_ context.Context, u service.Unit) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	f.ops = append(f.ops, "start:"+string(u))
	return nil
}

func (f *fakeService) Stop(_ context.Context, u service.Unit) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	f.ops = append(f.ops, "stop:"+string(u))
	return nil
}

func (f *fakeService) Restart(_ context.Context, u service.Unit) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = true
	f.ops = append(f.ops, "restart:"+string(u))
	return nil
}

func (f *fakeService) Status(_ context.Context, u service.Unit) (service.Status, error) {
	return service.Status{Unit: u, Running: f.isRunning()}, nil
}

func setupBlockcheckFixtures(t *testing.T) paths.Paths {
	t.Helper()
	root := t.TempDir()
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))
	z4rDir := filepath.Join(p.ZapretRoot, "blockcheck2.d", "z4r")
	if err := os.MkdirAll(z4rDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.ZapretRoot, "blockcheck2.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"10-list.sh", "list_https_tls12.txt", "list_https_tls13.txt"} {
		if err := os.WriteFile(filepath.Join(z4rDir, name), []byte("# data\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestNormalizeTarget(t *testing.T) {
	dom, _, err := NormalizeTarget("")
	if err != nil || dom != DefaultTarget {
		t.Fatalf("empty target got (%q, %v), want %q", dom, err, DefaultTarget)
	}
	dom, u, err := NormalizeTarget("https://Static.RuTracker.CC/templates/v1/app.js")
	if err != nil || dom != "static.rutracker.cc/templates/v1/app.js" || !strings.HasPrefix(u, "https://static.rutracker.cc/") {
		t.Fatalf("normalized got (%q, %q, %v)", dom, u, err)
	}
	for _, bad := range []string{
		"example.com;rm -rf /",
		"example.com`id`",
		"https://example.com/?a=1",
		"https://example.com/#frag",
		"https://user:pass@example.com/",
		"https://example.com:8443/path",
		"https://example.com/../../etc/passwd",
		"notadomain",
	} {
		if _, _, err := NormalizeTarget(bad); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("expected ErrInvalidParams for %q, got %v", bad, err)
		}
	}
}

func TestValidateParams(t *testing.T) {
	p := setupBlockcheckFixtures(t)
	bad := DefaultParams()
	bad.EnableTLS12, bad.EnableTLS13 = false, false
	if _, _, err := ValidateParams(bad, p.ZapretRoot); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected ErrInvalidParams with no protos, got %v", err)
	}

	httpZ4R := DefaultParams()
	httpZ4R.EnableHTTP = true
	if _, _, err := ValidateParams(httpZ4R, p.ZapretRoot); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("expected z4r HTTP rejection without list_http.txt, got %v", err)
	}

	httpStd := httpZ4R
	httpStd.Preset = PresetStandard
	if _, _, err := ValidateParams(httpStd, p.ZapretRoot); !errors.Is(err, ErrStandardMissing) {
		t.Fatalf("expected ErrStandardMissing when standard missing, got %v", err)
	}
	stdDir := filepath.Join(p.ZapretRoot, "blockcheck2.d", "standard")
	if err := os.MkdirAll(stdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stdDir, "10-test.sh"), []byte("# ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Без def.inc пресет standard всё ещё неполный и должен возвращать ErrStandardMissing.
	if _, _, err := ValidateParams(httpStd, p.ZapretRoot); !errors.Is(err, ErrStandardMissing) {
		t.Fatalf("expected ErrStandardMissing when def.inc missing, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(stdDir, "def.inc"), []byte("# def.inc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if norm, _, err := ValidateParams(httpStd, p.ZapretRoot); err != nil || norm.Preset != PresetStandard {
		t.Fatalf("standard preset must allow HTTP once scripts exist: %+v %v", norm, err)
	}

	badPreset := DefaultParams()
	badPreset.Preset = "custom;sh"
	if _, _, err := ValidateParams(badPreset, p.ZapretRoot); !errors.Is(err, ErrInvalidParams) {
		t.Fatalf("unknown preset err = %v", err)
	}
}

func TestManagerLifecycleStopRunSummaryAndRestore(t *testing.T) {
	p := setupBlockcheckFixtures(t)
	svc := &fakeService{running: true}
	var hookLog []string
	var hookMu sync.Mutex
	recordHook := func(s string) {
		hookMu.Lock()
		hookLog = append(hookLog, s)
		hookMu.Unlock()
	}

	m := New(Config{
		Paths:           p,
		Service:         svc,
		IsNfqws2Running: svc.isRunning,
		BeforeStop:      func(context.Context) { recordHook("before_stop") },
		RestartZapret: func(ctx context.Context) error {
			recordHook("restart")
			return svc.Restart(ctx, service.UnitZapret2)
		},
		AfterRestore: func(_ context.Context, rErr error) {
			recordHook(fmt.Sprintf("after_restore:%v", rErr))
		},
		FindBash: func() (string, error) { return os.Args[0], nil },
		CommandBuilder: func(bin, _ string) *exec.Cmd {
			cmd := exec.Command(bin, "-test.run=TestHelperProcess")
			cmd.Env = append(os.Environ(), "GO_WANT_BLOCKCHECK_HELPER=1")
			return cmd
		},
		LogDir:  filepath.Join(p.StateDir, "logs"),
		TempDir: filepath.Join(p.StateDir, "tmp"),
	})
	// Переопределим arg/env: CommandBuilder выше установит cmd.Env, а Start перезапишет cmd.Env из os.Environ!
	// Поэтому GO_WANT_BLOCKCHECK_HELPER передаём через env процесса теста только на время Start.
	t.Setenv("GO_WANT_BLOCKCHECK_HELPER", "1")

	params := DefaultParams()
	params.Target = "example.com"
	if err := m.Start(context.Background(), params); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background(), params); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Start while running must return ErrBusy, got %v", err)
	}

	st, err := m.Wait()
	if err != nil {
		t.Fatalf("Wait: %v (status=%+v)", err, st)
	}
	if st.State != StateDone || st.Running || st.Percent != 100 {
		t.Fatalf("unexpected final status: %+v", st)
	}
	if !strings.Contains(st.Summary, "nfqws2 --lua-desync=fake:blob=fake_default_tls") {
		t.Fatalf("summary missing strategy: %q", st.Summary)
	}
	if !svc.isRunning() {
		t.Fatal("zapret2 must be running after completion")
	}
	if got := strings.Join(hookLog, ","); got != "before_stop,restart,after_restore:<nil>" {
		t.Fatalf("unexpected hook sequence: %s", got)
	}
}

func TestManagerCancelStopsProcessAndPreservesPreviousSummary(t *testing.T) {
	p := setupBlockcheckFixtures(t)
	prevSummary := "* SUMMARY\nprevious valid result\n"
	if err := os.WriteFile(filepath.Join(p.ZapretRoot, SummaryFileName), []byte(prevSummary), 0o644); err != nil {
		t.Fatal(err)
	}

	readyFile := filepath.Join(t.TempDir(), "ready")
	t.Setenv("GO_WANT_BLOCKCHECK_HELPER", "1")
	t.Setenv("HELPER_MODE", "hang")
	t.Setenv("HELPER_READY_FILE", readyFile)

	svc := &fakeService{running: true}
	restored := false
	m := New(Config{
		Paths:           p,
		Service:         svc,
		IsNfqws2Running: svc.isRunning,
		AfterRestore: func(_ context.Context, rErr error) {
			if rErr == nil {
				restored = true
			}
		},
		FindBash: func() (string, error) { return os.Args[0], nil },
		CommandBuilder: func(bin, _ string) *exec.Cmd {
			return exec.Command(bin, "-test.run=TestHelperProcess")
		},
		LogDir:  filepath.Join(p.StateDir, "logs"),
		TempDir: filepath.Join(p.StateDir, "tmp"),
	})

	if err := m.Start(context.Background(), DefaultParams()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper process did not become ready")
		}
		time.Sleep(20 * time.Millisecond)
	}

	mid := m.Status()
	if !mid.Running || mid.State != StateRunning || mid.Percent != 50 || mid.ETASec == nil {
		t.Fatalf("unexpected mid status: %+v", mid)
	}

	if err := m.Cancel(); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	st, _ := m.Wait()
	if st.State != StateCancelled || st.Running {
		t.Fatalf("expected cancelled state, got %+v", st)
	}
	if !restored || !svc.isRunning() {
		t.Fatal("zapret2 must be restored after cancel")
	}
	if st.Summary != prevSummary {
		t.Fatalf("previous valid summary was overwritten on cancel: %q", st.Summary)
	}
}

func TestLogRingBounds(t *testing.T) {
	ring := newLogRing(5, 30)
	for i := 0; i < 11; i++ {
		ring.Add("line-" + strconv.Itoa(i))
	}
	lines := ring.Lines()
	// line-7..line-10 = 6+6+6+7 = 25 <= 30 (добавление line-6 дало бы 31 > 30).
	if len(lines) != 4 || lines[0] != "line-7" || lines[len(lines)-1] != "line-10" {
		t.Fatalf("unexpected ring lines: %v", lines)
	}
	totalBytes := 0
	for _, l := range lines {
		totalBytes += len(l)
	}
	if totalBytes > 30 {
		t.Fatalf("ring exceeded maxBytes: %d > 30", totalBytes)
	}
	// После Reset не должно оставаться удерживаемых строковых ссылок.
	ring.Reset()
	if got := ring.Lines(); len(got) != 0 {
		t.Fatalf("expected empty lines after Reset, got %v", got)
	}
	for i, s := range ring.lines {
		if s != "" {
			t.Fatalf("ring slot %d not cleared on Reset: %q", i, s)
		}
	}
}

func TestManagerOverlongLineLogCapPruneAndSummaryCache(t *testing.T) {
	p := setupBlockcheckFixtures(t)
	logDir := filepath.Join(p.StateDir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleLog := filepath.Join(logDir, "zator-blockcheck2-20000101_000000.log")
	if err := os.WriteFile(staleLog, []byte("old stale log\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := &fakeService{running: false}
	t.Setenv("GO_WANT_BLOCKCHECK_HELPER", "1")
	t.Setenv("HELPER_MODE", "long_and_huge")

	m := New(Config{
		Paths:           p,
		Service:         svc,
		IsNfqws2Running: svc.isRunning,
		FindBash:        func() (string, error) { return os.Args[0], nil },
		CommandBuilder: func(bin, _ string) *exec.Cmd {
			return exec.Command(bin, "-test.run=TestHelperProcess")
		},
		LogDir:  logDir,
		TempDir: filepath.Join(p.StateDir, "tmp"),
	})

	if err := m.Start(context.Background(), DefaultParams()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	st, err := m.Wait()
	if err != nil {
		t.Fatalf("Wait failed (possible pipe deadlock or truncation error): %v", err)
	}
	if !strings.Contains(st.Summary, "huge.example : nfqws2") {
		t.Fatalf("expected captured SUMMARY despite truncated log: %q", st.Summary)
	}
	if !st.BashFound || st.SourceURL != defaultSourceURL {
		t.Fatalf("expected BashFound=true and SourceURL=%q, got %+v", defaultSourceURL, st)
	}
	if _, err := os.Stat(staleLog); !os.IsNotExist(err) {
		t.Fatalf("old log %s should have been pruned, err=%v", staleLog, err)
	}
	logInfo, err := os.Stat(st.LogPath)
	if err != nil {
		t.Fatal(err)
	}
	if logInfo.Size() > maxLogFileBytes+512 {
		t.Fatalf("log exceeded 4 MiB cap: size=%d", logInfo.Size())
	}

	// Кэш SUMMARY срабатывает повторно и обновляется при изменении файла.
	st2 := m.Status()
	if st2.Summary != st.Summary {
		t.Fatalf("cached Summary mismatch")
	}
	newSummary := "* SUMMARY\nupdated strategy line\n"
	if err := os.WriteFile(m.SummaryPath(), []byte(newSummary), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(m.SummaryPath(), future, future)
	st3 := m.Status()
	if st3.Summary != newSummary {
		t.Fatalf("expected cache invalidation after SUMMARY update, got %q", st3.Summary)
	}
}
