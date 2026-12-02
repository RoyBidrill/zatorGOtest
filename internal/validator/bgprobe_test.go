package validator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseBgProbeRequest(t *testing.T) {
	task, err := ParseBgProbeRequest("1001", "1001\t3\tyoutube.com\twww.youtube.com\t44\t7\t2,9\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if task.ID != "1001" || task.AsKey != "3" || task.HostKey != "youtube.com" || task.Host != "www.youtube.com" {
		t.Fatalf("unexpected parsed task: %+v", task)
	}
	if task.MaxStrategy != 44 || task.HintStrategy != 7 || !reflect.DeepEqual(task.Blocked, []int{2, 9}) {
		t.Fatalf("unexpected strategy/blocked fields: %+v", task)
	}

	taskDash, err := ParseBgProbeRequest("1002", "1002\t1\trutracker.org\trutracker.org\t12\t0\t-")
	if err != nil {
		t.Fatalf("unexpected error with '-': %v", err)
	}
	if len(taskDash.Blocked) != 0 {
		t.Fatalf("expected empty blocked slice, got %+v", taskDash.Blocked)
	}

	for _, bad := range []string{
		"1001\t2\tsn-1.googlevideo.com\tsn-1.googlevideo.com\t12\t1\t-", // P2 rejected
		"1001\t9\texample.com\texample.com\t12\t1\t-",                   // P9 rejected
		"9999\t3\texample.com\texample.com\t12\t1\t-",                   // mismatched id
		"1001\t3\tbad..host\texample.com\t12\t1\t-",
		"1001\t3\texample.com\t../etc\t12\t1\t-",
		"1001\t3\texample.com\texample.com\t0\t1\t-",
		"1001\t3\texample.com\texample.com\t12",
	} {
		if _, err := ParseBgProbeRequest("1001", bad); err == nil {
			t.Errorf("expected error for invalid line %q", bad)
		}
	}
}

func TestBuildBgProbeOrder(t *testing.T) {
	blocked := map[int]bool{3: true, 7: true}
	topTransfer := []int{17, 3, 21, 5, 9} // max 3 from topTransfer (3 skipped because blocked)
	order := buildBgProbeOrder(25, 2, blocked, topTransfer)
	if len(order) != 23 {
		t.Fatalf("expected 23 strategies (25 - 2 blocked), got %d: %v", len(order), order)
	}
	wantHead := []int{17, 21, 2, 1, 4}
	if !reflect.DeepEqual(order[:5], wantHead) {
		t.Fatalf("head = %v, want %v (full=%v)", order[:5], wantHead, order)
	}
	seen := make(map[int]bool)
	for _, s := range order {
		if blocked[s] {
			t.Fatalf("blocked strategy %d included in %v", s, order)
		}
		if seen[s] {
			t.Fatalf("duplicate strategy %d in %v", s, order)
		}
		seen[s] = true
	}
}

func TestBgProbeLocksAndRecordsHistory(t *testing.T) {
	dir := t.TempDir()
	lockedPath := filepath.Join(dir, "auto_locked.tsv")
	blockedPath := filepath.Join(dir, "auto_blocked.tsv")
	if err := os.WriteFile(lockedPath, []byte(
		"3\tdefault\ta.example\t12\tlearned\n"+
			"3\tdefault\tb.example\t12\tlearned\n"+
			"3\tdefault\tc.example\t5\tlearned\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blockedPath, []byte("3\tdefault\ttarget.example\t12\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var tried []int
	var lockedAskey, lockedHost string
	var lockedStrat int
	var snapDuring BgProbeSnapshot
	doneCh := make(chan struct{})

	var w *Worker
	w = NewWorker(Options{
		QueueDir:        dir,
		PollInterval:    20 * time.Millisecond,
		AutoLockedPath:  lockedPath,
		AutoBlockedPath: blockedPath,
		BgProbeStepDelay: -1,
		BgProbeResolve: func(context.Context, string) ([]string, error) {
			return []string{"198.51.100.10:443"}, nil
		},
		BgProber: func(_ context.Context, task BgProbeTask, strat int, addrs []string) error {
			tried = append(tried, strat)
			if len(addrs) != 1 || addrs[0] != "198.51.100.10:443" {
				return fmt.Errorf("unexpected addrs: %v", addrs)
			}
			if strat == 2 {
				snapDuring = w.BgProbeSnapshot()
				return nil
			}
			return errors.New("tls timeout")
		},
		OnBgProbeLocked: func(askey, hostkey string, strategy int) error {
			lockedAskey, lockedHost, lockedStrat = askey, hostkey, strategy
			close(doneCh)
			return nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- w.Run(ctx) }()

	reqPath := filepath.Join(dir, "bgprobe.10001")
	if err := os.WriteFile(reqPath, []byte("10001\t3\ttarget.example\ttarget.example\t6\t2\t-\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for bgprobe lock")
	}

	// Strategy 12 is blocked in auto_blocked.tsv, so transfer-learned 5 runs first, then hint 2 succeeds.
	if !reflect.DeepEqual(tried, []int{5, 2}) {
		t.Fatalf("tried = %v, want [5 2]", tried)
	}
	if lockedAskey != "3" || lockedHost != "target.example" || lockedStrat != 2 {
		t.Fatalf("locked = (%q, %q, %d), want (3, target.example, 2)", lockedAskey, lockedHost, lockedStrat)
	}
	if snapDuring.Active == nil || snapDuring.Active.Host != "target.example" || snapDuring.Active.Strategy != 2 || snapDuring.Active.Attempt != 2 {
		t.Fatalf("unexpected active snapshot during probe: %+v", snapDuring)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && w.BgProbeSnapshot().Active != nil {
		time.Sleep(10 * time.Millisecond)
	}
	hist := ReadHistory(dir)
	if len(hist) != 1 || hist[0].HostKey != "target.example" || hist[0].Strategy != 2 || hist[0].Status != StatusOK {
		t.Fatalf("unexpected validator history after bgprobe: %+v", hist)
	}

	cancel()
	<-runDone
}

func TestBgProbeCancelledWhenUserTrafficSucceeds(t *testing.T) {
	dir := t.TempDir()
	startedCh := make(chan struct{})
	var lockCalls int
	var mu sync.Mutex

	w := NewWorker(Options{
		QueueDir:         dir,
		PollInterval:     20 * time.Millisecond,
		BgProbeStepDelay: -1,
		Prober: func(context.Context, string) error {
			return nil
		},
		BgProbeResolve: func(context.Context, string) ([]string, error) {
			return []string{"198.51.100.20:443"}, nil
		},
		BgProber: func(ctx context.Context, _ BgProbeTask, strat int, _ []string) error {
			if strat == 1 {
				close(startedCh)
			}
			<-ctx.Done()
			return ctx.Err()
		},
		OnBgProbeLocked: func(string, string, int) error {
			mu.Lock()
			lockCalls++
			mu.Unlock()
			return nil
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- w.Run(ctx) }()

	if !w.EnqueueBgProbe(BgProbeTask{ID: "1", AsKey: "3", HostKey: "race.example", Host: "race.example", MaxStrategy: 10, HintStrategy: 1}) {
		t.Fatal("expected EnqueueBgProbe to succeed")
	}
	<-startedCh

	reqPath := filepath.Join(dir, "request.2001")
	if err := os.WriteFile(reqPath, []byte("2001\t3\trace.example\t4\trace.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if w.BgProbeSnapshot().Active == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if w.BgProbeSnapshot().Active != nil {
		t.Fatalf("expected active bgprobe to be cancelled after user validation OK, got %+v", w.BgProbeSnapshot())
	}
	mu.Lock()
	defer mu.Unlock()
	if lockCalls != 0 {
		t.Fatalf("expected 0 bgprobe locks after cancel, got %d", lockCalls)
	}

	cancel()
	<-runDone
}

func TestBgProbeEarlyExitAndNegativeCooldown(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	attempts := 0

	w := NewWorker(Options{
		QueueDir:         dir,
		BgProbeStepDelay: -1,
		Now:              func() time.Time { return now },
		BgProbeResolve: func(context.Context, string) ([]string, error) {
			return []string{"198.51.100.30:443"}, nil
		},
		BgProber: func(context.Context, BgProbeTask, int, []string) error {
			mu.Lock()
			attempts++
			mu.Unlock()
			return fmt.Errorf("%w: connection refused", errBgProbeConnect)
		},
	})

	task := BgProbeTask{ID: "1", AsKey: "3", HostKey: "dead.example", Host: "dead.example", MaxStrategy: 40, HintStrategy: 1}
	w.runSingleBgProbe(context.Background(), task)

	mu.Lock()
	gotAttempts := attempts
	mu.Unlock()
	if gotAttempts != bgProbeMaxConsecConnFail {
		t.Fatalf("attempts = %d, want early exit after %d", gotAttempts, bgProbeMaxConsecConnFail)
	}
	if w.EnqueueBgProbe(task) {
		t.Fatal("expected EnqueueBgProbe to be rejected during 30m negative cooldown")
	}

	// CancelBgProbe clears negative cooldown (e.g., if user blocked a strategy and forced retry).
	w.CancelBgProbe("3", "dead.example")
	if !w.EnqueueBgProbe(task) {
		t.Fatal("expected EnqueueBgProbe to succeed after CancelBgProbe cleared cooldown")
	}
}

func TestBgProbeToggleDisableAndQueueCap(t *testing.T) {
	dir := t.TempDir()
	w := NewWorker(Options{QueueDir: dir, BgProbeStepDelay: -1})
	if err := w.EnsureQueueDir(); err != nil {
		t.Fatal(err)
	}
	disabledPath := filepath.Join(dir, BgProbeDisabledFile)
	if _, err := os.Stat(disabledPath); !os.IsNotExist(err) {
		t.Fatalf("expected no bgprobe.disabled initially, got err=%v", err)
	}

	// Fill up to bgProbeMaxQueue (16) and verify dedup + overflow drop.
	for i := 0; i < bgProbeMaxQueue; i++ {
		h := fmt.Sprintf("host-%02d.example", i)
		if !w.EnqueueBgProbe(BgProbeTask{AsKey: "3", HostKey: h, Host: h, MaxStrategy: 10}) {
			t.Fatalf("expected item %d to enqueue", i)
		}
	}
	if w.EnqueueBgProbe(BgProbeTask{AsKey: "3", HostKey: "host-00.example", Host: "host-00.example", MaxStrategy: 10}) {
		t.Fatal("expected duplicate enqueue to be rejected")
	}
	if w.EnqueueBgProbe(BgProbeTask{AsKey: "3", HostKey: "overflow.example", Host: "overflow.example", MaxStrategy: 10}) {
		t.Fatal("expected enqueue beyond max queue (16) to be rejected")
	}

	// Disable: creates bgprobe.disabled, clears queue, blocks new enqueues.
	w.SetBgProbeEnabled(false)
	if _, err := os.Stat(disabledPath); err != nil {
		t.Fatalf("expected bgprobe.disabled file after SetBgProbeEnabled(false): %v", err)
	}
	if snap := w.BgProbeSnapshot(); snap.Enabled || snap.QueueLen != 0 {
		t.Fatalf("expected disabled empty snapshot, got %+v", snap)
	}
	if w.EnqueueBgProbe(BgProbeTask{AsKey: "3", HostKey: "after-disable.example", Host: "after-disable.example", MaxStrategy: 10}) {
		t.Fatal("expected enqueue to fail when disabled")
	}

	// Re-enable: removes bgprobe.disabled and accepts tasks again.
	w.SetBgProbeEnabled(true)
	if _, err := os.Stat(disabledPath); !os.IsNotExist(err) {
		t.Fatalf("expected bgprobe.disabled removed after re-enable, got err=%v", err)
	}
	if !w.EnqueueBgProbe(BgProbeTask{AsKey: "4", HostKey: "discord.example", Host: "discord.example", MaxStrategy: 10}) {
		t.Fatal("expected P4 task to enqueue after re-enable")
	}

	// Locked / manually locked domains are skipped cleanly without calling BgProber.
	lockedPath := filepath.Join(dir, "auto_locked.tsv")
	if err := os.WriteFile(lockedPath, []byte("3\tdefault\talready.example\t5\tlearned\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var probed int
	w2 := NewWorker(Options{
		QueueDir:         dir,
		AutoLockedPath:   lockedPath,
		BgProbeStepDelay: -1,
		IsManuallyLocked: func(askey, hostkey string) bool {
			return hostkey == "manual.example"
		},
		BgProbeResolve: func(context.Context, string) ([]string, error) {
			return []string{"198.51.100.40:443"}, nil
		},
		BgProber: func(context.Context, BgProbeTask, int, []string) error {
			probed++
			return nil
		},
	})
	w2.runSingleBgProbe(context.Background(), BgProbeTask{AsKey: "3", HostKey: "already.example", Host: "already.example", MaxStrategy: 10})
	w2.runSingleBgProbe(context.Background(), BgProbeTask{AsKey: "3", HostKey: "manual.example", Host: "manual.example", MaxStrategy: 10})
	if probed != 0 || strings.TrimSpace(lockedPath) == "" {
		t.Fatalf("expected locked domains not to be probed, probed=%d", probed)
	}
}
