package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/paths"
)

func TestStartEmbeddedValidatorLifecycle(t *testing.T) {
	t.Setenv("Z2R_VALIDATION_QUEUE", t.TempDir())
	t.Setenv("Z2R_VALIDATOR_CONCURRENCY", "1")

	a := New()
	if a.ValidatorRunning() {
		t.Fatal("expected ValidatorRunning=false before start")
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.StartEmbeddedValidator(ctx, nil)
	if !a.ValidatorRunning() {
		t.Fatal("expected ValidatorRunning=true after StartEmbeddedValidator")
	}

	// Повторный запуск при активном воркере не должен паниковать или сбрасывать флаг.
	a.StartEmbeddedValidator(ctx, nil)
	if !a.ValidatorRunning() {
		t.Fatal("expected ValidatorRunning=true after duplicate call")
	}

	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !a.ValidatorRunning() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected ValidatorRunning=false after context cancellation")
}

func TestAppBgProbeToggleAndCommitLock(t *testing.T) {
	root := t.TempDir()
	queueDir := filepath.Join(root, "queue")
	livePath := filepath.Join(root, "live_auto_locked.tsv")
	statePath := filepath.Join(root, "state_auto_locked.tsv")
	t.Setenv("Z2R_VALIDATION_QUEUE", queueDir)
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	a := New()
	a.Paths.AutoLockedTSV = statePath
	a.Paths.ZapretConfig = filepath.Join(root, "config")
	if err := os.WriteFile(a.Paths.ZapretConfig, []byte("#Z2R_AUTO_MODE=1\n#Z2R_AUTO_BG_PROBE=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.StartEmbeddedValidator(ctx, nil)

	snap := a.BgProbeSnapshot()
	if !snap.Enabled {
		t.Fatalf("expected initial bgprobe Enabled=true, got %+v", snap)
	}

	a.SetBgProbeEnabled(false)
	if a.BgProbeSnapshot().Enabled {
		t.Fatal("expected Enabled=false after SetBgProbeEnabled(false)")
	}
	if _, err := os.Stat(filepath.Join(queueDir, "bgprobe.disabled")); err != nil {
		t.Fatalf("expected bgprobe.disabled created: %v", err)
	}

	a.SetBgProbeEnabled(true)
	if !a.BgProbeSnapshot().Enabled {
		t.Fatal("expected Enabled=true after SetBgProbeEnabled(true)")
	}
	if _, err := os.Stat(filepath.Join(queueDir, "bgprobe.disabled")); !os.IsNotExist(err) {
		t.Fatalf("expected bgprobe.disabled removed, got err=%v", err)
	}

	if err := a.CommitBgProbeAutoLock("3", "ok.example", 19); err != nil {
		t.Fatal(err)
	}
	liveLocks, err := googlevideo.ParseAutoLockedTSV(livePath)
	if err != nil {
		t.Fatal(err)
	}
	stateLocks, err := googlevideo.ParseAutoLockedTSV(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(liveLocks) != 1 || liveLocks[0].Strategy != 19 || liveLocks[0].Source != googlevideo.SourceLearned {
		t.Fatalf("unexpected live locks: %+v", liveLocks)
	}
	if len(stateLocks) != 1 || stateLocks[0].Strategy != 19 || stateLocks[0].Source != googlevideo.SourceLearned {
		t.Fatalf("unexpected state locks: %+v", stateLocks)
	}
}
