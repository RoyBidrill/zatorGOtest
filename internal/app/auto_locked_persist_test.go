package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AloofLibra/zator/internal/paths"
)

func TestPersistAutoLockedSkipsUnchangedFlashWrite(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "live_auto_locked.tsv")
	statePath := filepath.Join(dir, "state", "auto_locked.tsv")
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	content := []byte("3\texample.com\t15\n")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(livePath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(statePath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	a := &App{Paths: paths.Paths{AutoLockedTSV: statePath}}
	a.PersistAutoLocked()

	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Fatalf("expected unchanged state file not to be rewritten: got modtime %v, want %v", info.ModTime(), oldTime)
	}
}

func TestPersistAutoLockedUpdatesWhenChangedAndIgnoresEmptyLive(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "live_auto_locked.tsv")
	statePath := filepath.Join(dir, "state", "auto_locked.tsv")
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	a := &App{Paths: paths.Paths{AutoLockedTSV: statePath}}

	// Missing live file must not fail or create empty state.
	a.PersistAutoLocked()
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected state file not to exist when live is missing, err=%v", err)
	}

	first := []byte("3\texample.com\t15\n")
	if err := os.WriteFile(livePath, first, 0o644); err != nil {
		t.Fatal(err)
	}
	a.PersistAutoLocked()

	got, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(first) {
		t.Fatalf("state=%q, want %q", string(got), string(first))
	}

	// Empty live file must not clobber existing state backup.
	if err := os.WriteFile(livePath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	a.PersistAutoLocked()
	got, err = os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(first) {
		t.Fatalf("empty live overwrote state: got %q, want %q", string(got), string(first))
	}
}

func TestSyncAutoLockedPersistRestoresAndSkipsEqual(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "live_auto_locked.tsv")
	statePath := filepath.Join(dir, "state", "auto_locked.tsv")
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	stateContent := []byte("4\tdiscord.com\t7\n")
	if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, stateContent, 0o644); err != nil {
		t.Fatal(err)
	}

	a := &App{Paths: paths.Paths{AutoLockedTSV: statePath}}
	a.SyncAutoLockedPersist()

	gotLive, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotLive) != string(stateContent) {
		t.Fatalf("live=%q, want %q", string(gotLive), string(stateContent))
	}

	// Equal live and state: subsequent sync should not rewrite state.
	oldTime := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(statePath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	a.SyncAutoLockedPersist()
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(oldTime) {
		t.Fatalf("expected SyncAutoLockedPersist to skip identical rewrite: got %v, want %v", info.ModTime(), oldTime)
	}
}

func TestStartAutoLockedPersisterTicksAndFlushesOnStop(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "live_auto_locked.tsv")
	statePath := filepath.Join(dir, "state", "auto_locked.tsv")
	t.Setenv(paths.EnvAutoLockedLive, livePath)

	first := []byte("3\talpha.example\t10\n")
	if err := os.WriteFile(livePath, first, 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a := &App{Paths: paths.Paths{AutoLockedTSV: statePath}}
	stop := a.StartAutoLockedPersister(ctx, 15*time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for {
		if b, err := os.ReadFile(statePath); err == nil && string(b) == string(first) {
			break
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("timed out waiting for periodic persist of %q", first)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Write a second update and cancel immediately to verify shutdown flush.
	second := []byte("3\talpha.example\t10\n3\tbeta.example\t22\n")
	if err := os.WriteFile(livePath, second, 0o644); err != nil {
		t.Fatal(err)
	}
	stop()
	stop() // idempotent

	got, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(second) {
		t.Fatalf("after stop state=%q, want %q", string(got), string(second))
	}
}

func TestStage1LuaAssetContracts(t *testing.T) {
	slmRaw, err := os.ReadFile(filepath.Join("..", "..", "assets", "lua", "strategy-lock-manager.lua"))
	if err != nil {
		t.Fatal(err)
	}
	slm := string(slmRaw)
	for _, want := range []string{
		`local SLM_AUTO_LOCKED_PATH = "/tmp/auto_locked.tsv"`,
		`local SLM_AUTO_LOCKED_RELOAD_STAMP = "/tmp/z2r-auto-locked.reload"`,
		`function slm_flush_auto_locked(`,
	} {
		if !strings.Contains(slm, want) {
			t.Fatalf("strategy-lock-manager.lua missing contract %q", want)
		}
	}
	if strings.Contains(slm, "SLM_AUTO_LOCKED_BACKUP_INTERVAL") {
		t.Fatalf("strategy-lock-manager.lua still contains periodic flash backup interval")
	}

	cdRaw, err := os.ReadFile(filepath.Join("..", "..", "assets", "lua", "combined-detector.lua"))
	if err != nil {
		t.Fatal(err)
	}
	cd := string(cdRaw)
	if strings.Contains(cd, "/tmp/strategy_switches.log") {
		t.Fatalf("combined-detector.lua still writes unused /tmp/strategy_switches.log")
	}
	for _, want := range []string{"looks_like_tls_record", "is_tls_traffic", "is_cleartext_http"} {
		if !strings.Contains(cd, want) {
			t.Fatalf("combined-detector.lua missing helper %q", want)
		}
	}
}
