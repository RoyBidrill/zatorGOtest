package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureWritableByUser(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.tsv")
	EnsureWritableByUser("", "nobody")
	EnsureWritableByUser(missing, "", "nobody", "nobody")

	target := filepath.Join(dir, "auto_locked.tsv")
	want := "3\texample.com\t45\n"
	if err := AtomicWriteFile(target, []byte(want), 0o644); err != nil {
		t.Fatalf("AtomicWriteFile failed: %v", err)
	}
	EnsureWritableByUser(target, "nobody", "daemon")
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if string(got) != want {
		t.Fatalf("content changed after EnsureWritableByUser: got %q, want %q", string(got), want)
	}
}
