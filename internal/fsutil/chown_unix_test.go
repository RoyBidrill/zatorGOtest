//go:build !windows

package fsutil

import "testing"

func TestLookupUIDGIDCache(t *testing.T) {
	u1, g1, ok1 := lookupUIDGID("nonexistent_zator_user_check")
	u2, g2, ok2 := lookupUIDGID("nonexistent_zator_user_check")
	if ok1 || ok2 || u1 != u2 || g1 != g2 {
		t.Fatalf("unexpected negative cache result: (%d,%d,%v) vs (%d,%d,%v)", u1, g1, ok1, u2, g2, ok2)
	}
	if _, _, ok := lookupUIDGID("root"); !ok {
		t.Fatalf("expected root user lookup to succeed")
	}
	if _, found := uidGidCache.Load("root"); !found {
		t.Fatalf("expected root entry to be cached in uidGidCache")
	}
}
