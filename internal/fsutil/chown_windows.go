//go:build windows

package fsutil

// EnsureWritableByUser — заглушка для Windows; смена POSIX-владельца на /tmp
// требуется только на Unix-системах.
func EnsureWritableByUser(path string, candidates ...string) {}
