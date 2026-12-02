//go:build !windows

package fsutil

import (
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
)

type cachedUIDGID struct {
	uid int
	gid int
	ok  bool
}

var uidGidCache sync.Map

func lookupUIDGID(name string) (int, int, bool) {
	if v, found := uidGidCache.Load(name); found {
		c := v.(cachedUIDGID)
		return c.uid, c.gid, c.ok
	}
	u, err := user.Lookup(name)
	if err != nil {
		uidGidCache.Store(name, cachedUIDGID{})
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		uidGidCache.Store(name, cachedUIDGID{})
		return 0, 0, false
	}
	uidGidCache.Store(name, cachedUIDGID{uid: uid, gid: gid, ok: true})
	return uid, gid, true
}

// EnsureWritableByUser передаёт владение path первому найденному пользователю
// из candidates (при запуске от root), чтобы непривилегированный процесс вроде
// nobody мог атомарно заменять файл в sticky /tmp. Если пользователи не найдены,
// открывает файл на запись (0666) для прямого fallback.
func EnsureWritableByUser(path string, candidates ...string) {
	if path == "" || os.Geteuid() != 0 {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	seen := make(map[string]struct{}, len(candidates))
	for _, raw := range candidates {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		uid, gid, ok := lookupUIDGID(name)
		if !ok {
			continue
		}
		if err := os.Chown(path, uid, gid); err == nil {
			_ = os.Chmod(path, 0o644)
			return
		}
	}
	_ = os.Chmod(path, 0o666)
}
