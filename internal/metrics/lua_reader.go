package metrics

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AloofLibra/zator/internal/fsutil"
)

const (
	luaSnapshotMaxBytes = 96 << 10
	luaSnapFile         = "snapshot.tsv"
	luaSnapTmpFile      = "snapshot.tsv.tmp"
	luaEnabledFile      = "enabled"
	luaLeaseFile        = "lease"
	luaMaxDomains       = 128
	luaMaxAutoEvents    = 64
	luaMaxHostLen       = 128
	luaStaleAfterSec    = 30
)

// SyncControlFiles управляет маркерными файлами tmpfs для Lua (без symlink-уязвимостей).
func SyncControlFiles(tmpDir, effectiveMode string, touchLease bool, now time.Time) error {
	if tmpDir == "" {
		return nil
	}
	if effectiveMode != ModeFull {
		for _, name := range []string{luaEnabledFile, luaLeaseFile, luaSnapFile, luaSnapTmpFile} {
			p := filepath.Join(tmpDir, name)
			if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink == 0 {
				_ = os.Remove(p)
			}
		}
		return nil
	}
	if err := ensureSafeTmpDir(tmpDir); err != nil {
		return err
	}
	enabledPath := filepath.Join(tmpDir, luaEnabledFile)
	if err := ensureSafeRegularWrite(enabledPath, []byte("1\n"), 0o644); err != nil {
		return err
	}
	if touchLease {
		leasePath := filepath.Join(tmpDir, luaLeaseFile)
		if err := ensureSafeRegularWrite(leasePath, []byte(strconv.FormatInt(now.Unix(), 10)+"\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func ensureSafeTmpDir(dir string) error {
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return os.ErrInvalid
		}
		_ = os.Chmod(dir, os.ModeSticky|0o777)
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return err
	}
	if st, err := os.Lstat(dir); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return os.ErrInvalid
	}
	// Sticky bit + 0777 позволяет WS_USER=nobody (nfqws2) атомарно обновлять snapshot.tsv.
	_ = os.Chmod(dir, os.ModeSticky|0o777)
	return nil
}

func ensureSafeRegularWrite(path string, data []byte, perm os.FileMode) error {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return os.ErrInvalid
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return fsutil.AtomicWriteFile(path, data, perm)
}

// ReadLuaSnapshot безопасно читает снимок Lua-сборщика из tmpfs.
func ReadLuaSnapshot(tmpDir string, now time.Time, luaReady bool, liveAutoLocked, backupAutoLocked string, clientIPPostNAT bool) DPISnapshot {
	out := DPISnapshot{
		LuaReady:        luaReady,
		ClientIPPostNAT: clientIPPostNAT,
		Counters:        map[string]uint64{},
		Profiles:        []DPIProfileStat{},
		Domains:         []DPIDomainEvent{},
		AutoEvents:      []DPIAutoEvent{},
		AutoLocked:      countAutoLockedStats(liveAutoLocked, backupAutoLocked),
	}
	if tmpDir == "" {
		return out
	}
	if st, err := os.Lstat(tmpDir); err != nil || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return out
	}
	snapPath := filepath.Join(tmpDir, luaSnapFile)
	st, err := os.Lstat(snapPath)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return out
	}
	f, err := os.Open(snapPath)
	if err != nil {
		return out
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, luaSnapshotMaxBytes))
	if err != nil {
		return out
	}

	profilesMap := make(map[int]DPIProfileStat, 10)
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			parseSnapshotHeader(line, &out)
			continue
		}
		fields := strings.Split(line, "\t")
		switch fields[0] {
		case "c":
			if len(fields) < 3 {
				continue
			}
			key := sanitizeToken(fields[1], 32)
			val, err := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 64)
			if key != "" && err == nil {
				out.Counters[key] = val
			}
		case "s":
			if len(fields) < 3 {
				continue
			}
			if sanitizeToken(fields[1], 32) == "last_sni" {
				out.LastSNI = sanitizeHost(fields[2])
			}
		case "p":
			if len(fields) < 6 {
				continue
			}
			prof, err1 := strconv.Atoi(strings.TrimSpace(fields[1]))
			hits, err2 := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 64)
			desynced, err3 := strconv.ParseUint(strings.TrimSpace(fields[3]), 10, 64)
			excluded, err4 := strconv.ParseUint(strings.TrimSpace(fields[4]), 10, 64)
			lastStrat, err5 := strconv.Atoi(strings.TrimSpace(fields[5]))
			if err1 != nil || prof < 1 || prof > 99 || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
				continue
			}
			profilesMap[prof] = DPIProfileStat{
				Profile:      prof,
				Hits:         hits,
				Desynced:     desynced,
				Excluded:     excluded,
				LastStrategy: lastStrat,
			}
		case "d":
			if len(fields) < 8 || len(out.Domains) >= luaMaxDomains {
				continue
			}
			ts, err1 := strconv.ParseInt(strings.TrimSpace(fields[1]), 10, 64)
			host := sanitizeHost(fields[2])
			prof, err2 := strconv.Atoi(strings.TrimSpace(fields[3]))
			proto := sanitizeToken(fields[4], 12)
			strat, err3 := strconv.Atoi(strings.TrimSpace(fields[5]))
			action := sanitizeToken(fields[6], 20)
			event := sanitizeToken(fields[7], 24)
			if err1 != nil || err2 != nil || err3 != nil || host == "" {
				continue
			}
			if proto == "" {
				proto = "tls"
			}
			if action == "" {
				action = "desync"
			}
			if event == "" {
				event = "ok"
			}
			count := uint64(1)
			if len(fields) >= 9 {
				if v, err4 := strconv.ParseUint(strings.TrimSpace(fields[8]), 10, 64); err4 == nil && v > 0 {
					count = v
				}
			}
			var lockSource string
			if len(fields) >= 10 {
				lockSource = sanitizeToken(fields[9], 16)
			}
			var clientIP string
			if len(fields) >= 11 {
				clientIP = sanitizeClientIP(fields[10], clientIPPostNAT)
			}
			var clientScope string
			if len(fields) >= 12 {
				clientScope = sanitizeClientScope(fields[11])
			}
			out.Domains = append(out.Domains, DPIDomainEvent{
				TS:          ts,
				Host:        host,
				Profile:     prof,
				Proto:       proto,
				Strategy:    strat,
				Action:      action,
				Event:       event,
				Count:       count,
				LockSource:  lockSource,
				ClientIP:    clientIP,
				ClientScope: clientScope,
			})
		case "a":
			if len(fields) < 7 || len(out.AutoEvents) >= luaMaxAutoEvents {
				continue
			}
			ts, err1 := strconv.ParseInt(strings.TrimSpace(fields[1]), 10, 64)
			host := sanitizeHost(fields[2])
			prof, err2 := strconv.Atoi(strings.TrimSpace(fields[3]))
			strat, err3 := strconv.Atoi(strings.TrimSpace(fields[4]))
			nextStrat, err4 := strconv.Atoi(strings.TrimSpace(fields[5]))
			event := sanitizeToken(fields[6], 24)
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil || host == "" || event == "" {
				continue
			}
			var reason string
			if len(fields) >= 8 {
				reason = sanitizeToken(fields[7], 32)
			}
			count := uint64(1)
			if len(fields) >= 9 {
				if v, err5 := strconv.ParseUint(strings.TrimSpace(fields[8]), 10, 64); err5 == nil && v > 0 {
					count = v
				}
			}
			out.AutoEvents = append(out.AutoEvents, DPIAutoEvent{
				TS:           ts,
				Host:         host,
				Profile:      prof,
				Strategy:     strat,
				NextStrategy: nextStrat,
				Event:        event,
				Reason:       reason,
				Count:        count,
			})
		}
	}

	if len(profilesMap) > 0 {
		keys := make([]int, 0, len(profilesMap))
		for k := range profilesMap {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		for _, k := range keys {
			out.Profiles = append(out.Profiles, profilesMap[k])
		}
	}

	if out.UpdatedAt == 0 {
		out.UpdatedAt = st.ModTime().Unix()
	}
	out.Available = true
	if out.UpdatedAt > 0 && now.Unix()-out.UpdatedAt > luaStaleAfterSec {
		out.Stale = true
	}
	return out
}

func parseSnapshotHeader(line string, dst *DPISnapshot) {
	for _, tok := range strings.Fields(strings.TrimPrefix(line, "#")) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		if k == "ts" {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && ts > 0 {
				dst.UpdatedAt = ts
			}
		}
	}
}

func sanitizeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(minInt(len(s), luaMaxHostLen))
	for i := 0; i < len(s) && b.Len() < luaMaxHostLen; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), ".")
}

func sanitizeToken(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ToLower(s))
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeClientIP(raw string, postNAT bool) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return ""
	}
	addr = addr.Unmap()
	if postNAT && addr.Is4() {
		return ""
	}
	return addr.String()
}

func sanitizeClientScope(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(s, "mark:") {
		return ""
	}
	idText := strings.TrimPrefix(s, "mark:")
	n, err := strconv.ParseUint(idText, 10, 32)
	if err != nil || n == 0 || idText != strconv.FormatUint(n, 10) {
		return ""
	}
	return "mark:" + idText
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func countAutoLockedStats(livePath, backupPath string) AutoLockedStats {
	path := livePath
	if st, err := os.Stat(path); err != nil || st.IsDir() {
		path = backupPath
	}
	if path == "" {
		return AutoLockedStats{}
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return AutoLockedStats{}
	}
	f, err := os.Open(path)
	if err != nil {
		return AutoLockedStats{}
	}
	defer f.Close()

	var stats AutoLockedStats
	sc := bufio.NewScanner(io.LimitReader(f, 256<<10))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			continue
		}
		last := strings.ToLower(strings.TrimSpace(fields[len(fields)-1]))
		if last == "seed" {
			stats.Seed++
		} else {
			stats.Learned++
		}
	}
	return stats
}
