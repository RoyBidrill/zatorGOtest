package googlevideo

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/orchestra"
)

// AutoBlock описывает стратегию, исключённую пользователем для домена в профиле.
type AutoBlock struct {
	Askey    string
	Scope    string
	Host     string
	Strategy int
}

type autoBlockKey struct {
	Askey    string
	Scope    string
	Host     string
	Strategy int
}

func normalizeAutoBlock(b AutoBlock) (AutoBlock, bool) {
	b.Askey = strings.TrimSpace(b.Askey)
	b.Scope = strings.TrimSpace(b.Scope)
	if b.Scope == "" {
		b.Scope = orchestra.ScopeDefault
	}
	normHost, ok := ValidAutoLockHostKey(b.Host)
	b.Host = normHost
	if b.Askey == "" || b.Strategy < 0 || !ok {
		return AutoBlock{}, false
	}
	return b, true
}

// ParseAutoBlockedTSV читает исключённые стратегии из TSV (askey\tscope\thost\tstrategy).
// Отсутствующий файл или пустой путь трактуется как пустой список.
func ParseAutoBlockedTSV(path string) ([]AutoBlock, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []AutoBlock
	seen := make(map[autoBlockKey]struct{})
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 4 {
			continue
		}
		strat, err := strconv.Atoi(strings.TrimSpace(cols[3]))
		if err != nil || strat < 0 {
			continue
		}
		b, ok := normalizeAutoBlock(AutoBlock{
			Askey:    cols[0],
			Scope:    cols[1],
			Host:     cols[2],
			Strategy: strat,
		})
		if !ok {
			continue
		}
		k := autoBlockKey(b)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, b)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sortAutoBlocks(out)
	return out, nil
}

// MergeAutoBlocked объединяет списки исключений без дубликатов и в стабильном порядке.
func MergeAutoBlocked(lists ...[]AutoBlock) []AutoBlock {
	seen := make(map[autoBlockKey]struct{})
	var out []AutoBlock
	for _, list := range lists {
		for _, raw := range list {
			b, ok := normalizeAutoBlock(raw)
			if !ok {
				continue
			}
			k := autoBlockKey(b)
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			out = append(out, b)
		}
	}
	sortAutoBlocks(out)
	return out
}

// AddAutoBlock добавляет исключение стратегии в TSV-файл атомарно.
func AddAutoBlock(path string, b AutoBlock) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	norm, ok := normalizeAutoBlock(b)
	if !ok {
		return fmt.Errorf("некорректное исключение стратегии: askey=%q host=%q strategy=%d", b.Askey, b.Host, b.Strategy)
	}
	existing, err := ParseAutoBlockedTSV(path)
	if err != nil {
		return err
	}
	merged := MergeAutoBlocked(existing, []AutoBlock{norm})
	return writeAutoBlockedTSV(path, merged)
}

// ClearAutoBlocksFiltered удаляет исключения, подходящие под непустые фильтры (strategy < 0 = любая).
func ClearAutoBlocksFiltered(path, askey, scope, host string, strategy int) (int, error) {
	if strings.TrimSpace(path) == "" {
		return 0, nil
	}
	existing, err := ParseAutoBlockedTSV(path)
	if err != nil {
		return 0, err
	}
	if len(existing) == 0 {
		return 0, nil
	}

	askey = strings.TrimSpace(askey)
	scope = strings.TrimSpace(scope)
	host = strings.ToLower(strings.TrimSpace(host))

	var kept []AutoBlock
	removed := 0
	for _, b := range existing {
		match := (askey == "" || b.Askey == askey) &&
			(scope == "" || b.Scope == scope) &&
			(host == "" || b.Host == host) &&
			(strategy < 0 || b.Strategy == strategy)
		if match {
			removed++
			continue
		}
		kept = append(kept, b)
	}
	if removed == 0 {
		return 0, nil
	}
	if err := writeAutoBlockedTSV(path, kept); err != nil {
		return 0, err
	}
	return removed, nil
}

func sortAutoBlocks(items []AutoBlock) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Askey != items[j].Askey {
			return items[i].Askey < items[j].Askey
		}
		if items[i].Scope != items[j].Scope {
			return items[i].Scope < items[j].Scope
		}
		if items[i].Host != items[j].Host {
			return items[i].Host < items[j].Host
		}
		return items[i].Strategy < items[j].Strategy
	})
}

func writeAutoBlockedTSV(path string, items []AutoBlock) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	sortAutoBlocks(items)
	var buf bytes.Buffer
	buf.WriteString("# askey\tscope\thost\tstrategy\n")
	for _, b := range items {
		fmt.Fprintf(&buf, "%s\t%s\t%s\t%d\n", b.Askey, b.Scope, b.Host, b.Strategy)
	}
	if err := fsutil.AtomicWriteFile(path, buf.Bytes(), 0o644); err != nil {
		return err
	}
	fsutil.EnsureWritableByUser(path, "nobody", "daemon")
	return nil
}
