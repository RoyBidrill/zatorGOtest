package config

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Маркеры блоков стратегий в конфиге имеют вид `#Z2R_<NAME>_BEGIN` /
// `#Z2R_<NAME>_END` (допустимы ведущие пробелы), например:
//
//	#Z2R_AUTO_STANDARD_3_BEGIN … #Z2R_AUTO_STANDARD_3_END
//	#Z2R_FALLBACK_BEGIN … #Z2R_FALLBACK_END
const (
	markerPrefix   = "#Z2R_"
	markerBeginSfx = "_BEGIN"
	markerEndSfx   = "_END"
)

// Имена блоков, которые используют остальные части zator.
const (
	BlockAutoStandard  = "AUTO_STANDARD" // оболочка всех «стандартных» блоков
	BlockAuto          = "AUTO"          // оболочка блоков авторотации
	BlockTCP443        = "TCP443"
	BlockDNS           = "DNS"
	BlockFallbackTLS   = "FALLBACK"
	BlockFallbackHTTP  = "FALLBACK_HTTP"
	BlockWireGuard     = "WG"
	autoModeOnMarker   = "#Z2R_AUTO_MODE=1"
	autoModeOffMarker  = "#Z2R_AUTO_MODE=0"
	autoFallbackWasKey = "#Z2R_AUTO_FALLBACK_WAS="
	autoProfilesKey    = "#Z2R_AUTO_PROFILES="
	autoDirectKey      = "#Z2R_AUTO_DIRECT="
	autoBgProbeKey     = "#Z2R_AUTO_BG_PROBE="
)

// AllAutoProfiles — TCP/HTTP-профили, поддерживающие авторотацию (в порядке nfqws2).
var AllAutoProfiles = []int{1, 2, 3, 4, 9}

// DefaultAutoProfiles — профили авторотации по умолчанию (RKN/Custom, Discord TCP, HTTP 80).
// YouTube (P1) и Googlevideo (P2) по умолчанию используют собственные профили и локи.
var DefaultAutoProfiles = []int{3, 4, 9}

var allowedAutoProfileSet = map[int]bool{1: true, 2: true, 3: true, 4: true, 9: true}

var (
	beginMarkerRe = regexp.MustCompile(`^#Z2R_([A-Za-z0-9_]+)_BEGIN$`)
	standardIDRe  = regexp.MustCompile(`^#Z2R_AUTO_STANDARD_([A-Za-z0-9]+)_BEGIN$`)
	autoIDRe      = regexp.MustCompile(`^#Z2R_AUTO_([A-Za-z0-9]+)_BEGIN$`)
	strategyRe    = regexp.MustCompile(`strategy=([0-9]+)`)
)

// Block — блок строк между маркерами BEGIN/END.
type Block struct {
	Name  string   // имя без префикса и суффиксов, напр. "AUTO_STANDARD_3"
	Begin int      // индекс строки с маркером BEGIN
	End   int      // индекс строки с маркером END
	Lines []string // строки между маркерами (без самих маркеров)
}

// Text возвращает тело блока одной строкой (строки соединены "\n").
func (b Block) Text() string { return strings.Join(b.Lines, "\n") }

// MaxStrategy возвращает максимальное N среди вхождений `strategy=N` в теле блока.
func (b Block) MaxStrategy() int { return maxStrategyIn(b.Lines) }

func maxStrategyIn(lines []string) int {
	best := 0
	for _, ln := range lines {
		for _, m := range strategyRe.FindAllStringSubmatch(ln, -1) {
			if n, err := strconv.Atoi(m[1]); err == nil && n > best {
				best = n
			}
		}
	}
	return best
}

func beginMarker(name string) string { return markerPrefix + name + markerBeginSfx }
func endMarker(name string) string   { return markerPrefix + name + markerEndSfx }

// FindBlock ищет блок по имени (`AUTO_STANDARD_3`, `FALLBACK`, `DNS`, …).
// Берётся первая пара BEGIN/END; если END отсутствует, блок не найден.
func (c *Config) FindBlock(name string) (Block, bool) {
	begin, end := beginMarker(name), endMarker(name)
	b := -1
	for i, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if b < 0 {
			if t == begin {
				b = i
			}
			continue
		}
		if t == end {
			return Block{
				Name:  name,
				Begin: b,
				End:   i,
				Lines: append([]string(nil), c.lines[b+1:i]...),
			}, true
		}
	}
	return Block{}, false
}

// Blocks возвращает все корректные блоки в порядке их BEGIN-маркеров
// (вложенные блоки перечисляются отдельно).
func (c *Config) Blocks() []Block {
	var out []Block
	seen := map[string]bool{}
	for _, ln := range c.lines {
		m := beginMarkerRe.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		if b, ok := c.FindBlock(m[1]); ok {
			out = append(out, b)
		}
	}
	return out
}

// ReplaceBlockBody заменяет строки между маркерами блока name на body.
func (c *Config) ReplaceBlockBody(name string, body []string) error {
	b, ok := c.FindBlock(name)
	if !ok {
		return fmt.Errorf("%w: block %s", ErrNotFound, name)
	}
	c.spliceLines(b.Begin+1, b.End, body)
	return nil
}

// AutoStandardBlock возвращает блок `#Z2R_AUTO_STANDARD_<id>_BEGIN/END`.
func (c *Config) AutoStandardBlock(id string) (Block, bool) {
	return c.FindBlock("AUTO_STANDARD_" + id)
}

// AutoBlock возвращает блок авторотации `#Z2R_AUTO_<id>_BEGIN/END`.
func (c *Config) AutoBlock(id string) (Block, bool) {
	return c.FindBlock("AUTO_" + id)
}

// AutoStandardIDs возвращает id стандартных блоков в порядке появления
// (например 3, 1, 2, 4, 8, 3S, 9).
func (c *Config) AutoStandardIDs() []string { return c.collectIDs(standardIDRe, "") }

// AutoIDs возвращает id блоков авторотации (3, 4, 9).
func (c *Config) AutoIDs() []string { return c.collectIDs(autoIDRe, "STANDARD") }

func (c *Config) collectIDs(re *regexp.Regexp, skip string) []string {
	var ids []string
	seen := map[string]bool{}
	for _, ln := range c.lines {
		m := re.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil || m[1] == skip || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		ids = append(ids, m[1])
	}
	return ids
}

// AutoModeFlag возвращает значение маркера `#Z2R_AUTO_MODE=0|1`;
// ok=false, если маркера нет.
func (c *Config) AutoModeFlag() (on bool, ok bool) {
	for _, ln := range c.lines {
		switch strings.TrimRight(ln, " \t") {
		case autoModeOnMarker:
			return true, true
		case autoModeOffMarker:
			return false, true
		}
	}
	return false, false
}

// SetAutoModeFlag переключает маркер `#Z2R_AUTO_MODE`.
func (c *Config) SetAutoModeFlag(on bool) error {
	val := "0"
	if on {
		val = "1"
	}
	for i, ln := range c.lines {
		t := strings.TrimRight(ln, " \t")
		if t == autoModeOnMarker || t == autoModeOffMarker {
			c.lines[i] = "#Z2R_AUTO_MODE=" + val
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrNotFound, "#Z2R_AUTO_MODE marker")
}

var (
	autoBlockTCPLineRe = regexp.MustCompile(`^\s*(--skip\s+)?--filter-tcp=`)
	autoBlockSkipRe    = regexp.MustCompile(`^\s*--skip(\s+|$)`)
)

// NormalizeAutoProfiles фильтрует список по AllAutoProfiles, удаляет дубликаты
// и сортирует по возрастанию.
func NormalizeAutoProfiles(ids []int) []int {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(ids))
	out := make([]int, 0, len(ids))
	for _, id := range ids {
		if !allowedAutoProfileSet[id] || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Ints(out)
	return out
}

// FormatAutoProfiles форматирует нормализованный список профилей через запятую.
func FormatAutoProfiles(ids []int) string {
	norm := NormalizeAutoProfiles(ids)
	if len(norm) == 0 {
		return ""
	}
	parts := make([]string, len(norm))
	for i, id := range norm {
		parts[i] = strconv.Itoa(id)
	}
	return strings.Join(parts, ",")
}

// ParseAutoProfiles разбирает строку профилей ("3,4,9" или "1 3"), проверяя
// каждый ID на допустимость (AllAutoProfiles). Пустая строка даёт пустой срез.
func ParseAutoProfiles(s string) ([]int, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	if len(fields) == 0 {
		return nil, nil
	}
	ids := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || !allowedAutoProfileSet[n] {
			return nil, fmt.Errorf("%w: invalid auto profile %q", ErrInvalid, f)
		}
		ids = append(ids, n)
	}
	return NormalizeAutoProfiles(ids), nil
}

// AutoModeProfilesMarker читает значение маркера `#Z2R_AUTO_PROFILES=...`.
func (c *Config) AutoModeProfilesMarker() ([]int, bool) {
	for _, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if !strings.HasPrefix(t, autoProfilesKey) {
			continue
		}
		raw := strings.TrimPrefix(t, autoProfilesKey)
		ids, err := ParseAutoProfiles(raw)
		if err != nil {
			// Игнорируем невалидные токены, оставляя допустимые.
			var kept []int
			for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
				if n, nErr := strconv.Atoi(f); nErr == nil && allowedAutoProfileSet[n] {
					kept = append(kept, n)
				}
			}
			return NormalizeAutoProfiles(kept), true
		}
		return ids, true
	}
	return nil, false
}

// SetAutoModeProfilesMarker обновляет или вставляет маркер `#Z2R_AUTO_PROFILES=...`.
func (c *Config) SetAutoModeProfilesMarker(ids []int) error {
	norm := NormalizeAutoProfiles(ids)
	if len(norm) == 0 {
		return fmt.Errorf("%w: empty auto profiles", ErrInvalid)
	}
	valLine := autoProfilesKey + FormatAutoProfiles(norm)
	for i, ln := range c.lines {
		if strings.HasPrefix(strings.TrimSpace(ln), autoProfilesKey) {
			c.lines[i] = valLine
			return nil
		}
	}
	insertAt := -1
	for i, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, autoFallbackWasKey) {
			insertAt = i + 1
			break
		}
		if t == autoModeOnMarker || t == autoModeOffMarker {
			insertAt = i + 1
		}
	}
	if insertAt < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, "#Z2R_AUTO_MODE marker")
	}
	c.spliceLines(insertAt, insertAt, []string{valLine})
	return nil
}

// ActiveAutoProfiles возвращает список ID профилей (из AllAutoProfiles), которые
// прямо сейчас активны в авторотации (включён #Z2R_AUTO_MODE=1 и блок AUTO_<id> без --skip).
func (c *Config) ActiveAutoProfiles() []int {
	on, ok := c.AutoModeFlag()
	if !ok || !on {
		return nil
	}
	var out []int
	for _, id := range AllAutoProfiles {
		blk, ok := c.AutoBlock(strconv.Itoa(id))
		if !ok {
			continue
		}
		for _, ln := range blk.Lines {
			if strings.HasPrefix(strings.TrimSpace(ln), "#") {
				continue
			}
			if autoBlockTCPLineRe.MatchString(ln) && !autoBlockSkipRe.MatchString(ln) {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

// IsAutoProfileActive сообщает, перехвачен ли профиль id авторотацией сейчас.
func (c *Config) IsAutoProfileActive(id int) bool {
	for _, activeID := range c.ActiveAutoProfiles() {
		if activeID == id {
			return true
		}
	}
	return false
}

// AutoModeProfiles возвращает выбранные профили авторотации: из маркера
// #Z2R_AUTO_PROFILES, из активных блоков AUTO_<id> (для legacy-конфигов),
// либо DefaultAutoProfiles.
func (c *Config) AutoModeProfiles() []int {
	if ids, ok := c.AutoModeProfilesMarker(); ok && len(ids) > 0 {
		return ids
	}
	if active := c.ActiveAutoProfiles(); len(active) > 0 {
		return active
	}
	return append([]int(nil), DefaultAutoProfiles...)
}

// AutoDirectCheck сообщает, включена ли проверка прямого доступа (#0) перед
// перебором стратегий для общих профилей (по умолчанию true).
func (c *Config) AutoDirectCheck() bool {
	for _, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if !strings.HasPrefix(t, autoDirectKey) {
			continue
		}
		val := strings.TrimSpace(strings.TrimPrefix(t, autoDirectKey))
		return val != "0"
	}
	for _, id := range []string{"3", "9"} {
		blk, ok := c.AutoBlock(id)
		if !ok {
			continue
		}
		for _, ln := range blk.Lines {
			if strings.Contains(ln, ":direct_first=0") {
				return false
			}
		}
	}
	return true
}

// SetAutoDirectCheckMarker обновляет или вставляет маркер `#Z2R_AUTO_DIRECT=1|0`.
func (c *Config) SetAutoDirectCheckMarker(on bool) error {
	valLine := autoDirectKey + "0"
	if on {
		valLine = autoDirectKey + "1"
	}
	for i, ln := range c.lines {
		if strings.HasPrefix(strings.TrimSpace(ln), autoDirectKey) {
			c.lines[i] = valLine
			return nil
		}
	}
	insertAt := -1
	for i, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, autoProfilesKey) {
			insertAt = i + 1
			break
		}
		if strings.HasPrefix(t, autoFallbackWasKey) || t == autoModeOnMarker || t == autoModeOffMarker {
			insertAt = i + 1
		}
	}
	if insertAt < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, "#Z2R_AUTO_MODE marker")
	}
	c.spliceLines(insertAt, insertAt, []string{valLine})
	return nil
}

// AutoBgProbe возвращает состояние фонового активного подбора стратегий
// (по маркеру `#Z2R_AUTO_BG_PROBE=1|0`). При отсутствии маркера по умолчанию true.
func (c *Config) AutoBgProbe() bool {
	if c == nil {
		return true
	}
	for _, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if !strings.HasPrefix(t, autoBgProbeKey) {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(t, autoBgProbeKey))
		switch strings.ToLower(v) {
		case "0", "false", "off", "no":
			return false
		default:
			return true
		}
	}
	return true
}

// SetAutoBgProbeMarker обновляет или вставляет маркер `#Z2R_AUTO_BG_PROBE=1|0`.
func (c *Config) SetAutoBgProbeMarker(on bool) error {
	valLine := autoBgProbeKey + "0"
	if on {
		valLine = autoBgProbeKey + "1"
	}
	for i, ln := range c.lines {
		if strings.HasPrefix(strings.TrimSpace(ln), autoBgProbeKey) {
			c.lines[i] = valLine
			return nil
		}
	}
	insertAt := -1
	for i, ln := range c.lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, autoDirectKey) || strings.HasPrefix(t, autoProfilesKey) {
			insertAt = i + 1
			if strings.HasPrefix(t, autoDirectKey) {
				break
			}
			continue
		}
		if strings.HasPrefix(t, autoFallbackWasKey) || t == autoModeOnMarker || t == autoModeOffMarker {
			insertAt = i + 1
		}
	}
	if insertAt < 0 {
		return fmt.Errorf("%w: %s", ErrNotFound, "#Z2R_AUTO_MODE marker")
	}
	c.spliceLines(insertAt, insertAt, []string{valLine})
	return nil
}
