package config

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Редакторы режимов: порт backup_smart_set_* / config_set_auto_mode из CLI.
// Все они меняют только строки конфига (переключают `--skip`, порты, маркеры)
// и не пишут файл — вызывающий код сам вызывает Save.

var (
	skipStripRe    = regexp.MustCompile(`^(\s*)--skip(\s+|$)`)
	filterTCPAnyRe = regexp.MustCompile(`^\s*(--skip\s+)?--filter-tcp=`)
	filterWGRe     = regexp.MustCompile(`^\s*(--skip\s+)?--filter-l7=wireguard\s*$`)
	filterDNSRe    = regexp.MustCompile(`^\s*(--skip\s+)?--filter-udp=53\s*$`)
	filterGamesRe  = regexp.MustCompile(`^\s*(--skip\s+)?--filter-udp=1026`)
)

// UDPGamesPorts — диапазон портов игрового UDP (профиль 7).
const UDPGamesPorts = "1026-65531"

// setSkipPrefix добавляет (skip=true) или убирает `--skip` в начале строки.
func setSkipPrefix(line string, skip bool) string {
	has := skipStripRe.MatchString(line)
	switch {
	case skip && !has:
		trimmed := strings.TrimLeft(line, " \t")
		indent := line[:len(line)-len(trimmed)]
		return indent + "--skip " + trimmed
	case !skip && has:
		return skipStripRe.ReplaceAllString(line, "$1")
	}
	return line
}

// toggleSkipRange в строках [from, to) (кроме комментариев), подходящих под
// match, включает (enable) или выключает блок. Возвращает число совпадений.
func (c *Config) toggleSkipRange(from, to int, match *regexp.Regexp, enable bool) int {
	n := 0
	for i := from; i < to && i < len(c.lines); i++ {
		ln := c.lines[i]
		if strings.HasPrefix(strings.TrimSpace(ln), "#") || !match.MatchString(ln) {
			continue
		}
		c.lines[i] = setSkipPrefix(ln, !enable)
		n++
	}
	if n > 0 {
		c.reindex()
	}
	return n
}

// toggleSkipBlock применяет toggleSkipRange к телу блока name.
func (c *Config) toggleSkipBlock(name string, match *regexp.Regexp, enable bool) (int, error) {
	b, ok := c.FindBlock(name)
	if !ok {
		return 0, fmt.Errorf("%w: block %s", ErrNotFound, name)
	}
	n := c.toggleSkipRange(b.Begin+1, b.End, match, enable)
	if n == 0 {
		return 0, fmt.Errorf("%w: no filter line in block %s", ErrNotFound, name)
	}
	return n, nil
}

// SetPortToken добавляет или убирает токен в списке портов NFQWS2_PORTS_{TCP,UDP}
// (proto "tcp"|"udp"). Токен добавляется в конец списка.
func (c *Config) SetPortToken(proto, token string, present bool) error {
	name := "NFQWS2_PORTS_TCP"
	if proto == "udp" {
		name = "NFQWS2_PORTS_UDP"
	} else if proto != "tcp" {
		return fmt.Errorf("%w: proto %q", ErrInvalid, proto)
	}
	cur := c.GetDefault(name, "")
	var next string
	if present {
		next = CSVAdd(cur, token)
	} else {
		next = CSVRemove(cur, token)
	}
	if next == cur {
		return nil
	}
	return c.Set(name, next)
}

// AddUserPorts добавляет пользовательские порты в начало списка (левее якоря).
// Возвращает добавленные и пропущенные токены.
func (c *Config) AddUserPorts(proto string, tokens []string) (added, skipped []string, err error) {
	name := "NFQWS2_PORTS_TCP"
	if proto == "udp" {
		name = "NFQWS2_PORTS_UDP"
	} else if proto != "tcp" {
		return nil, nil, fmt.Errorf("%w: proto %q", ErrInvalid, proto)
	}
	cur := c.GetDefault(name, "")
	seen := make(map[string]struct{})
	for _, token := range strings.Split(cur, ",") {
		seen[token] = struct{}{}
	}
	var fresh []string
	for _, t := range tokens {
		if _, exists := seen[t]; t == "" || exists {
			skipped = append(skipped, t)
			continue
		}
		seen[t] = struct{}{}
		fresh = append(fresh, t)
		added = append(added, t)
	}
	if len(fresh) == 0 {
		return added, skipped, nil
	}
	next := strings.Join(fresh, ",")
	if cur != "" {
		next += "," + cur
	}
	return added, skipped, c.Set(name, next)
}

// RemoveUserPort убирает пользовательский порт (только левее якоря).
// found=false, если порта нет среди пользовательских.
func (c *Config) RemoveUserPort(proto, token string) (found bool, err error) {
	if proto != "tcp" && proto != "udp" {
		return false, fmt.Errorf("%w: proto %q", ErrInvalid, proto)
	}
	if !containsStr(c.PortsFor(proto).User, token) {
		return false, nil
	}
	name := "NFQWS2_PORTS_TCP"
	if proto == "udp" {
		name = "NFQWS2_PORTS_UDP"
	}
	cur := c.GetDefault(name, "")
	user := c.PortsFor(proto).User
	var keep []string
	for _, u := range user {
		if u != token {
			keep = append(keep, u)
		}
	}
	base := c.PortsFor(proto).Base
	parts := append(keep, nonEmpty(base)...)
	if strings.Join(parts, ",") == cur {
		return true, nil
	}
	return true, c.Set(name, strings.Join(parts, ","))
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// SetFallback включает/выключает безразборный режим (блоки FALLBACK и
// FALLBACK_HTTP): убирает или добавляет `--skip` перед `--filter-tcp=`.
func (c *Config) SetFallback(on bool) error {
	found := 0
	for _, name := range []string{BlockFallbackTLS, BlockFallbackHTTP} {
		if _, ok := c.FindBlock(name); !ok {
			continue
		}
		n, err := c.toggleSkipBlock(name, filterTCPAnyRe, on)
		if err != nil {
			continue
		}
		found += n
	}
	if found == 0 {
		return fmt.Errorf("%w: fallback blocks", ErrNotFound)
	}
	return nil
}

// SetWireGuard включает/выключает стратегию WireGuard (блок WG).
func (c *Config) SetWireGuard(on bool) error {
	_, err := c.toggleSkipBlock(BlockWireGuard, filterWGRe, on)
	return err
}

// SetDNSDesync включает/выключает антиспуф DNS (блок DNS + порт 53).
func (c *Config) SetDNSDesync(on bool) error {
	if _, err := c.toggleSkipBlock(BlockDNS, filterDNSRe, on); err != nil {
		return err
	}
	return c.SetPortToken("udp", DNSPorts, on)
}

// SetUDPGames включает/выключает игровой UDP (профиль 7: блок под заголовком
// «Стратегии для игрового UDP» + порты 1026-65531).
func (c *Config) SetUDPGames(on bool) error {
	start := -1
	for i, ln := range c.lines {
		if strings.Contains(ln, udpGamesHeader) {
			start = i
			break
		}
	}
	if start < 0 {
		return fmt.Errorf("%w: UDP games block", ErrNotFound)
	}
	end := len(c.lines)
	for i := start + 1; i < len(c.lines); i++ {
		if newLineRe.MatchString(c.lines[i]) {
			end = i
			break
		}
	}
	if c.toggleSkipRange(start+1, end, filterGamesRe, on) == 0 {
		return fmt.Errorf("%w: no filter line in UDP games block", ErrNotFound)
	}
	return c.SetPortToken("udp", UDPGamesPorts, on)
}

// SetHostlistAuto переключает MODE_FILTER между autohostlist и hostlist.
func (c *Config) SetHostlistAuto(auto bool) error {
	if auto {
		return c.Set("MODE_FILTER", "autohostlist")
	}
	return c.Set("MODE_FILTER", "hostlist")
}

// SetAutoMode включает/выключает авторотацию для текущего набора профилей
// (#Z2R_AUTO_PROFILES или DefaultAutoProfiles).
func (c *Config) SetAutoMode(on bool) error {
	return c.SetAutoModeProfiles(on, nil)
}

// SetAutoModeProfiles включает/выключает авторотацию с заданным набором
// профилей (если profiles != nil — сохраняет #Z2R_AUTO_PROFILES). При включении
// для P1/P2 на старых конфигах автоматически добавляет блоки #Z2R_AUTO_1/2.
func (c *Config) SetAutoModeProfiles(on bool, profiles []int) error {
	if err := c.SetAutoModeFlag(on); err != nil {
		return err
	}
	var targetList []int
	if profiles != nil {
		targetList = NormalizeAutoProfiles(profiles)
		if len(targetList) == 0 {
			return fmt.Errorf("%w: empty auto profiles", ErrInvalid)
		}
		if err := c.SetAutoModeProfilesMarker(targetList); err != nil {
			return err
		}
	} else {
		targetList = c.AutoModeProfiles()
	}
	selected := make(map[int]bool, len(targetList))
	for _, id := range targetList {
		selected[id] = true
	}
	if on {
		c.ensureAutoProfileBlocks(selected)
	}
	for _, id := range AllAutoProfiles {
		idStr := strconv.Itoa(id)
		enableAuto := on && selected[id]
		if blk, ok := c.AutoBlock(idStr); ok {
			if enableAuto {
				c.upgradeAutoBlockParams(id, blk)
			}
			c.toggleSkipRange(blk.Begin+1, blk.End, filterTCPAnyRe, enableAuto)
		}
		if id == 9 {
			// AUTO_STANDARD_9 принадлежит FALLBACK_HTTP и управляется безразборным режимом.
			continue
		}
		if blk, ok := c.AutoStandardBlock(idStr); ok {
			c.toggleSkipRange(blk.Begin+1, blk.End, filterTCPAnyRe, !enableAuto)
		}
		if id == 3 {
			if blk3S, ok := c.AutoStandardBlock("3S"); ok {
				c.toggleSkipRange(blk3S.Begin+1, blk3S.End, filterTCPAnyRe, !enableAuto)
			}
		}
	}
	c.reindex()
	return nil
}

func (c *Config) ensureAutoProfileBlocks(selected map[int]bool) {
	for _, id := range []int{1, 2} {
		if !selected[id] {
			continue
		}
		if _, ok := c.AutoBlock(strconv.Itoa(id)); ok {
			continue
		}
		b3, ok3 := c.AutoBlock("3")
		if !ok3 {
			continue
		}
		validator := extractAutoDesyncOpt(b3.Lines, "validator", "/opt/zator/lua/strategy-validator.sh")
		excludeSubstr := extractAutoDesyncOpt(b3.Lines, "exclude_substrings", "/opt/zator/lists/netrogat_substrings.txt")
		c.spliceLines(b3.Begin, b3.Begin, legacyAutoBlockLines(id, validator, excludeSubstr))
	}
}

func extractAutoDesyncOpt(lines []string, key, def string) string {
	needle := ":" + key + "="
	for _, ln := range lines {
		idx := strings.Index(ln, needle)
		if idx < 0 {
			continue
		}
		rest := ln[idx+len(needle):]
		if end := strings.IndexAny(rest, ": \t"); end >= 0 {
			rest = rest[:end]
		}
		if rest != "" {
			return rest
		}
	}
	return def
}

func (c *Config) upgradeAutoBlockParams(id int, blk Block) {
	idStr := strconv.Itoa(id)
	keyNeedle := ":key=" + idStr
	lockRepl := ":lock_successes=2:lock_tests=2:"
	if id == 9 {
		lockRepl = ":lock_successes=2:lock_tests=3:"
	}
	for i := blk.Begin + 1; i < blk.End; i++ {
		ln := c.lines[i]
		if !strings.Contains(ln, "circular_quality:") {
			continue
		}
		ln = strings.ReplaceAll(ln, ":fails=3:time=60:", ":fails=2:time=120:")
		ln = strings.ReplaceAll(ln, ":lock_successes=3:lock_tests=5:", lockRepl)
		if id != 2 && !strings.Contains(ln, ":nld=") && strings.Contains(ln, keyNeedle) {
			ln = strings.Replace(ln, keyNeedle, keyNeedle+":nld=2", 1)
		}
		c.lines[i] = ln
	}
	if id == 3 || id == 9 {
		c.syncDirectFirstParam(id, blk, c.AutoDirectCheck())
	}
}

func (c *Config) syncDirectFirstParam(_ int, blk Block, directOn bool) bool {
	val := "0"
	if directOn {
		val = "1"
	}
	param := ":direct_first=" + val
	changed := false
	for i := blk.Begin + 1; i < blk.End; i++ {
		ln := c.lines[i]
		if !strings.Contains(ln, "circular_quality:") {
			continue
		}
		updated := ln
		if strings.Contains(updated, ":direct_first=") {
			updated = strings.ReplaceAll(updated, ":direct_first=1", param)
			updated = strings.ReplaceAll(updated, ":direct_first=0", param)
		} else if pos := strings.Index(updated, "circular_quality:"); pos >= 0 {
			end := pos
			for end < len(updated) && updated[end] != ' ' && updated[end] != '\t' {
				end++
			}
			updated = updated[:end] + param + updated[end:]
		}
		if updated != ln {
			c.lines[i] = updated
			changed = true
		}
	}
	return changed
}

// EnsureAutoDirectCheck гарантирует наличие маркера #Z2R_AUTO_DIRECT и синхронного
// параметра :direct_first= в блоках AUTO_3 и AUTO_9 при автомиграции старого конфига.
func (c *Config) EnsureAutoDirectCheck() bool {
	if c == nil {
		return false
	}
	want := c.AutoDirectCheck()
	changed := false
	hasMarker := false
	for _, ln := range c.lines {
		if strings.HasPrefix(strings.TrimSpace(ln), autoDirectKey) {
			hasMarker = true
			break
		}
	}
	if !hasMarker {
		if err := c.SetAutoDirectCheckMarker(want); err == nil {
			changed = true
		}
	}
	for _, id := range []int{3, 9} {
		if blk, ok := c.AutoBlock(strconv.Itoa(id)); ok {
			if c.syncDirectFirstParam(id, blk, want) {
				changed = true
			}
		}
	}
	return changed
}

// SetAutoDirectCheck включает/выключает проверку прямого доступа (#0) перед
// перебором стратегий в общих профилях AUTO_3 и AUTO_9.
func (c *Config) SetAutoDirectCheck(on bool) error {
	if err := c.SetAutoDirectCheckMarker(on); err != nil {
		return err
	}
	for _, id := range []int{3, 9} {
		if blk, ok := c.AutoBlock(strconv.Itoa(id)); ok {
			c.syncDirectFirstParam(id, blk, on)
		}
	}
	return nil
}

func legacyAutoBlockLines(id int, validator, excludeSubstr string) []string {
	matchLine := "--hostlist=/opt/zator/extra_strats/TCP_YT_list.txt"
	extraOpts := ":nld=2"
	if id == 2 {
		matchLine = "--hostlist-domains=googlevideo.com"
		extraOpts = ":allow_nohost=1:soft_success_in=0:soft_success_bytes=65536"
	}
	idStr := strconv.Itoa(id)
	return []string{
		"#Z2R_AUTO_" + idStr + "_BEGIN",
		"--skip --filter-tcp=443 --filter-l7=tls",
		matchLine,
		"--hostlist-exclude=/opt/zator/lists/netrogat.txt",
		"--payload=tls_client_hello,http_req,http_reply,unknown,tls_server_hello,empty",
		"--out-range=-s34228",
		"--in-range=-s32768 --lua-desync=circular_quality:key=" + idStr + extraOpts +
			":fails=2:time=120:failure_detector=combined_failure_detector:success_detector=combined_success_detector:lock_successes=2:lock_tests=2:lock_rate=0.6:unlock_fails=3:validator=" +
			validator + ":exclude_substrings=" + excludeSubstr,
		"--import=z2r_tcp_tls_common",
		"#Z2R_AUTO_" + idStr + "_END",
		"",
		"--new",
		"",
	}
}

// SetRSTGuard включает/выключает RST-guard: при выключении активные строки с
// `--lua-desync=rst_guard_locked:key=` заменяются на `circular_locked:key=` с
// маркером `#Z2R_RST_GUARD_OFF` над строкой (чтобы профиль продолжал десинк);
// при включении — восстанавливаются обратно (также поддерживаются старые
// закомментированные `#...rst_guard_locked:key=` строки).
func (c *Config) SetRSTGuard(on bool) error {
	changed := 0
	var out []string
	if !on {
		out = make([]string, 0, len(c.lines))
		for _, ln := range c.lines {
			if !strings.HasPrefix(strings.TrimSpace(ln), "#") && strings.Contains(ln, rstGuardMarkerText) {
				if len(out) == 0 || strings.TrimSpace(out[len(out)-1]) != rstGuardOffMarker {
					out = append(out, rstGuardOffMarker)
				}
				out = append(out, strings.ReplaceAll(ln, rstGuardMarkerText, rstGuardCircularText))
				changed++
				continue
			}
			out = append(out, ln)
		}
	} else {
		out = make([]string, 0, len(c.lines))
		for i := 0; i < len(c.lines); i++ {
			ln := c.lines[i]
			if strings.TrimSpace(ln) == rstGuardOffMarker && i+1 < len(c.lines) {
				next := c.lines[i+1]
				if !strings.HasPrefix(strings.TrimSpace(next), "#") && strings.Contains(next, rstGuardCircularText) {
					out = append(out, strings.ReplaceAll(next, rstGuardCircularText, rstGuardMarkerText))
					i++
					changed++
					continue
				}
			}
			t := strings.TrimLeft(ln, " \t")
			if strings.HasPrefix(t, "#") && strings.Contains(t, rstGuardMarkerText) {
				out = append(out, strings.TrimLeft(strings.TrimPrefix(t, "#"), " \t"))
				changed++
				continue
			}
			out = append(out, ln)
		}
	}
	if changed > 0 {
		c.lines = out
		c.reindex()
		return nil
	}
	if enabled := c.RSTGuardText() == "включен"; enabled == on {
		return nil
	}
	return fmt.Errorf("%w: rst_guard lines", ErrNotFound)
}

// EnsureLuaInit оставляет ровно один lua-init с таким именем файла и
// приводит его путь к absPath. Возвращает true, если конфиг изменился.
func (c *Config) EnsureLuaInit(absPath string) (bool, error) {
	absPath = strings.TrimSpace(absPath)
	if absPath == "" {
		return false, fmt.Errorf("%w: empty lua-init path", ErrInvalid)
	}
	needle := "--lua-init=@" + absPath
	opt, ok := c.NFQWS2Opt()
	if !ok {
		return false, fmt.Errorf("%w: %s", ErrNotFound, OptVar)
	}
	lines := strings.Split(opt, "\n")
	out := make([]string, 0, len(lines)+1)
	base := path.Base(absPath)
	found, changed := false, false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "--lua-init=@") && path.Base(strings.TrimPrefix(t, "--lua-init=@")) == base {
			if found {
				changed = true
				continue
			}
			found = true
			if t != needle {
				changed = true
				out = append(out, needle)
			} else {
				out = append(out, ln)
			}
			continue
		}
		out = append(out, ln)
	}
	if !found {
		at := 0
		for i, ln := range out {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "--lua-init=") {
				at = i + 1
			}
		}
		out = append(out[:at], append([]string{needle}, out[at:]...)...)
		changed = true
	}
	if !changed {
		return false, nil
	}
	if err := c.SetNFQWS2Opt(strings.Join(out, "\n")); err != nil {
		return false, err
	}
	return true, nil
}

// SetReasm включает/выключает `--reasm-disable` в NFQWS2_OPT.
func (c *Config) SetReasm(on bool) error {
	opt, ok := c.NFQWS2Opt()
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotFound, OptVar)
	}
	lines := strings.Split(opt, "\n")
	out := make([]string, 0, len(lines)+1)
	for _, ln := range lines {
		if reasmDisableRe.MatchString(ln) {
			continue
		}
		out = append(out, ln)
	}
	if on {
		at := 0
		for i, ln := range out {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "--lua-init=") || strings.HasPrefix(t, "--blob=") {
				at = i + 1
				continue
			}
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			break
		}
		out = append(out[:at], append([]string{"--reasm-disable"}, out[at:]...)...)
	}
	return c.SetNFQWS2Opt(strings.Join(out, "\n"))
}
