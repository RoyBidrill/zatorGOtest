package config

import (
	"fmt"
	"regexp"
	"strings"
)

var ifaceAssignRe = regexp.MustCompile(`^[ \t]*#?[ \t]*(IFACE_(?:LAN|WAN|WAN6))=(.*)$`)

// IfaceLAN / IfaceWAN / KeeneticBindfixVar — имена переменных конфига.
const (
	IfaceLAN           = "IFACE_LAN"
	IfaceWAN           = "IFACE_WAN"
	IfaceWAN6          = "IFACE_WAN6"
	KeeneticBindfixVar = "Z2R_KEENETIC_BINDFIX"
)

func validIfaceVarName(name string) bool {
	return name == IfaceLAN || name == IfaceWAN || name == IfaceWAN6
}

// GetIface возвращает значение IFACE_* без кавычек и хвостовых комментариев;
// побеждает последнее активное присваивание (как при shell source конфига).
func (c *Config) GetIface(name string) (string, bool) {
	if c == nil {
		return "", false
	}
	for i := len(c.entries) - 1; i >= 0; i-- {
		e := c.entries[i]
		if e.name != name {
			continue
		}
		raw := strings.TrimSpace(c.raw(e))
		var val string
		if strings.HasPrefix(raw, `"`) || strings.HasPrefix(raw, `'`) {
			val = unquote(raw)
		} else {
			if idx := strings.IndexByte(raw, '#'); idx >= 0 {
				raw = raw[:idx]
			}
			val = unquote(strings.TrimSpace(raw))
		}
		return strings.Join(strings.Fields(val), " "), true
	}
	return "", false
}

// SetIface записывает IFACE_LAN/WAN/WAN6, схлопывая дубли активных строк этой
// переменной и раскомментируя шаблон `#IFACE_...`, если активной строки нет.
func (c *Config) SetIface(name, value string) error {
	if !validIfaceVarName(name) {
		return fmt.Errorf("%w: %s", ErrInvalid, name)
	}
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return fmt.Errorf("%w: empty %s", ErrInvalid, name)
	}
	if strings.ContainsAny(value, "\r\n\"\\`$;&|<>()*'?") {
		return fmt.Errorf("%w: value of %s", ErrInvalid, name)
	}
	for _, tok := range strings.Fields(value) {
		if strings.EqualFold(tok, "ANY") || strings.EqualFold(tok, "NONE") {
			return fmt.Errorf("%w: placeholder %q in %s", ErrInvalid, tok, name)
		}
	}
	line := name + "=" + quoteIfNeeded(value)

	// 1) Активные присваивания: заменяем первое, удаляем дубли.
	var matches []entry
	for _, e := range c.entries {
		if e.name == name {
			matches = append(matches, e)
		}
	}
	if len(matches) > 0 {
		for i := len(matches) - 1; i >= 1; i-- {
			c.spliceLines(matches[i].start, matches[i].end+1, nil)
		}
		e := matches[0]
		c.spliceLines(e.start, e.end+1, []string{line})
		return nil
	}

	// 2) Закомментированный шаблон той же переменной.
	for i, ln := range c.lines {
		m := ifaceAssignRe.FindStringSubmatch(ln)
		if m == nil || m[1] != name {
			continue
		}
		c.spliceLines(i, i+1, []string{line})
		return nil
	}

	// 3) Вставка рядом с блоком IFACE_* комментариев.
	if idx := c.findIfaceAnchor(); idx >= 0 {
		c.spliceLines(idx, idx, []string{line})
		return nil
	}
	return c.Set(name, quoteIfNeeded(value))
}

// UnsetIface комментирует активные присваивания IFACE_* (и убирает дубли),
// чтобы переменная перестала задаваться (например, сброс IFACE_WAN6 к наследованию IFACE_WAN).
func (c *Config) UnsetIface(name string) error {
	if !validIfaceVarName(name) {
		return fmt.Errorf("%w: %s", ErrInvalid, name)
	}
	var matches []entry
	for _, e := range c.entries {
		if e.name == name {
			matches = append(matches, e)
		}
	}
	if len(matches) == 0 {
		return nil
	}
	for i := len(matches) - 1; i >= 1; i-- {
		c.spliceLines(matches[i].start, matches[i].end+1, nil)
	}
	e := matches[0]
	trimmed := strings.TrimLeft(c.lines[e.start], " \t")
	c.spliceLines(e.start, e.end+1, []string{"#" + trimmed})
	return nil
}

// SetWANIfaces записывает IFACE_LAN, IFACE_WAN и (только при непустом wan6) IFACE_WAN6.
// В отличие от старого поведения, IPv4 WAN больше не копируется автоматически в IFACE_WAN6.
func (c *Config) SetWANIfaces(lan, wan4, wan6 string) error {
	if lan != "" {
		if err := c.SetIface(IfaceLAN, lan); err != nil {
			return err
		}
	}
	if wan4 != "" {
		if err := c.SetIface(IfaceWAN, wan4); err != nil {
			return err
		}
	}
	if wan6 != "" {
		if err := c.SetIface(IfaceWAN6, wan6); err != nil {
			return err
		}
	}
	return nil
}

// SetIfaces задаёт LAN и WAN без автоматического дублирования WAN в IFACE_WAN6.
func (c *Config) SetIfaces(lan, wan string) error {
	return c.SetWANIfaces(lan, wan, "")
}

// NeedsIfaceAutodetect — true, если IFACE_LAN/WAN не заданы, пусты или содержат шаблон eth0/eth1 / ANY / NONE.
func (c *Config) NeedsIfaceAutodetect() bool {
	lan, lanOK := c.GetIface(IfaceLAN)
	wan, wanOK := c.GetIface(IfaceWAN)
	if !lanOK || !wanOK {
		return true
	}
	lan, wan = strings.TrimSpace(lan), strings.TrimSpace(wan)
	if lan == "" || wan == "" {
		return true
	}
	for _, tok := range strings.Fields(lan) {
		if strings.EqualFold(tok, "ANY") || strings.EqualFold(tok, "NONE") {
			return true
		}
	}
	for _, tok := range strings.Fields(wan) {
		if strings.EqualFold(tok, "ANY") || strings.EqualFold(tok, "NONE") {
			return true
		}
	}
	// Типичный шаблон из config.default — почти наверняка неверный на Keenetic.
	if (lan == "eth0" && wan == "eth1") || (lan == "eth1" && wan == "eth0") {
		return true
	}
	return false
}

// NormalizeKeeneticBindfix нормализует режим Z2R_KEENETIC_BINDFIX к "auto", "1" или "0".
func NormalizeKeeneticBindfix(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "auto":
		return "auto", true
	case "1", "on", "yes", "true":
		return "1", true
	case "0", "off", "no", "false":
		return "0", true
	default:
		return "", false
	}
}

// KeeneticBindfixMode возвращает настроенный режим Z2R_KEENETIC_BINDFIX ("auto" по умолчанию).
func (c *Config) KeeneticBindfixMode() string {
	if c == nil {
		return "auto"
	}
	raw, ok := c.Get(KeeneticBindfixVar)
	if !ok {
		return "auto"
	}
	if norm, valid := NormalizeKeeneticBindfix(raw); valid {
		return norm
	}
	return "auto"
}

// SetKeeneticBindfix записывает Z2R_KEENETIC_BINDFIX=auto|1|0 в конфиг (создаёт строку,
// если её ещё нет в живом конфиге).
func (c *Config) SetKeeneticBindfix(mode string) error {
	norm, ok := NormalizeKeeneticBindfix(mode)
	if !ok {
		return fmt.Errorf("%w: %s=%q", ErrInvalid, KeeneticBindfixVar, mode)
	}
	if c.Has(KeeneticBindfixVar) {
		return c.Set(KeeneticBindfixVar, norm)
	}
	for _, anchor := range []string{"POLICY_EXCLUDE", "POLICY_MARK", "POLICY_NAME"} {
		if e, found := c.find(anchor); found {
			c.spliceLines(e.end+1, e.end+1, []string{KeeneticBindfixVar + "=" + norm})
			return nil
		}
	}
	return c.Set(KeeneticBindfixVar, norm)
}

func (c *Config) findIfaceAnchor() int {
	for i, ln := range c.lines {
		if strings.Contains(ln, "IFACE_LAN") || strings.Contains(ln, "IFACE_WAN") {
			return i
		}
	}
	return -1
}

func quoteIfNeeded(v string) string {
	if strings.ContainsAny(v, " \t") {
		return `"` + v + `"`
	}
	return v
}
