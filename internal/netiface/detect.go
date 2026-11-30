// Package netiface определяет WAN/LAN интерфейсы для IFACE_WAN / IFACE_LAN
// в конфиге zapret2 (classic linux / Keenetic / Entware).
package netiface

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Info — текущие и рекомендуемые интерфейсы.
type Info struct {
	WAN       string `json:"wan"`
	LAN       string `json:"lan"`
	Suggested struct {
		WAN string `json:"wan"`
		LAN string `json:"lan"`
	} `json:"suggested"`
	Available []Iface `json:"available"`
	Source    string  `json:"source"` // route|bridge|manual|empty
}

// Iface — сетевой интерфейс, пригодный для выбора в UI.
type Iface struct {
	Name  string   `json:"name"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs,omitempty"`
	Kind  string   `json:"kind"` // wan_candidate|lan_candidate|other
}

// BindfixStatus описывает настроенный и вычисленный режим --bind-fix4/--bind-fix6
// для Keenetic PBR (маршрутизация политик доступа + несколько WAN).
type BindfixStatus struct {
	Mode      string `json:"mode"`
	Effective bool   `json:"effective"`
	Reason    string `json:"reason"`
	WANCount  int    `json:"wan_count"`
	PBRRules  bool   `json:"pbr_rules"`
}

// Detector читает sysfs/proc относительно Root (по умолчанию "/") и
// запускает ip (для тестов переопределяется через Run).
type Detector struct {
	Root string
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func (d Detector) root() string {
	if d.Root == "" {
		return "/"
	}
	return d.Root
}

func (d Detector) runIP(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if d.Run != nil {
		return d.Run(ctx, "ip", args...)
	}
	// В изолированном тестовом корне без мока Run не вызываем ip хоста.
	if d.Root != "" && d.Root != "/" {
		return nil, os.ErrNotExist
	}
	return exec.CommandContext(ctx, "ip", args...).Output()
}

// IsPlaceholder сообщает, что имя интерфейса является заглушкой install_easy (ANY/NONE).
func IsPlaceholder(name string) bool {
	return strings.EqualFold(name, "ANY") || strings.EqualFold(name, "NONE")
}

// NormalizeList нормализует список интерфейсов через пробел, убирая лишние пробелы и дубликаты.
func NormalizeList(v string) string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.Fields(v) {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return strings.Join(out, " ")
}

// MergeWAN объединяет текущий и автоопределённый списки WAN без сужения
// пользовательского списка (ручные туннели сохраняются, ANY/NONE удаляются).
func MergeWAN(cur, auto string) string {
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		for _, iface := range strings.Fields(raw) {
			if iface == "" || IsPlaceholder(iface) || seen[iface] {
				continue
			}
			seen[iface] = true
			out = append(out, iface)
		}
	}
	add(cur)
	add(auto)
	return strings.Join(out, " ")
}

// IsVirtualTunnel определяет виртуальный туннель (WireGuard/tun, ARPHRD_NONE = 65534).
func (d Detector) IsVirtualTunnel(iface string) bool {
	if iface == "" {
		return false
	}
	if b, err := os.ReadFile(filepath.Join(d.root(), "sys", "class", "net", iface, "type")); err == nil {
		return strings.TrimSpace(string(b)) == "65534"
	}
	out, err := d.runIP("-o", "link", "show", "dev", iface)
	if err != nil {
		return false
	}
	s := string(out)
	return strings.Contains(s, "link/none") || strings.Contains(s, "link/[65534]")
}

// DetectDefaultWANs определяет все WAN-интерфейсы default-маршрутов для family (4 или 6)
// по main и таблицам политик доступа (ip route show default + table all), исключая lo
// и виртуальные туннели ARPHRD_NONE.
func (d Detector) DetectDefaultWANs(family int) ([]string, error) {
	famFlag := "-4"
	if family == 6 {
		famFlag = "-6"
	}
	var out []string
	seen := map[string]bool{}
	parseOutput := func(raw []byte) {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			hasDefault := false
			for _, tok := range fields {
				if tok == "default" {
					hasDefault = true
					break
				}
			}
			if !hasDefault {
				continue
			}
			for i := 0; i < len(fields)-1; i++ {
				if fields[i] != "dev" {
					continue
				}
				dev := fields[i+1]
				if dev == "" || dev == "lo" || IsPlaceholder(dev) || seen[dev] {
					break
				}
				seen[dev] = true
				if !d.IsVirtualTunnel(dev) {
					out = append(out, dev)
				}
				break
			}
		}
	}

	outMain, errMain := d.runIP(famFlag, "route", "show", "default")
	if errMain == nil {
		parseOutput(outMain)
	}
	outAll, errAll := d.runIP(famFlag, "route", "show", "table", "all")
	if errAll == nil {
		parseOutput(outAll)
	}
	if len(out) > 0 {
		return out, nil
	}
	if family != 6 {
		if dev, err := d.DefaultRouteDev(); err == nil && dev != "" && dev != "lo" && !IsPlaceholder(dev) {
			if !d.IsVirtualTunnel(dev) {
				return []string{dev}, nil
			}
		}
	}
	if errMain != nil && errAll != nil {
		return nil, fmt.Errorf("netiface: no default route (%v)", errMain)
	}
	return nil, fmt.Errorf("netiface: no default route")
}

// HasPBRFwmarkRules проверяет наличие fwmark-правил маршрутизации в таблицы != main/254.
func (d Detector) HasPBRFwmarkRules() bool {
	for _, fam := range []string{"-4", "-6"} {
		out, err := d.runIP(fam, "rule", "show")
		if err != nil {
			continue
		}
		if hasNonMainFwmarkRule(string(out)) {
			return true
		}
	}
	return false
}

func hasNonMainFwmarkRule(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		hasFwmark := false
		hasCustomLookup := false
		for i, f := range fields {
			if f == "fwmark" {
				hasFwmark = true
			}
			if f == "lookup" && i+1 < len(fields) {
				tbl := fields[i+1]
				if tbl != "main" && tbl != "254" {
					hasCustomLookup = true
				}
			}
		}
		if hasFwmark && hasCustomLookup {
			return true
		}
	}
	return false
}

// EvalBindfix вычисляет состояние Keenetic PBR bind-fix по контракту zator 1.6.1.
func EvalBindfix(mode, ifaceWAN string, pbrRules bool) BindfixStatus {
	st := BindfixStatus{
		Mode:     normalizeBindfixMode(mode),
		WANCount: len(strings.Fields(ifaceWAN)),
		PBRRules: pbrRules,
	}
	switch st.Mode {
	case "0":
		st.Effective = false
		st.Reason = "отключено вручную (0)"
	case "1":
		st.Effective = true
		st.Reason = "включено вручную (1)"
	default:
		switch {
		case st.WANCount >= 2 && pbrRules:
			st.Effective = true
			st.Reason = "2+ WAN и fwmark PBR в ip rule"
		case st.WANCount >= 2:
			st.Effective = true
			st.Reason = "2+ WAN в IFACE_WAN"
		case pbrRules:
			st.Effective = true
			st.Reason = "fwmark-правило в ip rule"
		default:
			st.Effective = false
			st.Reason = "1 WAN без fwmark PBR"
		}
	}
	return st
}

func normalizeBindfixMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "off", "no", "false":
		return "0"
	case "1", "on", "yes", "true":
		return "1"
	default:
		return "auto"
	}
}

// List возвращает интерфейсы из /sys/class/net (без lo).
func (d Detector) List() ([]Iface, error) {
	dir := filepath.Join(d.root(), "sys", "class", "net")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	wanHints := map[string]bool{}
	if w4, err := d.DetectDefaultWANs(4); err == nil {
		for _, w := range w4 {
			wanHints[w] = true
		}
	}
	if w6, err := d.DetectDefaultWANs(6); err == nil {
		for _, w := range w6 {
			wanHints[w] = true
		}
	}
	out := make([]Iface, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if name == "" || name == "lo" {
			continue
		}
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || !fi.IsDir() {
			continue
		}
		if isNoiseIface(name) {
			continue
		}
		inf := Iface{Name: name, Up: linkIsUp(filepath.Join(dir, name)), Addrs: ipv4Addrs(name)}
		switch {
		case wanHints[name]:
			inf.Kind = "wan_candidate"
		case isLANName(name) || hasPrivateIPv4(inf.Addrs):
			inf.Kind = "lan_candidate"
		default:
			inf.Kind = "other"
		}
		out = append(out, inf)
	}
	return out, nil
}

// DefaultRouteDev — устройство default-маршрута из /proc/net/route.
func (d Detector) DefaultRouteDev() (string, error) {
	f, err := os.Open(filepath.Join(d.root(), "proc", "net", "route"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return "", fmt.Errorf("netiface: empty route table")
	}
	bestMetric := int(^uint(0) >> 1)
	best := ""
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		// Iface Destination Gateway Flags RefCnt Use Metric Mask
		if fields[1] != "00000000" {
			continue
		}
		metric := 0
		fmt.Sscanf(fields[6], "%d", &metric)
		iface := fields[0]
		if iface == "" || iface == "*" {
			continue
		}
		if best == "" || metric < bestMetric {
			best = iface
			bestMetric = metric
		}
	}
	if best == "" {
		return "", fmt.Errorf("netiface: no default route")
	}
	return best, nil
}

// DetectWANLANEx подбирает списки WAN IPv4/IPv6 (default routes во всех таблицах)
// и LAN (bridge / private IPv4).
func (d Detector) DetectWANLANEx() (wan4, wan6, lan, source string, err error) {
	w4s, err4 := d.DetectDefaultWANs(4)
	if len(w4s) == 0 {
		if err4 == nil {
			err4 = fmt.Errorf("netiface: no default route")
		}
		return "", "", "", "", err4
	}
	w6s, _ := d.DetectDefaultWANs(6)
	wan4 = strings.Join(w4s, " ")
	wan6 = strings.Join(w6s, " ")

	wanSet := make(map[string]bool, len(w4s))
	for _, w := range w4s {
		wanSet[w] = true
	}

	list, listErr := d.List()
	if listErr != nil {
		return wan4, wan6, "", "route", nil
	}
	// 1) явные bridge-имена
	for _, pref := range []string{"br0", "br-lan", "br1", "bridge0"} {
		for _, inf := range list {
			if inf.Name == pref && !wanSet[inf.Name] {
				return wan4, wan6, pref, "bridge", nil
			}
		}
	}
	// 2) любой lan_candidate с private IP
	for _, inf := range list {
		if wanSet[inf.Name] {
			continue
		}
		if inf.Kind == "lan_candidate" && hasPrivateIPv4(inf.Addrs) {
			return wan4, wan6, inf.Name, "bridge", nil
		}
	}
	// 3) любой up с private IP
	for _, inf := range list {
		if wanSet[inf.Name] || !inf.Up {
			continue
		}
		if hasPrivateIPv4(inf.Addrs) {
			return wan4, wan6, inf.Name, "route", nil
		}
	}
	return wan4, wan6, "", "route", nil
}

// DetectWANLAN подбирает WAN (default route / multi-WAN) и LAN (bridge / private IPv4).
func (d Detector) DetectWANLAN() (wan, lan, source string, err error) {
	wan4, _, lan, source, err := d.DetectWANLANEx()
	return wan4, lan, source, err
}

func linkIsUp(sysPath string) bool {
	b, err := os.ReadFile(filepath.Join(sysPath, "operstate"))
	if err != nil {
		return false
	}
	s := strings.TrimSpace(string(b))
	return s == "up" || s == "unknown"
}

func ipv4Addrs(iface string) []string {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		out = append(out, ipNet.String())
	}
	return out
}

func hasPrivateIPv4(addrs []string) bool {
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a)
		if err != nil {
			ip = net.ParseIP(a)
		}
		if ip == nil {
			continue
		}
		if ip.IsPrivate() {
			return true
		}
	}
	return false
}

// DetectLANIPv4 mirrors the WebUI launcher: prefer the router bridge address,
// then a private IPv4 on another interface, and finally any non-loopback IPv4.
func DetectLANIPv4() string {
	for _, name := range []string{"br-lan", "br0"} {
		if ip := interfaceIPv4(name); ip != "" {
			return ip
		}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var fallback string
	for _, iface := range interfaces {
		if iface.Name == "lo" || iface.Flags&net.FlagUp == 0 {
			continue
		}
		for _, ip := range interfaceIPv4s(iface) {
			if ip.IsPrivate() {
				return ip.String()
			}
			if fallback == "" && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				fallback = ip.String()
			}
		}
	}
	return fallback
}

func interfaceIPv4(name string) string {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	ips := interfaceIPv4s(*iface)
	if len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func interfaceIPv4s(iface net.Interface) []net.IP {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var ips []net.IP
	for _, addr := range addrs {
		var ip net.IP
		switch value := addr.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			ips = append(ips, ip4)
		}
	}
	return ips
}

func isLANName(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "br") ||
		strings.HasPrefix(n, "lan") ||
		n == "bridge0"
}

// isNoiseIface отсекает виртуальные/служебные ifaces Keenetic и Linux,
// которые не должны попадать в выпадающий список WAN/LAN.
func isNoiseIface(name string) bool {
	n := strings.ToLower(name)
	prefixes := []string{
		"ra", "apcli", "sit", "gre", "gretap", "erspan", "ip6erspan",
		"ip6gre", "ip6gretap", "ip6tnl", "ip_vti", "ip6_vti", "tunl",
		"ipip", "tun", "tap", "dummy", "xfrm", "nwg", "ezcfg", "ifb",
		"teql", "veth",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	switch n {
	case "sstp-br-link", "sstp-bridge", "sstp-peer-link":
		return true
	}
	if strings.HasPrefix(n, "sstp-") {
		return true
	}
	return false
}

// ValidName — безопасное имя интерфейса для записи в config.
func ValidName(name string) bool {
	if name == "" || len(name) > 64 || IsPlaceholder(name) {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

// ValidList — один или несколько имён через пробел.
func ValidList(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	for _, p := range strings.Fields(v) {
		if !ValidName(p) {
			return false
		}
	}
	return true
}
