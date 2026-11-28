package metrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type rawCPUStat struct {
	total   uint64
	idle    uint64
	softirq uint64
	numCPU  int
	btime   int64
}

type rawNetDev struct {
	name      string
	rxBytes   uint64
	rxPackets uint64
	rxDrops   uint64
	txBytes   uint64
	txPackets uint64
	txDrops   uint64
}

type rawProcStat struct {
	ticks     uint64
	startTick uint64
}

type rawNFQRow struct {
	qnum         int
	peerPID      int
	queueLen     int
	queueDropped uint64
	userDropped  uint64
	idSequence   uint64
}

// deltaU64 вычисляет прирост монотонного счётчика с учётом 32-битного переполнения.
// При сбросе счётчика (например, рестарт процесса или пересоздание интерфейса) возвращает (0, false).
func deltaU64(prev, cur uint64) (uint64, bool) {
	if cur >= prev {
		return cur - prev, true
	}
	const u32Max = uint64(0xffffffff)
	if prev <= u32Max && cur <= u32Max {
		wrap := (uint64(1) << 32) - prev + cur
		if wrap < (uint64(1) << 31) {
			return wrap, true
		}
	}
	return 0, false
}

func parseProcStat(data []byte) (rawCPUStat, bool) {
	var out rawCPUStat
	var found bool
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "cpu "):
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			var vals [8]uint64
			for i := 1; i < len(fields) && i-1 < len(vals); i++ {
				v, err := strconv.ParseUint(fields[i], 10, 64)
				if err != nil {
					v = 0
				}
				vals[i-1] = v
				out.total += v
			}
			out.idle = vals[3] + vals[4] // idle + iowait
			out.softirq = vals[6]
			found = true
		case strings.HasPrefix(line, "cpu") && len(line) > 3 && line[3] >= '0' && line[3] <= '9':
			out.numCPU++
		case strings.HasPrefix(line, "btime "):
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if bt, err := strconv.ParseInt(fields[1], 10, 64); err == nil && bt > 0 {
					out.btime = bt
				}
			}
		}
	}
	if out.numCPU == 0 && found {
		out.numCPU = 1
	}
	return out, found
}

func parseLoadavg(data []byte) (l1, l5, l15 float64, ok bool) {
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	v1, err1 := strconv.ParseFloat(fields[0], 64)
	v5, err2 := strconv.ParseFloat(fields[1], 64)
	v15, err3 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return v1, v5, v15, true
}

func parseMeminfo(data []byte) (totalB, usedB, availB, swapTotalB, swapUsedB uint64, ok bool) {
	kv := make(map[string]uint64, 16)
	for _, line := range strings.Split(string(data), "\n") {
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		fields := strings.Fields(line[idx+1:])
		if len(fields) == 0 {
			continue
		}
		v, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		kv[key] = v * 1024
	}
	totalB = kv["MemTotal"]
	if totalB == 0 {
		return 0, 0, 0, 0, 0, false
	}
	var hasAvail bool
	if availB, hasAvail = kv["MemAvailable"]; !hasAvail {
		availB = kv["MemFree"] + kv["Buffers"] + kv["Cached"]
	}
	if availB > totalB {
		availB = totalB
	}
	usedB = totalB - availB
	swapTotalB = kv["SwapTotal"]
	swapFree := kv["SwapFree"]
	if swapTotalB > swapFree {
		swapUsedB = swapTotalB - swapFree
	}
	return totalB, usedB, availB, swapTotalB, swapUsedB, true
}

func parseNetDev(data []byte) ([]rawNetDev, bool) {
	lines := strings.Split(string(data), "\n")
	if len(lines) < 3 {
		return nil, false
	}
	out := make([]rawNetDev, 0, len(lines))
	for _, line := range lines[2:] {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		if name == "" || isNoiseMetricsIface(name) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 12 {
			continue
		}
		parse := func(idx int) uint64 {
			v, _ := strconv.ParseUint(fields[idx], 10, 64)
			return v
		}
		out = append(out, rawNetDev{
			name:      name,
			rxBytes:   parse(0),
			rxPackets: parse(1),
			rxDrops:   parse(3),
			txBytes:   parse(8),
			txPackets: parse(9),
			txDrops:   parse(11),
		})
	}
	return out, true
}

func isNoiseMetricsIface(name string) bool {
	n := strings.ToLower(name)
	if n == "lo" {
		return true
	}
	switch n {
	case "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "teql0":
		return true
	}
	for _, p := range []string{"ifb", "teql", "ezcfg", "dummy", "veth"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func ifaceKind(name string, wanSet, lanSet map[string]struct{}) string {
	if _, ok := wanSet[name]; ok {
		return "wan"
	}
	if _, ok := lanSet[name]; ok {
		return "lan"
	}
	n := strings.ToLower(name)
	for _, p := range []string{"wg", "tun", "tap", "ppp", "nwg", "ovpn", "tailscale", "sstp"} {
		if strings.HasPrefix(n, p) {
			return "vpn"
		}
	}
	if strings.HasPrefix(n, "br") || strings.HasPrefix(n, "lan") {
		return "lan"
	}
	return "other"
}

func readIfaceUp(sysRoot, name string) bool {
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	b, err := os.ReadFile(filepath.Join(sysRoot, "class", "net", name, "operstate"))
	if err != nil {
		return false
	}
	s := strings.TrimSpace(string(b))
	return s == "up" || s == "unknown"
}

func parsePidStat(data []byte) (rawProcStat, bool) {
	s := string(data)
	lastParen := strings.LastIndexByte(s, ')')
	if lastParen < 0 || lastParen+1 >= len(s) {
		return rawProcStat{}, false
	}
	fields := strings.Fields(s[lastParen+1:])
	// fields[0] = state (proc field #3); utime=#14 (idx 11), stime=#15 (idx 12), starttime=#22 (idx 19)
	if len(fields) <= 19 {
		return rawProcStat{}, false
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	start, err3 := strconv.ParseUint(fields[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return rawProcStat{}, false
	}
	return rawProcStat{ticks: utime + stime, startTick: start}, true
}

func parsePidStatusRSS(data []byte) uint64 {
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line[len("VmRSS:"):])
		if len(fields) == 0 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0
		}
		return kb * 1024
	}
	return 0
}

func parseNfnetlinkQueue(data []byte) ([]rawNFQRow, bool) {
	lines := strings.Split(string(data), "\n")
	var out []rawNFQRow
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 8 {
			continue
		}
		qnum, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		peerPID, _ := strconv.Atoi(fields[1])
		qlen, _ := strconv.Atoi(fields[2])
		qDrop, _ := strconv.ParseUint(fields[5], 10, 64)
		uDrop, _ := strconv.ParseUint(fields[6], 10, 64)
		idSeq, _ := strconv.ParseUint(fields[7], 10, 64)
		out = append(out, rawNFQRow{
			qnum:         qnum,
			peerPID:      peerPID,
			queueLen:     qlen,
			queueDropped: qDrop,
			userDropped:  uDrop,
			idSequence:   idSeq,
		})
	}
	return out, true
}

func parseInt64File(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
