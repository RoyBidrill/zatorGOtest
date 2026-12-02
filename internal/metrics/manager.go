package metrics

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/platform"
	"github.com/AloofLibra/zator/internal/service"
)

const (
	historyCap        = 60
	leaseTouchMinStep = 5 * time.Second
	minSampleStep     = 800 * time.Millisecond
	idleSleepTimeout  = 15 * time.Second
	userHZ            = 100
)

// Config задаёт зависимости и начальные настройки Manager.
type Config struct {
	Paths            paths.Paths
	Platform         platform.Platform
	Mode             string
	IntervalSec      int
	BgHistory        bool
	AuthRequired     func() bool
	ProcRoot         string
	SysRoot          string
	TmpFSPath        string
	FlashFSPath      string
	LiveAutoLocked   string
	BackupAutoLocked string
	Now              func() time.Time
	SelfPID          int
	Statfs           func(path string) (freeB, totalB uint64, ok bool)
	ReadMemLimit     func() int64
	QNum             int
}

type prevNetSample struct {
	rxBytes   uint64
	txBytes   uint64
	rxPackets uint64
	txPackets uint64
}

// Manager собирает системные, сетевые и DPI-метрики по требованию или в фоне.
type Manager struct {
	mu sync.Mutex

	paths            paths.Paths
	platform         platform.Platform
	procRoot         string
	sysRoot          string
	tmpFSPath        string
	flashFSPath      string
	liveAutoLocked   string
	backupAutoLocked string
	authRequired     func() bool
	now              func() time.Time
	selfPID          int
	statfs           func(string) (uint64, uint64, bool)
	readMemLimit     func() int64
	defaultQNum      int

	defaultMode     string
	defaultInterval int
	mode            string
	effectiveMode   string
	intervalSec     int
	bgHistory       bool

	history    []HistoryPoint
	lastSnap   *Snapshot
	lastSample time.Time
	lastAccess time.Time
	lastLease  time.Time

	hasPrevCPU bool
	prevCPU    rawCPUStat

	prevSampleTime time.Time
	prevNet        map[string]prevNetSample

	hasPrevZator bool
	prevZator    rawProcStat

	cachedNfqPID int
	hasPrevNfq   bool
	prevNfqProc  rawProcStat

	hasPrevNFQ  bool
	prevNFQSeq  uint64
	prevNFQPeer int

	wanNoNFQStreak int
	lastOpts       CollectOptions

	bgStop chan struct{}
	bgDone chan struct{}
}

// NewManager создаёт менеджер метрик с адаптивными настройками по умолчанию.
func NewManager(cfg Config) *Manager {
	procRoot := cfg.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	sysRoot := cfg.SysRoot
	if sysRoot == "" {
		sysRoot = "/sys"
	}
	tmpFS := cfg.TmpFSPath
	if tmpFS == "" {
		tmpFS = "/tmp"
	}
	flashFS := cfg.FlashFSPath
	if flashFS == "" {
		flashFS = cfg.Paths.ZatorRoot
	}
	liveAuto := cfg.LiveAutoLocked
	if liveAuto == "" {
		liveAuto = paths.LiveAutoLockedTSV()
	}
	backupAuto := cfg.BackupAutoLocked
	if backupAuto == "" {
		backupAuto = cfg.Paths.AutoLockedTSV
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	selfPID := cfg.SelfPID
	if selfPID == 0 {
		selfPID = os.Getpid()
	}
	statfsFn := cfg.Statfs
	if statfsFn == nil {
		statfsFn = statfsUsage
	}
	memLimitFn := cfg.ReadMemLimit
	if memLimitFn == nil {
		memLimitFn = func() int64 { return debug.SetMemoryLimit(-1) }
	}
	qnum := cfg.QNum
	if qnum == 0 {
		qnum = 300
	}

	meminfo := readProcMeminfo(procRoot)
	defMode := ComputeDefaultMode(meminfo, cfg.Platform.Arch)
	defInterval := ComputeDefaultInterval(meminfo, cfg.Platform.Arch)
	effMode := ResolveEffectiveMode(cfg.Mode, defMode)
	effInterval := ResolveEffectiveInterval(cfg.IntervalSec, defInterval)

	m := &Manager{
		paths:            cfg.Paths,
		platform:         cfg.Platform,
		procRoot:         procRoot,
		sysRoot:          sysRoot,
		tmpFSPath:        tmpFS,
		flashFSPath:      flashFS,
		liveAutoLocked:   liveAuto,
		backupAutoLocked: backupAuto,
		authRequired:     cfg.AuthRequired,
		now:              nowFn,
		selfPID:          selfPID,
		statfs:           statfsFn,
		readMemLimit:     memLimitFn,
		defaultQNum:      qnum,
		defaultMode:      defMode,
		defaultInterval:  defInterval,
		mode:             cfg.Mode,
		effectiveMode:    effMode,
		intervalSec:      effInterval,
		bgHistory:        cfg.BgHistory,
		prevNet:          map[string]prevNetSample{},
	}

	_ = SyncControlFiles(m.paths.MetricsTmpDir(), m.effectiveMode, false, m.now())
	if m.bgHistory && m.effectiveMode != ModeOff {
		m.startBgLocked()
	}
	return m
}

// Settings возвращает текущую конфигурацию мониторинга.
func (m *Manager) Settings(luaReady bool) Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settingsLocked(luaReady)
}

// ReadDPISnapshot читает только Lua-снимок (и при необходимости обновляет lease),
// без опроса /proc и /sys. Используется страницей статуса автоподбора в полном режиме.
func (m *Manager) ReadDPISnapshot(luaReady, touchLease, clientIPPostNAT bool) DPISnapshot {
	now := m.now()
	m.mu.Lock()
	effMode := m.effectiveMode
	tmpDir := m.paths.MetricsTmpDir()
	liveAuto := m.liveAutoLocked
	backupAuto := m.backupAutoLocked
	needLease := false
	if effMode == ModeFull && touchLease {
		if m.lastLease.IsZero() || now.Sub(m.lastLease) >= leaseTouchMinStep {
			needLease = true
			m.lastLease = now
		}
	}
	m.mu.Unlock()

	if effMode != ModeFull {
		return DPISnapshot{
			LuaReady:        luaReady,
			ClientIPPostNAT: clientIPPostNAT,
			Counters:        map[string]uint64{},
			Profiles:        []DPIProfileStat{},
			Domains:         []DPIDomainEvent{},
			AutoEvents:      []DPIAutoEvent{},
			AutoLocked:      countAutoLockedStats(liveAuto, backupAuto),
		}
	}
	if needLease {
		_ = SyncControlFiles(tmpDir, ModeFull, true, now)
	}
	return ReadLuaSnapshot(tmpDir, now, luaReady, liveAuto, backupAuto, clientIPPostNAT)
}

func (m *Manager) settingsLocked(luaReady bool) Settings {
	authReq := false
	if m.authRequired != nil {
		authReq = m.authRequired()
	}
	return Settings{
		Mode:               m.mode,
		EffectiveMode:      m.effectiveMode,
		DefaultMode:        m.defaultMode,
		IntervalSec:        m.intervalSec,
		DefaultIntervalSec: m.defaultInterval,
		BgHistory:          m.bgHistory,
		LuaReady:           luaReady,
		RestartRequired:    false,
		AuthRequired:       authReq,
	}
}

// UpdateSettings применяет режим, интервал и фоновую историю без рестарта сервиса.
func (m *Manager) UpdateSettings(mode string, intervalSec int, bgHistory bool) Settings {
	m.mu.Lock()
	m.stopBgLocked()

	m.mode = mode
	m.effectiveMode = ResolveEffectiveMode(mode, m.defaultMode)
	if intervalSec > 0 {
		m.intervalSec = ResolveEffectiveInterval(intervalSec, m.defaultInterval)
	} else {
		m.intervalSec = ResolveEffectiveInterval(0, m.defaultInterval)
	}
	m.bgHistory = bgHistory

	if m.effectiveMode == ModeOff {
		m.resetStateLocked()
	} else {
		m.lastSnap = nil
		m.lastSample = time.Time{}
	}
	_ = SyncControlFiles(m.paths.MetricsTmpDir(), m.effectiveMode, false, m.now())

	if m.bgHistory && m.effectiveMode != ModeOff {
		m.startBgLocked()
	}
	s := m.settingsLocked(false)
	m.mu.Unlock()
	return s
}

func (m *Manager) resetStateLocked() {
	m.history = nil
	m.lastSnap = nil
	m.lastSample = time.Time{}
	m.lastAccess = time.Time{}
	m.lastLease = time.Time{}
	m.hasPrevCPU = false
	m.prevSampleTime = time.Time{}
	m.prevNet = map[string]prevNetSample{}
	m.hasPrevZator = false
	m.cachedNfqPID = 0
	m.hasPrevNfq = false
	m.hasPrevNFQ = false
	m.wanNoNFQStreak = 0
}

func (m *Manager) startBgLocked() {
	if m.bgStop != nil {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	m.bgStop = stop
	m.bgDone = done
	interval := time.Duration(m.intervalSec) * time.Second
	if interval < time.Second {
		interval = 3 * time.Second
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				m.mu.Lock()
				opts := m.lastOpts
				if opts.QNum == 0 {
					opts.QNum = m.defaultQNum
				}
				opts.TouchLease = m.effectiveMode == ModeFull
				m.mu.Unlock()
				_ = m.Collect(context.Background(), opts)
			}
		}
	}()
}

func (m *Manager) stopBgLocked() {
	stop, done := m.bgStop, m.bgDone
	m.bgStop, m.bgDone = nil, nil
	if stop != nil {
		close(stop)
		m.mu.Unlock()
		<-done
		m.mu.Lock()
	}
}

// Close останавливает фоновую горутину и снимает lease в tmpfs.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.stopBgLocked()
	tmpDir := m.paths.MetricsTmpDir()
	m.mu.Unlock()

	if st, err := os.Lstat(filepath.Join(tmpDir, luaLeaseFile)); err == nil && st.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(filepath.Join(tmpDir, luaLeaseFile))
	}
}

// Collect возвращает актуальный снимок всех метрик согласно effective_mode.
func (m *Manager) Collect(ctx context.Context, opts CollectOptions) Snapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	if opts.QNum <= 0 {
		opts.QNum = m.defaultQNum
	}
	m.lastOpts = opts

	if m.effectiveMode == ModeOff {
		return Snapshot{
			Mode:          m.mode,
			EffectiveMode: ModeOff,
			IntervalSec:   m.intervalSec,
			BgHistory:     m.bgHistory,
			TS:            now.UnixMilli(),
			Anomalies:     []Anomaly{},
			History:       []HistoryPoint{},
		}
	}

	// Если в режиме on-demand давно не было обращений, сбрасываем устаревшую дельту,
	// чтобы первый кадр после сна не усреднял трафик за 3 часа простоя.
	if !m.bgHistory && !m.lastAccess.IsZero() && now.Sub(m.lastAccess) > idleSleepTimeout {
		m.hasPrevCPU = false
		m.prevSampleTime = time.Time{}
		m.prevNet = map[string]prevNetSample{}
		m.hasPrevZator = false
		m.hasPrevNfq = false
		m.hasPrevNFQ = false
		m.lastSnap = nil
	}
	m.lastAccess = now

	if m.effectiveMode == ModeFull && opts.TouchLease {
		if m.lastLease.IsZero() || now.Sub(m.lastLease) >= leaseTouchMinStep {
			_ = SyncControlFiles(m.paths.MetricsTmpDir(), ModeFull, true, now)
			m.lastLease = now
		}
	}

	if m.lastSnap != nil && !m.lastSample.IsZero() && now.Sub(m.lastSample) < minSampleStep {
		snap := m.cloneSnapWithSelection(*m.lastSnap, opts.Iface)
		if m.effectiveMode == ModeFull {
			dpi := ReadLuaSnapshot(m.paths.MetricsTmpDir(), now, opts.LuaReady, m.liveAutoLocked, m.backupAutoLocked, opts.ClientIPPostNAT)
			snap.DPI = &dpi
		}
		return snap
	}

	snap := m.sampleLocked(ctx, now, opts)
	m.lastSnap = &snap
	m.lastSample = now
	return m.cloneSnapWithSelection(snap, opts.Iface)
}

func (m *Manager) sampleLocked(ctx context.Context, now time.Time, opts CollectOptions) Snapshot {
	snap := Snapshot{
		Mode:          m.mode,
		EffectiveMode: m.effectiveMode,
		IntervalSec:   m.intervalSec,
		BgHistory:     m.bgHistory,
		TS:            now.UnixMilli(),
		Anomalies:     []Anomaly{},
	}

	var dtSec float64
	if !m.prevSampleTime.IsZero() {
		dtSec = now.Sub(m.prevSampleTime).Seconds()
	}
	m.prevSampleTime = now

	// 1. CPU & LoadAvg & Memory
	var curCPU rawCPUStat
	var dSysTotal uint64
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "stat")); err == nil {
		if parsed, ok := parseProcStat(b); ok {
			curCPU = parsed
			snap.System.Available = true
			snap.System.NumCPU = parsed.numCPU
			if m.hasPrevCPU {
				dt, okT := deltaU64(m.prevCPU.total, parsed.total)
				di, okI := deltaU64(m.prevCPU.idle, parsed.idle)
				ds, okS := deltaU64(m.prevCPU.softirq, parsed.softirq)
				if okT && dt > 0 {
					dSysTotal = dt
					if okI && di <= dt {
						snap.System.CPUPct = round2(float64(dt-di) / float64(dt) * 100)
					}
					if okS && ds <= dt {
						snap.System.SoftIRQPct = round2(float64(ds) / float64(dt) * 100)
					}
				}
			}
			m.prevCPU = parsed
			m.hasPrevCPU = true
		}
	}
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "loadavg")); err == nil {
		if l1, l5, l15, ok := parseLoadavg(b); ok {
			snap.System.Load1 = l1
			snap.System.Load5 = l5
			snap.System.Load15 = l15
		}
	}
	if b, err := os.ReadFile(filepath.Join(m.procRoot, "meminfo")); err == nil {
		if tot, used, avail, swTot, swUsed, ok := parseMeminfo(b); ok {
			snap.System.Available = true
			snap.System.MemTotalB = tot
			snap.System.MemUsedB = used
			snap.System.MemAvailB = avail
			snap.System.MemPct = round2(float64(used) / float64(tot) * 100)
			snap.System.SwapTotalB = swTot
			snap.System.SwapUsedB = swUsed
		}
	}

	// 2. Processes (zator & nfqws2)
	snap.Processes.Zator = m.readZatorProcLocked(now, curCPU.btime, dSysTotal)
	snap.Processes.Nfqws2 = m.readNfqws2ProcLocked(ctx, now, curCPU.btime, dSysTotal)

	// 3. Network interfaces
	snap.Network = m.readNetworkLocked(dtSec, opts)

	// 4. NFQUEUE
	snap.NFQueue = m.readNFQLocked(dtSec, opts.QNum, snap.Processes.Nfqws2.PID)

	// 5. Conntrack
	if count, ok1 := parseInt64File(filepath.Join(m.procRoot, "sys", "net", "netfilter", "nf_conntrack_count")); ok1 {
		maxVal, ok2 := parseInt64File(filepath.Join(m.procRoot, "sys", "net", "netfilter", "nf_conntrack_max"))
		snap.Conntrack = ConntrackStats{
			Available: true,
			Count:     count,
			Max:       maxVal,
		}
		if ok2 && maxVal > 0 {
			snap.Conntrack.Pct = round2(float64(count) / float64(maxVal) * 100)
		}
	}

	// 6. Storage (/tmp and flash)
	tmpFree, tmpTot, okTmp := m.statfs(m.tmpFSPath)
	flashFree, flashTot, okFlash := m.statfs(m.flashFSPath)
	if okTmp || okFlash {
		snap.Storage = StorageStats{
			Available:   true,
			TmpFreeB:    tmpFree,
			TmpTotalB:   tmpTot,
			FlashFreeB:  flashFree,
			FlashTotalB: flashTot,
		}
	}

	// 7. History ring buffer
	var selRx, selTx float64
	for _, inf := range snap.Network.Interfaces {
		if inf.Name == snap.Network.Selected {
			selRx, selTx = inf.RxBps, inf.TxBps
			break
		}
	}
	m.appendHistoryLocked(HistoryPoint{
		T:       snap.TS,
		Rx:      selRx,
		Tx:      selTx,
		Pps:     snap.NFQueue.Pps,
		CPU:     snap.System.CPUPct,
		SoftIRQ: snap.System.SoftIRQPct,
		Mem:     snap.System.MemPct,
	})
	snap.History = append([]HistoryPoint(nil), m.history...)

	// 8. DPI (full mode)
	if m.effectiveMode == ModeFull {
		dpi := ReadLuaSnapshot(m.paths.MetricsTmpDir(), now, opts.LuaReady, m.liveAutoLocked, m.backupAutoLocked, opts.ClientIPPostNAT)
		snap.DPI = &dpi
	}

	// 9. Anomalies
	snap.Anomalies = m.computeAnomaliesLocked(snap, opts, dtSec)
	return snap
}

func (m *Manager) readZatorProcLocked(now time.Time, btime int64, dSysTotal uint64) ProcessStat {
	st := ProcessStat{
		Running:   m.selfPID > 0,
		PID:       m.selfPID,
		MemLimitB: m.readMemLimit(),
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	st.HeapB = ms.HeapInuse

	if m.selfPID <= 0 {
		return st
	}
	pdir := filepath.Join(m.procRoot, strconv.Itoa(m.selfPID))
	if b, err := os.ReadFile(filepath.Join(pdir, "status")); err == nil {
		st.RSSB = parsePidStatusRSS(b)
	}
	if b, err := os.ReadFile(filepath.Join(pdir, "stat")); err == nil {
		if ps, ok := parsePidStat(b); ok {
			if m.hasPrevZator && dSysTotal > 0 {
				if dp, okD := deltaU64(m.prevZator.ticks, ps.ticks); okD {
					pct := float64(dp) / float64(dSysTotal) * 100
					st.CPUPct = round2(clampPct(pct))
				}
			}
			m.prevZator = ps
			m.hasPrevZator = true
			if btime > 0 {
				up := now.Unix() - (btime + int64(ps.startTick/userHZ))
				if up > 0 {
					st.UptimeSec = up
				}
			}
		}
	}
	return st
}

func (m *Manager) readNfqws2ProcLocked(ctx context.Context, now time.Time, btime int64, dSysTotal uint64) ProcessStat {
	pid := m.resolveNfqws2PIDLocked(ctx)
	if pid <= 0 {
		m.hasPrevNfq = false
		return ProcessStat{Running: false}
	}
	st := ProcessStat{Running: true, PID: pid}
	pdir := filepath.Join(m.procRoot, strconv.Itoa(pid))
	if b, err := os.ReadFile(filepath.Join(pdir, "status")); err == nil {
		st.RSSB = parsePidStatusRSS(b)
	}
	if b, err := os.ReadFile(filepath.Join(pdir, "stat")); err == nil {
		if ps, ok := parsePidStat(b); ok {
			if m.hasPrevNfq && dSysTotal > 0 {
				if dp, okD := deltaU64(m.prevNfqProc.ticks, ps.ticks); okD {
					pct := float64(dp) / float64(dSysTotal) * 100
					st.CPUPct = round2(clampPct(pct))
				}
			}
			m.prevNfqProc = ps
			m.hasPrevNfq = true
			if btime > 0 {
				up := now.Unix() - (btime + int64(ps.startTick/userHZ))
				if up > 0 {
					st.UptimeSec = up
				}
			}
		}
	}
	return st
}

func (m *Manager) resolveNfqws2PIDLocked(ctx context.Context) int {
	if m.cachedNfqPID > 0 {
		if b, err := os.ReadFile(filepath.Join(m.procRoot, strconv.Itoa(m.cachedNfqPID), "comm")); err == nil {
			if strings.TrimSpace(string(b)) == "nfqws2" {
				return m.cachedNfqPID
			}
		}
		m.cachedNfqPID = 0
		m.hasPrevNfq = false
	}
	scanner := service.Scanner{ProcRoot: m.procRoot}
	pids, err := scanner.Find(ctx, service.MatchNfqws2, "")
	if err != nil || len(pids) == 0 {
		return 0
	}
	m.cachedNfqPID = pids[0]
	return pids[0]
}

func (m *Manager) readNetworkLocked(dtSec float64, opts CollectOptions) NetworkStats {
	out := NetworkStats{
		WAN:        firstToken(opts.WAN),
		WANs:       strings.Fields(opts.WAN),
		LAN:        firstToken(opts.LAN),
		Interfaces: []IfaceStat{},
	}
	b, err := os.ReadFile(filepath.Join(m.procRoot, "net", "dev"))
	if err != nil {
		return out
	}
	raws, ok := parseNetDev(b)
	if !ok {
		return out
	}
	out.Available = true

	wanSet := tokenSet(opts.WAN)
	lanSet := tokenSet(opts.LAN)
	nextPrev := make(map[string]prevNetSample, len(raws))

	for _, r := range raws {
		inf := IfaceStat{
			Name:    r.name,
			Kind:    ifaceKind(r.name, wanSet, lanSet),
			Up:      readIfaceUp(m.sysRoot, r.name),
			RxDrops: r.rxDrops,
			TxDrops: r.txDrops,
			RxBytes: r.rxBytes,
			TxBytes: r.txBytes,
		}
		if prev, exists := m.prevNet[r.name]; exists && dtSec > 0 {
			if drx, ok := deltaU64(prev.rxBytes, r.rxBytes); ok {
				inf.RxBps = round2(float64(drx) / dtSec)
			}
			if dtx, ok := deltaU64(prev.txBytes, r.txBytes); ok {
				inf.TxBps = round2(float64(dtx) / dtSec)
			}
			if drxp, ok := deltaU64(prev.rxPackets, r.rxPackets); ok {
				inf.RxPps = round2(float64(drxp) / dtSec)
			}
			if dtxp, ok := deltaU64(prev.txPackets, r.txPackets); ok {
				inf.TxPps = round2(float64(dtxp) / dtSec)
			}
		}
		nextPrev[r.name] = prevNetSample{
			rxBytes: r.rxBytes, txBytes: r.txBytes,
			rxPackets: r.rxPackets, txPackets: r.txPackets,
		}
		out.Interfaces = append(out.Interfaces, inf)
	}
	m.prevNet = nextPrev

	sort.Slice(out.Interfaces, func(i, j int) bool {
		pi, pj := ifaceOrder(out.Interfaces[i]), ifaceOrder(out.Interfaces[j])
		if pi != pj {
			return pi < pj
		}
		return out.Interfaces[i].Name < out.Interfaces[j].Name
	})
	out.Selected = pickSelectedIface(out.Interfaces, opts.Iface, out.WAN)
	return out
}

func ifaceOrder(inf IfaceStat) int {
	switch {
	case inf.Kind == "wan":
		return 0
	case inf.Kind == "lan":
		return 1
	case inf.Kind == "vpn" && inf.Up:
		return 2
	case inf.Up:
		return 3
	default:
		return 4
	}
}

func pickSelectedIface(list []IfaceStat, requested, wan string) string {
	if len(list) == 0 {
		return ""
	}
	if requested != "" {
		for _, inf := range list {
			if inf.Name == requested {
				return requested
			}
		}
	}
	if wan != "" {
		for _, inf := range list {
			if inf.Name == wan {
				return wan
			}
		}
	}
	for _, inf := range list {
		if inf.Kind == "wan" {
			return inf.Name
		}
	}
	for _, inf := range list {
		if inf.Up {
			return inf.Name
		}
	}
	return list[0].Name
}

func (m *Manager) readNFQLocked(dtSec float64, qnum, nfqPID int) NFQueueStats {
	out := NFQueueStats{QNum: qnum}
	b, err := os.ReadFile(filepath.Join(m.procRoot, "net", "netfilter", "nfnetlink_queue"))
	if err != nil {
		m.hasPrevNFQ = false
		return out
	}
	rows, ok := parseNfnetlinkQueue(b)
	if !ok {
		return out
	}
	out.Available = true
	if len(rows) == 0 {
		m.hasPrevNFQ = false
		return out
	}

	var matched rawNFQRow
	var found bool
	for _, r := range rows {
		if r.qnum == qnum {
			matched = r
			found = true
			break
		}
	}
	if !found {
		matched = rows[0]
		out.QNum = matched.qnum
	}
	out.Packets = matched.idSequence
	out.QueueLen = matched.queueLen
	out.QueueDropped = matched.queueDropped
	out.UserDropped = matched.userDropped

	peerKey := matched.peerPID
	if peerKey == 0 {
		peerKey = nfqPID
	}
	if m.hasPrevNFQ && dtSec > 0 && peerKey == m.prevNFQPeer {
		if dp, okD := deltaU64(m.prevNFQSeq, matched.idSequence); okD {
			out.Pps = round2(float64(dp) / dtSec)
		}
	}
	m.prevNFQSeq = matched.idSequence
	m.prevNFQPeer = peerKey
	m.hasPrevNFQ = true
	return out
}

func (m *Manager) appendHistoryLocked(pt HistoryPoint) {
	if len(m.history) >= historyCap {
		copy(m.history, m.history[1:])
		m.history[len(m.history)-1] = pt
		return
	}
	m.history = append(m.history, pt)
}

func (m *Manager) cloneSnapWithSelection(snap Snapshot, requestedIface string) Snapshot {
	out := snap
	if len(snap.Network.Interfaces) > 0 {
		out.Network.Interfaces = append([]IfaceStat(nil), snap.Network.Interfaces...)
		if requestedIface != "" {
			out.Network.Selected = pickSelectedIface(out.Network.Interfaces, requestedIface, out.Network.WAN)
		}
	}
	out.History = append([]HistoryPoint(nil), snap.History...)
	out.Anomalies = append([]Anomaly(nil), snap.Anomalies...)
	return out
}

func (m *Manager) computeAnomaliesLocked(snap Snapshot, opts CollectOptions, dtSec float64) []Anomaly {
	var out []Anomaly
	if snap.NFQueue.Available && (snap.NFQueue.QueueDropped > 0 || snap.NFQueue.UserDropped > 0) {
		out = append(out, Anomaly{
			Code:     "nfq_drops",
			Severity: "warn",
			Message:  "Обнаружены сбросы пакетов в очереди NFQUEUE — возможна нехватка CPU или переполнение буфера.",
		})
	}
	if snap.Conntrack.Available && snap.Conntrack.Max > 0 && snap.Conntrack.Pct >= 85 {
		sev := "warn"
		if snap.Conntrack.Pct >= 95 {
			sev = "danger"
		}
		out = append(out, Anomaly{
			Code:     "conntrack_high",
			Severity: sev,
			Message:  "Таблица conntrack заполнена более чем на 85% — возможны обрывы новых соединений.",
		})
	}
	var wanTraffic float64
	wanMatched := false
	for _, inf := range snap.Network.Interfaces {
		if inf.Kind == "wan" {
			wanTraffic += inf.RxBps + inf.TxBps
			wanMatched = true
		}
	}
	if !wanMatched && snap.Network.WAN != "" {
		for _, inf := range snap.Network.Interfaces {
			if inf.Name == snap.Network.WAN {
				wanTraffic += inf.RxBps + inf.TxBps
				break
			}
		}
	}
	if opts.ZapretRunning && wanTraffic > 128*1024 && snap.NFQueue.Available && snap.NFQueue.Pps == 0 && dtSec > 0 {
		m.wanNoNFQStreak++
		if m.wanNoNFQStreak >= 2 {
			out = append(out, Anomaly{
				Code:     "wan_no_nfq",
				Severity: "warn",
				Message:  "Есть трафик на WAN, но 0 пак/с в NFQUEUE — проверьте FWTYPE, интерфейсы или FLOWOFFLOAD.",
			})
		}
	} else {
		m.wanNoNFQStreak = 0
	}
	if snap.Storage.Available && snap.Storage.TmpTotalB > 0 && snap.Storage.TmpFreeB < 2<<20 {
		out = append(out, Anomaly{
			Code:     "tmp_low",
			Severity: "warn",
			Message:  "В /tmp осталось меньше 2 МБ свободной памяти.",
		})
	}
	if m.effectiveMode == ModeFull && opts.ZapretRunning && !opts.LuaReady {
		out = append(out, Anomaly{
			Code:     "lua_not_loaded",
			Severity: "info",
			Message:  "Модуль metrics-tap.lua ещё не активен в nfqws2 — перезапустите службу zapret2 для полного мониторинга.",
		})
	}
	return out
}

func tokenSet(raw string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, f := range strings.Fields(raw) {
		set[f] = struct{}{}
	}
	return set
}

func firstToken(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func clampPct(v float64) float64 {
	if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}
