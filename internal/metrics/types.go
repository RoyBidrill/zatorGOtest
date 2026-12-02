package metrics

// Режимы работы подсистемы мониторинга.
const (
	ModeAuto  = ""
	ModeOff   = "off"
	ModeBasic = "basic"
	ModeFull  = "full"
)

// Settings описывает актуальные и эффективные настройки мониторинга.
type Settings struct {
	Mode               string `json:"mode"`
	EffectiveMode      string `json:"effective_mode"`
	DefaultMode        string `json:"default_mode"`
	IntervalSec        int    `json:"interval_sec"`
	DefaultIntervalSec int    `json:"default_interval_sec"`
	BgHistory          bool   `json:"bg_history"`
	LuaReady           bool   `json:"lua_ready"`
	RestartRequired    bool   `json:"restart_required"`
	AuthRequired       bool   `json:"auth_required"`
}

// CollectOptions задаёт внешний контекст текущего среза метрик.
type CollectOptions struct {
	Iface           string
	WAN             string
	LAN             string
	QNum            int
	LuaReady        bool
	ZapretRunning   bool
	TouchLease      bool
	ClientIPPostNAT bool
}

// Snapshot — единый ответ GET /api/metrics.
type Snapshot struct {
	Mode          string         `json:"mode"`
	EffectiveMode string         `json:"effective_mode"`
	IntervalSec   int            `json:"interval_sec"`
	BgHistory     bool           `json:"bg_history"`
	TS            int64          `json:"ts"`
	System        SystemStats    `json:"system"`
	Processes     ProcessesStats `json:"processes"`
	Network       NetworkStats   `json:"network"`
	NFQueue       NFQueueStats   `json:"nfqueue"`
	Conntrack     ConntrackStats `json:"conntrack"`
	Storage       StorageStats   `json:"storage"`
	Anomalies     []Anomaly      `json:"anomalies"`
	History       []HistoryPoint `json:"history"`
	DPI           *DPISnapshot   `json:"dpi,omitempty"`
}

// SystemStats содержит загрузку CPU, softirq, loadavg и память ОС.
type SystemStats struct {
	Available  bool    `json:"available"`
	CPUPct     float64 `json:"cpu_pct"`
	SoftIRQPct float64 `json:"softirq_pct"`
	NumCPU     int     `json:"num_cpu"`
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`
	Load15     float64 `json:"load15"`
	MemTotalB  uint64  `json:"mem_total_b"`
	MemUsedB   uint64  `json:"mem_used_b"`
	MemAvailB  uint64  `json:"mem_avail_b"`
	MemPct     float64 `json:"mem_pct"`
	SwapTotalB uint64  `json:"swap_total_b"`
	SwapUsedB  uint64  `json:"swap_used_b"`
}

// ProcessesStats объединяет метрики процессов zator и nfqws2.
type ProcessesStats struct {
	Zator  ProcessStat `json:"zator"`
	Nfqws2 ProcessStat `json:"nfqws2"`
}

// ProcessStat описывает ресурсы отдельного процесса.
type ProcessStat struct {
	Running   bool    `json:"running"`
	PID       int     `json:"pid"`
	CPUPct    float64 `json:"cpu_pct"`
	RSSB      uint64  `json:"rss_b"`
	UptimeSec int64   `json:"uptime_sec"`
	HeapB     uint64  `json:"heap_b,omitempty"`
	MemLimitB int64   `json:"mem_limit_b,omitempty"`
}

// NetworkStats содержит трафик и статистику по сетевым интерфейсам.
type NetworkStats struct {
	Available  bool        `json:"available"`
	Selected   string      `json:"selected"`
	WAN        string      `json:"wan"`
	WANs       []string    `json:"wans,omitempty"`
	LAN        string      `json:"lan"`
	Interfaces []IfaceStat `json:"interfaces"`
}

// IfaceStat описывает показатели одного сетевого интерфейса.
type IfaceStat struct {
	Name    string  `json:"name"`
	Kind    string  `json:"kind"` // wan|lan|vpn|other
	Up      bool    `json:"up"`
	RxBps   float64 `json:"rx_bps"`
	TxBps   float64 `json:"tx_bps"`
	RxPps   float64 `json:"rx_pps"`
	TxPps   float64 `json:"tx_pps"`
	RxDrops uint64  `json:"rx_drops"`
	TxDrops uint64  `json:"tx_drops"`
	RxBytes uint64  `json:"rx_bytes"`
	TxBytes uint64  `json:"tx_bytes"`
}

// NFQueueStats отражает счётчики очереди nfnetlink_queue.
type NFQueueStats struct {
	Available    bool    `json:"available"`
	QNum         int     `json:"qnum"`
	Packets      uint64  `json:"packets"`
	Pps          float64 `json:"pps"`
	QueueLen     int     `json:"queue_len"`
	QueueDropped uint64  `json:"queue_dropped"`
	UserDropped  uint64  `json:"user_dropped"`
}

// ConntrackStats отражает заполнение таблицы соединений netfilter.
type ConntrackStats struct {
	Available bool    `json:"available"`
	Count     int64   `json:"count"`
	Max       int64   `json:"max"`
	Pct       float64 `json:"pct"`
}

// StorageStats содержит свободное и общее место на tmpfs и flash.
type StorageStats struct {
	Available   bool   `json:"available"`
	TmpFreeB    uint64 `json:"tmp_free_b"`
	TmpTotalB   uint64 `json:"tmp_total_b"`
	FlashFreeB  uint64 `json:"flash_free_b"`
	FlashTotalB uint64 `json:"flash_total_b"`
}

// Anomaly описывает автоматически обнаруженное отклонение.
type Anomaly struct {
	Code     string `json:"code"`     // nfq_drops|conntrack_high|wan_no_nfq|tmp_low|lua_not_loaded
	Severity string `json:"severity"` // warn|danger|info
	Message  string `json:"message"`
}

// HistoryPoint — одна компактная точка временного ряда.
type HistoryPoint struct {
	T       int64   `json:"t"`
	Rx      float64 `json:"rx"`
	Tx      float64 `json:"tx"`
	Pps     float64 `json:"pps"`
	CPU     float64 `json:"cpu"`
	SoftIRQ float64 `json:"softirq"`
	Mem     float64 `json:"mem"`
}

// DPISnapshot объединяет Lua-счётчики, активность профилей и ленту доменов.
type DPISnapshot struct {
	Available       bool               `json:"available"`
	LuaReady        bool               `json:"lua_ready"`
	Stale           bool               `json:"stale"`
	UpdatedAt       int64              `json:"updated_at"`
	LastSNI         string             `json:"last_sni"`
	ClientIPPostNAT bool               `json:"client_ip_postnat,omitempty"`
	Counters        map[string]uint64  `json:"counters"`
	Profiles        []DPIProfileStat   `json:"profiles"`
	Domains         []DPIDomainEvent   `json:"domains"`
	AutoEvents      []DPIAutoEvent     `json:"auto_events,omitempty"`
	AutoLocked      AutoLockedStats    `json:"auto_locked"`
}

// DPIAutoEvent — событие автоподбора (перебор, валидация, фиксация/сброс стратегии).
type DPIAutoEvent struct {
	TS           int64  `json:"ts"`
	Host         string `json:"host"`
	Profile      int    `json:"profile"`
	Strategy     int    `json:"strategy"`
	NextStrategy int    `json:"next_strategy,omitempty"`
	Event        string `json:"event"`
	Reason       string `json:"reason,omitempty"`
	Count        uint64 `json:"count,omitempty"`
}

// DPIProfileStat описывает активность одного профиля обхода.
type DPIProfileStat struct {
	Profile      int    `json:"profile"`
	Hits         uint64 `json:"hits"`
	Desynced     uint64 `json:"desynced"`
	Excluded     uint64 `json:"excluded"`
	LastStrategy int    `json:"last_strategy"`
}

// DPIDomainEvent — запись о недавнем обработанном домене.
type DPIDomainEvent struct {
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Profile     int    `json:"profile"`
	Proto       string `json:"proto"`
	Strategy    int    `json:"strategy"`
	Action      string `json:"action"` // desync|excluded|disabled|auto
	Event       string `json:"event"`  // ok|rst_drop|stall|tls_alert|h2_err|block_page|dpi_stub
	Count       uint64 `json:"count,omitempty"`
	LockSource  string `json:"lock_source,omitempty"`
	ClientIP    string `json:"client_ip,omitempty"`
	ClientScope string `json:"client_scope,omitempty"`
}

// AutoLockedStats отражает количество записей в auto_locked.tsv.
type AutoLockedStats struct {
	Learned int `json:"learned"`
	Seed    int `json:"seed"`
}
