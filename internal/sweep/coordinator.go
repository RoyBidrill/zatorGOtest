package sweep

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/netcheck"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
)

// Ошибки изолированной пробы.
var (
	// ErrProbe — изолированный пробник не запустился или не восстановился.
	ErrProbe = errors.New("sweep: изолированный пробник недоступен")
	// ErrIsolationLost — изоляция проб нарушена повторно; прогон остановлен.
	ErrIsolationLost = errors.New("sweep: изоляция проб нарушена")
)

// Config — конфигурация координатора.
type Config struct {
	// Dir — каталог прогресса (по умолчанию DefaultDir = /tmp/z2r-supersweep).
	Dir string
	// ArchiveDir — каталог с last-report.tsv (пусто — отчёт не сохраняется).
	ArchiveDir string

	// Store — рабочее хранилище, куда применяются выбранные победители.
	Store Locker
	// ProbeStore — отдельное приватное хранилище для всех пробных локов.
	ProbeStore Locker
	// Checker — проверка цели (обычно *netcheck.Checker).
	Checker TargetChecker
	// WssizeChecker — проверка цели Профиля 2 при включённом WSSIZE
	// (увеличенные таймауты 8с/45с/15с); если nil, используется Checker.
	WssizeChecker TargetChecker
	// WssizeDefault сообщает, включён ли wssize_ramp в живом конфиге
	// (используется при Params.UseWssize == nil).
	WssizeDefault func() bool
	// ResolveMedia prepares signed YouTube audio/video URLs before the isolated
	// nfqws2 probe is started; URLs stay in memory for this run only.
	ResolveMedia func(context.Context) (netcheck.YouTubeMedia, error)
	// Probe — изолированный nfqws2; по умолчанию NoopProbe.
	Probe Probe

	// MaxStrategy возвращает число стратегий профиля; по умолчанию
	// config.DefaultMaxStrategy. Обычно cfg.ProfileMaxStrategyOrDefault.
	MaxStrategy func(profile int) int
	// GVURL возвращает URL проверки googlevideo (кластер пользователя);
	// по умолчанию https://rr2---sn-4g5ednly.googlevideo.com/.
	GVURL func(ctx context.Context) string
	// Gate — необязательная предпроверка DNS (например (&netcheck.SpoofGate{}).Check);
	// при подмене прогон не начинается (ErrDNSSpoofed).
	Gate func(ctx context.Context) netcheck.GateResult

	// Sleep и Now подменяются в тестах.
	Sleep SleepFunc
	Now   func() time.Time
	// RandSeed фиксирует перемешивание очереди в тестах (nil -> crypto/rand).
	RandSeed *int64
	// CancelPoll — период опроса cancel-файла (по умолчанию 200 мс).
	CancelPoll time.Duration
	// Logf — необязательный журнал (строки консоли прогона).
	Logf func(format string, args ...any)
	// OnComplete уведомляет владельца после сохранения итогового отчёта.
	OnComplete func(Report, error)

	// Paths используется для поиска h3-curl при подборе Профиля 5 (QUIC).
	Paths paths.Paths
	// QUICProbe подменяет вызов h3-curl при тестировании Профиля 5.
	QUICProbe func(ctx context.Context, strategy int, rounds int) netcheck.TargetResult
	// QUICSettleDelay задаёт паузу устаканивания лока П5 в живом режиме (по умолчанию >=3s).
	QUICSettleDelay time.Duration
}

// Params — параметры одного суперавтопрогона.
type Params struct {
	// QuickProfile selects one profile for a short strategy search (1, 2, 3, 4, or 5).
	// Zero keeps the full SuperSweep workflow.
	QuickProfile int
	// QuickAddress overrides the selected profile's default test URL.
	QuickAddress string
	// IncludeQUIC включает живую фазу Профиля 5 (HTTP/3 QUIC) в конец полного прогона.
	IncludeQUIC bool
	// QUICRounds задаёт число раундов QUIC-проверки на стратегию (1..5, по умолчанию 1).
	QUICRounds int
	// UseWssize управляет флагом wssize_ramp для Профиля 2 в изолированной пробе
	// (nil — использовать настройку из config).
	UseWssize *bool
	// RandomOrder включает перебор проверок в случайном порядке через FIFO-очередь
	// с per-target cooldown.
	RandomOrder bool
	// Scope — область локов ("" = default).
	Scope string
	// TLSPref — требование к версиям TLS: any|12|13|both.
	TLSPref netcheck.TLSPref
	// Pause — пауза между проверками YouTube/Googlevideo (включает Settle);
	// DSPause — для Discord (не меньше Pause); RKNPause — для РКН.
	Pause, DSPause, RKNPause time.Duration
	// GreenPause — пауза после зелёной стратегии с обеими TLS (0 — выключена).
	GreenPause time.Duration
	// PhasePause — пауза между фазами.
	PhasePause time.Duration
	// Settle — ожидание после записи лока (TTL кеша Lua).
	Settle time.Duration
	// RKNPar — параллельность РКН (хранится в статусе; проход домены по одному).
	RKNPar int
	// Domains — домены РКН; «example.com» или URL.
	Domains []string
	// MediaStatus — статус подготовки YouTube media URLs. "ready" означает,
	// что URLs доступны в памяти координатора; любая другая непустая строка
	// помечает результаты Googlevideo как unknown и не даёт выбрать победителя.
	MediaStatus string
	// DomainOnly ограничивает быстрый подбор (QuickProfile 1..4) одним доменом:
	// пробный лок и итоговая фиксация пишутся только для domain/tls, профиль не меняется.
	DomainOnly bool
	// StopOnFirst останавливает перебор при первой зелёной (TokenOK) стратегии.
	StopOnFirst bool
	// AddToCustom передаёт в WebUI разрешение на автодобавление домена в TCP_Custom и рестарт.
	AddToCustom bool
}

// DefaultParams возвращает значения по умолчанию из supersweep.sh.
func DefaultParams() Params {
	return Params{
		Scope:      orchestra.ScopeDefault,
		TLSPref:    netcheck.PrefAny,
		Pause:      DefaultPause,
		DSPause:    3 * DefaultPause,
		RKNPause:   DefaultRKNPause,
		GreenPause: DefaultGreenPause,
		PhasePause: DefaultPhasePause,
		Settle:     DefaultSettle,
		RKNPar:     DefaultRKNPar,
		Domains:    append([]string(nil), DefaultRKNDomains...),
	}
}

// Normalize приводит параметры к допустимым: пауза Discord не меньше общей,
// RKNPar >= 1, TLSPref и Scope — каноничны, отрицательные паузы обнуляются.
func (p Params) Normalize() Params {
	for _, d := range []*time.Duration{&p.Pause, &p.DSPause, &p.RKNPause, &p.GreenPause, &p.PhasePause, &p.Settle} {
		if *d < 0 {
			*d = 0
		}
	}
	if p.DSPause < p.Pause {
		p.DSPause = p.Pause
	}
	if p.RKNPar < 1 {
		p.RKNPar = DefaultRKNPar
	}
	p.TLSPref = netcheck.ParseTLSPref(string(p.TLSPref))
	if p.Scope == "" {
		p.Scope = orchestra.ScopeDefault
	}
	if p.QUICRounds < 0 {
		p.QUICRounds = 0
	}
	if p.QUICRounds > 5 {
		p.QUICRounds = 5
	}
	return p
}

// EstimateTotal — ориентировочное время прогона (худший случай, без GreenPause):
// проба ≈ 6 с + пауза на каждую стратегию и межфазовые паузы.
func EstimateTotal(max1, max2, max4, max3, domains int, p Params) time.Duration {
	const probe = 6 * time.Second
	return time.Duration(max1)*(probe+p.Pause) + time.Duration(max2)*(probe+p.Pause) +
		time.Duration(max4)*(probe+p.DSPause) + time.Duration(domains*max3)*(probe+p.RKNPause) +
		3*p.PhasePause
}

type workerSpec struct {
	name    string
	profile int
	protos  []string
	label   string
	url     string
	max     int
	pause   time.Duration
}

// Coordinator — координатор суперавтопрогона: один прогон на каталог Dir.
type Coordinator struct {
	cfg Config

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
	final   Report
	err     error
}

// New создаёт координатор.
func New(cfg Config) (*Coordinator, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: не задан Store", ErrConfig)
	}
	if cfg.ProbeStore == nil {
		return nil, fmt.Errorf("%w: не задан ProbeStore", ErrConfig)
	}
	if cfg.Checker == nil {
		return nil, fmt.Errorf("%w: не задан Checker", ErrConfig)
	}
	if cfg.Dir == "" {
		cfg.Dir = DefaultDir
	}
	cfg.Dir = filepath.Clean(cfg.Dir)
	if cfg.MaxStrategy == nil {
		cfg.MaxStrategy = config.DefaultMaxStrategy
	}
	if cfg.Probe == nil {
		cfg.Probe = NoopProbe{}
	}
	if cfg.CancelPoll <= 0 {
		cfg.CancelPoll = 200 * time.Millisecond
	}
	return &Coordinator{cfg: cfg}, nil
}

// Dir возвращает каталог прогресса.
func (c *Coordinator) Dir() string { return c.cfg.Dir }

func (c *Coordinator) lockDir() string { return c.cfg.Dir + ".lock" }

// Running сообщает, что прогон выполняется в этом процессе.
func (c *Coordinator) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Report возвращает отчёт по файлам каталога прогона (можно вызывать в любой момент).
func (c *Coordinator) Report() (Report, error) {
	return ReadReport(c.cfg.Dir, ReportOptions{ArchiveDir: c.cfg.ArchiveDir})
}

// Cancel просит активный прогон остановиться: создаёт файл cancel; воркеры
// остановятся на безопасном шаге, откат выполнит координатор. ErrNotRunning —
// если нет живого прогона.
func (c *Coordinator) Cancel() error {
	c.mu.Lock()
	running, cancel := c.running, c.cancel
	c.mu.Unlock()
	if !running {
		// Прогон мог идти в другом процессе.
		rep, err := c.Report()
		if err != nil || !rep.Active {
			return ErrNotRunning
		}
	}
	if err := os.WriteFile(filepath.Join(c.cfg.Dir, fileCancel), nil, 0o644); err != nil {
		return err
	}
	if cancel != nil {
		cancel()
	}
	return nil
}

// Wait блокируется до конца прогона, начатого Start, и возвращает итоговый отчёт.
func (c *Coordinator) Wait() (Report, error) {
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	if done == nil {
		return Report{}, ErrNotRunning
	}
	<-done
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.final, c.err
}

// UpdatePostApplyNote дописывает итог пост-обработки (например, добавление домена
// в TCP_Custom.txt и рестарт zapret2) в status, final и last-report.tsv.
func (c *Coordinator) UpdatePostApplyNote(started int64, customAdded, restarted bool, notice string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running || started == 0 {
		return
	}
	stPath := filepath.Join(c.cfg.Dir, fileStatus)
	st := readKV(stPath)
	if len(st) == 0 || int64(atoi(st["started"])) != started {
		return
	}
	st["custom_added"] = b2s(customAdded)
	st["restarted"] = b2s(restarted)
	cleanNotice := strings.TrimSpace(cleanField(notice))
	if cleanNotice != "" {
		st["notice"] = cleanNotice
	} else {
		delete(st, "notice")
	}
	order := []string{
		"state", "scope", "started", "updated", "tls_pref", "pause", "settle", "rkn_par",
		"alive", "multi_active", "use_wssize", "random_order", "domain_only", "stop_on_first",
		"add_to_custom", "custom_added", "restarted", "notice", "domains", "error",
	}
	seen := make(map[string]bool, len(order))
	rows := make(kv, 0, len(st))
	for _, k := range order {
		if v, ok := st[k]; ok {
			rows = append(rows, [2]string{k, v})
			seen[k] = true
		}
	}
	for k, v := range st {
		if !seen[k] {
			rows = append(rows, [2]string{k, v})
		}
	}
	_ = writeKV(stPath, rows)
	if rep, err := ReadReport(c.cfg.Dir, ReportOptions{Final: true}); err == nil && rep.Available {
		c.final = rep
		if c.cfg.ArchiveDir != "" {
			_ = fsutil.AtomicWriteFile(filepath.Join(c.cfg.ArchiveDir, LastReportFile), []byte(rep.TSV()), 0o644)
		}
	}
}

// Run выполняет суперавтопрогон и блокируется до конца. Возвращает итоговый
// отчёт. Отмена (ctx или cancel-файл) — не ошибка: state=cancelled. Ошибка —
// при невалидных параметрах, занятом lock, подмене DNS (до начала прогона)
// либо сбое записи пробного лока/пробника (прогон остановлен и откачен).
func (c *Coordinator) Run(ctx context.Context, p Params) (Report, error) {
	if err := c.Start(ctx, p); err != nil {
		return Report{}, err
	}
	return c.Wait()
}

// Start подготавливает прогон синхронно (проверки, lock, каталог, статус
// starting) и запускает его в горутине; Wait дожидается результата.
func (c *Coordinator) Start(ctx context.Context, p Params) error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return ErrBusy
	}
	c.running = true
	c.mu.Unlock()

	r, err := c.prepare(ctx, p)
	if err != nil {
		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
		return err
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	c.mu.Lock()
	c.cancel, c.done, c.final, c.err = cancel, done, Report{}, nil
	c.mu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		rep, err := r.execute(runCtx)
		c.mu.Lock()
		c.final, c.err, c.running, c.cancel = rep, err, false, nil
		c.mu.Unlock()
		if c.cfg.OnComplete != nil {
			c.cfg.OnComplete(rep, err)
		}
	}()
	return nil
}

// run — состояние одного прогона.
type run struct {
	c              *Coordinator
	p              Params
	targets        []DomainTarget
	maxes          map[int]int
	started        time.Time
	gvURL          string
	useWssize      bool
	profileResults map[string]ProfileSweepResult
	rknResult      *RKNSweepResult

	stateMu     sync.Mutex
	state       State
	alive       string
	aliveSet    map[string]bool
	multiActive bool

	probeMu    sync.Mutex
	probeMulti bool
	probeSpec  ProbeSpec

	mediaMu          sync.Mutex
	mediaURLs        *netcheck.YouTubeMedia
	lastMediaRefresh time.Time
	mediaRefreshes   int

	errMu  sync.Mutex
	err    error
	cancel context.CancelFunc
}

func (c *Coordinator) now() time.Time {
	if c.cfg.Now != nil {
		return c.cfg.Now()
	}
	return time.Now()
}

func (c *Coordinator) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

func (c *Coordinator) prepare(ctx context.Context, p Params) (*run, error) {
	p = p.Normalize()
	if p.QuickProfile < 0 || p.QuickProfile > 5 {
		return nil, fmt.Errorf("sweep: некорректный профиль быстрого подбора %d", p.QuickProfile)
	}
	if p.DomainOnly {
		if p.QuickProfile == 5 {
			return nil, fmt.Errorf("быстрый подбор только для домена недоступен для UDP-профиля 5 (YouTube + RKN QUIC)")
		}
		if p.QuickProfile < 1 || p.QuickProfile > 4 {
			return nil, fmt.Errorf("sweep: режим только для домена требует профиля 1..4")
		}
	}
	domains := p.Domains
	if p.QuickProfile != 0 {
		domains = nil
		if strings.TrimSpace(p.QuickAddress) != "" {
			domains = []string{p.QuickAddress}
		}
	}
	targets, dropped := SanitizeDomains(domains)
	for _, d := range dropped {
		c.logf("Отброшен некорректный домен: %s", d)
	}
	if p.QuickProfile != 0 && strings.TrimSpace(p.QuickAddress) != "" && len(targets) == 0 {
		return nil, fmt.Errorf("sweep: некорректный адрес быстрого подбора")
	}
	if p.DomainOnly && len(targets) == 0 {
		return nil, fmt.Errorf("sweep: укажите корректный домен для подбора стратегии")
	}
	if p.QuickProfile == 3 && len(targets) == 0 || p.QuickProfile == 0 && len(targets) == 0 {
		return nil, ErrNoDomains
	}
	if p.DomainOnly {
		if p.QuickProfile == 3 && p.RKNPause == DefaultRKNPause {
			p.RKNPause = DefaultDomainPause
		}
		if _, isRealProbe := c.cfg.Probe.(*NfqwsProbe); isRealProbe {
			p.Settle = 100 * time.Millisecond
		}
	}
	maxes := map[int]int{}
	var reqProfiles []int
	switch {
	case p.QuickProfile == 5:
		reqProfiles = []int{5}
	case p.QuickProfile == 0 && p.IncludeQUIC:
		reqProfiles = []int{1, 2, 4, 3, 5}
	default:
		reqProfiles = []int{1, 2, 4, 3}
	}
	for _, prof := range reqProfiles {
		n := c.cfg.MaxStrategy(prof)
		if n < 1 {
			return nil, fmt.Errorf("%w: профиль %d", ErrNoStrategies, prof)
		}
		maxes[prof] = n
	}
	if c.cfg.Gate != nil {
		if g := c.cfg.Gate(ctx); g.Spoofed() {
			return nil, fmt.Errorf("%w: %s", ErrDNSSpoofed, g.Message)
		}
	}
	if err := c.acquireLock(); err != nil {
		return nil, err
	}
	r := &run{
		c:        c,
		p:        p,
		targets:  targets,
		maxes:    maxes,
		started:  c.now(),
		state:    StateIdle,
		aliveSet: make(map[string]bool),
	}
	if err := os.RemoveAll(c.cfg.Dir); err != nil {
		c.releaseLock()
		return nil, err
	}
	if err := os.MkdirAll(c.cfg.Dir, 0o755); err != nil {
		c.releaseLock()
		return nil, err
	}
	if err := r.setState(StateStarting); err != nil {
		c.releaseLock()
		return nil, err
	}
	return r, nil
}

// --- lock-каталог ---

func (c *Coordinator) acquireLock() error {
	lock := c.lockDir()
	if err := os.MkdirAll(filepath.Dir(lock), 0o755); err != nil {
		return err
	}
	for attempt := 0; attempt < 3; attempt++ {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			return os.WriteFile(filepath.Join(lock, "pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)
		}
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		pid, perr := strconv.Atoi(readFirstLine(filepath.Join(lock, "pid")))
		if perr == nil && pidAlive(pid) {
			return ErrBusy
		}
		if perr != nil {
			// pid ещё не записан соперником — не трогаем свежий lock.
			if st, serr := os.Stat(lock); serr == nil && time.Since(st.ModTime()) < 2*time.Second {
				return ErrBusy
			}
		}
		// Остался после аварии: процесс мёртв.
		_ = os.RemoveAll(lock)
	}
	return ErrBusy
}

func (c *Coordinator) releaseLock() {
	lock := c.lockDir()
	removeIfExists(filepath.Join(lock, "pid"))
	_ = os.Remove(lock)
}

// ProbeGooglevideoCandidates проверяет ограниченный список стратегий для
// одного Googlevideo hostkey через изолированную profile-2 очередь. ProbeStore
// обязателен и отделён от рабочего Store; общий lock не даёт пересечься с
// SuperSweep. Проверенной считается только стратегия с успешными TLS 1.2/1.3
// и 64-КБ загрузкой без повторной попытки.
func (c *Coordinator) ProbeGooglevideoCandidates(ctx context.Context, fqdn string, candidates []int, media netcheck.YouTubeMedia, onTry func(int)) (selected int, detail string, retErr error) {
	if c.cfg.ProbeStore == nil {
		return 0, "", fmt.Errorf("%w: для Googlevideo probe нужен private ProbeStore", ErrConfig)
	}
	targets, dropped := SanitizeDomains([]string{fqdn})
	if len(dropped) != 0 || len(targets) != 1 || targets[0].Domain != strings.ToLower(strings.TrimSuffix(fqdn, ".")) {
		return 0, "", fmt.Errorf("%w: некорректный Googlevideo hostkey", ErrConfig)
	}
	if len(candidates) == 0 {
		return 0, "", fmt.Errorf("%w: пустой список стратегий", ErrConfig)
	}
	targetHostKey, ok := googlevideo.SNIHostKey(fqdn)
	if !ok {
		return 0, "", fmt.Errorf("%w: некорректный Googlevideo hostkey", ErrConfig)
	}
	videoHostKey, _ := googlevideo.SNIHostKey(media.VideoHost)
	audioHostKey, _ := googlevideo.SNIHostKey(media.AudioHost)
	if targetHostKey != videoHostKey && targetHostKey != audioHostKey {
		return 0, fmt.Sprintf("media_hostkey_mismatch: target=%s audio=%s video=%s", targetHostKey, audioHostKey, videoHostKey), nil
	}
	mediaChecker, ok := c.cfg.Checker.(MediaTargetCheckerWithTLS)
	if !ok {
		return 0, "", fmt.Errorf("%w: media checker unavailable", ErrConfig)
	}
	const profileGooglevideo = 2
	maxStrategy := c.cfg.MaxStrategy(profileGooglevideo)
	seen := make(map[int]bool, len(candidates))
	for _, strategy := range candidates {
		if strategy < 1 || strategy > maxStrategy || seen[strategy] {
			return 0, "", fmt.Errorf("%w: некорректная стратегия Googlevideo %d", ErrConfig, strategy)
		}
		seen[strategy] = true
	}
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	if err := c.acquireLock(); err != nil {
		return 0, "", err
	}
	defer c.releaseLock()

	if err := c.cfg.Probe.Start(ctx, profileGooglevideo); err != nil {
		return 0, "", fmt.Errorf("%w: Googlevideo profile-2: %v", ErrProbe, err)
	}
	defer func() {
		if err := c.cfg.Probe.Stop(); err != nil && retErr == nil {
			selected = 0
			retErr = fmt.Errorf("%w: очистка Googlevideo probe: %v", ErrProbe, err)
		}
	}()

	for _, strategy := range candidates {
		if err := ctx.Err(); err != nil {
			return 0, "", err
		}
		if onTry != nil {
			onTry(strategy)
		}
		if err := c.cfg.ProbeStore.SetLock(orchestra.ScopeDefault, "2", "tls", orchestra.Strategy(strategy)); err != nil {
			return 0, "", fmt.Errorf("запись private Googlevideo lock %d: %w", strategy, err)
		}
		var err error
		if c.cfg.Sleep != nil {
			err = c.cfg.Sleep(ctx, DefaultSettle)
		} else {
			err = sleepCtx(ctx, DefaultSettle)
		}
		if err != nil {
			return 0, "", err
		}
		if !c.cfg.Probe.Healthy(ctx) {
			return 0, "", fmt.Errorf("%w: Googlevideo profile-2", ErrIsolationLost)
		}
		result := mediaChecker.CheckGooglevideoMediaURLsWithTLS(ctx, targets[0].URL, media, netcheck.PrefBoth)
		if !c.cfg.Probe.Healthy(ctx) {
			return 0, "", fmt.Errorf("%w: Googlevideo profile-2", ErrIsolationLost)
		}
		if result.TLS12Detail.CodeOK() && result.TLS13Detail.CodeOK() && result.Media != nil && result.Media.Class == netcheck.MediaPlay && result.Download != nil && result.Download.State == netcheck.DLOK && !result.Download.Retry {
			return strategy, result.Text, nil
		}
		mediaClass := netcheck.MediaUnknown
		if result.Media != nil {
			mediaClass = result.Media.Class
		}
		detail = fmt.Sprintf("strategy %d: TLS12=%d TLS13=%d media=%s download=%s", strategy, result.TLS12Detail.Code, result.TLS13Detail.Code, mediaClass, downloadState(result.Download))
	}
	return 0, detail, nil
}

func downloadState(download *netcheck.Download) string {
	if download == nil {
		return "missing"
	}
	return download.State
}

// --- состояние и статус ---

func (r *run) path(name string) string { return filepath.Join(r.c.cfg.Dir, name) }

func (r *run) setState(to State) error {
	r.stateMu.Lock()
	if !CanTransition(r.state, to) {
		r.stateMu.Unlock()
		return fmt.Errorf("%w: %s -> %s", ErrBadTransition, r.state, to)
	}
	r.state = to
	err := r.writeStatusLocked()
	r.stateMu.Unlock()
	return err
}

func (r *run) writeStatus() error {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return r.writeStatusLocked()
}

func (r *run) setAlive(workers ...string) {
	r.stateMu.Lock()
	r.aliveSet = make(map[string]bool, len(workers))
	for _, w := range workers {
		if w != "" {
			r.aliveSet[w] = true
		}
	}
	r.syncAliveStringLocked()
	_ = r.writeStatusLocked()
	r.stateMu.Unlock()
}

func (r *run) setSingleAlive(phase string) {
	r.stateMu.Lock()
	r.alive = phase
	r.multiActive = false
	r.aliveSet = make(map[string]bool)
	if phase != "" {
		for _, p := range strings.Split(phase, ",") {
			if t := strings.TrimSpace(p); t != "" {
				r.aliveSet[t] = true
			}
		}
	}
	_ = r.writeStatusLocked()
	r.stateMu.Unlock()
}

func (r *run) addAlive(worker string) {
	r.stateMu.Lock()
	if r.aliveSet == nil {
		r.aliveSet = make(map[string]bool)
	}
	r.aliveSet[worker] = true
	r.syncAliveStringLocked()
	_ = r.writeStatusLocked()
	r.stateMu.Unlock()
}

func (r *run) removeAlive(worker string) {
	r.stateMu.Lock()
	delete(r.aliveSet, worker)
	r.syncAliveStringLocked()
	_ = r.writeStatusLocked()
	r.stateMu.Unlock()
}

func (r *run) syncAliveStringLocked() {
	order := []string{WorkerYT, WorkerGV, WorkerDS, WorkerRKN, WorkerQUIC}
	var list []string
	for _, name := range order {
		if r.aliveSet[name] {
			list = append(list, name)
		}
	}
	r.alive = strings.Join(list, ",")
	r.multiActive = len(list) > 1
}

func (r *run) writeStatusLocked() error {
	var urls []string
	for _, t := range r.targets {
		urls = append(urls, t.URL)
	}
	return writeKV(r.path(fileStatus), kv{
		{"state", string(r.state)},
		{"scope", r.p.Scope},
		{"started", strconv.FormatInt(r.started.Unix(), 10)},
		{"updated", strconv.FormatInt(r.c.now().Unix(), 10)},
		{"tls_pref", string(r.p.TLSPref)},
		{"pause", strconv.Itoa(int(r.p.Pause.Seconds()))},
		{"settle", strconv.Itoa(int(r.p.Settle.Seconds()))},
		{"rkn_par", strconv.Itoa(r.p.RKNPar)},
		{"alive", r.alive},
		{"multi_active", b2s(r.multiActive)},
		{"use_wssize", b2s(r.useWssize)},
		{"random_order", b2s(r.p.RandomOrder)},
		{"domain_only", b2s(r.p.DomainOnly)},
		{"stop_on_first", b2s(r.p.StopOnFirst)},
		{"add_to_custom", b2s(r.p.AddToCustom)},
		{"domains", strings.Join(urls, " ")},
		{"error", sanitizeReportError(r.firstErr())},
	})
}

var reportURLQueryRe = regexp.MustCompile(`(https?://[^\s?"'<>]+)\?[^\s"'<>]*`)

func sanitizeReportError(err error) string {
	if err == nil {
		return ""
	}
	s := reportURLQueryRe.ReplaceAllString(err.Error(), "$1")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > 300 {
		runes := []rune(s)
		s = string(runes[:297]) + "..."
	}
	return s
}

// fail запоминает первую ошибку и останавливает прогон.
func (r *run) fail(err error) {
	r.errMu.Lock()
	if r.err == nil {
		r.err = err
	}
	r.errMu.Unlock()
	if msg := sanitizeReportError(err); msg != "" {
		r.c.logf("Прогон остановлен: %s", msg)
	}
	_ = r.writeStatus()
	_ = os.WriteFile(r.path(fileCancel), nil, 0o644)
	if r.cancel != nil {
		r.cancel()
	}
}

func (r *run) firstErr() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	return r.err
}

// --- выполнение ---

func (r *run) specs(gvURL string) []workerSpec {
	return []workerSpec{
		{WorkerYT, 1, []string{"tls", "http"}, netcheck.LabelYouTube, netcheck.URLYouTube, r.maxes[1], r.p.Pause},
		{WorkerGV, 2, []string{"tls"}, netcheck.LabelGooglevideo, gvURL, r.maxes[2], r.p.Pause},
		{WorkerDS, 4, []string{"tls"}, netcheck.LabelDiscord, netcheck.URLDiscord, r.maxes[4], r.p.DSPause},
	}
}

func (r *run) execute(ctx context.Context) (Report, error) {
	c := r.c
	ctx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	defer cancel()

	// Наблюдатель cancel-файла: внешний процесс (WebUI) может остановить прогон.
	watchDone := make(chan struct{})
	go func() {
		t := time.NewTicker(c.cfg.CancelPoll)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if fileExists(r.path(fileCancel)) {
					cancel()
					return
				}
			case <-watchDone:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	defer close(watchDone)

	defer func() {
		r.stopProbeWithRetry()
		rep, _ := ReadReport(c.cfg.Dir, ReportOptions{Final: true})
		if c.cfg.ArchiveDir != "" && rep.Available {
			if err := fsutil.AtomicWriteFile(filepath.Join(c.cfg.ArchiveDir, LastReportFile), []byte(rep.TSV()), 0o644); err != nil {
				c.logf("Не удалось сохранить последний отчёт суперавтопрогона: %v", err)
			}
		}
		c.releaseLock()
	}()

	specs, phases := r.prepareWorkers(ctx)
	if ctx.Err() == nil {
		r.setSingleAlive(strings.Join(phases, ","))
		if err := r.setState(StateRunning); err != nil {
			return Report{}, err
		}
	}

	cancelled := ctx.Err() != nil
	if !cancelled {
		if mp, ok := c.cfg.Probe.(MultiProbe); ok && r.p.QuickProfile == 0 {
			r.runMultiFull(ctx, mp, specs, phases)
		} else {
			r.runSequentialPhases(ctx, specs, phases)
		}
		if ctx.Err() != nil {
			cancelled = true
		}
	}

	// До конца отката глушим отмену: откат и сводка не должны прерываться.
	r.setSingleAlive("")
	if cancelled {
		_ = r.setState(StateCancelled)
	} else {
		_ = r.setState(StateApplying)
		_ = r.setState(StateDone)
	}

	rep, _ := ReadReport(c.cfg.Dir, ReportOptions{Final: true})
	return rep, r.firstErr()
}

func (r *run) stopProbeWithRetry() {
	var last error
	for i := 0; i < 5; i++ {
		last = r.c.cfg.Probe.Stop()
		if last == nil {
			return
		}
		r.c.logf("probe Stop retry %d: %v", i+1, last)
		time.Sleep(200 * time.Millisecond)
	}
	if last != nil {
		r.c.logf("probe Stop incomplete: %v", last)
		_ = fsutil.AtomicWriteFile(r.path("cleanup_incomplete"), []byte(last.Error()+"\n"), 0o644)
	}
}

func (r *run) runSequentialPhases(ctx context.Context, specs []workerSpec, phases []string) {
	for i, phase := range phases {
		if ctx.Err() != nil {
			return
		}
		r.setSingleAlive(phase)
		if err := r.runPhase(ctx, phase, specs); err != nil {
			r.fail(err)
		}
		if ctx.Err() != nil {
			return
		}
		r.settleWorker(phase)
		if r.p.QuickProfile == 0 && phase != WorkerRKN && i < len(phases)-1 {
			r.c.logf("Пауза между фазами: %s", r.p.PhasePause)
			if err := r.sleep(ctx, r.p.PhasePause); err != nil {
				return
			}
		}
	}
}

func (r *run) startProbeForProfiles(ctx context.Context, profiles []int, specs []workerSpec) error {
	mp, ok := r.c.cfg.Probe.(MultiProbe)
	if !ok {
		return r.c.cfg.Probe.Start(ctx, profiles[0])
	}
	useWs := r.useWssize
	spec := ProbeSpec{
		Profiles:      profiles,
		UseWssize:     &useWs,
		ProfileHosts:  r.buildProfileHosts(specs),
		WssizeSeedIPs: r.seedWssizeIPs(ctx),
	}
	r.probeMu.Lock()
	r.probeMulti = true
	r.probeSpec = spec
	r.probeMu.Unlock()
	return mp.StartMulti(ctx, spec)
}

func (r *run) buildProfileHosts(specs []workerSpec) map[int][]string {
	hosts := map[int][]string{}
	addURLHost := func(profile int, rawURL string) {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil {
			if h := strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")); h != "" {
				hosts[profile] = append(hosts[profile], h)
			}
		}
	}
	for _, s := range specs {
		if s.profile == 1 || s.profile == 2 || s.profile == 4 {
			addURLHost(s.profile, s.url)
		}
	}
	if r.gvURL != "" {
		addURLHost(2, r.gvURL)
	}
	if media := r.currentMediaURLs(); media != nil {
		if media.AudioHost != "" {
			hosts[2] = append(hosts[2], strings.ToLower(strings.TrimSuffix(media.AudioHost, ".")))
		}
		if media.VideoHost != "" {
			hosts[2] = append(hosts[2], strings.ToLower(strings.TrimSuffix(media.VideoHost, ".")))
		}
	}
	return hosts
}

func (r *run) seedWssizeIPs(ctx context.Context) []string {
	if !r.useWssize {
		return nil
	}
	// Разрешение DNS для реального ipset выполняем только при работе с реальным NfqwsProbe.
	if _, ok := r.c.cfg.Probe.(*NfqwsProbe); !ok {
		return nil
	}
	return resolveMediaIPv4s(ctx, r.currentMediaURLs())
}

func resolveMediaIPv4s(ctx context.Context, media *netcheck.YouTubeMedia) []string {
	if media == nil {
		return nil
	}
	var hosts []string
	seenH := map[string]bool{}
	for _, h := range []string{media.AudioHost, media.VideoHost} {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || !strings.Contains(h, ".") || seenH[h] {
			continue
		}
		seenH[h] = true
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	seenIP := map[string]bool{}
	var ips []string
	for _, h := range hosts {
		addrs, err := net.DefaultResolver.LookupIP(lctx, "ip4", h)
		if err != nil {
			continue
		}
		for _, ip := range addrs {
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if !seenIP[s] {
					seenIP[s] = true
					ips = append(ips, s)
				}
			}
		}
	}
	return ips
}

func (r *run) runMultiFull(ctx context.Context, _ MultiProbe, specs []workerSpec, phases []string) {
	hasQUIC := false
	var quicSpec workerSpec
	for _, p := range phases {
		if p == WorkerQUIC {
			hasQUIC = true
		}
	}
	specByName := make(map[string]workerSpec, len(specs))
	for _, s := range specs {
		specByName[s.name] = s
		if s.name == WorkerQUIC {
			quicSpec = s
		}
	}

	r.runMultiTCP(ctx, specByName)

	if ctx.Err() == nil && hasQUIC {
		r.setAlive(WorkerQUIC)
		r.c.logf("=== Фаза %s (профиль 5, живой режим) ===", WorkerQUIC)
		if err := r.runQUIC(ctx, quicSpec); err != nil {
			r.fail(err)
		}
		r.removeAlive(WorkerQUIC)
		if ctx.Err() == nil {
			r.settleWorker(WorkerQUIC)
		}
	}
}

func (r *run) runMultiTCP(ctx context.Context, specByName map[string]workerSpec) {
	tcpSpecs := []workerSpec{specByName[WorkerYT], specByName[WorkerGV], specByName[WorkerDS]}
	if err := r.startProbeForProfiles(ctx, []int{2, 1, 4, 3}, tcpSpecs); err != nil {
		r.fail(fmt.Errorf("%w: %v", ErrProbe, err))
		return
	}
	defer r.stopProbeWithRetry()

	r.c.logf("=== Многопрофильная изоляция активна (WSSIZE=%t, RandomFIFO=%t) ===", r.useWssize, r.p.RandomOrder)
	if !r.p.RandomOrder {
		gvSpec := specByName[WorkerGV]
		nonWSSIZE := []string{WorkerYT, WorkerDS, WorkerRKN}
		r.setAlive(WorkerGV, WorkerYT)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer r.removeAlive(WorkerGV)
			r.c.logf("=== Поток A (WSSIZE=%t): %s (профиль 2) ===", r.useWssize, WorkerGV)
			if err := r.runProfile(ctx, gvSpec); err != nil {
				r.fail(err)
				return
			}
			if ctx.Err() == nil {
				r.settleWorker(WorkerGV)
			}
		}()
		go func() {
			defer wg.Done()
			for idx, phase := range nonWSSIZE {
				if ctx.Err() != nil {
					return
				}
				r.addAlive(phase)
				r.c.logf("=== Поток B: %s (профиль %d) ===", phase, workerProfiles[phase])
				var err error
				if phase == WorkerRKN {
					err = r.runRKN(ctx)
				} else {
					err = r.runProfile(ctx, specByName[phase])
				}
				r.removeAlive(phase)
				if err != nil {
					r.fail(err)
					return
				}
				if ctx.Err() != nil {
					return
				}
				r.settleWorker(phase)
				if idx < len(nonWSSIZE)-1 {
					r.c.logf("Пауза между фазами (Поток B): %s", r.p.PhasePause)
					if err := r.sleep(ctx, r.p.PhasePause); err != nil {
						return
					}
				}
			}
		}()
		wg.Wait()
		return
	}

	r.runRandomFIFOLanes(ctx, specByName)
}

func (r *run) runRandomFIFOLanes(ctx context.Context, specByName map[string]workerSpec) {
	tasks := r.buildFullQueueTasks(specByName)
	q := NewTaskQueue(tasks, true, r.c.cfg.RandSeed)
	expected := map[string]int{
		WorkerGV:  r.maxes[2],
		WorkerYT:  r.maxes[1],
		WorkerDS:  r.maxes[4],
		WorkerRKN: len(r.targets) * r.maxes[3],
	}
	accs := map[string]*profileResultAccumulator{
		WorkerGV: {},
		WorkerYT: {},
		WorkerDS: {},
	}
	var rknCov []CoverageRow
	var rknRows []ProgressRow

	var accMu sync.Mutex
	r.setAlive(WorkerGV, WorkerYT, WorkerDS, WorkerRKN)

	finalizeWorker := func(name string) {
		accMu.Lock()
		if name == WorkerRKN {
			if r.stateHasRKNResultLocked() {
				accMu.Unlock()
				return
			}
			covCopy := append([]CoverageRow(nil), rknCov...)
			rowsCopy := append([]ProgressRow(nil), rknRows...)
			accMu.Unlock()
			ref := ""
			if len(r.targets) > 0 {
				ref = r.targets[0].Domain
			}
			res := RKNSweepResult{
				Reference:   ref,
				Interrupted: len(rowsCopy) < expected[WorkerRKN],
				Coverage:    covCopy,
				Rows:        rowsCopy,
				Winner:      RKNWinners(len(r.targets), covCopy),
			}
			r.finishRKNWorker(ctx, res)
			r.removeAlive(WorkerRKN)
			return
		}
		acc := accs[name]
		if acc == nil {
			accMu.Unlock()
			return
		}
		res := acc.Finalize(expected[name])
		accs[name] = nil
		accMu.Unlock()
		r.finishProfileWorker(ctx, name, res)
		r.removeAlive(name)
	}

	remainingByWorker := map[string]int{
		WorkerGV:  expected[WorkerGV],
		WorkerYT:  expected[WorkerYT],
		WorkerDS:  expected[WorkerDS],
		WorkerRKN: expected[WorkerRKN],
	}

	runLane := func(lane string) {
		for ctx.Err() == nil {
			task, wait, hasMore := q.PopReady(lane, r.c.now())
			if !hasMore {
				break
			}
			if wait > 0 {
				if err := r.sleep(ctx, wait); err != nil {
					break
				}
				continue
			}

			targetDisplay := task.URL
			targetKeyProgress := strconv.Itoa(task.Profile)
			if task.Worker == WorkerRKN {
				targetDisplay = task.Domain
				targetKeyProgress = task.Domain
			}
			_ = fsutil.AtomicWriteFile(r.path(currentFile(task.Worker)), []byte(targetDisplay+"\t"+strconv.Itoa(task.Strategy)+"\n"), 0o644)

			req := TryRequest{
				Profile:     task.Profile,
				Domain:      task.Domain,
				Protos:      task.Protos,
				Strategy:    task.Strategy,
				Label:       task.Label,
				URL:         task.URL,
				TLSPref:     r.p.TLSPref,
				MarkUnknown: task.Worker == WorkerGV && r.p.MediaStatus != "" && r.p.MediaStatus != "ready",
			}
			if task.Worker == WorkerGV {
				req.MediaURLs = r.currentMediaURLs()
			}
			env := r.env(task.Profile)
			tr, err := env.Try(ctx, req)
			if err != nil {
				if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					r.fail(err)
				}
				break
			}
			if task.Worker == WorkerRKN && tr.Verdict != TokenOK && tr.Verdict != TokenWarn {
				tr.Verdict = TokenFail
			}

			row := env.progressRow(targetKeyProgress, tr)
			_ = appendLine(r.path(progressFile(task.Worker)), row.TSV())
			if task.Worker == WorkerRKN {
				cov := CoverageRow{
					Epoch: env.now().Unix(), Domain: task.Domain, Strategy: task.Strategy,
					Token: tr.Verdict, DLSize: tr.DLBytes, Speed: int64(tr.Speed + 0.5),
				}
				r.stateMu.Lock()
				_ = appendLine(r.path(fileCoverage), cov.TSV())
				r.stateMu.Unlock()
				accMu.Lock()
				rknCov = append(rknCov, cov)
				rknRows = append(rknRows, row)
				accMu.Unlock()
			} else {
				accMu.Lock()
				if acc := accs[task.Worker]; acc != nil {
					acc.Add(tr, row)
				}
				accMu.Unlock()
			}
			_ = r.writeStatus()

			cooldown := task.Pause
			if task.Worker != WorkerRKN {
				cooldown -= env.Settle
				if cooldown < 0 {
					cooldown = 0
				}
			}
			if tr.Verdict == TokenOK && tr.Full && task.GreenPause > 0 {
				cooldown = task.GreenPause
			}
			if cooldown > 0 {
				q.MarkCooldown(task.TargetKey, r.c.now().Add(cooldown))
				r.notePacing(task.Worker, task.Strategy, cooldown)
			}

			accMu.Lock()
			remainingByWorker[task.Worker]--
			left := remainingByWorker[task.Worker]
			accMu.Unlock()
			if left <= 0 {
				finalizeWorker(task.Worker)
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); runLane(LaneWssize) }()
	go func() { defer wg.Done(); runLane(LaneNormal) }()
	wg.Wait()

	// Финализация прерванных или оставшихся воркеров при отмене/ошибке.
	for _, w := range []string{WorkerGV, WorkerYT, WorkerDS, WorkerRKN} {
		finalizeWorker(w)
	}
}

func (r *run) buildFullQueueTasks(specByName map[string]workerSpec) []ProbeTask {
	var tasks []ProbeTask
	if gv, ok := specByName[WorkerGV]; ok {
		for s := 1; s <= gv.max; s++ {
			tasks = append(tasks, ProbeTask{
				Lane: LaneWssize, Worker: WorkerGV, Profile: gv.profile, Protos: gv.protos,
				Label: gv.label, URL: gv.url, Strategy: s, TargetKey: WorkerGV,
				Pause: gv.pause, GreenPause: r.p.GreenPause,
			})
		}
	}
	for _, name := range []string{WorkerYT, WorkerDS} {
		sp, ok := specByName[name]
		if !ok {
			continue
		}
		for s := 1; s <= sp.max; s++ {
			tasks = append(tasks, ProbeTask{
				Lane: LaneNormal, Worker: sp.name, Profile: sp.profile, Protos: sp.protos,
				Label: sp.label, URL: sp.url, Strategy: s, TargetKey: sp.name,
				Pause: sp.pause, GreenPause: r.p.GreenPause,
			})
		}
	}
	max3 := r.maxes[3]
	for _, t := range r.targets {
		for s := 1; s <= max3; s++ {
			tasks = append(tasks, ProbeTask{
				Lane: LaneNormal, Worker: WorkerRKN, Profile: 3, Domain: t.Domain, Protos: []string{"tls"},
				Label: t.Domain, URL: t.URL, Strategy: s, TargetKey: "rkn:" + t.Domain,
				Pause: r.p.RKNPause, GreenPause: r.p.GreenPause,
			})
		}
	}
	return tasks
}

func (r *run) stateHasRKNResultLocked() bool {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return r.rknResult != nil
}

func (r *run) finishProfileWorker(ctx context.Context, name string, res ProfileSweepResult) {
	r.stateMu.Lock()
	if r.profileResults == nil {
		r.profileResults = make(map[string]ProfileSweepResult)
	}
	r.profileResults[name] = res
	r.stateMu.Unlock()

	_ = writeKV(r.path(bestFile(name)), kv{
		{"best", numOrEmpty(res.Best)},
		{"best_kind", res.BestKind},
		{"best_short", res.BestShort},
		{"greens", joinInts(res.Greens)},
		{"fulls", joinInts(res.Fulls)},
		{"warns", joinInts(res.Warns)},
		{"n_ok", strconv.Itoa(res.NOK)},
		{"n_warn", strconv.Itoa(res.NWarn)},
		{"n_fail", strconv.Itoa(res.NFail)},
		{"n_unknown", strconv.Itoa(res.NUnknown)},
		{"interrupted", b2s(res.Interrupted)},
	})
	_ = os.WriteFile(r.path(doneFile(name)), nil, 0o644)
	removeIfExists(r.path(currentFile(name)))
	if ctx.Err() == nil {
		r.settleWorker(name)
	}
}

func (r *run) finishRKNWorker(ctx context.Context, res RKNSweepResult) {
	r.stateMu.Lock()
	r.rknResult = &res
	r.stateMu.Unlock()

	w := res.Winner
	_ = writeKV(r.path(bestFile(WorkerRKN)), kv{
		{"winner", numOrEmpty(w.OK)},
		{"winner_cover", strconv.Itoa(w.OKCover)},
		{"winner_total", strconv.Itoa(w.Total)},
		{"warn_winner", numOrEmpty(w.Warn)},
		{"warn_winner_cover", strconv.Itoa(w.WarnCover)},
		{"reference", res.Reference},
		{"interrupted", b2s(res.Interrupted)},
	})
	_ = os.WriteFile(r.path(doneFile(WorkerRKN)), nil, 0o644)
	removeIfExists(r.path(currentFile(WorkerRKN)))
	if ctx.Err() == nil {
		r.settleWorker(WorkerRKN)
	}
}

func (r *run) prepareWorkers(ctx context.Context) ([]workerSpec, []string) {
	c := r.c
	if r.p.UseWssize != nil {
		r.useWssize = *r.p.UseWssize
	} else if c.cfg.WssizeDefault != nil {
		r.useWssize = c.cfg.WssizeDefault()
	}
	gvURL := "https://" + netcheck.FallbackClusterDomain + "/"
	needMedia := r.p.QuickProfile == 2 || r.p.QuickProfile == 5 || r.p.QuickProfile == 0
	if c.cfg.ResolveMedia != nil && needMedia && ctx.Err() == nil {
		media, err := c.cfg.ResolveMedia(ctx)
		if err != nil {
			r.p.MediaStatus = err.Error()
			c.logf("YouTube media probe: UNKNOWN (%s)", r.p.MediaStatus)
		} else {
			r.mediaMu.Lock()
			r.mediaURLs = &media
			r.mediaMu.Unlock()
			r.p.MediaStatus = "ready"
			c.logf("YouTube media URLs готовы: audio=%s video=%s", media.AudioHost, media.VideoHost)
		}
	}
	if c.cfg.GVURL != nil {
		if u := c.cfg.GVURL(ctx); u != "" {
			gvURL = u
		}
	}
	r.gvURL = gvURL
	specs := r.specs(gvURL)
	phases := append([]string(nil), Phases...)
	if r.p.QuickProfile == 0 && r.p.IncludeQUIC {
		specs = append(specs, workerSpec{WorkerQUIC, 5, []string{"udp"}, workerLabels[WorkerQUIC], "quic://googlevideo.com", r.maxes[5], r.p.Pause})
		phases = append(phases, WorkerQUIC)
	}
	if r.p.QuickProfile != 0 {
		switch r.p.QuickProfile {
		case 3:
			specs = nil
			phases = []string{WorkerRKN}
		case 5:
			specs = []workerSpec{{WorkerQUIC, 5, []string{"udp"}, workerLabels[WorkerQUIC], "quic://googlevideo.com", r.maxes[5], r.p.Pause}}
			phases = []string{WorkerQUIC}
		default:
			name := profileWorkers[r.p.QuickProfile]
			var selected []workerSpec
			for _, spec := range specs {
				if spec.name != name {
					continue
				}
				if r.p.QuickAddress != "" && len(r.targets) > 0 {
					spec.url = r.targets[0].URL
				}
				selected = append(selected, spec)
			}
			specs = selected
			phases = []string{name}
		}
	}
	r.writeRegistry(specs)
	r.collectPrev()
	if r.p.MediaStatus != "" {
		_ = fsutil.AtomicWriteFile(r.path(fileMediaStatus), []byte(r.p.MediaStatus+"\n"), 0o644)
	}

	return specs, phases
}

func (r *run) sleep(ctx context.Context, d time.Duration) error {
	if r.c.cfg.Sleep != nil {
		return r.c.cfg.Sleep(ctx, d)
	}
	return sleepCtx(ctx, d)
}

func (r *run) writeRegistry(specs []workerSpec) {
	var b strings.Builder
	for _, s := range specs {
		fmt.Fprintf(&b, "%s\t%s\tprofile\t%d\t%s\t%d\n", s.name, s.label, s.profile, s.url, s.max)
	}
	if r.p.QuickProfile != 0 && r.p.QuickProfile != 3 {
		_ = fsutil.AtomicWriteFile(r.path(fileWorkers), []byte(b.String()), 0o644)
		return
	}
	var doms []string
	for _, t := range r.targets {
		doms = append(doms, t.Domain)
	}
	fmt.Fprintf(&b, "%s\t%s\trkn\t3\t%s\t%d\n", WorkerRKN, workerLabels[WorkerRKN], strings.Join(doms, ","), r.maxes[3])
	_ = fsutil.AtomicWriteFile(r.path(fileWorkers), []byte(b.String()), 0o644)
}

// collectPrev сохраняет рабочие локи для сравнения в отчёте.
func (r *run) collectPrev() {
	type previous struct {
		kind, key, proto string
		value            orchestra.Strategy
	}
	var prev []previous
	add := func(kind, key, proto string) {
		v := orchestra.Strategy(orchestra.StrategyAuto)
		if s, err := r.c.cfg.Store.GetLock(r.p.Scope, key, proto); err == nil {
			v = s
		}
		prev = append(prev, previous{kind, key, proto, v})
	}
	add("profile", "1", "tls")
	add("profile", "1", "http")
	add("profile", "2", "tls")
	add("profile", "4", "tls")
	add("profile", "3", "tls")
	if r.p.IncludeQUIC || r.p.QuickProfile == 5 {
		add("profile", "5", "udp")
	}
	for _, t := range r.targets {
		add("domain", t.Domain, "tls")
	}
	var b strings.Builder
	for _, p := range prev {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", p.kind, p.key, p.proto, p.value)
	}
	_ = fsutil.AtomicWriteFile(r.path(filePrev), []byte(b.String()), 0o644)
}

// guarded проверяет здоровье изолированного пробника до и после пробы;
// потеря изоляции делает ответ недостоверным — проба повторяется один раз.
type guarded struct {
	r       *run
	inner   TargetChecker
	profile int
}

type probeReinstaller interface {
	Reinstall(context.Context) error
}

type sniPoolPinner interface {
	RefreshSNIPin()
}

func (g guarded) CheckTarget(ctx context.Context, label, url string) netcheck.TargetResult {
	return g.withProbe(ctx, label, url, func() netcheck.TargetResult {
		return g.inner.CheckTarget(ctx, label, url)
	})
}

func (g guarded) CheckGooglevideoMediaURLs(ctx context.Context, targetURL string, media netcheck.YouTubeMedia) netcheck.TargetResult {
	return g.CheckGooglevideoMediaURLsWithTLS(ctx, targetURL, media, netcheck.PrefBoth)
}

func (r *run) currentMediaURLs() *netcheck.YouTubeMedia {
	r.mediaMu.Lock()
	defer r.mediaMu.Unlock()
	if r.mediaURLs == nil {
		return nil
	}
	cp := *r.mediaURLs
	return &cp
}

func (r *run) refreshMediaURLs(ctx context.Context, failed netcheck.YouTubeMedia) (netcheck.YouTubeMedia, bool) {
	if r.c.cfg.ResolveMedia == nil {
		return netcheck.YouTubeMedia{}, false
	}
	r.mediaMu.Lock()
	if r.mediaURLs != nil && (r.mediaURLs.AudioURL != failed.AudioURL || r.mediaURLs.VideoURL != failed.VideoURL) {
		cur := *r.mediaURLs
		r.mediaMu.Unlock()
		return cur, true
	}
	now := r.c.now()
	if r.mediaRefreshes >= 3 || (!r.lastMediaRefresh.IsZero() && now.Sub(r.lastMediaRefresh) < 30*time.Second) {
		r.mediaMu.Unlock()
		return netcheck.YouTubeMedia{}, false
	}
	r.mediaRefreshes++
	r.lastMediaRefresh = now
	r.mediaMu.Unlock()

	fresh, err := r.c.cfg.ResolveMedia(ctx)
	if err != nil {
		r.c.logf("Не удалось обновить YouTube media URLs: %v", err)
		return netcheck.YouTubeMedia{}, false
	}
	r.mediaMu.Lock()
	r.mediaURLs = &fresh
	r.mediaMu.Unlock()
	if mp, ok := r.c.cfg.Probe.(MultiProbe); ok && r.useWssize {
		if _, isReal := r.c.cfg.Probe.(*NfqwsProbe); isReal {
			if ips := resolveMediaIPv4s(ctx, &fresh); len(ips) > 0 {
				_ = mp.AddWssizeIPs(ctx, ips)
			}
		}
	}
	r.c.logf("Обновлены YouTube media URLs: audio=%s video=%s", fresh.AudioHost, fresh.VideoHost)
	return fresh, true
}

func (g guarded) CheckGooglevideoMediaURLsWithTLS(ctx context.Context, targetURL string, media netcheck.YouTubeMedia, pref netcheck.TLSPref) netcheck.TargetResult {
	checker, ok := g.inner.(MediaTargetChecker)
	withTLS, tlsOK := g.inner.(MediaTargetCheckerWithTLS)
	if !ok && !tlsOK {
		return unknownMediaTarget(targetURL, media.VideoID, "media_checker_unavailable")
	}
	runOne := func(m netcheck.YouTubeMedia) netcheck.TargetResult {
		return g.withProbe(ctx, netcheck.LabelGooglevideo, targetURL, func() netcheck.TargetResult {
			if tlsOK {
				return withTLS.CheckGooglevideoMediaURLsWithTLS(ctx, targetURL, m, pref)
			}
			return checker.CheckGooglevideoMediaURLs(ctx, targetURL, m)
		})
	}
	res := runOne(media)
	if ctx.Err() == nil && res.Media != nil && (res.Media.ResolverStatus == "signed_url_expired" || res.Media.ResolverStatus == "expired_media_url") {
		if fresh, refreshed := g.r.refreshMediaURLs(ctx, media); refreshed {
			return runOne(fresh)
		}
	}
	return res
}

func unknownMediaTarget(targetURL, videoID, reason string) netcheck.TargetResult {
	m := &netcheck.MediaProbe{Class: netcheck.MediaUnknown, Text: "Медиапоток не подтверждён: " + reason,
		VideoID: videoID, ResolverStatus: reason}
	return netcheck.TargetResult{Label: netcheck.LabelGooglevideo, Target: targetURL, Verdict: netcheck.VerdictUnknown, Text: m.Text, Media: m}
}

func (g guarded) withProbe(ctx context.Context, label, url string, check func() netcheck.TargetResult) netcheck.TargetResult {
	if pinner, ok := g.r.c.cfg.Probe.(sniPoolPinner); ok {
		pinner.RefreshSNIPin()
	}
	var recoveryErr error
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := g.ensureHealthy(ctx); err != nil {
			if ctx.Err() == nil {
				g.r.fail(fmt.Errorf("%w: профиль %d: %v", ErrProbe, g.profile, err))
			}
			return netcheck.TargetResult{Label: label, Target: url}
		}
		res := check()
		recovered, err := g.ensureHealthy(ctx)
		if err == nil && !recovered {
			return res
		}
		recoveryErr = err
		if ctx.Err() != nil {
			return netcheck.TargetResult{Label: label, Target: url}
		}
	}
	if recoveryErr != nil {
		g.r.fail(fmt.Errorf("%w: профиль %d: %v", ErrIsolationLost, g.profile, recoveryErr))
	} else {
		g.r.fail(fmt.Errorf("%w: профиль %d", ErrIsolationLost, g.profile))
	}
	return netcheck.TargetResult{Label: label, Target: url}
}

// ensureHealthy mirrors the classic Zator recovery for Keenetic ndm: tolerate
// transient iptables contention, then reinstall probe transport before aborting.
func (g guarded) ensureHealthy(ctx context.Context) (bool, error) {
	probe := g.r.c.cfg.Probe
	var lastErr error
	sawUnhealthy := false
	for attempt := 0; attempt < 3; attempt++ {
		if probe.Healthy(ctx) {
			return sawUnhealthy, nil
		}
		sawUnhealthy = true
		if err := ctx.Err(); err != nil {
			return false, err
		}
		lastErr = ErrIsolationLost
		if attempt < 2 {
			if err := g.r.sleep(ctx, time.Second); err != nil {
				return false, err
			}
		}
	}
	if recoverer, ok := probe.(probeReinstaller); ok {
		g.r.probeMu.Lock()
		if probe.Healthy(ctx) {
			g.r.probeMu.Unlock()
			return true, nil
		}
		lastErr = recoverer.Reinstall(ctx)
		if lastErr == nil && probe.Healthy(ctx) {
			g.r.probeMu.Unlock()
			return true, nil
		}
		if lastErr == nil {
			lastErr = ErrIsolationLost
		}
		g.r.probeMu.Unlock()
	}
	// Full restart remains a fallback for dead nfqws2 processes and nftables,
	// whose transport cannot be reinstalled independently.
	g.r.probeMu.Lock()
	defer g.r.probeMu.Unlock()
	if probe.Healthy(ctx) {
		return true, nil
	}
	var startErr error
	if g.r.probeMulti {
		if mp, ok := probe.(MultiProbe); ok {
			startErr = mp.StartMulti(ctx, g.r.probeSpec)
		} else {
			startErr = probe.Start(ctx, g.profile)
		}
	} else {
		startErr = probe.Start(ctx, g.profile)
	}
	if startErr == nil && probe.Healthy(ctx) {
		return true, nil
	} else if startErr != nil {
		lastErr = startErr
	}
	return false, fmt.Errorf("пробник не восстановлен после переустановки транспорта: %w", lastErr)
}

func (r *run) env(profile int) *Env {
	checker := r.c.cfg.Checker
	if profile == 2 && r.useWssize && r.c.cfg.WssizeChecker != nil {
		checker = r.c.cfg.WssizeChecker
	}
	return &Env{
		Locks:   r.c.cfg.ProbeStore,
		Checker: guarded{r: r, inner: checker, profile: profile},
		Scope:   r.p.Scope,
		Settle:  r.p.Settle,
		Sleep:   r.c.cfg.Sleep,
		Now:     r.c.cfg.Now,
	}
}

func (r *run) shuffledOrder(max int) []int {
	if max < 1 {
		return nil
	}
	if !r.p.RandomOrder {
		out := make([]int, max)
		for i := range out {
			out[i] = i + 1
		}
		return out
	}
	tasks := make([]ProbeTask, max)
	for i := 0; i < max; i++ {
		tasks[i] = ProbeTask{Strategy: i + 1}
	}
	shuffleTasks(tasks, r.c.cfg.RandSeed)
	out := make([]int, max)
	for i, t := range tasks {
		out[i] = t.Strategy
	}
	return out
}

func (r *run) notePacing(worker string, strategy int, d time.Duration) {
	r.stateMu.Lock()
	_ = appendLine(r.path(filePacing), fmt.Sprintf("%s\t%d\t%d", worker, strategy, int(d.Seconds())))
	r.stateMu.Unlock()
}

func (r *run) runPhase(ctx context.Context, phase string, specs []workerSpec) error {
	if phase == WorkerQUIC {
		var spec workerSpec
		for _, s := range specs {
			if s.name == WorkerQUIC {
				spec = s
			}
		}
		r.c.logf("=== Фаза %s (профиль 5, живой режим) ===", phase)
		return r.runQUIC(ctx, spec)
	}
	probeProfile := workerProfiles[phase]
	if err := r.startProbeForProfiles(ctx, []int{probeProfile}, specs); err != nil {
		return fmt.Errorf("%w: профиль %d: %v", ErrProbe, probeProfile, err)
	}
	defer r.stopProbeWithRetry()
	r.c.logf("=== Фаза %s (профиль %d) ===", phase, probeProfile)

	if phase == WorkerRKN {
		return r.runRKN(ctx)
	}
	var spec workerSpec
	for _, s := range specs {
		if s.name == phase {
			spec = s
		}
	}
	return r.runProfile(ctx, spec)
}

func (r *run) runProfile(ctx context.Context, s workerSpec) error {
	env := r.env(s.profile)
	var getMedia func() *netcheck.YouTubeMedia
	var mediaArg *netcheck.YouTubeMedia
	if s.name == WorkerGV {
		getMedia = r.currentMediaURLs
		mediaArg = r.currentMediaURLs()
	}
	var order []int
	if r.p.RandomOrder {
		order = r.shuffledOrder(s.max)
	}
	var domain string
	protos := s.protos
	if r.p.DomainOnly && len(r.targets) > 0 {
		domain = r.targets[0].Domain
		protos = []string{"tls"}
	}
	res, err := env.AutoSweepProfile(ctx, ProfileSweepConfig{
		Name: s.name, Profile: s.profile, Domain: domain, Protos: protos, StopOnFirst: r.p.StopOnFirst,
		Label: s.label, URL: s.url,
		Max: s.max, Order: order, TLSPref: r.p.TLSPref, Pause: s.pause, GreenPause: r.p.GreenPause,
		MarkUnknown:  s.name == WorkerGV && r.p.MediaStatus != "" && r.p.MediaStatus != "ready",
		MediaURLs:    mediaArg,
		GetMediaURLs: getMedia,
		OnTry: func(n int) {
			_ = fsutil.AtomicWriteFile(r.path(currentFile(s.name)), []byte(s.url+"\t"+strconv.Itoa(n)+"\n"), 0o644)
		},
		OnRow: func(row ProgressRow) {
			_ = appendLine(r.path(progressFile(s.name)), row.TSV())
			_ = r.writeStatus()
		},
		OnPacing: func(n int, d time.Duration) {
			r.notePacing(s.name, n, d)
		},
	})
	r.stateMu.Lock()
	if r.profileResults == nil {
		r.profileResults = make(map[string]ProfileSweepResult)
	}
	r.profileResults[s.name] = res
	r.stateMu.Unlock()
	bestKind := res.BestKind
	_ = writeKV(r.path(bestFile(s.name)), kv{
		{"best", numOrEmpty(res.Best)},
		{"best_kind", bestKind},
		{"best_short", res.BestShort},
		{"greens", joinInts(res.Greens)},
		{"fulls", joinInts(res.Fulls)},
		{"warns", joinInts(res.Warns)},
		{"n_ok", strconv.Itoa(res.NOK)},
		{"n_warn", strconv.Itoa(res.NWarn)},
		{"n_fail", strconv.Itoa(res.NFail)},
		{"n_unknown", strconv.Itoa(res.NUnknown)},
		{"interrupted", b2s(res.Interrupted)},
	})
	_ = os.WriteFile(r.path(doneFile(s.name)), nil, 0o644)
	removeIfExists(r.path(currentFile(s.name)))
	return err
}

func (r *run) runQUIC(ctx context.Context, s workerSpec) error {
	c := r.c
	rounds := r.p.QUICRounds
	if rounds < 1 {
		rounds = 1
	}

	media := r.currentMediaURLs()
	var probeFn func(ctx context.Context, strategy int, rounds int) netcheck.TargetResult
	if c.cfg.QUICProbe != nil {
		probeFn = c.cfg.QUICProbe
	} else {
		st := netcheck.DetectH3Curl(c.cfg.Paths)
		if !st.Found || media == nil {
			reason := "h3-curl не установлен"
			if st.Found && media == nil {
				reason = "не получен видеопоток YouTube"
			}
			c.logf("QUIC (профиль 5) пропущен: %s", reason)
			_ = writeKV(r.path(bestFile(s.name)), kv{
				{"best", ""},
				{"best_kind", ""},
				{"best_short", reason},
				{"interrupted", "0"},
			})
			_ = os.WriteFile(r.path(doneFile(s.name)), nil, 0o644)
			return nil
		}
		nc := netcheck.NewChecker(netcheck.DefaultOptions())
		if base, ok := c.cfg.Checker.(*netcheck.Checker); ok {
			nc = base
		}
		mediaVal := *media
		curlPath := st.Path
		probeFn = func(pCtx context.Context, _ int, rnd int) netcheck.TargetResult {
			return nc.CheckQUICMedia(pCtx, curlPath, mediaVal, rnd)
		}
	}

	prevStrat, prevErr := c.cfg.Store.GetLock(r.p.Scope, "5", "udp")
	res := ProfileSweepResult{}
	restoreNeeded := true
	defer func() {
		if !restoreNeeded {
			return
		}
		// Независимое восстановление исходного лока П5 при отмене или отсутствии победителя.
		_, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if prevErr == nil && prevStrat > 0 {
			if err := c.cfg.Store.SetLock(r.p.Scope, "5", "udp", prevStrat); err != nil {
				c.logf("Профиль 5: не удалось восстановить прежний лок %d: %v", prevStrat, err)
			}
		} else {
			if err := c.cfg.Store.ClearLock(r.p.Scope, "5", "udp"); err != nil {
				c.logf("Профиль 5: не удалось сбросить лок в auto: %v", err)
			}
		}
	}()

	settleDur := c.cfg.QUICSettleDelay
	if settleDur <= 0 {
		settleDur = r.p.Settle
		if c.cfg.QUICProbe == nil && settleDur < 3*time.Second {
			settleDur = 3 * time.Second
		}
	}

	quicOrder := r.shuffledOrder(s.max)
	for idx, n := range quicOrder {
		if ctx.Err() != nil {
			res.Interrupted = true
			break
		}
		_ = fsutil.AtomicWriteFile(r.path(currentFile(s.name)), []byte(s.url+"\t"+strconv.Itoa(n)+"\n"), 0o644)
		if err := c.cfg.Store.SetLock(r.p.Scope, "5", "udp", orchestra.Strategy(n)); err != nil {
			res.Interrupted = true
			return err
		}
		if settleDur > 0 {
			if err := r.sleep(ctx, settleDur); err != nil {
				res.Interrupted = true
				break
			}
		}
		tr := probeFn(ctx, n, rounds)
		if ctx.Err() != nil {
			res.Interrupted = true
			break
		}

		var tok, dlBytes, dlTime string
		switch tr.Verdict {
		case netcheck.VerdictOK:
			tok = TokenOK
			res.NOK++
			res.Greens = append(res.Greens, n)
			if res.Best == 0 || res.BestKind == BestKindWarn || (res.BestKind == BestKindBest && n < res.Best) {
				res.Best = n
				res.BestKind = BestKindBest
				res.BestShort = tr.Text
			}
		case netcheck.VerdictWarn:
			tok = TokenWarn
			res.NWarn++
			res.Warns = append(res.Warns, n)
			if res.Best == 0 || (res.BestKind == BestKindWarn && n < res.Best) {
				res.Best = n
				res.BestKind = BestKindWarn
				res.BestShort = tr.Text
			}
		case netcheck.VerdictUnknown:
			tok = TokenUnknown
			res.NUnknown++
		default:
			tok = TokenFail
			res.NFail++
		}
		if tr.Download != nil {
			dlBytes = strconv.Itoa(tr.Download.Size)
			dlTime = tr.Download.Time
		}
		row := ProgressRow{
			Epoch:    c.now().Unix(),
			Target:   strconv.Itoa(s.profile),
			Strategy: n,
			Token:    tok,
			TLS12:    "h3",
			TLS13:    "-",
			DLBytes:  dlBytes,
			DLTime:   dlTime,
			Short:    tr.Text,
		}
		res.Rows = append(res.Rows, row)
		_ = appendLine(r.path(progressFile(s.name)), row.TSV())
		_ = r.writeStatus()

		if idx < len(quicOrder)-1 && s.pause > 0 {
			r.notePacing(s.name, n, s.pause)
			if err := r.sleep(ctx, s.pause); err != nil {
				res.Interrupted = true
				break
			}
		}
	}

	if !res.Interrupted && res.Best > 0 && res.BestKind == BestKindBest {
		// Есть зелёный победитель — оставляем его и не откатываем к сломанному исходному локу.
		restoreNeeded = false
	}

	r.stateMu.Lock()
	if r.profileResults == nil {
		r.profileResults = make(map[string]ProfileSweepResult)
	}
	r.profileResults[s.name] = res
	r.stateMu.Unlock()
	_ = writeKV(r.path(bestFile(s.name)), kv{
		{"best", numOrEmpty(res.Best)},
		{"best_kind", res.BestKind},
		{"best_short", res.BestShort},
		{"greens", joinInts(res.Greens)},
		{"fulls", joinInts(res.Fulls)},
		{"warns", joinInts(res.Warns)},
		{"n_ok", strconv.Itoa(res.NOK)},
		{"n_warn", strconv.Itoa(res.NWarn)},
		{"n_fail", strconv.Itoa(res.NFail)},
		{"n_unknown", strconv.Itoa(res.NUnknown)},
		{"interrupted", b2s(res.Interrupted)},
	})
	_ = os.WriteFile(r.path(doneFile(s.name)), nil, 0o644)
	removeIfExists(r.path(currentFile(s.name)))
	return nil
}

func (r *run) runRKN(ctx context.Context) error {
	yt := map[int]string{}
	for _, row := range readTSV(r.path(progressFile(WorkerYT))) {
		if len(row) >= 4 && isPositiveInt(row[2]) {
			n, _ := strconv.Atoi(row[2])
			yt[n] = row[3]
		}
	}
	order := OrderStrategies(r.maxes[3], yt)
	if r.p.RandomOrder {
		order = r.shuffledOrder(r.maxes[3])
	}
	env := r.env(3)
	res, err := env.SweepRKN(ctx, RKNSweepConfig{
		Targets: r.targets, Max: r.maxes[3], Order: order,
		TLSPref: r.p.TLSPref, Pause: r.p.RKNPause, GreenPause: r.p.GreenPause, StopOnFirst: r.p.StopOnFirst,
		OnTry: func(domain string, n int) {
			_ = fsutil.AtomicWriteFile(r.path(currentFile(WorkerRKN)), []byte(domain+"\t"+strconv.Itoa(n)+"\n"), 0o644)
		},
		OnRow: func(row ProgressRow, cov CoverageRow) {
			r.stateMu.Lock()
			_ = appendLine(r.path(fileCoverage), cov.TSV())
			r.stateMu.Unlock()
			_ = appendLine(r.path(progressFile(WorkerRKN)), row.TSV())
			_ = r.writeStatus()
		},
		OnPacing: func(n int, d time.Duration) {
			r.notePacing(WorkerRKN, n, d)
		},
	})
	r.stateMu.Lock()
	r.rknResult = &res
	r.stateMu.Unlock()
	w := res.Winner
	_ = writeKV(r.path(bestFile(WorkerRKN)), kv{
		{"winner", numOrEmpty(w.OK)},
		{"winner_cover", strconv.Itoa(w.OKCover)},
		{"winner_total", strconv.Itoa(w.Total)},
		{"warn_winner", numOrEmpty(w.Warn)},
		{"warn_winner_cover", strconv.Itoa(w.WarnCover)},
		{"reference", res.Reference},
		{"interrupted", b2s(res.Interrupted)},
	})
	_ = os.WriteFile(r.path(doneFile(WorkerRKN)), nil, 0o644)
	removeIfExists(r.path(currentFile(WorkerRKN)))
	return err
}

func numOrEmpty(n int) string {
	if n <= 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// --- применение результатов ---

func (r *run) setLocks(profile string, protos []string, strategy int) error {
	for _, p := range protos {
		if err := r.c.cfg.Store.SetLock(r.p.Scope, profile, p, orchestra.Strategy(strategy)); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) noteApplied(kind, target string, strategy int) {
	r.stateMu.Lock()
	_ = appendLine(r.path(fileApplied), fmt.Sprintf("%s\t%s\t%d", kind, target, strategy))
	r.stateMu.Unlock()
}

// settleWorker применяет результат завершённой фазы через orchestra.Store:
// зелёная лучшая стратегия профиля; для РКН — зелёные победители доменов и
// профиль 3. Жёлтые результаты автоматически не применяются. Неполный проход
// не применяется, рабочие локи остаются без изменений.
func (r *run) settleWorker(name string) {
	if !fileExists(r.path(doneFile(name))) || fileExists(r.path(appliedDoneFile(name))) {
		return
	}
	pkey := workerProfiles[name]
	r.stateMu.Lock()
	profile, hasProfile := r.profileResults[name]
	rknRes := r.rknResult
	r.stateMu.Unlock()
	best := map[string]string{}
	if name == WorkerRKN {
		if rknRes == nil {
			best = readKV(r.path(bestFile(name)))
		}
	} else if !hasProfile {
		best = readKV(r.path(bestFile(name)))
	}
	marker := "none"
	finish := func() {
		_ = fsutil.AtomicWriteFile(r.path(appliedDoneFile(name)), []byte(marker+"\n"), 0o644)
	}

	interrupted := best["interrupted"] == "1"
	if name == WorkerRKN && rknRes != nil {
		interrupted = rknRes.Interrupted
	} else if hasProfile {
		interrupted = profile.Interrupted
	}
	if interrupted {
		finish()
		return
	}

	var winner int
	if name == WorkerRKN {
		if rknRes != nil {
			winner = rknRes.Winner.OK
		} else {
			winner = atoi(best["winner"])
		}
		if r.p.DomainOnly || r.p.QuickProfile == 0 {
			var coverage []CoverageRow
			if rknRes != nil {
				coverage = rknRes.Coverage
			} else {
				coverage = parseCoverage(readTSV(r.path(fileCoverage)))
			}
			for _, d := range DomainWinners(coverage) {
				if d.Rank != 0 {
					continue
				}
				if err := r.setLocks(d.Domain, []string{"tls"}, d.Strategy); err != nil {
					r.c.logf("РКН: не удалось применить %s=%d: %v", d.Domain, d.Strategy, err)
					continue
				}
				r.noteApplied("domain", d.Domain, d.Strategy)
				r.c.logf("РКН: домен %s — применена стратегия %d", d.Domain, d.Strategy)
			}
			marker = "domains"
		}
	} else if hasProfile {
		if profile.BestKind != BestKindWarn {
			winner = profile.Best
		}
	} else if best["best_kind"] != BestKindWarn {
		winner = atoi(best["best"])
	}

	if r.p.DomainOnly {
		if name != WorkerRKN && winner > 0 && len(r.targets) > 0 {
			targetDomain := r.targets[0].Domain
			if err := r.setLocks(targetDomain, []string{"tls"}, winner); err != nil {
				r.c.logf("Домен %s (профиль %d): не удалось применить стратегию %d: %v", targetDomain, pkey, winner, err)
				marker = "error"
			} else {
				marker = strconv.Itoa(winner)
				r.noteApplied("domain", targetDomain, winner)
				r.c.logf("Домен %s (профиль %d): применена стратегия %d", targetDomain, pkey, winner)
			}
		} else if name == WorkerRKN && winner == 0 {
			r.c.logf("РКН: зелёная стратегия для домена не найдена — лок не менялся")
		}
		finish()
		return
	}

	protos := config.ProfileProtos(pkey)
	if name == WorkerYT {
		protos = []string{"tls", "http"}
	}
	switch {
	case winner > 0:
		if err := r.setLocks(strconv.Itoa(pkey), protos, winner); err != nil {
			r.c.logf("Профиль %d: не удалось применить стратегию %d: %v", pkey, winner, err)
			if name != WorkerRKN {
				marker = "error"
			}
		} else {
			if name != WorkerRKN {
				marker = strconv.Itoa(winner)
			}
			r.noteApplied("profile", strconv.Itoa(pkey), winner)
			r.c.logf("Профиль %d: применена стратегия %d", pkey, winner)
		}
	case name == WorkerRKN:
		r.c.logf("РКН: зелёного покрытия нет — профильная строка не менялась")
	}
	finish()
}
