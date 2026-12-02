// Пакет validator реализует асинхронную проверку HTTPS-доступности для
// авторотации стратегий circular_quality, заменяя shell-воркер strategy-validator.sh.
package validator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AloofLibra/zator/internal/fsutil"
)

// Status — вердикт валидации, записываемый в result.<id> для Lua circular_quality.
type Status string

const (
	StatusOK    Status = "OK"
	StatusFail  Status = "FAIL"
	StatusError Status = "ERROR"
)

// ErrDNSSinkhole возвращается при резолве домена в заглушку адблокера (0.0.0.0 / loopback).
var ErrDNSSinkhole = errors.New("validator: dns sinkhole")

const (
	DefaultQueueDir            = "/tmp/z2r-strategy-validation"
	DefaultPollInterval        = 1000 * time.Millisecond
	activePollInterval         = 250 * time.Millisecond
	activePollWindow           = 10 * time.Second
	DefaultConcurrency         = 4
	lowMemConcurrency          = 2
	lowMemTotalThreshold       = 256 << 20
	MaxConcurrency             = 16
	DefaultConnectTimeout      = 4 * time.Second
	DefaultTLSHandshakeTimeout = 5 * time.Second
	DefaultMaxTime             = 10 * time.Second
	DefaultTimeoutTTL          = 10 * time.Minute
	DefaultStaleTTL            = 2 * time.Minute
	DefaultCleanupInterval     = 60 * time.Second
	DefaultUserAgent           = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"
	probeBodyReadLimit         = 4096
	HistoryFileName            = "history.tsv"
	MaxHistoryEntries          = 64
	maxHistoryReadBytes        = 64 << 10
	maxHistoryErrLen           = 160
)

// HistoryEntry описывает одну завершённую HTTPS-проверку валидатора.
type HistoryEntry struct {
	TS         int64  `json:"ts"`
	AsKey      string `json:"askey"`
	Profile    int    `json:"profile"`
	HostKey    string `json:"hostkey"`
	Host       string `json:"host"`
	Strategy   int    `json:"strategy"`
	Status     Status `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

var (
	digitsRe   = regexp.MustCompile(`^[0-9]+$`)
	tokenRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// известные пути CA-бандлов в Linux / OpenWrt / Entware.
var caBundleCandidates = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/ssl/cert.pem",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/opt/etc/ssl/certs/ca-certificates.crt",
	"/opt/etc/ssl/cert.pem",
}

// Request описывает одну задачу проверки из файла request.<id>.
type Request struct {
	ID       string
	AsKey    string
	HostKey  string
	Strategy string
	Host     string
}

func (r Request) dedupKey() string {
	return r.AsKey + "\t" + r.HostKey + "\t" + r.Strategy
}

// Prober выполняет контрольный HTTPS-запрос к host для текущей активной стратегии.
// Возвращает nil при успешном TLS handshake + HTTP-ответе.
type Prober func(ctx context.Context, host string) error

// ProbeOptions настраивает встроенный HTTP/TLS Prober.
type ProbeOptions struct {
	ConnectTimeout      time.Duration
	TLSHandshakeTimeout time.Duration
	MaxTime             time.Duration
	UserAgent           string
	Insecure            bool
	RootCAs             *x509.CertPool
	DialContext         func(ctx context.Context, network, addr string) (net.Conn, error)
	Logf                func(format string, args ...any)
}

func (o ProbeOptions) withDefaults() ProbeOptions {
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = DefaultConnectTimeout
	}
	if o.TLSHandshakeTimeout <= 0 {
		o.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	}
	if o.MaxTime <= 0 {
		o.MaxTime = DefaultMaxTime
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	return o
}

// Options настраивает очередь и пул воркеров валидации.
type Options struct {
	QueueDir            string
	PollInterval        time.Duration
	Concurrency         int
	ConnectTimeout      time.Duration
	TLSHandshakeTimeout time.Duration
	MaxTime             time.Duration
	TimeoutTTL          time.Duration
	StaleTTL            time.Duration
	Insecure            bool
	Prober              Prober
	Logf                func(format string, args ...any)
	Now                 func() time.Time
	BgProbeEnabled      *bool
	BgProbeStepDelay    time.Duration
	BgProber            BgProberFunc
	BgProbeResolve      func(ctx context.Context, addr string) ([]string, error)
	AutoLockedPath      string
	AutoBlockedPath     string
	IsManuallyLocked    func(askey, hostkey string) bool
	OnBgProbeLocked     func(askey, hostkey string, strategy int) error
}

func (o Options) withDefaults() Options {
	if strings.TrimSpace(o.QueueDir) == "" {
		o.QueueDir = DefaultQueueDir
	}
	if o.PollInterval <= 0 {
		o.PollInterval = DefaultPollInterval
	}
	if o.Concurrency <= 0 {
		o.Concurrency = defaultValidatorConcurrency()
	} else if o.Concurrency > MaxConcurrency {
		o.Concurrency = MaxConcurrency
	}
	if o.ConnectTimeout <= 0 {
		o.ConnectTimeout = DefaultConnectTimeout
	}
	if o.TLSHandshakeTimeout <= 0 {
		o.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	}
	if o.MaxTime <= 0 {
		o.MaxTime = DefaultMaxTime
	}
	if o.TimeoutTTL <= 0 {
		o.TimeoutTTL = DefaultTimeoutTTL
	}
	if o.StaleTTL <= 0 {
		o.StaleTTL = DefaultStaleTTL
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Prober == nil {
		o.Prober = NewHTTPProber(ProbeOptions{
			ConnectTimeout:      o.ConnectTimeout,
			TLSHandshakeTimeout: o.TLSHandshakeTimeout,
			MaxTime:             o.MaxTime,
			Insecure:            o.Insecure,
			Logf:                o.Logf,
		})
	}
	return o
}

// ParseRequest валидирует строку TSV-запроса и сверяет id с ожидаемым именем файла.
func ParseRequest(expectedID, line string) (Request, error) {
	trimmed := strings.TrimRight(line, "\r\n")
	if strings.ContainsAny(trimmed, "\r\n") {
		return Request{}, errors.New("validator: unexpected newline in request")
	}
	parts := strings.Split(trimmed, "\t")
	if len(parts) != 5 {
		return Request{}, fmt.Errorf("validator: expected 5 fields, got %d", len(parts))
	}
	rid, askey, hostkey, strategy, host := parts[0], parts[1], parts[2], parts[3], parts[4]
	if !digitsRe.MatchString(rid) || (expectedID != "" && rid != expectedID) {
		return Request{}, fmt.Errorf("validator: invalid request id %q (expected %q)", rid, expectedID)
	}
	if !tokenRe.MatchString(askey) {
		return Request{}, fmt.Errorf("validator: invalid askey %q", askey)
	}
	if !tokenRe.MatchString(hostkey) {
		return Request{}, fmt.Errorf("validator: invalid hostkey %q", hostkey)
	}
	if !digitsRe.MatchString(strategy) {
		return Request{}, fmt.Errorf("validator: invalid strategy %q", strategy)
	}
	if !hostnameRe.MatchString(host) || strings.Contains(host, "..") {
		return Request{}, fmt.Errorf("validator: invalid hostname %q", host)
	}
	return Request{
		ID:       rid,
		AsKey:    askey,
		HostKey:  hostkey,
		Strategy: strategy,
		Host:     host,
	}, nil
}

// NewHTTPProber создаёт Prober на net/http с изолированным Transport на каждый вызов.
func NewHTTPProber(opts ProbeOptions) Prober {
	o := opts.withDefaults()
	rootCAs, insecure := resolveRootCAs(o)

	return func(ctx context.Context, host string) error {
		if !hostnameRe.MatchString(host) || strings.Contains(host, "..") {
			return fmt.Errorf("validator: invalid target host %q", host)
		}
		pctx, cancel := context.WithTimeout(ctx, o.MaxTime)
		defer cancel()

		innerDial := o.DialContext
		if innerDial == nil {
			dialer := &net.Dialer{Timeout: o.ConnectTimeout}
			innerDial = func(dctx context.Context, network, addr string) (net.Conn, error) {
				addrs, err := resolveNonSinkholeAddrs(dctx, addr)
				if err != nil {
					return nil, err
				}
				var lastErr error
				for _, target := range addrs {
					conn, derr := dialer.DialContext(dctx, network, target)
					if derr == nil {
						return conn, nil
					}
					lastErr = derr
				}
				return nil, lastErr
			}
		}
		tlsCfg := &tls.Config{
			RootCAs:            rootCAs,
			InsecureSkipVerify: insecure, //nolint:gosec // fallback при отсутствии CA-бандла или явном -insecure
		}
		if net.ParseIP(host) == nil {
			tlsCfg.ServerName = host
		}
		tr := &http.Transport{
			Proxy: nil,
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				cctx, ccancel := context.WithTimeout(dctx, o.ConnectTimeout)
				defer ccancel()
				return innerDial(cctx, network, addr)
			},
			TLSClientConfig: tlsCfg,
			// HTTP/1.1 без keep-alive переиспользования и без DisableKeepAlives (WSAECONNRESET на Windows).
			ForceAttemptHTTP2:   false,
			TLSNextProto:        make(map[string]func(string, *tls.Conn) http.RoundTripper),
			DisableCompression:  true,
			TLSHandshakeTimeout: o.TLSHandshakeTimeout,
		}
		defer tr.CloseIdleConnections()

		client := &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		req, err := http.NewRequestWithContext(pctx, http.MethodGet, "https://"+host+"/", nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", o.UserAgent)

		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		_, readErr := io.CopyN(io.Discard, resp.Body, probeBodyReadLimit)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		return nil
	}
}

func resolveRootCAs(o ProbeOptions) (*x509.CertPool, bool) {
	if o.Insecure {
		return nil, true
	}
	if o.RootCAs != nil {
		return o.RootCAs, false
	}
	pool, sysErr := x509.SystemCertPool()
	if runtime.GOOS != "linux" {
		return pool, false
	}
	if sysErr == nil && pool != nil {
		for _, p := range caBundleCandidates {
			if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
				return pool, false
			}
		}
		// SystemCertPool на embedded Linux может вернуть пустой пул при отсутствии CA-файлов.
	}
	for _, p := range caBundleCandidates {
		pemData, err := os.ReadFile(p)
		if err != nil || len(pemData) == 0 {
			continue
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM(pemData) {
			return pool, false
		}
	}
	o.Logf("strategy-validator: CA bundle not found, falling back to InsecureSkipVerify=true")
	return nil, true
}

func defaultValidatorConcurrency() int {
	var meminfo []byte
	if runtime.GOOS == "linux" {
		meminfo, _ = os.ReadFile("/proc/meminfo")
	}
	return validatorConcurrencyForHost(runtime.NumCPU(), meminfo)
}

func validatorConcurrencyForHost(numCPU int, meminfo []byte) int {
	if numCPU <= 1 {
		return lowMemConcurrency
	}
	for _, line := range strings.Split(string(meminfo), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			break
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil && kb > 0 && kb*1024 <= lowMemTotalThreshold {
			return lowMemConcurrency
		}
		break
	}
	return DefaultConcurrency
}

type timeoutEntry struct {
	count int
	at    time.Time
}

type inflightCall struct {
	done   chan struct{}
	status Status
	err    error
}

// Worker читает очередь /tmp/z2r-strategy-validation/request.<id>, выполняет
// параллельные проверки с дедупликацией и атомарно записывает result.<id>.
type Worker struct {
	opts            Options
	mu              sync.Mutex
	timeouts        map[string]timeoutEntry
	inflight        map[string]*inflightCall
	history         []HistoryEntry
	historyLoaded   bool
	bgProbeEnabled  atomic.Bool
	bgStepDelay     time.Duration
	defaultBgProber BgProberFunc
	bgWake          chan struct{}
	bgMu            sync.Mutex
	bgQueue         []BgProbeTask
	bgQueuedSet     map[string]struct{}
	bgActive        *bgProbeActiveState
	bgNegCooldown   map[string]time.Time
}

// NewWorker создаёт экземпляр Worker с параметрами по умолчанию для неуказанных полей.
func NewWorker(opts Options) *Worker {
	o := opts.withDefaults()
	stepDelay := o.BgProbeStepDelay
	if stepDelay < 0 {
		stepDelay = 0
	} else if stepDelay == 0 {
		stepDelay = defaultBgProbeStepDelay
	}
	w := &Worker{
		opts:          o,
		timeouts:      make(map[string]timeoutEntry),
		inflight:      make(map[string]*inflightCall),
		bgStepDelay:   stepDelay,
		bgWake:        make(chan struct{}, 1),
		bgQueuedSet:   make(map[string]struct{}),
		bgNegCooldown: make(map[string]time.Time),
		defaultBgProber: newDefaultBgProber(o.QueueDir, ProbeOptions{
			Insecure: o.Insecure,
			Logf:     o.Logf,
		}, o.Now),
	}
	bgOn := true
	if o.BgProbeEnabled != nil {
		bgOn = *o.BgProbeEnabled
	}
	w.bgProbeEnabled.Store(bgOn)
	return w
}

// EnsureQueueDir создаёт каталог очереди с правами 0777, чтобы непривилегированный
// процесс nfqws2 (nobody) мог создавать request.* и удалять result.*.
func (w *Worker) EnsureQueueDir() error {
	if err := os.MkdirAll(w.opts.QueueDir, 0o777); err != nil {
		return err
	}
	if err := os.Chmod(w.opts.QueueDir, 0o777); err != nil {
		return err
	}
	w.syncBgProbeDisabledFile(w.bgProbeEnabled.Load())
	return nil
}

func pollIntervals(idle time.Duration) (time.Duration, time.Duration) {
	if idle <= 0 {
		idle = DefaultPollInterval
	}
	active := activePollInterval
	if idle < active {
		active = idle
	}
	return idle, active
}

// Run запускает демон очереди валидации до отмены ctx и дожидается активных проб.
func (w *Worker) Run(ctx context.Context) error {
	if err := w.EnsureQueueDir(); err != nil {
		return err
	}
	w.CleanupStale()

	sem := make(chan struct{}, w.opts.Concurrency)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w.runBgProbeLoop(ctx)
	}()

	idleInterval, activeInterval := pollIntervals(w.opts.PollInterval)
	pollTicker := time.NewTicker(idleInterval)
	defer pollTicker.Stop()
	cleanTicker := time.NewTicker(DefaultCleanupInterval)
	defer cleanTicker.Stop()

	isActive := false
	var activeUntil time.Time
	bumpActive := func(now time.Time) {
		activeUntil = now.Add(activePollWindow)
		if !isActive && activeInterval < idleInterval {
			pollTicker.Reset(activeInterval)
			isActive = true
		}
	}

	if w.scanAndDispatch(ctx, sem, &wg) > 0 {
		bumpActive(w.opts.Now())
	}

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-cleanTicker.C:
			w.CleanupStale()
		case <-pollTicker.C:
			if w.scanAndDispatch(ctx, sem, &wg) > 0 {
				bumpActive(w.opts.Now())
			} else if isActive && !w.opts.Now().Before(activeUntil) {
				pollTicker.Reset(idleInterval)
				isActive = false
			}
		}
	}
}

func (w *Worker) scanAndDispatch(ctx context.Context, sem chan struct{}, wg *sync.WaitGroup) int {
	entries, err := os.ReadDir(w.opts.QueueDir)
	if err != nil {
		return 0
	}
	var reqNames []string
	var bgNames []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if _, ok := parseRequestFilename(name); ok {
			reqNames = append(reqNames, name)
		} else if _, ok := parseBgProbeFilename(name); ok {
			bgNames = append(bgNames, name)
		}
	}
	sort.Strings(reqNames)
	sort.Strings(bgNames)

	dispatched := 0
	for _, name := range bgNames {
		if ctx.Err() != nil {
			return dispatched
		}
		if id, ok := parseBgProbeFilename(name); ok {
			reqPath := filepath.Join(w.opts.QueueDir, name)
			workPath := reqPath + ".work"
			if err := os.Rename(reqPath, workPath); err == nil {
				raw, readErr := os.ReadFile(workPath)
				_ = os.Remove(workPath)
				if readErr == nil {
					line := string(raw)
					if idx := strings.IndexByte(line, '\n'); idx >= 0 {
						line = line[:idx]
					}
					if task, parseErr := ParseBgProbeRequest(id, line); parseErr == nil {
						if w.EnqueueBgProbe(task) {
							dispatched++
						}
					} else {
						w.opts.Logf("bgprobe: invalid request id=%s: %v", id, parseErr)
					}
				}
			}
		}
	}
	for _, name := range reqNames {
		if ctx.Err() != nil {
			return dispatched
		}
		select {
		case sem <- struct{}{}:
		default:
			// Все слоты заняты — оставшиеся запросы подхватит следующий тик.
			return dispatched
		}

		reqPath := filepath.Join(w.opts.QueueDir, name)
		workPath, id, err := claimRequest(reqPath)
		if err != nil || workPath == "" {
			<-sem
			continue
		}

		dispatched++
		wg.Add(1)
		go func(wp, rid string) {
			defer wg.Done()
			defer func() { <-sem }()
			_, _ = w.processWorkFile(ctx, wp, rid)
		}(workPath, id)
	}
	return dispatched
}

// ProcessFile обрабатывает один файл request.<id> (используется в одноразовом режиме CLI).
func (w *Worker) ProcessFile(ctx context.Context, reqPath string) (Status, error) {
	workPath, id, err := claimRequest(reqPath)
	if err != nil {
		return "", err
	}
	if workPath == "" {
		return "", nil
	}
	return w.processWorkFile(ctx, workPath, id)
}

func parseRequestFilename(name string) (string, bool) {
	if !strings.HasPrefix(name, "request.") {
		return "", false
	}
	id := strings.TrimPrefix(name, "request.")
	if !digitsRe.MatchString(id) {
		return "", false
	}
	return id, true
}

func parseBgProbeFilename(name string) (string, bool) {
	if !strings.HasPrefix(name, bgProbeRequestPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(name, bgProbeRequestPrefix)
	if !digitsRe.MatchString(id) {
		return "", false
	}
	return id, true
}

func claimRequest(reqPath string) (workPath string, id string, err error) {
	base := filepath.Base(reqPath)
	id, ok := parseRequestFilename(base)
	if !ok {
		return "", "", fmt.Errorf("validator: invalid request filename %q", base)
	}
	workPath = reqPath + ".work"
	if err := os.Rename(reqPath, workPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", nil
		}
		return "", "", err
	}
	return workPath, id, nil
}

func (w *Worker) processWorkFile(ctx context.Context, workPath, id string) (Status, error) {
	defer os.Remove(workPath)

	raw, err := os.ReadFile(workPath)
	if err != nil {
		return "", err
	}
	firstLine := string(raw)
	if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	req, err := ParseRequest(id, firstLine)
	if err != nil {
		w.opts.Logf("strategy-validator: invalid request id=%s: %v", id, err)
		return "", err
	}

	started := w.opts.Now()
	status, probeErr := w.probeDedup(ctx, req)
	dur := w.opts.Now().Sub(started)
	if dur < 0 {
		dur = 0
	}

	if err := w.writeResult(req, status); err != nil {
		w.opts.Logf("strategy-validator: id=%s host=%s strategy=%s write failed: %v", req.ID, req.HostKey, req.Strategy, err)
		return "", err
	}
	if status == StatusOK {
		w.CancelBgProbe(req.AsKey, req.HostKey)
	}
	w.recordHistory(req, status, dur, probeErr)
	if probeErr != nil {
		w.opts.Logf("strategy-validator: id=%s host=%s strategy=%s status=%s dur=%s err=%v",
			req.ID, req.HostKey, req.Strategy, status, dur.Round(time.Millisecond), probeErr)
	} else {
		w.opts.Logf("strategy-validator: id=%s host=%s strategy=%s status=%s dur=%s",
			req.ID, req.HostKey, req.Strategy, status, dur.Round(time.Millisecond))
	}
	return status, nil
}

func (w *Worker) probeDedup(ctx context.Context, req Request) (Status, error) {
	key := req.dedupKey()

	w.mu.Lock()
	if existing, ok := w.inflight[key]; ok {
		w.mu.Unlock()
		select {
		case <-existing.done:
			return existing.status, existing.err
		case <-ctx.Done():
			return StatusError, ctx.Err()
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	w.inflight[key] = call
	w.mu.Unlock()

	probeErr := w.opts.Prober(ctx, req.Host)

	w.mu.Lock()
	status := w.classifyLocked(key, probeErr)
	call.status = status
	call.err = probeErr
	delete(w.inflight, key)
	close(call.done)
	w.mu.Unlock()

	return status, probeErr
}

func (w *Worker) classifyLocked(key string, err error) Status {
	if err == nil {
		delete(w.timeouts, key)
		return StatusOK
	}
	// DNS-ошибки и DNS-заглушки не винят стратегию bypass.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || errors.Is(err, ErrDNSSinkhole) || isUnspecifiedDialErr(err) {
		return StatusError
	}
	// Одиночный таймаут — ERROR (повтор разрешён); 2 таймаута подряд в пределах TimeoutTTL — FAIL.
	if isTimeoutErr(err) {
		now := w.opts.Now()
		ent, ok := w.timeouts[key]
		if !ok || now.Sub(ent.at) > w.opts.TimeoutTTL {
			ent = timeoutEntry{}
		}
		ent.count++
		ent.at = now
		if ent.count >= 2 {
			delete(w.timeouts, key)
			return StatusFail
		}
		w.timeouts[key] = ent
		return StatusError
	}
	delete(w.timeouts, key)
	return StatusFail
}

func resolveNonSinkholeAddrs(ctx context.Context, addr string) ([]string, error) {
	hostOnly, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(hostOnly) != nil {
		return []string{addr}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, hostOnly)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return []string{addr}, nil
	}
	valid := make([]string, 0, len(ips))
	for _, ip := range ips {
		if ip.IP != nil && !ip.IP.IsUnspecified() && !ip.IP.IsLoopback() {
			valid = append(valid, net.JoinHostPort(ip.IP.String(), port))
		}
	}
	if len(valid) == 0 {
		return nil, fmt.Errorf("%w: %s -> %s", ErrDNSSinkhole, hostOnly, ips[0].IP)
	}
	return valid, nil
}

func checkSinkholeAddr(ctx context.Context, addr string) error {
	_, err := resolveNonSinkholeAddrs(ctx, addr)
	return err
}

func isUnspecifiedDialErr(err error) bool {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "dial" || opErr.Addr == nil {
		return false
	}
	if ta, ok := opErr.Addr.(*net.TCPAddr); ok {
		return ta.IP != nil && ta.IP.IsUnspecified()
	}
	host, _, splitErr := net.SplitHostPort(opErr.Addr.String())
	if splitErr != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (w *Worker) writeResult(req Request, status Status) error {
	resultPath := filepath.Join(w.opts.QueueDir, "result."+req.ID)
	tmpPath := fmt.Sprintf("%s.tmp.%d.%d", resultPath, os.Getpid(), w.opts.Now().UnixNano())
	payload := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\n", req.ID, status, req.AsKey, req.HostKey, req.Strategy)

	if err := os.WriteFile(tmpPath, []byte(payload), 0o644); err != nil {
		return err
	}
	fsutil.EnsureWritableByUser(tmpPath, "nobody", "daemon", "nogroup")
	if err := os.Rename(tmpPath, resultPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func parseAsKeyProfile(askey string) int {
	if n, err := strconv.Atoi(askey); err == nil && n > 0 {
		return n
	}
	return 0
}

func sanitizeHistoryError(err error) string {
	if err == nil {
		return ""
	}
	return sanitizeHistoryErrorText(err.Error())
}

func sanitizeHistoryErrorText(raw string) string {
	s := strings.Join(strings.Fields(strings.NewReplacer("\t", " ", "\r", " ", "\n", " ").Replace(raw)), " ")
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) > maxHistoryErrLen {
		return string(runes[:maxHistoryErrLen-1]) + "…"
	}
	return s
}

func (w *Worker) recordHistory(req Request, status Status, dur time.Duration, probeErr error) {
	if strings.TrimSpace(w.opts.QueueDir) == "" {
		return
	}
	strat, _ := strconv.Atoi(req.Strategy)
	entry := HistoryEntry{
		TS:         w.opts.Now().Unix(),
		AsKey:      req.AsKey,
		Profile:    parseAsKeyProfile(req.AsKey),
		HostKey:    req.HostKey,
		Host:       req.Host,
		Strategy:   strat,
		Status:     status,
		DurationMS: dur.Milliseconds(),
		Error:      sanitizeHistoryError(probeErr),
	}

	w.mu.Lock()
	if !w.historyLoaded {
		w.history = ReadHistory(w.opts.QueueDir)
		w.historyLoaded = true
	}
	next := make([]HistoryEntry, 0, len(w.history)+1)
	next = append(next, entry)
	next = append(next, w.history...)
	if len(next) > MaxHistoryEntries {
		next = next[:MaxHistoryEntries]
	}
	w.history = next
	snapshot := make([]HistoryEntry, len(next))
	copy(snapshot, next)
	w.mu.Unlock()

	var b strings.Builder
	for _, h := range snapshot {
		fmt.Fprintf(&b, "%d\t%s\t%s\t%s\t%d\t%s\t%d\t%s\n",
			h.TS, h.AsKey, h.HostKey, h.Host, h.Strategy, h.Status, h.DurationMS, h.Error)
	}
	histPath := filepath.Join(w.opts.QueueDir, HistoryFileName)
	_ = fsutil.AtomicWriteFile(histPath, []byte(b.String()), 0o644)
}

// ReadHistory безопасно читает историю последних HTTPS-проверок из tmpfs-каталога очереди.
func ReadHistory(queueDir string) []HistoryEntry {
	if strings.TrimSpace(queueDir) == "" {
		return nil
	}
	stDir, err := os.Lstat(queueDir)
	if err != nil || stDir.Mode()&os.ModeSymlink != 0 || !stDir.IsDir() {
		return nil
	}
	histPath := filepath.Join(queueDir, HistoryFileName)
	st, err := os.Lstat(histPath)
	if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(histPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxHistoryReadBytes))
	if err != nil {
		return nil
	}

	var out []HistoryEntry
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\t", 8)
		if len(fields) < 7 {
			continue
		}
		ts, err1 := strconv.ParseInt(strings.TrimSpace(fields[0]), 10, 64)
		askey := strings.TrimSpace(fields[1])
		hostkey := strings.TrimSpace(fields[2])
		host := strings.TrimSpace(fields[3])
		strat, err2 := strconv.Atoi(strings.TrimSpace(fields[4]))
		status := Status(strings.TrimSpace(fields[5]))
		durMS, err3 := strconv.ParseInt(strings.TrimSpace(fields[6]), 10, 64)
		if err1 != nil || err2 != nil || err3 != nil || ts < 0 || strat < 0 || durMS < 0 {
			continue
		}
		if !tokenRe.MatchString(askey) || !tokenRe.MatchString(hostkey) || !hostnameRe.MatchString(host) || strings.Contains(host, "..") {
			continue
		}
		if status != StatusOK && status != StatusFail && status != StatusError {
			continue
		}
		var errText string
		if len(fields) >= 8 {
			errText = sanitizeHistoryErrorText(fields[7])
		}
		out = append(out, HistoryEntry{
			TS:         ts,
			AsKey:      askey,
			Profile:    parseAsKeyProfile(askey),
			HostKey:    hostkey,
			Host:       host,
			Strategy:   strat,
			Status:     status,
			DurationMS: durMS,
			Error:      errText,
		})
		if len(out) >= MaxHistoryEntries {
			break
		}
	}
	return out
}

// CleanupStale удаляет осиротевшие файлы очереди и просроченные счётчики таймаутов.
func (w *Worker) CleanupStale() {
	now := w.opts.Now()
	if entries, err := os.ReadDir(w.opts.QueueDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			if name == BgProbeOverrideFile {
				w.bgMu.Lock()
				hasActive := w.bgActive != nil
				w.bgMu.Unlock()
				if !hasActive {
					if info, err := entry.Info(); err == nil && now.Sub(info.ModTime()) > bgProbeOverrideStaleTTL {
						_ = os.Remove(filepath.Join(w.opts.QueueDir, name))
					}
				}
				continue
			}
			isReqOrRes := strings.HasPrefix(name, "request.") || strings.HasPrefix(name, "result.") || strings.HasPrefix(name, bgProbeRequestPrefix)
			isTo := strings.HasPrefix(name, "to.")
			if !isReqOrRes && !isTo {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				continue
			}
			ttl := w.opts.StaleTTL
			if isTo {
				ttl = w.opts.TimeoutTTL
			}
			if now.Sub(info.ModTime()) > ttl {
				_ = os.Remove(filepath.Join(w.opts.QueueDir, name))
			}
		}
	}

	w.mu.Lock()
	for k, ent := range w.timeouts {
		if now.Sub(ent.at) > w.opts.TimeoutTTL {
			delete(w.timeouts, k)
		}
	}
	w.mu.Unlock()
}
