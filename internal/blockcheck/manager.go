// Package blockcheck управляет жизненным циклом и статусом blockcheck2.sh
// (временная остановка zapret2, запуск перебора, отслеживание прогресса,
// извлечение SUMMARY и гарантированное восстановление службы).
package blockcheck

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AloofLibra/zator/internal/fetch"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/service"
	"github.com/AloofLibra/zator/internal/sweep"
)

const (
	// DefaultTarget — цель Blockcheck2 по умолчанию (аналог zator/z2r.sh).
	DefaultTarget = "static.rutracker.cc/templates/v1/min/4e695e8ea9cf5a1dcc7aed231b887c51.lib.min.js"

	PresetZ4R      = "z4r"
	PresetStandard = "standard"

	SummaryFileName  = "blockcheck2_summary.txt"
	defaultSourceURL = "https://github.com/bol-van/zapret2"

	defaultFallbackETASec = 7200
	maxLogRingLines       = 300
	maxLogRingBytes       = 64 << 10
	maxLogLineBytes       = 2048
	maxRawLineBytes       = 8 << 10
	maxLogFileBytes       = 4 << 20
	maxSummaryBytes       = 256 << 10
)

// State — текущее состояние фоновой задачи Blockcheck2.
type State string

const (
	StateIdle            State = "idle"
	StateStoppingZapret  State = "stopping_zapret"
	StateRunning         State = "running"
	StateRestoringZapret State = "restoring_zapret"
	StateDone            State = "done"
	StateCancelled       State = "cancelled"
	StateError           State = "error"
)

func (s State) InProgress() bool {
	return s == StateStoppingZapret || s == StateRunning || s == StateRestoringZapret
}

var (
	ErrBusy            = errors.New("blockcheck2 уже выполняется")
	ErrNotRunning      = errors.New("blockcheck2 не запущен")
	ErrInvalidParams   = errors.New("некорректные параметры blockcheck2")
	ErrScriptMissing   = errors.New("Blockcheck2 не найден")
	ErrZ4RMissing      = errors.New("файлы пресета z4r отсутствуют")
	ErrStandardMissing = errors.New("файлы пресета standard отсутствуют")
	ErrBashMissing     = errors.New("bash не найден")
)

var safeTargetPathRe = regexp.MustCompile(`^[A-Za-z0-9._~/%-]+$`)

// Params — параметры запуска Blockcheck2.
type Params struct {
	Target      string `json:"target"`
	Preset      string `json:"preset"`
	EnableHTTP  bool   `json:"http"`
	EnableTLS12 bool   `json:"tls12"`
	EnableTLS13 bool   `json:"tls13"`
	EnableHTTP3 bool   `json:"http3"`
}

// DefaultParams возвращает настройки Blockcheck2 по умолчанию.
func DefaultParams() Params {
	return Params{
		Target:      DefaultTarget,
		Preset:      PresetZ4R,
		EnableTLS12: true,
		EnableTLS13: true,
	}
}

// Status — снимок состояния Blockcheck2 для WebUI и CLI.
type Status struct {
	State         State    `json:"state"`
	Running       bool     `json:"running"`
	Installing    bool     `json:"installing"`
	Installed     bool     `json:"installed"`
	BashFound     bool     `json:"bash_found"`
	Z4RReady      bool     `json:"z4r_ready"`
	StandardReady bool     `json:"standard_ready"`
	HasHTTPList   bool     `json:"has_http_list"`
	HasQUICList   bool     `json:"has_quic_list"`
	ScriptPath    string   `json:"script_path"`
	SummaryPath   string   `json:"summary_path"`
	SourceURL     string   `json:"source_url"`
	Target        string   `json:"target,omitempty"`
	Preset        string   `json:"preset,omitempty"`
	EnableHTTP    bool     `json:"http"`
	EnableTLS12   bool     `json:"tls12"`
	EnableTLS13   bool     `json:"tls13"`
	EnableHTTP3   bool     `json:"http3"`
	StartedAt     int64    `json:"started_at,omitempty"`
	UpdatedAt     int64    `json:"updated_at,omitempty"`
	ElapsedSec    int      `json:"elapsed_sec"`
	ETASec        *int     `json:"eta_sec,omitempty"`
	ProgressDone  int      `json:"progress_done"`
	ProgressAll   int      `json:"progress_total"`
	Percent       int      `json:"percent"`
	LogPath       string   `json:"log_path,omitempty"`
	LogTail       []string `json:"log_tail"`
	Summary       string   `json:"summary,omitempty"`
	SummaryMTime  int64    `json:"summary_mtime,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// Config — зависимости менеджера Blockcheck2.
type Config struct {
	Paths           paths.Paths
	Service         service.Manager
	IsNfqws2Running func() bool
	BeforeStop      func(ctx context.Context)
	RestartZapret   func(ctx context.Context) error
	AfterRestore    func(ctx context.Context, restoreErr error)
	FindBash        func() (string, error)
	CommandBuilder  func(bash, script string) *exec.Cmd
	LogDir          string
	TempDir         string
	Now             func() time.Time
	LiveStdout      io.Writer
	LiveStderr      io.Writer

	FetchClient   *fetch.Client
	GitHubAPIBase string
	GitHubRawBase string
	PxMirrorBase  string
	VendorDir     string
}

// Manager управляет одним активным процессом Blockcheck2.
type Manager struct {
	cfg Config

	mu                sync.Mutex
	running           bool
	installing        bool
	state             State
	params            Params
	startedAt         time.Time
	updatedAt         time.Time
	progressFile      string
	logPath           string
	summary           string
	summaryErr        string
	errMsg            string
	cancel            context.CancelFunc
	done              chan struct{}
	ring              *logRing
	summaryCachePath  string
	summaryCacheMTime int64
	summaryCacheSize  int64
	summaryCacheText  string
}

// New создаёт Manager Blockcheck2.
func New(cfg Config) *Manager {
	if cfg.IsNfqws2Running == nil {
		cfg.IsNfqws2Running = service.IsNfqws2Running
	}
	if cfg.FindBash == nil {
		cfg.FindBash = DefaultFindBash
	}
	if cfg.CommandBuilder == nil {
		cfg.CommandBuilder = func(bash, script string) *exec.Cmd {
			return exec.Command(bash, script)
		}
	}
	if cfg.LogDir == "" {
		cfg.LogDir = filepath.Join(os.TempDir(), "zapret2", "cache", "blockcheck2")
	}
	if cfg.TempDir == "" {
		cfg.TempDir = paths.RuntimeTempDir(cfg.Paths.ZatorRoot)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Manager{
		cfg:   cfg,
		state: StateIdle,
		ring:  newLogRing(maxLogRingLines, maxLogRingBytes),
	}
}

// ScriptPath возвращает путь к blockcheck2.sh.
func (m *Manager) ScriptPath() string {
	return filepath.Join(m.cfg.Paths.ZapretRoot, "blockcheck2.sh")
}

// SummaryPath возвращает путь к сохранённому файлу SUMMARY.
func (m *Manager) SummaryPath() string {
	return filepath.Join(m.cfg.Paths.ZapretRoot, SummaryFileName)
}

func (m *Manager) z4rDir() string {
	return filepath.Join(m.cfg.Paths.ZapretRoot, "blockcheck2.d", "z4r")
}

func (m *Manager) standardDir() string {
	return filepath.Join(m.cfg.Paths.ZapretRoot, "blockcheck2.d", "standard")
}

// Running сообщает, выполняется ли сейчас Blockcheck2.
func (m *Manager) Running() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// NormalizeTarget проверяет адрес цели и возвращает (DOMAINS для blockcheck2.sh, URL, err).
func NormalizeTarget(raw string) (domainArg string, displayURL string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = DefaultTarget
	}
	normURL, host, ok := sweep.NormalizeTestURL(trimmed)
	if !ok {
		return "", "", fmt.Errorf("%w: некорректный домен или URL цели", ErrInvalidParams)
	}
	u, err := url.Parse(normURL)
	if err != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: цель должна содержать только домен и безопасный путь без порта и query-параметров", ErrInvalidParams)
	}
	if u.Path != "" && u.Path != "/" {
		if strings.Contains(u.Path, "..") || !safeTargetPathRe.MatchString(u.Path) {
			return "", "", fmt.Errorf("%w: путь цели содержит недопустимые символы", ErrInvalidParams)
		}
		return host + u.Path, normURL, nil
	}
	return host, normURL, nil
}

// ValidateParams проверяет параметры и наличие файлов Blockcheck2.
func ValidateParams(p Params, zapretRoot string) (Params, string, error) {
	if strings.TrimSpace(p.Preset) == "" {
		p.Preset = PresetZ4R
	} else {
		p.Preset = strings.ToLower(strings.TrimSpace(p.Preset))
	}
	if p.Preset != PresetZ4R && p.Preset != PresetStandard {
		return p, "", fmt.Errorf("%w: неизвестный пресет %q", ErrInvalidParams, p.Preset)
	}
	if !p.EnableHTTP && !p.EnableTLS12 && !p.EnableTLS13 && !p.EnableHTTP3 {
		return p, "", fmt.Errorf("%w: выберите хотя бы один протокол проверки", ErrInvalidParams)
	}
	domainArg, _, err := NormalizeTarget(p.Target)
	if err != nil {
		return p, "", err
	}
	p.Target = domainArg

	script := filepath.Join(zapretRoot, "blockcheck2.sh")
	if st, statErr := os.Stat(script); statErr != nil || !st.Mode().IsRegular() {
		return p, "", fmt.Errorf("%w: %s", ErrScriptMissing, script)
	}

	if p.Preset == PresetZ4R {
		testDir := filepath.Join(zapretRoot, "blockcheck2.d", "z4r")
		for _, name := range []string{"10-list.sh", "list_https_tls12.txt", "list_https_tls13.txt"} {
			fp := filepath.Join(testDir, name)
			if st, statErr := os.Stat(fp); statErr != nil || st.IsDir() || st.Size() == 0 {
				return p, "", fmt.Errorf("%w: %s", ErrZ4RMissing, fp)
			}
		}
		if p.EnableHTTP && !nonEmptyFile(filepath.Join(testDir, "list_http.txt")) {
			return p, "", fmt.Errorf("%w: пресет z4r не содержит list_http.txt — для HTTP выберите пресет standard", ErrInvalidParams)
		}
		if p.EnableHTTP3 && !nonEmptyFile(filepath.Join(testDir, "list_quic.txt")) {
			return p, "", fmt.Errorf("%w: пресет z4r не содержит list_quic.txt — для HTTP/3 выберите пресет standard", ErrInvalidParams)
		}
	} else {
		stdDir := filepath.Join(zapretRoot, "blockcheck2.d", "standard")
		if !hasStandardScripts(stdDir) {
			return p, "", fmt.Errorf("%w: %s", ErrStandardMissing, stdDir)
		}
	}
	return p, domainArg, nil
}

// Start запускает Blockcheck2 в фоновом режиме.
func (m *Manager) Start(ctx context.Context, p Params) error {
	norm, domainArg, err := ValidateParams(p, m.cfg.Paths.ZapretRoot)
	if err != nil {
		return err
	}
	bash, err := m.cfg.FindBash()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBashMissing, err)
	}
	if err := os.MkdirAll(m.cfg.LogDir, 0o755); err != nil {
		return fmt.Errorf("не удалось создать каталог лога Blockcheck2: %w", err)
	}
	if err := os.MkdirAll(m.cfg.TempDir, 0o755); err != nil {
		return fmt.Errorf("не удалось создать временный каталог Blockcheck2: %w", err)
	}

	m.mu.Lock()
	if m.running || m.installing {
		m.mu.Unlock()
		return ErrBusy
	}
	pruneOldLogs(m.cfg.LogDir)
	now := m.cfg.Now()
	logPath := filepath.Join(m.cfg.LogDir, "zator-blockcheck2-"+now.Format("20060102_150405")+".log")
	progressPath := filepath.Join(m.cfg.TempDir, fmt.Sprintf("blockcheck2_progress_%d_%d", os.Getpid(), now.UnixNano()))

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	m.running = true
	m.state = StateStoppingZapret
	m.params = norm
	m.startedAt = now
	m.updatedAt = now
	m.progressFile = progressPath
	m.logPath = logPath
	m.summary = ""
	m.summaryErr = ""
	m.errMsg = ""
	m.cancel = cancel
	m.done = done
	m.ring.Reset()
	m.mu.Unlock()

	go func() {
		defer close(done)
		defer cancel()
		m.execute(runCtx, bash, domainArg, norm, logPath, progressPath)
	}()
	return nil
}

// Cancel запрашивает остановку текущего запуска Blockcheck2.
func (m *Manager) Cancel() error {
	m.mu.Lock()
	running := m.running
	cancel := m.cancel
	m.mu.Unlock()
	if !running || cancel == nil {
		return ErrNotRunning
	}
	cancel()
	return nil
}

// Wait блокируется до завершения активного запуска и восстановления zapret2.
func (m *Manager) Wait() (Status, error) {
	m.mu.Lock()
	done := m.done
	m.mu.Unlock()
	if done == nil {
		return m.Status(), ErrNotRunning
	}
	<-done
	st := m.Status()
	if st.Error != "" {
		return st, errors.New(st.Error)
	}
	return st, nil
}

func (m *Manager) setState(s State) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = s
	m.updatedAt = m.cfg.Now()
}

func (m *Manager) appendLogLine(line string) {
	m.mu.Lock()
	m.ring.Add(line)
	m.updatedAt = m.cfg.Now()
	m.mu.Unlock()
}

func (m *Manager) execute(runCtx context.Context, bash, domainArg string, p Params, logPath, progressPath string) {
	finalState := StateDone
	finalErr := ""
	defer func() {
		_ = os.Remove(progressPath)
		m.mu.Lock()
		m.running = false
		m.cancel = nil
		m.progressFile = ""
		m.state = finalState
		m.errMsg = finalErr
		m.updatedAt = m.cfg.Now()
		m.mu.Unlock()
	}()

	wasRunning := m.cfg.IsNfqws2Running()
	stoppedZapret := false
	if wasRunning {
		if m.cfg.Service == nil {
			finalState = StateError
			finalErr = "управление zapret2 недоступно"
			return
		}
		m.setState(StateStoppingZapret)
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		if m.cfg.BeforeStop != nil {
			m.cfg.BeforeStop(stopCtx)
		}
		stopErr := m.cfg.Service.Stop(stopCtx, service.UnitZapret2)
		if stopErr == nil {
			stopErr = WaitForState(stopCtx, false, m.cfg.IsNfqws2Running)
		}
		stopCancel()
		if stopErr != nil {
			// На случай частичного стопа возвращаем watchdog/состояние если оно было.
			if m.cfg.AfterRestore != nil {
				m.cfg.AfterRestore(context.Background(), stopErr)
			}
			finalState = StateError
			finalErr = fmt.Sprintf("не удалось безопасно остановить zapret2 перед Blockcheck2: %v", stopErr)
			m.appendLogLine(finalErr)
			return
		}
		stoppedZapret = true
	}

	restoreZapret := func() string {
		if !stoppedZapret {
			return ""
		}
		m.setState(StateRestoringZapret)
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer restoreCancel()
		var rErr error
		if m.cfg.RestartZapret != nil {
			rErr = m.cfg.RestartZapret(restoreCtx)
		} else if m.cfg.Service != nil {
			rErr = m.cfg.Service.Restart(restoreCtx, service.UnitZapret2)
		}
		if rErr == nil {
			rErr = WaitForState(restoreCtx, true, m.cfg.IsNfqws2Running)
		}
		if m.cfg.AfterRestore != nil {
			m.cfg.AfterRestore(restoreCtx, rErr)
		}
		if rErr != nil {
			return fmt.Sprintf("не удалось восстановить zapret2: %v", rErr)
		}
		return ""
	}

	if runCtx.Err() != nil {
		rMsg := restoreZapret()
		finalState = StateCancelled
		finalErr = rMsg
		return
	}

	m.setState(StateRunning)
	m.appendLogLine(fmt.Sprintf("Запуск Blockcheck2: цель=%s, пресет=%s", domainArg, p.Preset))

	runState, runErr := m.runProcess(runCtx, bash, domainArg, p, logPath, progressPath)

	// Гарантированное восстановление zapret2 до публикации финального статуса.
	rMsg := restoreZapret()

	switch {
	case runCtx.Err() != nil || runState == StateCancelled:
		finalState = StateCancelled
		if rMsg != "" {
			finalErr = rMsg
		}
	case runErr != nil:
		finalState = StateError
		finalErr = runErr.Error()
		if rMsg != "" {
			finalErr += "; " + rMsg
		}
	case rMsg != "":
		finalState = StateError
		finalErr = rMsg
	default:
		finalState = StateDone
	}
}

func (m *Manager) runProcess(ctx context.Context, bash, domainArg string, p Params, logPath, progressPath string) (State, error) {
	logFile, err := os.Create(logPath)
	if err != nil {
		return StateError, fmt.Errorf("не удалось создать лог Blockcheck2: %w", err)
	}
	logClosed := false
	closeLog := func() error {
		if logClosed {
			return nil
		}
		logClosed = true
		return logFile.Close()
	}
	defer func() { _ = closeLog() }()

	cmd := m.cfg.CommandBuilder(bash, m.ScriptPath())
	if cmd == nil {
		return StateError, errors.New("не удалось сформировать команду blockcheck2")
	}
	configureProcessGroup(cmd)
	cmd.WaitDelay = 3 * time.Second

	overrides := map[string]string{
		"DOMAINS":            domainArg,
		"CURL_HTTPS_GET":     "1",
		"BATCH":              "1",
		"ENABLE_HTTP":        boolFlag(p.EnableHTTP),
		"ENABLE_HTTPS_TLS12": boolFlag(p.EnableTLS12),
		"ENABLE_HTTPS_TLS13": boolFlag(p.EnableTLS13),
		"ENABLE_HTTP3":       boolFlag(p.EnableHTTP3),
		"BC2_PROGRESS_FILE":  progressPath,
		"ZAPRET_BASE":        m.cfg.Paths.ZapretRoot,
	}
	var unsetKeys []string
	if p.Preset == PresetZ4R {
		overrides["TEST"] = PresetZ4R
		overrides["TESTDIR"] = m.z4rDir()
	} else {
		unsetKeys = []string{"TEST", "TESTDIR"}
	}
	cmd.Env = WithEnv(os.Environ(), overrides, unsetKeys...)

	pr, pw := io.Pipe()
	logWriter := newBoundedLogWriter(logFile, maxLogFileBytes)
	if m.cfg.LiveStdout == nil && m.cfg.LiveStderr == nil {
		combined := io.MultiWriter(logWriter, pw)
		cmd.Stdout = combined
		cmd.Stderr = combined
	} else {
		stdoutW := io.Writer(logWriter)
		if m.cfg.LiveStdout != nil {
			stdoutW = io.MultiWriter(logWriter, m.cfg.LiveStdout)
		}
		stderrW := io.Writer(logWriter)
		if m.cfg.LiveStderr != nil {
			stderrW = io.MultiWriter(logWriter, m.cfg.LiveStderr)
		}
		cmd.Stdout = io.MultiWriter(stdoutW, pw)
		cmd.Stderr = io.MultiWriter(stderrW, pw)
	}

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return StateError, fmt.Errorf("не удалось запустить blockcheck2: %w", err)
	}

	var capSummary summaryCapture
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		reader := bufio.NewReaderSize(pr, 8<<10)
		var rawBuf bytes.Buffer
		for {
			rawBuf.Reset()
			var (
				discarding bool
				doneRead   bool
			)
			for {
				frag, isPrefix, rerr := reader.ReadLine()
				if len(frag) > 0 && !discarding {
					rem := maxRawLineBytes - rawBuf.Len()
					if rem > 0 {
						if len(frag) <= rem {
							rawBuf.Write(frag)
						} else {
							rawBuf.Write(frag[:rem])
							discarding = true
						}
					} else {
						discarding = true
					}
				}
				if rerr != nil {
					doneRead = true
					break
				}
				if !isPrefix {
					break
				}
				discarding = true
			}
			if rawBuf.Len() > 0 {
				rawLine := strings.TrimRight(rawBuf.String(), "\r")
				if discarding {
					rawLine += "..."
				}
				capSummary.Feed(rawLine)
				if line := sanitizeLogLine(rawLine); line != "" {
					m.appendLogLine(line)
				}
			}
			if doneRead {
				break
			}
		}
	}()

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var canceledByCtx atomic.Bool
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			canceledByCtx.Store(true)
			pid := cmd.Process.Pid
			_ = terminateProcessGroup(pid)
			select {
			case <-stopWatch:
			case <-time.After(2 * time.Second):
				_ = killProcessGroup(pid)
			}
		case <-stopWatch:
		}
	}()

	waitErr := <-waitDone
	close(stopWatch)
	_ = pw.Close()
	<-scanDone
	_ = pr.Close()

	if err := closeLog(); err != nil {
		return StateError, fmt.Errorf("ошибка закрытия лога Blockcheck2: %w", err)
	}

	if canceledByCtx.Load() || ctx.Err() != nil {
		return StateCancelled, nil
	}
	if waitErr != nil {
		return StateError, fmt.Errorf("Blockcheck2 завершился с ошибкой: %w", waitErr)
	}
	if summaryData, ok := capSummary.Bytes(); ok {
		if err := os.MkdirAll(filepath.Dir(m.SummaryPath()), 0o755); err != nil {
			return StateError, fmt.Errorf("не удалось сохранить SUMMARY Blockcheck2: %w", err)
		}
		if err := fsutil.AtomicWriteFile(m.SummaryPath(), summaryData, 0o644); err != nil {
			return StateError, fmt.Errorf("не удалось записать SUMMARY Blockcheck2: %w", err)
		}
		return StateDone, nil
	}
	if !ExtractSummary(logPath, m.SummaryPath()) {
		return StateError, errors.New("Blockcheck2 завершился, но блок SUMMARY не найден в логе")
	}
	return StateDone, nil
}

// Status возвращает актуальный снимок состояния Blockcheck2 (включая прогресс и SUMMARY).
func (m *Manager) Status() Status {
	m.mu.Lock()
	st := Status{
		State:       m.state,
		Running:     m.running,
		Installing:  m.installing,
		ScriptPath:  m.ScriptPath(),
		SummaryPath: m.SummaryPath(),
		SourceURL:   defaultSourceURL,
		Target:      m.params.Target,
		Preset:      m.params.Preset,
		EnableHTTP:  m.params.EnableHTTP,
		EnableTLS12: m.params.EnableTLS12,
		EnableTLS13: m.params.EnableTLS13,
		EnableHTTP3: m.params.EnableHTTP3,
		LogPath:     m.logPath,
		LogTail:     m.ring.Lines(),
		Error:       m.errMsg,
	}
	startedAt := m.startedAt
	updatedAt := m.updatedAt
	progressPath := m.progressFile
	now := m.cfg.Now()
	m.mu.Unlock()

	if _, err := m.cfg.FindBash(); err == nil {
		st.BashFound = true
	}
	if info, err := os.Stat(st.ScriptPath); err == nil && info.Mode().IsRegular() {
		st.Installed = true
	}
	z4r := m.z4rDir()
	st.Z4RReady = nonEmptyFile(filepath.Join(z4r, "10-list.sh")) &&
		nonEmptyFile(filepath.Join(z4r, "list_https_tls12.txt")) &&
		nonEmptyFile(filepath.Join(z4r, "list_https_tls13.txt"))
	st.StandardReady = hasStandardScripts(m.standardDir())
	st.HasHTTPList = nonEmptyFile(filepath.Join(z4r, "list_http.txt"))
	st.HasQUICList = nonEmptyFile(filepath.Join(z4r, "list_quic.txt"))

	if !startedAt.IsZero() {
		st.StartedAt = startedAt.Unix()
	}
	if !updatedAt.IsZero() {
		st.UpdatedAt = updatedAt.Unix()
	}
	if !startedAt.IsZero() {
		end := updatedAt
		if st.Running {
			end = now
		}
		if el := int(end.Sub(startedAt).Seconds()); el >= 0 {
			st.ElapsedSec = el
		}
	}

	if st.Running && progressPath != "" {
		if done, total, ok := readProgressFile(progressPath); ok {
			st.ProgressDone = done
			st.ProgressAll = total
			if total > 0 {
				pct := done * 100 / total
				if pct > 100 {
					pct = 100
				}
				if pct < 0 {
					pct = 0
				}
				st.Percent = pct
			}
		}
	} else if st.State == StateDone {
		st.Percent = 100
	}

	if st.Running && st.State == StateRunning {
		var eta int
		if st.ProgressDone > 0 && st.ProgressAll > 0 && st.ElapsedSec > 0 {
			if st.ProgressDone >= st.ProgressAll {
				eta = 0
			} else {
				eta = int(float64(st.ElapsedSec) * float64(st.ProgressAll-st.ProgressDone) / float64(st.ProgressDone))
			}
		} else {
			eta = defaultFallbackETASec - st.ElapsedSec
			if eta < 0 {
				eta = 0
			}
		}
		st.ETASec = &eta
	}

	if info, err := os.Stat(st.SummaryPath); err == nil && info.Mode().IsRegular() {
		mtimeNs := info.ModTime().UnixNano()
		sz := info.Size()
		st.SummaryMTime = info.ModTime().Unix()
		m.mu.Lock()
		cachedOK := m.summaryCachePath == st.SummaryPath &&
			m.summaryCacheMTime == mtimeNs &&
			m.summaryCacheSize == sz
		cachedText := m.summaryCacheText
		m.mu.Unlock()
		if cachedOK {
			st.Summary = cachedText
		} else if f, err := os.Open(st.SummaryPath); err == nil {
			b, _ := io.ReadAll(io.LimitReader(f, maxSummaryBytes))
			_ = f.Close()
			text := string(b)
			st.Summary = text
			m.mu.Lock()
			m.summaryCachePath = st.SummaryPath
			m.summaryCacheMTime = mtimeNs
			m.summaryCacheSize = sz
			m.summaryCacheText = text
			m.mu.Unlock()
		}
	} else {
		m.mu.Lock()
		m.summaryCachePath = ""
		m.summaryCacheMTime = 0
		m.summaryCacheSize = 0
		m.summaryCacheText = ""
		m.mu.Unlock()
	}
	return st
}

// ExtractSummary извлекает секцию `* SUMMARY` из лога blockcheck2 и атомарно сохраняет её в summaryPath.
func ExtractSummary(logPath, summaryPath string) bool {
	f, err := os.Open(logPath)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16<<10), 1<<20)
	var b strings.Builder
	inSummary, printed := false, false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(line, "* SUMMARY") {
			inSummary, printed = true, true
		}
		if inSummary && (strings.HasPrefix(line, "* COMMON") ||
			strings.HasPrefix(line, "Please note this SUMMARY") ||
			strings.HasPrefix(line, "Understanding how strategies work")) {
			break
		}
		if inSummary {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	if !printed || sc.Err() != nil {
		return false
	}
	if err := os.MkdirAll(filepath.Dir(summaryPath), 0o755); err != nil {
		return false
	}
	return fsutil.AtomicWriteFile(summaryPath, []byte(b.String()), 0o644) == nil
}

// WaitForState ожидает перехода состояния процесса к want (polling 250мс).
func WaitForState(ctx context.Context, want bool, isRunning func() bool) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if isRunning() == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// DefaultFindBash ищет установленный бинарник bash.
func DefaultFindBash() (string, error) {
	for _, name := range []string{"/opt/bin/bash", "/bin/bash", "/usr/bin/bash"} {
		if st, err := os.Stat(name); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return name, nil
		}
	}
	if name, err := exec.LookPath("bash"); err == nil {
		return name, nil
	}
	return "", errors.New("bash не найден")
}

// WithEnv формирует окружение для подпроцесса с переопределением/удалением переменных.
func WithEnv(env []string, overrides map[string]string, unsetKeys ...string) []string {
	unset := make(map[string]bool, len(unsetKeys))
	for _, k := range unsetKeys {
		unset[k] = true
	}
	out := make([]string, 0, len(env)+len(overrides))
	for _, item := range env {
		key, _, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if unset[key] {
			continue
		}
		if _, replaced := overrides[key]; !replaced {
			out = append(out, item)
		}
	}
	for key, value := range overrides {
		out = append(out, key+"="+value)
	}
	return out
}

func readProgressFile(path string) (done, total int, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0, 0, false
	}
	d, err1 := strconv.Atoi(fields[0])
	t, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil || d < 0 || t < 0 {
		return 0, 0, false
	}
	return d, t, true
}

func nonEmptyFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Size() > 0
}

func hasStandardScripts(dir string) bool {
	if !nonEmptyFile(filepath.Join(dir, "def.inc")) {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(e.Name()), ".sh") {
			continue
		}
		if nonEmptyFile(filepath.Join(dir, e.Name())) {
			return true
		}
	}
	return false
}

func pruneOldLogs(logDir string) {
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "zator-blockcheck2-") || !strings.HasSuffix(name, ".log") {
			continue
		}
		fp := filepath.Join(logDir, name)
		st, err := os.Lstat(fp)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		_ = os.Remove(fp)
	}
}

type boundedLogWriter struct {
	w         io.Writer
	limit     int64
	written   int64
	truncated bool
}

func newBoundedLogWriter(w io.Writer, limit int64) *boundedLogWriter {
	return &boundedLogWriter{w: w, limit: limit}
}

func (b *boundedLogWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}
	if b.truncated {
		return origLen, nil
	}
	rem := b.limit - b.written
	if rem <= 0 {
		b.markTruncated()
		return origLen, nil
	}
	if int64(origLen) <= rem {
		n, err := b.w.Write(p)
		b.written += int64(n)
		if err != nil {
			b.truncated = true
		}
		return origLen, nil
	}
	n, err := b.w.Write(p[:rem])
	b.written += int64(n)
	if err == nil {
		b.markTruncated()
	} else {
		b.truncated = true
	}
	return origLen, nil
}

func (b *boundedLogWriter) markTruncated() {
	b.truncated = true
	_, _ = io.WriteString(b.w, "\n... [log truncated at 4 MiB to protect router tmpfs] ...\n")
}

type summaryCapture struct {
	buf       strings.Builder
	inSummary bool
	printed   bool
	capped    bool
}

func (s *summaryCapture) Feed(line string) {
	if strings.HasPrefix(line, "* SUMMARY") {
		s.buf.Reset()
		s.inSummary = true
		s.printed = true
		s.capped = false
	}
	if s.inSummary && (strings.HasPrefix(line, "* COMMON") ||
		strings.HasPrefix(line, "Please note this SUMMARY") ||
		strings.HasPrefix(line, "Understanding how strategies work")) {
		s.inSummary = false
		return
	}
	if !s.inSummary || s.capped {
		return
	}
	if s.buf.Len()+len(line)+1 > maxSummaryBytes {
		s.capped = true
		return
	}
	s.buf.WriteString(line)
	s.buf.WriteByte('\n')
}

func (s *summaryCapture) Bytes() ([]byte, bool) {
	if !s.printed {
		return nil, false
	}
	return []byte(s.buf.String()), true
}

func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func sanitizeLogLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' {
			return -1
		}
		if r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxLogLineBytes {
		s = s[:maxLogLineBytes] + "..."
	}
	return s
}

type logRing struct {
	maxLines int
	maxBytes int
	lines    []string
	head     int
	count    int
	bytes    int
}

func newLogRing(maxLines, maxBytes int) *logRing {
	return &logRing{maxLines: maxLines, maxBytes: maxBytes}
}

func (r *logRing) Reset() {
	if r == nil {
		return
	}
	for i := 0; i < r.count; i++ {
		idx := (r.head + i) % len(r.lines)
		r.lines[idx] = ""
	}
	r.head = 0
	r.count = 0
	r.bytes = 0
}

func (r *logRing) Add(line string) {
	if r == nil || r.maxLines <= 0 {
		return
	}
	if len(r.lines) != r.maxLines {
		r.lines = make([]string, r.maxLines)
	}
	for r.count > 0 && (r.count >= r.maxLines || r.bytes+len(line) > r.maxBytes) {
		r.bytes -= len(r.lines[r.head])
		r.lines[r.head] = ""
		r.head = (r.head + 1) % r.maxLines
		r.count--
	}
	tail := (r.head + r.count) % r.maxLines
	r.lines[tail] = line
	r.bytes += len(line)
	r.count++
}

func (r *logRing) Lines() []string {
	if r == nil || r.count == 0 {
		return []string{}
	}
	out := make([]string, r.count)
	for i := 0; i < r.count; i++ {
		out[i] = r.lines[(r.head+i)%len(r.lines)]
	}
	return out
}
