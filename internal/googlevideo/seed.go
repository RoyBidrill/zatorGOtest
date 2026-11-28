package googlevideo

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// SeedStatus — снимок фонового автопробоя для UI.
type SeedStatus struct {
	State      string `json:"state"` // idle|probing|disabled
	HostKey    string `json:"host_key,omitempty"`
	Strategy   int    `json:"strategy,omitempty"`
	LastHost   string `json:"last_host,omitempty"`
	LastStrat  int    `json:"last_strategy,omitempty"`
	LastResult string `json:"last_result,omitempty"` // ok|fail|seeded|unknown|error
	LastError  string `json:"last_error,omitempty"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
	Pending    int    `json:"pending"`
}

// ProbeBatchFunc проверяет упорядоченный набор стратегий одной изолированной
// сессией. onTry вызывается перед каждой стратегией для отображения прогресса.
// Возвращается только стратегия, прошедшая все критерии проверки.
type ProbeBatchFunc func(ctx context.Context, fqdn string, strategies []int, onTry func(int)) (strategy int, detail string, err error)

// SeederConfig — параметры фонового seed.
type SeederConfig struct {
	// LivePath — /tmp/auto_locked.tsv
	LivePath string
	// StatePath — backup state/orchestra/auto_locked.tsv
	StatePath string
	// ListHosts — текущий googlevideo-hosts.txt
	ListHosts func() ([]string, error)
	// ProbeBatch — изолированная проба списка кандидатов.
	ProbeBatch ProbeBatchFunc
	// DefaultStrat / MaxStrat / TailMax — кандидаты.
	DefaultStrat int
	MaxStrat     int
	TailMax      int
	// PreferredStrats пробуются сразу после DefaultStrat, но всё равно
	// считаются непроверенными до фактической успешной пробы.
	PreferredStrats []int
	// Interval между циклами.
	Interval time.Duration
	// RetryInterval — интервал повторной сетевой пробы неудачного hostkey.
	RetryInterval time.Duration
	// OnSeeded — после успешной записи (опционально: refresh ipv4/wssize).
	OnSeeded func(hostKey string, strategy int)
	// Enabled позволяет динамически отключать фоновый автоподбор (nil = включено).
	Enabled func() bool
}

// Seeder — фоновый автопробой новых sn-*.
type Seeder struct {
	cfg SeederConfig

	mu     sync.Mutex
	status SeedStatus
	stop   context.CancelFunc
	probed map[string]time.Time
}

// NewSeeder создаёт seeder (ещё не запущен).
func NewSeeder(cfg SeederConfig) *Seeder {
	if cfg.DefaultStrat < 1 {
		cfg.DefaultStrat = 41
	}
	if cfg.MaxStrat < 1 {
		cfg.MaxStrat = 44
	}
	if cfg.TailMax < 0 {
		cfg.TailMax = 8
	}
	if cfg.TailMax == 0 {
		cfg.TailMax = 8
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 45 * time.Second
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = time.Hour
	}
	return &Seeder{
		cfg:    cfg,
		status: SeedStatus{State: "idle"},
		probed: make(map[string]time.Time),
	}
}

// Status возвращает копию статуса.
func (s *Seeder) Status() SeedStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *Seeder) setStatus(mut func(*SeedStatus)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mut(&s.status)
	s.status.UpdatedAt = time.Now().Unix()
}

// Start запускает цикл в фоне. Повторный Start — no-op.
func (s *Seeder) Start(ctx context.Context) {
	s.mu.Lock()
	if s.stop != nil {
		s.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.stop = cancel
	s.mu.Unlock()
	go s.loop(runCtx)
}

// Stop останавливает цикл.
func (s *Seeder) Stop() {
	s.mu.Lock()
	cancel := s.stop
	s.stop = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.setStatus(func(st *SeedStatus) { st.State = "idle"; st.HostKey = ""; st.Strategy = 0 })
}

func (s *Seeder) loop(ctx context.Context) {
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tick(ctx)
			t.Reset(s.cfg.Interval)
		}
	}
}

func (s *Seeder) isEnabled() bool {
	return s != nil && (s.cfg.Enabled == nil || s.cfg.Enabled())
}

// SetEnabled обновляет статус seeder сразу при переключении тумблера POP-автолоков.
func (s *Seeder) SetEnabled(enabled bool) {
	if s == nil {
		return
	}
	s.setStatus(func(st *SeedStatus) {
		if !enabled {
			st.State = "disabled"
			st.HostKey = ""
			st.Strategy = 0
			st.Pending = 0
		} else if st.State == "disabled" {
			st.State = "idle"
		}
	})
}

func (s *Seeder) loadLocks() []AutoLock {
	live, _ := ParseAutoLockedTSV(s.cfg.LivePath)
	backup, _ := ParseAutoLockedTSV(s.cfg.StatePath)
	locks := FilterAskey(MergeAutoLocked(live, backup), "2")
	defaultScope := make([]AutoLock, 0, len(locks))
	for _, lock := range locks {
		if lock.Scope == "" || lock.Scope == "default" {
			defaultScope = append(defaultScope, lock)
		}
	}
	return defaultScope
}

func (s *Seeder) tick(ctx context.Context) {
	if !s.isEnabled() {
		s.SetEnabled(false)
		return
	}
	if s.cfg.ListHosts == nil {
		return
	}
	hosts, err := s.cfg.ListHosts()
	if err != nil || len(hosts) == 0 {
		return
	}
	locks := s.loadLocks()
	missing := MissingHostKeys(hosts, locks)
	s.setStatus(func(st *SeedStatus) {
		st.Pending = len(missing)
		if st.State != "probing" {
			st.State = "idle"
		}
	})
	if len(missing) == 0 {
		return
	}

	// 1) Transfer-seed без сети, если уже есть устойчивый majority.
	if transfer, n := MostCommonStrategy(locks); n >= 2 {
		now := time.Now()
		for _, hk := range missing {
			if ctx.Err() != nil {
				return
			}
			if s.isDeferred(hk, now) {
				continue
			}
			if !s.isEnabled() {
				s.SetEnabled(false)
				return
			}
			if err := s.commit(hk, transfer, SourceSeed); err != nil {
				s.setStatus(func(st *SeedStatus) {
					st.LastResult = "error"
					st.LastError = err.Error()
					st.LastHost = hk
				})
				continue
			}
			s.setStatus(func(st *SeedStatus) {
				st.LastHost = hk
				st.LastStrat = transfer
				st.LastResult = "seeded"
				st.LastError = ""
				st.Pending = st.Pending - 1
			})
			if s.cfg.OnSeeded != nil {
				s.cfg.OnSeeded(hk, transfer)
			}
		}
		return
	}

	// 2) Узкий probe по кандидатам (один sn за тик).
	hk := s.nextProbeHost(missing)
	if hk == "" {
		return
	}
	fqdn := PickFQDNForHostKey(hosts, hk)
	if fqdn == "" {
		return
	}
	cands := CandidateStrategies(locks, s.cfg.DefaultStrat, s.cfg.MaxStrat, s.cfg.TailMax)
	cands = prioritizeCandidates(cands, s.cfg.PreferredStrats, s.cfg.MaxStrat)
	if s.cfg.ProbeBatch == nil {
		// Never turn an untested default into a lock or transfer evidence.
		s.setStatus(func(st *SeedStatus) {
			st.LastHost = hk
			st.LastStrat = 0
			st.LastResult = "unknown"
			st.LastError = "probe_unavailable"
		})
		return
	}
	s.probeBatch(ctx, hk, fqdn, cands)
}

func (s *Seeder) probeBatch(ctx context.Context, hk, fqdn string, cands []int) {
	s.markProbed(hk)
	strategy, detail, err := s.cfg.ProbeBatch(ctx, fqdn, cands, func(strat int) {
		s.setStatus(func(st *SeedStatus) {
			st.State = "probing"
			st.HostKey = hk
			st.Strategy = strat
		})
	})
	if err != nil {
		s.setStatus(func(st *SeedStatus) {
			st.State = "idle"
			st.HostKey = ""
			st.Strategy = 0
			st.LastHost = hk
			st.LastStrat = strategy
			st.LastResult = "error"
			st.LastError = err.Error()
		})
		return
	}
	if strategy == 0 {
		s.setStatus(func(st *SeedStatus) {
			st.State = "idle"
			st.HostKey = ""
			st.Strategy = 0
			st.LastHost = hk
			st.LastStrat = 0
			st.LastResult = "fail"
			st.LastError = detail
		})
		return
	}
	if !containsStrategy(cands, strategy) {
		s.setStatus(func(st *SeedStatus) {
			st.State = "idle"
			st.HostKey = ""
			st.Strategy = 0
			st.LastHost = hk
			st.LastStrat = strategy
			st.LastResult = "error"
			st.LastError = "probe_returned_unrequested_strategy"
		})
		return
	}
	if !s.isEnabled() {
		s.SetEnabled(false)
		return
	}
	if err := s.commit(hk, strategy, SourceLearned); err != nil {
		s.setStatus(func(st *SeedStatus) {
			st.State = "idle"
			st.LastResult = "error"
			st.LastError = err.Error()
		})
		return
	}
	s.setStatus(func(st *SeedStatus) {
		st.State = "idle"
		st.HostKey = ""
		st.Strategy = 0
		st.LastHost = hk
		st.LastStrat = strategy
		st.LastResult = "ok"
		st.LastError = ""
		st.Pending = max(0, st.Pending-1)
	})
	if s.cfg.OnSeeded != nil {
		s.cfg.OnSeeded(hk, strategy)
	}
}

func (s *Seeder) nextProbeHost(missing []string) string {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, hk := range missing {
		if last, ok := s.probed[hk]; !ok || now.Sub(last) >= s.cfg.RetryInterval {
			return hk
		}
	}
	return ""
}

func (s *Seeder) markProbed(hostKey string) {
	s.mu.Lock()
	s.probed[hostKey] = time.Now()
	s.mu.Unlock()
}

// DeferHosts откладывает повторный автоподбор указанных hostkey на RetryInterval.
func (s *Seeder) DeferHosts(hostKeys ...string) {
	if s == nil || len(hostKeys) == 0 {
		return
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, raw := range hostKeys {
		hk := strings.ToLower(strings.TrimSpace(raw))
		if hk != "" {
			s.probed[hk] = now
		}
	}
}

func (s *Seeder) isDeferred(hk string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.probed[hk]
	return ok && now.Sub(last) < s.cfg.RetryInterval
}

func containsStrategy(strategies []int, value int) bool {
	for _, strategy := range strategies {
		if strategy == value {
			return true
		}
	}
	return false
}

func prioritizeCandidates(candidates, preferred []int, maxStrategy int) []int {
	out := append([]int(nil), candidates...)
	insertAt := 0
	if len(out) > 0 {
		insertAt = 1 // keep the configured default candidate first
	}
	for _, strategy := range preferred {
		if strategy < 1 || strategy > maxStrategy || containsStrategy(out, strategy) {
			continue
		}
		out = append(out, 0)
		copy(out[insertAt+1:], out[insertAt:])
		out[insertAt] = strategy
		insertAt++
	}
	return out
}

func (s *Seeder) commit(hostKey string, strategy int, source string) error {
	lock := AutoLock{
		Askey:    "2",
		Scope:    "default",
		Host:     hostKey,
		Strategy: strategy,
		Source:   source,
	}
	if s.cfg.StatePath != "" {
		if err := UpsertAutoLock(s.cfg.StatePath, lock); err != nil {
			return fmt.Errorf("persist auto-lock state: %w", err)
		}
	}
	if err := UpsertAutoLock(s.cfg.LivePath, lock); err != nil {
		return fmt.Errorf("persist live auto-lock: %w", err)
	}
	return nil
}
