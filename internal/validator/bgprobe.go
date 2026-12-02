package validator

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/googlevideo"
)

const (
	// BgProbeOverrideFile — временный файл маппинга (sport, src_ip) -> strategy для Lua.
	BgProbeOverrideFile = "probe_override.tsv"
	// BgProbeDisabledFile — маркер отключения фонового подбора для Lua.
	BgProbeDisabledFile        = "bgprobe.disabled"
	bgProbeRequestPrefix       = "bgprobe."
	bgProbeMaxQueue            = 16
	bgProbeNegCooldown         = 30 * time.Minute
	bgProbeMaxNegEntries       = 256
	defaultBgProbeStepDelay    = 80 * time.Millisecond
	bgProbeConnectTimeout      = 1500 * time.Millisecond
	bgProbeTLSTimeout          = 2000 * time.Millisecond
	bgProbeTotalTimeout        = 3000 * time.Millisecond
	bgProbeOverrideTTL         = 5 * time.Second
	bgProbeMaxConsecConnFail   = 3
	bgProbeOverrideStaleTTL    = 15 * time.Second
)

var errBgProbeConnect = errors.New("bgprobe: tcp connect failed")

// BgProbeTask описывает домен, отправленный Lua в фоновый подбор стратегии.
type BgProbeTask struct {
	ID           string
	AsKey        string
	HostKey      string
	Host         string
	MaxStrategy  int
	HintStrategy int
	Blocked      []int
}

// BgProbeActive описывает текущую активную пробу для UI /api/autorotation.
type BgProbeActive struct {
	AsKey     string `json:"askey"`
	Profile   int    `json:"profile"`
	HostKey   string `json:"hostkey"`
	Host      string `json:"host"`
	Attempt   int    `json:"attempt"`
	Total     int    `json:"total"`
	Strategy  int    `json:"strategy"`
	StartedAt int64  `json:"started_at"`
}

// BgProbeSnapshot отражает состояние фонового подбора стратегий.
type BgProbeSnapshot struct {
	Enabled  bool           `json:"enabled"`
	Active   *BgProbeActive `json:"active,omitempty"`
	QueueLen int            `json:"queue_len"`
	Queue    []string       `json:"queue,omitempty"`
}

// BgProberFunc проверяет одну стратегию для домена по заранее отрезолвленным адресам.
type BgProberFunc func(ctx context.Context, task BgProbeTask, strategy int, resolvedAddrs []string) error

type bgProbeActiveState struct {
	task      BgProbeTask
	cancel    context.CancelFunc
	attempt   int
	total     int
	strategy  int
	startedAt int64
}

func bgProbeAllowedProfile(askey string) bool {
	return askey == "1" || askey == "3" || askey == "4"
}

func bgProbeKey(askey, hostkey string) string {
	return askey + "\t" + hostkey
}

// ParseBgProbeRequest разбирает TSV-задачу из файла bgprobe.<id>.
func ParseBgProbeRequest(expectedID, line string) (BgProbeTask, error) {
	trimmed := strings.TrimRight(line, "\r\n")
	if strings.ContainsAny(trimmed, "\r\n") {
		return BgProbeTask{}, errors.New("bgprobe: unexpected newline in request")
	}
	parts := strings.Split(trimmed, "\t")
	if len(parts) != 7 {
		return BgProbeTask{}, fmt.Errorf("bgprobe: expected 7 fields, got %d", len(parts))
	}
	rid, askey, hostkey, host := parts[0], parts[1], parts[2], parts[3]
	if !digitsRe.MatchString(rid) || (expectedID != "" && rid != expectedID) {
		return BgProbeTask{}, fmt.Errorf("bgprobe: invalid id %q", rid)
	}
	if !bgProbeAllowedProfile(askey) {
		return BgProbeTask{}, fmt.Errorf("bgprobe: unsupported askey %q", askey)
	}
	if !tokenRe.MatchString(hostkey) || strings.Contains(hostkey, "..") {
		return BgProbeTask{}, fmt.Errorf("bgprobe: invalid hostkey %q", hostkey)
	}
	if !hostnameRe.MatchString(host) || strings.Contains(host, "..") {
		return BgProbeTask{}, fmt.Errorf("bgprobe: invalid hostname %q", host)
	}
	maxStrat, err := strconv.Atoi(parts[4])
	if err != nil || maxStrat < 1 || maxStrat > 1024 {
		return BgProbeTask{}, fmt.Errorf("bgprobe: invalid max_strategy %q", parts[4])
	}
	hintStrat, err := strconv.Atoi(parts[5])
	if err != nil || hintStrat < 0 {
		return BgProbeTask{}, fmt.Errorf("bgprobe: invalid hint_strategy %q", parts[5])
	}
	var blocked []int
	if bRaw := strings.TrimSpace(parts[6]); bRaw != "" && bRaw != "-" {
		for _, tok := range strings.Split(bRaw, ",") {
			n, convErr := strconv.Atoi(strings.TrimSpace(tok))
			if convErr == nil && n > 0 {
				blocked = append(blocked, n)
			}
		}
	}
	return BgProbeTask{
		ID:           rid,
		AsKey:        askey,
		HostKey:      hostkey,
		Host:         host,
		MaxStrategy:  maxStrat,
		HintStrategy: hintStrat,
		Blocked:      blocked,
	}, nil
}

func newDefaultBgProber(queueDir string, opts ProbeOptions, now func() time.Time) BgProberFunc {
	o := opts.withDefaults()
	rootCAs, insecure := resolveRootCAs(o)
	if now == nil {
		now = time.Now
	}

	return func(ctx context.Context, task BgProbeTask, strategy int, resolvedAddrs []string) error {
		if len(resolvedAddrs) == 0 {
			return fmt.Errorf("%w: no target addresses for %s", errBgProbeConnect, task.Host)
		}
		totalCtx, totalCancel := context.WithTimeout(ctx, bgProbeTotalTimeout)
		defer totalCancel()

		dialer := &net.Dialer{Timeout: bgProbeConnectTimeout}
		var rawConn net.Conn
		var dialErr error
		for _, target := range resolvedAddrs {
			if totalCtx.Err() != nil {
				return totalCtx.Err()
			}
			cctx, ccancel := context.WithTimeout(totalCtx, bgProbeConnectTimeout)
			conn, err := dialer.DialContext(cctx, "tcp", target)
			ccancel()
			if err == nil {
				rawConn = conn
				break
			}
			dialErr = err
		}
		if rawConn == nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: %v", errBgProbeConnect, dialErr)
		}
		defer rawConn.Close()

		tcpAddr, ok := rawConn.LocalAddr().(*net.TCPAddr)
		if !ok || tcpAddr.Port <= 0 || tcpAddr.IP == nil {
			return errors.New("bgprobe: cannot inspect local tcp address")
		}

		overridePath := filepath.Join(queueDir, BgProbeOverrideFile)
		deadlineUnix := now().Add(bgProbeOverrideTTL).Unix()
		overrideLine := fmt.Sprintf("%s\t%s\t%d\t%d\t%s\t%d\n",
			task.AsKey, task.HostKey, strategy, tcpAddr.Port, tcpAddr.IP.String(), deadlineUnix)
		if err := fsutil.AtomicWriteFile(overridePath, []byte(overrideLine), 0o644); err != nil {
			return fmt.Errorf("bgprobe: write override failed: %w", err)
		}
		defer func() { _ = os.Remove(overridePath) }()

		tlsCfg := &tls.Config{
			RootCAs:            rootCAs,
			InsecureSkipVerify: insecure, //nolint:gosec // fallback при отсутствии CA-бандла или явном -insecure
		}
		if net.ParseIP(task.Host) == nil {
			tlsCfg.ServerName = task.Host
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		defer tlsConn.Close()

		tctx, tcancel := context.WithTimeout(totalCtx, bgProbeTLSTimeout)
		err := tlsConn.HandshakeContext(tctx)
		tcancel()
		if err != nil {
			return err
		}

		if dl, hasDL := totalCtx.Deadline(); hasDL {
			_ = tlsConn.SetDeadline(dl)
		} else {
			_ = tlsConn.SetDeadline(time.Now().Add(bgProbeTotalTimeout))
		}
		reqText := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n",
			task.Host, o.UserAgent)
		if _, err := tlsConn.Write([]byte(reqText)); err != nil {
			return err
		}
		statusLine, err := bufio.NewReader(tlsConn).ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(statusLine, "HTTP/") {
			return fmt.Errorf("bgprobe: unexpected response %q", strings.TrimSpace(statusLine))
		}
		return nil
	}
}

func buildBgProbeOrder(maxStrat, hint int, blocked map[int]bool, topTransfer []int) []int {
	if maxStrat < 1 {
		return nil
	}
	order := make([]int, 0, maxStrat)
	seen := make(map[int]bool, maxStrat)
	add := func(s int) {
		if s < 1 || s > maxStrat || blocked[s] || seen[s] {
			return
		}
		seen[s] = true
		order = append(order, s)
	}
	for i, s := range topTransfer {
		if i >= 3 {
			break
		}
		add(s)
	}
	add(hint)
	for s := 1; s <= maxStrat; s++ {
		add(s)
	}
	return order
}

func topTransferStrategies(autoLockedPath, askey string, limit int) []int {
	if strings.TrimSpace(autoLockedPath) == "" || limit <= 0 {
		return nil
	}
	locks, err := googlevideo.ParseAutoLockedTSV(autoLockedPath)
	if err != nil || len(locks) == 0 {
		return nil
	}
	counts := make(map[int]int)
	for _, row := range locks {
		if row.Askey != askey || row.Strategy <= 0 {
			continue
		}
		if row.Scope != "" && row.Scope != "default" {
			continue
		}
		counts[row.Strategy]++
	}
	if len(counts) == 0 {
		return nil
	}
	type pair struct {
		strat int
		cnt   int
	}
	pairs := make([]pair, 0, len(counts))
	for s, c := range counts {
		pairs = append(pairs, pair{strat: s, cnt: c})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].cnt != pairs[j].cnt {
			return pairs[i].cnt > pairs[j].cnt
		}
		return pairs[i].strat < pairs[j].strat
	})
	if len(pairs) > limit {
		pairs = pairs[:limit]
	}
	out := make([]int, len(pairs))
	for i, p := range pairs {
		out[i] = p.strat
	}
	return out
}

func (w *Worker) syncBgProbeDisabledFile(on bool) {
	if strings.TrimSpace(w.opts.QueueDir) == "" {
		return
	}
	disabledPath := filepath.Join(w.opts.QueueDir, BgProbeDisabledFile)
	if on {
		_ = os.Remove(disabledPath)
		return
	}
	_ = fsutil.AtomicWriteFile(disabledPath, []byte("1\n"), 0o644)
	_ = os.Remove(filepath.Join(w.opts.QueueDir, BgProbeOverrideFile))
}

// BgProbeEnabled возвращает текущее состояние фонового подбора стратегий.
func (w *Worker) BgProbeEnabled() bool {
	if w == nil {
		return false
	}
	return w.bgProbeEnabled.Load()
}

// SetBgProbeEnabled мгновенно включает или останавливает фоновый подбор стратегий.
func (w *Worker) SetBgProbeEnabled(on bool) {
	if w == nil {
		return
	}
	w.bgProbeEnabled.Store(on)
	w.syncBgProbeDisabledFile(on)
	if !on {
		w.CancelBgProbe("", "")
	}
}

// EnqueueBgProbe добавляет домен в ограниченную очередь (FIFO, max 16) фонового подбора.
func (w *Worker) EnqueueBgProbe(task BgProbeTask) bool {
	if w == nil || !w.bgProbeEnabled.Load() {
		return false
	}
	if !bgProbeAllowedProfile(task.AsKey) || !tokenRe.MatchString(task.HostKey) ||
		!hostnameRe.MatchString(task.Host) || strings.Contains(task.Host, "..") || task.MaxStrategy < 1 {
		return false
	}

	now := w.opts.Now()
	key := bgProbeKey(task.AsKey, task.HostKey)

	w.bgMu.Lock()
	if until, ok := w.bgNegCooldown[key]; ok {
		if now.Before(until) {
			w.bgMu.Unlock()
			return false
		}
		delete(w.bgNegCooldown, key)
	}
	if w.bgActive != nil && bgProbeKey(w.bgActive.task.AsKey, w.bgActive.task.HostKey) == key {
		w.bgMu.Unlock()
		return false
	}
	if _, queued := w.bgQueuedSet[key]; queued {
		w.bgMu.Unlock()
		return false
	}
	if len(w.bgQueue) >= bgProbeMaxQueue {
		w.bgMu.Unlock()
		return false
	}
	w.bgQueue = append(w.bgQueue, task)
	w.bgQueuedSet[key] = struct{}{}
	w.bgMu.Unlock()

	select {
	case w.bgWake <- struct{}{}:
	default:
	}
	return true
}

// CancelBgProbe снимает задачу из очереди/кулдауна и прерывает активную пробу при совпадении.
// Если hostkey пустой, отменяются задачи указанного askey (или все, если и askey пуст).
func (w *Worker) CancelBgProbe(askey, hostkey string) {
	if w == nil {
		return
	}
	var cancel context.CancelFunc

	w.bgMu.Lock()
	if hostkey == "" {
		if askey == "" {
			clear(w.bgNegCooldown)
			clear(w.bgQueuedSet)
			w.bgQueue = nil
			if w.bgActive != nil {
				cancel = w.bgActive.cancel
			}
		} else {
			prefix := askey + "\t"
			for k := range w.bgNegCooldown {
				if strings.HasPrefix(k, prefix) {
					delete(w.bgNegCooldown, k)
				}
			}
			filtered := w.bgQueue[:0]
			for _, t := range w.bgQueue {
				if t.AsKey == askey {
					delete(w.bgQueuedSet, bgProbeKey(t.AsKey, t.HostKey))
					continue
				}
				filtered = append(filtered, t)
			}
			w.bgQueue = filtered
			if w.bgActive != nil && w.bgActive.task.AsKey == askey {
				cancel = w.bgActive.cancel
			}
		}
	} else {
		key := bgProbeKey(askey, hostkey)
		delete(w.bgNegCooldown, key)
		delete(w.bgQueuedSet, key)
		filtered := w.bgQueue[:0]
		for _, t := range w.bgQueue {
			if bgProbeKey(t.AsKey, t.HostKey) == key {
				continue
			}
			filtered = append(filtered, t)
		}
		w.bgQueue = filtered
		if w.bgActive != nil && bgProbeKey(w.bgActive.task.AsKey, w.bgActive.task.HostKey) == key {
			cancel = w.bgActive.cancel
		}
	}
	w.bgMu.Unlock()

	if cancel != nil {
		cancel()
	}
}

// BgProbeSnapshot возвращает снимок текущего состояния фонового подбора для UI.
func (w *Worker) BgProbeSnapshot() BgProbeSnapshot {
	if w == nil {
		return BgProbeSnapshot{}
	}
	w.bgMu.Lock()
	defer w.bgMu.Unlock()

	snap := BgProbeSnapshot{
		Enabled:  w.bgProbeEnabled.Load(),
		QueueLen: len(w.bgQueue),
	}
	if w.bgActive != nil {
		snap.Active = &BgProbeActive{
			AsKey:     w.bgActive.task.AsKey,
			Profile:   parseAsKeyProfile(w.bgActive.task.AsKey),
			HostKey:   w.bgActive.task.HostKey,
			Host:      w.bgActive.task.Host,
			Attempt:   w.bgActive.attempt,
			Total:     w.bgActive.total,
			Strategy:  w.bgActive.strategy,
			StartedAt: w.bgActive.startedAt,
		}
	}
	if len(w.bgQueue) > 0 {
		snap.Queue = make([]string, len(w.bgQueue))
		for i, t := range w.bgQueue {
			snap.Queue[i] = t.HostKey
		}
	}
	return snap
}

func (w *Worker) popBgProbe() (BgProbeTask, bool) {
	w.bgMu.Lock()
	defer w.bgMu.Unlock()
	if len(w.bgQueue) == 0 {
		return BgProbeTask{}, false
	}
	task := w.bgQueue[0]
	w.bgQueue = w.bgQueue[1:]
	delete(w.bgQueuedSet, bgProbeKey(task.AsKey, task.HostKey))
	return task, true
}

func (w *Worker) runBgProbeLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if w.bgProbeEnabled.Load() {
			if task, ok := w.popBgProbe(); ok {
				w.runSingleBgProbe(ctx, task)
				continue
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-w.bgWake:
		}
	}
}

func (w *Worker) isDomainAlreadyLocked(askey, hostkey string) bool {
	if w.opts.IsManuallyLocked != nil && w.opts.IsManuallyLocked(askey, hostkey) {
		return true
	}
	if strings.TrimSpace(w.opts.AutoLockedPath) != "" {
		locks, err := googlevideo.ParseAutoLockedTSV(w.opts.AutoLockedPath)
		if err == nil {
			for _, row := range locks {
				if row.Askey == askey && row.Host == hostkey && (row.Scope == "" || row.Scope == "default") {
					return true
				}
			}
		}
	}
	return false
}

func (w *Worker) loadBlockedStrategies(askey, hostkey string, initial []int) map[int]bool {
	out := make(map[int]bool, len(initial))
	for _, s := range initial {
		if s > 0 {
			out[s] = true
		}
	}
	if strings.TrimSpace(w.opts.AutoBlockedPath) == "" {
		return out
	}
	rows, err := googlevideo.ParseAutoBlockedTSV(w.opts.AutoBlockedPath)
	if err != nil {
		return out
	}
	for _, row := range rows {
		if row.Askey == askey && row.Host == hostkey && (row.Scope == "" || row.Scope == "default") && row.Strategy > 0 {
			out[row.Strategy] = true
		}
	}
	return out
}

func (w *Worker) recordBgNegCooldown(key string) {
	now := w.opts.Now()
	w.bgMu.Lock()
	defer w.bgMu.Unlock()

	if len(w.bgNegCooldown) >= bgProbeMaxNegEntries {
		var oldestKey string
		var oldestUntil time.Time
		for k, until := range w.bgNegCooldown {
			if !now.Before(until) {
				delete(w.bgNegCooldown, k)
				continue
			}
			if oldestKey == "" || until.Before(oldestUntil) {
				oldestKey = k
				oldestUntil = until
			}
		}
		if len(w.bgNegCooldown) >= bgProbeMaxNegEntries && oldestKey != "" {
			delete(w.bgNegCooldown, oldestKey)
		}
	}
	w.bgNegCooldown[key] = now.Add(bgProbeNegCooldown)
}

func (w *Worker) runSingleBgProbe(ctx context.Context, task BgProbeTask) {
	if !w.bgProbeEnabled.Load() || w.isDomainAlreadyLocked(task.AsKey, task.HostKey) {
		return
	}
	pctx, cancel := context.WithCancel(ctx)
	started := w.opts.Now()

	w.bgMu.Lock()
	w.bgActive = &bgProbeActiveState{
		task:      task,
		cancel:    cancel,
		startedAt: started.Unix(),
	}
	w.bgMu.Unlock()

	defer func() {
		cancel()
		if strings.TrimSpace(w.opts.QueueDir) != "" {
			_ = os.Remove(filepath.Join(w.opts.QueueDir, BgProbeOverrideFile))
		}
		w.bgMu.Lock()
		w.bgActive = nil
		w.bgMu.Unlock()
	}()

	resolveFn := w.opts.BgProbeResolve
	if resolveFn == nil {
		resolveFn = resolveNonSinkholeAddrs
	}
	addrs, dnsErr := resolveFn(pctx, net.JoinHostPort(task.Host, "443"))
	if dnsErr != nil {
		if errors.Is(dnsErr, ErrDNSSinkhole) {
			w.recordBgNegCooldown(bgProbeKey(task.AsKey, task.HostKey))
		}
		w.opts.Logf("bgprobe: skip askey=%s host=%s dns=%v", task.AsKey, task.Host, dnsErr)
		return
	}

	blocked := w.loadBlockedStrategies(task.AsKey, task.HostKey, task.Blocked)
	topTransfer := topTransferStrategies(w.opts.AutoLockedPath, task.AsKey, 3)
	order := buildBgProbeOrder(task.MaxStrategy, task.HintStrategy, blocked, topTransfer)
	if len(order) == 0 {
		return
	}

	w.bgMu.Lock()
	if w.bgActive != nil {
		w.bgActive.total = len(order)
	}
	w.bgMu.Unlock()

	prober := w.opts.BgProber
	if prober == nil {
		prober = w.defaultBgProber
	}

	consecConnectFail := 0
	found := false
	for idx, strat := range order {
		if pctx.Err() != nil || !w.bgProbeEnabled.Load() || w.isDomainAlreadyLocked(task.AsKey, task.HostKey) {
			return
		}
		w.bgMu.Lock()
		if w.bgActive != nil {
			w.bgActive.attempt = idx + 1
			w.bgActive.strategy = strat
		}
		w.bgMu.Unlock()

		probeErr := prober(pctx, task, strat, addrs)
		if probeErr == nil {
			if pctx.Err() != nil || !w.bgProbeEnabled.Load() || w.isDomainAlreadyLocked(task.AsKey, task.HostKey) {
				return
			}
			found = true
			if w.opts.OnBgProbeLocked != nil {
				if err := w.opts.OnBgProbeLocked(task.AsKey, task.HostKey, strat); err != nil {
					w.opts.Logf("bgprobe: lock failed askey=%s host=%s strategy=%d: %v",
						task.AsKey, task.HostKey, strat, err)
					return
				}
			}
			dur := w.opts.Now().Sub(started)
			if dur < 0 {
				dur = 0
			}
			w.recordHistory(Request{
				AsKey:    task.AsKey,
				HostKey:  task.HostKey,
				Host:     task.Host,
				Strategy: strconv.Itoa(strat),
			}, StatusOK, dur, nil)
			w.opts.Logf("bgprobe: locked askey=%s host=%s strategy=%d (%d/%d, dur=%s)",
				task.AsKey, task.HostKey, strat, idx+1, len(order), dur.Round(time.Millisecond))
			return
		}

		if errors.Is(probeErr, errBgProbeConnect) {
			consecConnectFail++
			if consecConnectFail >= bgProbeMaxConsecConnFail {
				w.opts.Logf("bgprobe: early exit askey=%s host=%s after %d TCP connect failures",
					task.AsKey, task.HostKey, consecConnectFail)
				break
			}
		} else {
			consecConnectFail = 0
		}

		if w.bgStepDelay > 0 && idx+1 < len(order) {
			t := time.NewTimer(w.bgStepDelay)
			select {
			case <-pctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}

	if !found && pctx.Err() == nil && w.bgProbeEnabled.Load() {
		w.recordBgNegCooldown(bgProbeKey(task.AsKey, task.HostKey))
		w.opts.Logf("bgprobe: no working strategy found for askey=%s host=%s (cooldown %s)",
			task.AsKey, task.HostKey, bgProbeNegCooldown)
	}
}
