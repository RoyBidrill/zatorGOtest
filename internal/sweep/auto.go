package sweep

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/AloofLibra/zator/internal/netcheck"
)

// ProgressRow — строка прогресса воркера (progress.<name>.tsv):
// epoch, цель, стратегия, токен, состояния TLS 1.2/1.3, байты и время докачки, кратко.
type ProgressRow struct {
	Epoch    int64
	Target   string // номер профиля или домен
	Strategy int
	Token    string
	TLS12    string
	TLS13    string
	DLBytes  string
	DLTime   string
	Short    string
}

// TSV форматирует строку (без перевода строки).
func (r ProgressRow) TSV() string {
	return strings.Join([]string{
		strconv.FormatInt(r.Epoch, 10), cleanField(r.Target), strconv.Itoa(r.Strategy), r.Token,
		cleanField(r.TLS12), cleanField(r.TLS13), cleanField(r.DLBytes), cleanField(r.DLTime), cleanField(r.Short),
	}, "\t")
}

func (e *Env) progressRow(target string, tr TryResult) ProgressRow {
	return ProgressRow{
		Epoch:    e.now().Unix(),
		Target:   target,
		Strategy: tr.Strategy,
		Token:    tr.Verdict,
		TLS12:    tr.Target.TLS12Detail.State,
		TLS13:    tr.Target.TLS13Detail.State,
		DLBytes:  tr.DLBytes,
		DLTime:   tr.DLTime,
		Short:    tr.Short,
	}
}

// ProfileSweepConfig — параметры автопрогона одного профиля.
type ProfileSweepConfig struct {
	// Name — имя воркера для прогресса (yt|gv|ds), необязательно.
	Name string
	// Profile, Protos — профиль и его протоколы (nil — по таблице профилей).
	Profile int
	// Domain — если задан, пробный лок Try ставится на домен (domain/tls), а не на профиль.
	Domain  string
	Protos  []string
	// StopOnFirst завершает перебор при первой зелёной (TokenOK) стратегии.
	StopOnFirst bool
	// Label и URL — цель проверки.
	Label, URL string
	// Max — число стратегий профиля (перебор 1..Max при пустом Order).
	Max int
	// Order — необязательный порядок стратегий (если пуст — 1..Max).
	Order []int
	// TLSPref — требуемые версии TLS: any|12|13|both.
	TLSPref netcheck.TLSPref
	// Pause — интервал между проверками (включает Settle).
	Pause time.Duration
	// GreenPause — пауза после зелёной стратегии с обеими TLS (0 — не менять).
	GreenPause time.Duration
	// MarkUnknown — результаты ok/warn помечаются unknown.
	MarkUnknown bool
	// MediaURLs — Innertube URLs prepared before the isolated probe.
	MediaURLs *netcheck.YouTubeMedia
	// GetMediaURLs — динамический геттер актуальных media URLs (позволяет автообновление при долгом прогоне).
	GetMediaURLs func() *netcheck.YouTubeMedia

	// OnTry вызывается перед каждой пробой (текущая стратегия для WebUI).
	OnTry func(strategy int)
	// OnRow вызывается после каждой пробы (запись progress.<name>.tsv).
	OnRow func(row ProgressRow)
	// OnPacing вызывается перед паузой между пробами.
	OnPacing func(strategy int, pause time.Duration)
}

// BestKind — вид выбранной лучшей стратегии.
const (
	BestKindBest = "best" // зелёная
	BestKindWarn = "warn" // жёлтая (автоматически не применяется)
)

// ProfileSweepResult — итог автопрогона профиля (best.<name>).
type ProfileSweepResult struct {
	Best      int // 0 — нет
	BestKind  string
	BestShort string
	Greens    []int // токен ok
	Fulls     []int // ok и обе TLS 2xx/3xx
	Warns     []int
	NOK       int
	NWarn     int
	NFail     int
	NUnknown  int
	// Interrupted — проход неполный (отмена/обрыв): результат применять нельзя.
	Interrupted bool
	Rows        []ProgressRow
}

type speedStat struct {
	strategy int
	time     float64
	size     int
	short    string
}

// fastest — стратегия с максимальной скоростью size/time (меньший номер при равенстве).
func fastest(stats []speedStat) (speedStat, bool) {
	var (
		best speedStat
		max  = -1.0
		ok   bool
	)
	for _, s := range stats {
		if s.time <= 0 {
			continue
		}
		sp := float64(s.size) / s.time
		if !ok || sp > max || (sp == max && s.strategy < best.strategy) {
			max = sp
			best, ok = s, true
		}
	}
	return best, ok
}

type profileResultAccumulator struct {
	res       ProfileSweepResult
	okStats   []speedStat
	warnStats []speedStat
}

func (a *profileResultAccumulator) Add(tr TryResult, row ProgressRow) {
	a.res.Rows = append(a.res.Rows, row)
	dlStat := speedStat{strategy: tr.Strategy, size: dlSize(tr), time: dlSeconds(tr), short: tr.Short}
	hasStat := tr.Target.Download != nil && dlStat.time > 0
	switch tr.Verdict {
	case TokenOK:
		a.res.NOK++
		a.res.Greens = append(a.res.Greens, tr.Strategy)
		if tr.Full {
			a.res.Fulls = append(a.res.Fulls, tr.Strategy)
		}
		if hasStat {
			a.okStats = append(a.okStats, dlStat)
		}
	case TokenWarn:
		a.res.NWarn++
		a.res.Warns = append(a.res.Warns, tr.Strategy)
		if hasStat {
			a.warnStats = append(a.warnStats, dlStat)
		}
	case TokenUnknown:
		a.res.NUnknown++
	default:
		a.res.NFail++
	}
}

func (a *profileResultAccumulator) Finalize(expected int) ProfileSweepResult {
	res := a.res
	sort.Ints(res.Greens)
	sort.Ints(res.Fulls)
	sort.Ints(res.Warns)
	res.Interrupted = len(res.Rows) < expected
	switch {
	case len(a.okStats) > 0:
		w, _ := fastest(a.okStats)
		res.Best, res.BestKind, res.BestShort = w.strategy, BestKindBest, w.short
	case len(res.Greens) > 0:
		res.Best, res.BestKind, res.BestShort = res.Greens[0], BestKindBest, "сервер ответил (без докачки)"
	case len(res.Warns) > 0:
		res.Best, res.BestKind, res.BestShort = res.Warns[0], BestKindWarn, "жёлтая (единственная без красных)"
		if w, ok := fastest(a.warnStats); ok {
			res.Best, res.BestShort = w.strategy, w.short
		}
	}
	return res
}

// AutoSweepProfile перебирает стратегии 1..Max (или Order) одного профиля: для каждой
// ставит пробный лок, проверяет цель, пишет строку прогресса и делает паузу.
// Лучшая — самая быстрая зелёная; без докачки — первая зелёная; без зелёных —
// жёлтая (BestKindWarn). Локи не восстанавливаются и не применяются —
// это забота вызывающего (см. Coordinator). Отмена контекста — не ошибка:
// результат помечается Interrupted. Ошибка записи лока прерывает прогон.
func (e *Env) AutoSweepProfile(ctx context.Context, cfg ProfileSweepConfig) (ProfileSweepResult, error) {
	var empty ProfileSweepResult
	if err := e.validate(); err != nil {
		return empty, err
	}
	if cfg.Max < 1 {
		return empty, fmt.Errorf("%w: %d", ErrNoStrategies, cfg.Max)
	}
	order := cfg.Order
	if len(order) == 0 {
		order = make([]int, cfg.Max)
		for i := 0; i < cfg.Max; i++ {
			order[i] = i + 1
		}
	}
	target := strconv.Itoa(cfg.Profile)
	if cfg.Domain != "" {
		target = cfg.Domain
	}
	protos := cfg.Protos
	if cfg.Domain != "" {
		protos = []string{"tls"}
	}
	var acc profileResultAccumulator
	var runErr error
	var stoppedEarly bool

	for idx, s := range order {
		if ctx.Err() != nil {
			break
		}
		if cfg.OnTry != nil {
			cfg.OnTry(s)
		}
		mediaURLs := cfg.MediaURLs
		if cfg.GetMediaURLs != nil {
			mediaURLs = cfg.GetMediaURLs()
		}
		tr, err := e.Try(ctx, TryRequest{
			Profile: cfg.Profile, Domain: cfg.Domain, Protos: protos, Strategy: s,
			Label: cfg.Label, URL: cfg.URL, TLSPref: cfg.TLSPref, MarkUnknown: cfg.MarkUnknown, MediaURLs: mediaURLs,
		})
		if err != nil {
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				runErr = err
			}
			break
		}

		row := e.progressRow(target, tr)
		acc.Add(tr, row)
		if cfg.OnRow != nil {
			cfg.OnRow(row)
		}

		if cfg.StopOnFirst && tr.Verdict == TokenOK {
			stoppedEarly = true
			break
		}

		if idx < len(order)-1 {
			pause := cfg.Pause - e.Settle // Settle входит в паузу
			if pause < 0 {
				pause = 0
			}
			if tr.Verdict == TokenOK && tr.Full && cfg.GreenPause > 0 {
				pause = cfg.GreenPause
			}
			if cfg.OnPacing != nil {
				cfg.OnPacing(s, pause)
			}
			if err := e.sleep(ctx, pause); err != nil {
				break
			}
		}
	}
	res := acc.Finalize(len(order))
	if stoppedEarly && runErr == nil && ctx.Err() == nil {
		res.Interrupted = false
	}
	return res, runErr
}

func dlSize(tr TryResult) int {
	if tr.Target.Download == nil {
		return 0
	}
	return tr.Target.Download.Size
}

func dlSeconds(tr TryResult) float64 {
	if tr.Target.Download == nil {
		return 0
	}
	return tr.Target.Download.Seconds()
}
