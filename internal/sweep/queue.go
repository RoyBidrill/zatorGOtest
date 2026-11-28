package sweep

import (
	crypto_rand "crypto/rand"
	"encoding/binary"
	math_rand "math/rand"
	"sync"
	"time"
)

// Идентификаторы потоков параллельной очереди.
const (
	LaneWssize = "wssize"
	LaneNormal = "normal"
)

// ProbeTask — одна атомарная проверка (профиль/домен + номер стратегии) в общей FIFO-очереди.
type ProbeTask struct {
	Lane       string
	Worker     string
	Profile    int
	Domain     string
	Protos     []string
	Label      string
	URL        string
	Strategy   int
	TargetKey  string
	Pause      time.Duration
	GreenPause time.Duration
}

// TaskQueue — потокобезопасная FIFO-очередь проверок с опциональным Fisher-Yates перемешиванием
// и соблюдением индивидуального cooldown для каждой цели (per-target cooldown).
type TaskQueue struct {
	mu        sync.Mutex
	tasks     []ProbeTask
	nextReady map[string]time.Time
}

// NewTaskQueue строит очередь задач. При shuffle=true все задачи перемешиваются алгоритмом Фишера–Йетса
// (через crypto/rand при seed == nil или детерминированно при ненулевом seed в тестах).
func NewTaskQueue(tasks []ProbeTask, shuffle bool, seed *int64) *TaskQueue {
	cp := make([]ProbeTask, len(tasks))
	copy(cp, tasks)
	if shuffle && len(cp) > 1 {
		shuffleTasks(cp, seed)
	}
	return &TaskQueue{
		tasks:     cp,
		nextReady: make(map[string]time.Time),
	}
}

func shuffleTasks(tasks []ProbeTask, seed *int64) {
	if seed != nil {
		rng := math_rand.New(math_rand.NewSource(*seed))
		rng.Shuffle(len(tasks), func(i, j int) {
			tasks[i], tasks[j] = tasks[j], tasks[i]
		})
		return
	}
	for i := len(tasks) - 1; i > 0; i-- {
		j := cryptoRandIntn(i + 1)
		tasks[i], tasks[j] = tasks[j], tasks[i]
	}
}

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	var buf [8]byte
	limit := ^uint64(0) - (^uint64(0) % uint64(n))
	for {
		if _, err := crypto_rand.Read(buf[:]); err != nil {
			// Безопасный fallback без паники при недоступности энтропии.
			return int(time.Now().UnixNano() % int64(n))
		}
		v := binary.LittleEndian.Uint64(buf[:])
		if v < limit {
			return int(v % uint64(n))
		}
	}
}

// PopReady выбирает первую готовую задачу потока lane (FIFO) с учётом cooldown её TargetKey.
// Если задачи потока lane ещё есть, но все на паузе, возвращает hasMore=true и время ожидания wait > 0.
// Если задач потока lane больше нет, возвращает hasMore=false.
func (q *TaskQueue) PopReady(lane string, now time.Time) (task ProbeTask, wait time.Duration, hasMore bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	var earliest time.Time
	for i := range q.tasks {
		t := q.tasks[i]
		if t.Lane != lane {
			continue
		}
		hasMore = true
		readyAt, ok := q.nextReady[t.TargetKey]
		if !ok || !now.Before(readyAt) {
			q.tasks = append(q.tasks[:i], q.tasks[i+1:]...)
			return t, 0, true
		}
		if earliest.IsZero() || readyAt.Before(earliest) {
			earliest = readyAt
		}
	}
	if !hasMore {
		return ProbeTask{}, 0, false
	}
	wait = earliest.Sub(now)
	if wait < 0 {
		wait = 0
	}
	return ProbeTask{}, wait, true
}

// MarkCooldown задаёт время следующего допустимого запуска цели targetKey.
func (q *TaskQueue) MarkCooldown(targetKey string, until time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.nextReady[targetKey] = until
}

// Remaining возвращает количество оставшихся задач для потока lane (или всех при lane == "").
func (q *TaskQueue) Remaining(lane string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if lane == "" {
		return len(q.tasks)
	}
	n := 0
	for _, t := range q.tasks {
		if t.Lane == lane {
			n++
		}
	}
	return n
}
