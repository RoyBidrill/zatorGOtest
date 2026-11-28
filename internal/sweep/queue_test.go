package sweep

import (
	"testing"
	"time"
)

func TestTaskQueuePerTargetCooldownAndFIFO(t *testing.T) {
	seed := int64(42)
	tasks := []ProbeTask{
		{Lane: LaneNormal, Worker: WorkerYT, TargetKey: "yt", Strategy: 1},
		{Lane: LaneNormal, Worker: WorkerYT, TargetKey: "yt", Strategy: 2},
		{Lane: LaneNormal, Worker: WorkerRKN, TargetKey: "rkn:a.com", Strategy: 1},
		{Lane: LaneNormal, Worker: WorkerRKN, TargetKey: "rkn:b.org", Strategy: 1},
		{Lane: LaneWssize, Worker: WorkerGV, TargetKey: "gv", Strategy: 1},
	}
	q := NewTaskQueue(tasks, true, &seed)
	if q.Remaining("") != 5 || q.Remaining(LaneNormal) != 4 || q.Remaining(LaneWssize) != 1 {
		t.Fatalf("remaining mismatch: all=%d normal=%d wssize=%d", q.Remaining(""), q.Remaining(LaneNormal), q.Remaining(LaneWssize))
	}

	now := time.Unix(1000, 0)
	first, wait, more := q.PopReady(LaneNormal, now)
	if !more || wait != 0 {
		t.Fatalf("expected immediate first task, got wait=%v more=%v", wait, more)
	}
	// Ставим cooldown для выбранной цели; следующая FIFO задача с другой целью должна отдаться сразу!
	q.MarkCooldown(first.TargetKey, now.Add(60*time.Second))

	second, wait2, more2 := q.PopReady(LaneNormal, now.Add(1*time.Second))
	if !more2 || wait2 != 0 || second.TargetKey == first.TargetKey {
		// В исходном списке 3 разные targetKey (yt, rkn:a.com, rkn:b.org).
		t.Fatalf("expected another ready target without waiting cooldown; first=%s second=%s wait=%v", first.TargetKey, second.TargetKey, wait2)
	}

	// Поток LaneWssize не зависит от пауз LaneNormal.
	gv, wGV, mGV := q.PopReady(LaneWssize, now)
	if !mGV || wGV != 0 || gv.Worker != WorkerGV {
		t.Fatalf("unexpected GV task: %+v wait=%v more=%v", gv, wGV, mGV)
	}
	if _, _, mGV2 := q.PopReady(LaneWssize, now); mGV2 {
		t.Fatal("expected LaneWssize to be empty")
	}

	// Проверим возврат wait > 0, если все оставшиеся задачи одного таргета на cooldown.
	q2 := NewTaskQueue([]ProbeTask{
		{Lane: LaneNormal, Worker: WorkerYT, TargetKey: "yt", Strategy: 1},
		{Lane: LaneNormal, Worker: WorkerYT, TargetKey: "yt", Strategy: 2},
	}, false, nil)
	t0, _, _ := q2.PopReady(LaneNormal, now)
	if t0.Strategy != 1 {
		t.Fatalf("FIFO order broken: got %d", t0.Strategy)
	}
	q2.MarkCooldown("yt", now.Add(10*time.Second))
	_, waitRem, hasMore := q2.PopReady(LaneNormal, now.Add(3*time.Second))
	if !hasMore || waitRem != 7*time.Second {
		t.Fatalf("waitRem = %v, want 7s (hasMore=%v)", waitRem, hasMore)
	}
	t1, waitDone, hasMoreDone := q2.PopReady(LaneNormal, now.Add(10*time.Second))
	if !hasMoreDone || waitDone != 0 || t1.Strategy != 2 {
		t.Fatalf("expected strategy 2 at cooldown expiry: %+v wait=%v more=%v", t1, waitDone, hasMoreDone)
	}
}
