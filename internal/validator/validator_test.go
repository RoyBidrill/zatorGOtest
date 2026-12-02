package validator

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRequest(t *testing.T) {
	req, err := ParseRequest("12345", "12345\t3\tyoutube.com\t7\twww.youtube.com\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.ID != "12345" || req.AsKey != "3" || req.HostKey != "youtube.com" || req.Strategy != "7" || req.Host != "www.youtube.com" {
		t.Fatalf("unexpected request: %+v", req)
	}

	badCases := []struct {
		id   string
		line string
	}{
		{"123", "124\t3\tyoutube.com\t7\twww.youtube.com"},
		{"123", "123\t3\tyoutube.com\t7"},
		{"123", "123\t3\tyoutube.com\t7\twww.youtube.com\textra"},
		{"123", "123\t3\tbad host\t7\twww.youtube.com"},
		{"123", "123\t3;rm\tyoutube.com\t7\twww.youtube.com"},
		{"123", "123\t3\tyoutube.com\tabc\twww.youtube.com"},
		{"123", "123\t3\tyoutube.com\t7\t-bad.com"},
		{"123", "123\t3\tyoutube.com\t7\tbad..com"},
		{"123", "123\t3\tyoutube.com\t7\tbad.com/path"},
		{"abc", "abc\t3\tyoutube.com\t7\texample.com"},
	}
	for _, tc := range badCases {
		if _, err := ParseRequest(tc.id, tc.line); err == nil {
			t.Errorf("expected error for id=%q line=%q", tc.id, tc.line)
		}
	}
}

func TestHTTPProberWithTLSServer(t *testing.T) {
	var redirectHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		default:
			if r.URL.Path == "/target" {
				redirectHits.Add(1)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	redirectAddr := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}

	proberOK := NewHTTPProber(ProbeOptions{
		ConnectTimeout:      2 * time.Second,
		TLSHandshakeTimeout: 2 * time.Second,
		MaxTime:             5 * time.Second,
		RootCAs:             pool,
		DialContext:         redirectAddr,
	})
	if err := proberOK(context.Background(), "example.com"); err != nil {
		t.Fatalf("expected OK probe, got: %v", err)
	}

	// Недоверенный сертификат (MITM) должен давать ошибку проверки CA -> FAIL.
	emptyPool := x509.NewCertPool()
	proberMITM := NewHTTPProber(ProbeOptions{
		ConnectTimeout:      2 * time.Second,
		TLSHandshakeTimeout: 2 * time.Second,
		MaxTime:             5 * time.Second,
		RootCAs:             emptyPool,
		DialContext:         redirectAddr,
	})
	if err := proberMITM(context.Background(), "example.com"); err == nil {
		t.Fatal("expected certificate verification error on untrusted cert")
	}

	// Редиректы не должны выполняться автоматически; 302 от сервера уже валиден.
	srv302 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		http.Redirect(w, r, "https://example.com/target", http.StatusFound)
	}))
	defer srv302.Close()
	pool302 := x509.NewCertPool()
	pool302.AddCert(srv302.Certificate())
	redirectHits.Store(0)
	prober302 := NewHTTPProber(ProbeOptions{
		ConnectTimeout:      2 * time.Second,
		TLSHandshakeTimeout: 2 * time.Second,
		MaxTime:             5 * time.Second,
		RootCAs:             pool302,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv302.Listener.Addr().String())
		},
	})
	if err := prober302(context.Background(), "example.com"); err != nil {
		t.Fatalf("expected 302 to succeed without redirect follow, got: %v", err)
	}
	if hits := redirectHits.Load(); hits != 1 {
		t.Fatalf("expected exactly 1 request without following redirect, got %d", hits)
	}

	// Закрытый порт -> отказ соединения -> FAIL.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	proberClosed := NewHTTPProber(ProbeOptions{
		ConnectTimeout: 2 * time.Second,
		MaxTime:        5 * time.Second,
		Insecure:       true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, closedAddr)
		},
	})
	if err := proberClosed(context.Background(), "example.com"); err == nil {
		t.Fatal("expected dial failure on closed port")
	}
}

func TestWorkerTimeoutAndDNSClassification(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var nextErr error
	w := NewWorker(Options{
		QueueDir:   t.TempDir(),
		TimeoutTTL: 10 * time.Minute,
		Now:        func() time.Time { return now },
		Prober: func(_ context.Context, _ string) error {
			return nextErr
		},
	})

	runOne := func(id string, err error) Status {
		t.Helper()
		nextErr = err
		reqPath := filepath.Join(w.opts.QueueDir, "request."+id)
		payload := fmt.Sprintf("%s\t3\texample.com\t5\texample.com\n", id)
		if werr := os.WriteFile(reqPath, []byte(payload), 0o644); werr != nil {
			t.Fatal(werr)
		}
		st, perr := w.ProcessFile(context.Background(), reqPath)
		if perr != nil {
			t.Fatalf("ProcessFile(%s): %v", id, perr)
		}
		resData, rerr := os.ReadFile(filepath.Join(w.opts.QueueDir, "result."+id))
		if rerr != nil {
			t.Fatalf("missing result.%s: %v", id, rerr)
		}
		wantPrefix := fmt.Sprintf("%s\t%s\t3\texample.com\t5\n", id, st)
		if string(resData) != wantPrefix {
			t.Fatalf("result.%s = %q, want %q", id, string(resData), wantPrefix)
		}
		return st
	}

	// DNS ошибка (даже с IsTimeout=true) всегда ERROR, никогда не FAIL.
	dnsTimeoutErr := &net.DNSError{Err: "i/o timeout", Name: "example.com", IsTimeout: true}
	for _, id := range []string{"101", "102", "103"} {
		if got := runOne(id, dnsTimeoutErr); got != StatusError {
			t.Fatalf("DNS error (%s) = %s, want ERROR", id, got)
		}
	}

	// 1-й таймаут -> ERROR; 2-й таймаут -> FAIL (и сброс); 3-й таймаут -> ERROR.
	if got := runOne("201", context.DeadlineExceeded); got != StatusError {
		t.Fatalf("1st timeout = %s, want ERROR", got)
	}
	now = now.Add(30 * time.Second)
	if got := runOne("202", context.DeadlineExceeded); got != StatusFail {
		t.Fatalf("2nd timeout = %s, want FAIL", got)
	}
	if got := runOne("203", context.DeadlineExceeded); got != StatusError {
		t.Fatalf("3rd timeout after FAIL reset = %s, want ERROR", got)
	}

	// Успешный ответ сбрасывает счётчик таймаутов.
	if got := runOne("204", nil); got != StatusOK {
		t.Fatalf("OK probe = %s, want OK", got)
	}
	if got := runOne("205", context.DeadlineExceeded); got != StatusError {
		t.Fatalf("timeout after OK = %s, want ERROR", got)
	}

	// Просроченный TTL таймаута начинает счётчик заново.
	now = now.Add(11 * time.Minute)
	if got := runOne("206", context.DeadlineExceeded); got != StatusError {
		t.Fatalf("timeout after expired TTL = %s, want ERROR", got)
	}

	// Обычная транспортная ошибка -> FAIL сразу.
	if got := runOne("207", errors.New("tls: handshake failure")); got != StatusFail {
		t.Fatalf("TLS failure = %s, want FAIL", got)
	}
}

func TestWorkerRunParallelAndDedup(t *testing.T) {
	qdir := t.TempDir()
	var calls atomic.Int32
	w := NewWorker(Options{
		QueueDir:     qdir,
		PollInterval: 20 * time.Millisecond,
		Concurrency:  4,
		Prober: func(ctx context.Context, host string) error {
			calls.Add(1)
			select {
			case <-time.After(140 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- w.Run(ctx)
	}()

	writeReq := func(id, host string) {
		p := filepath.Join(qdir, "request."+id)
		data := fmt.Sprintf("%s\t3\t%s\t4\t%s\n", id, host, host)
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 4 разных хоста: параллельно за ~160-300ms вместо ~560ms последовательно.
	start := time.Now()
	hosts := []string{"a.test", "b.test", "c.test", "d.test"}
	for i, h := range hosts {
		writeReq(fmt.Sprintf("300%d", i+1), h)
	}
	deadline := time.Now().Add(2 * time.Second)
	for i := range hosts {
		resPath := filepath.Join(qdir, fmt.Sprintf("result.300%d", i+1))
		for {
			if _, err := os.Stat(resPath); err == nil {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("timed out waiting for %s", resPath)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	elapsed := time.Since(start)
	if elapsed >= 480*time.Millisecond {
		t.Errorf("4 probes took %s, expected parallel execution < 480ms", elapsed)
	}

	// 3 одновременных запроса на один и тот же (askey, hostkey, strategy) -> 1 Prober вызов, 3 файла результата.
	calls.Store(0)
	for _, id := range []string{"4001", "4002", "4003"} {
		writeReq(id, "same.test")
	}
	deadline = time.Now().Add(2 * time.Second)
	for _, id := range []string{"4001", "4002", "4003"} {
		resPath := filepath.Join(qdir, "result."+id)
		for {
			if _, err := os.Stat(resPath); err == nil {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("timed out waiting for dedup result %s", resPath)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("dedup expected 1 prober call, got %d", got)
	}

	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("Run exited with error: %v", err)
	}
}

func TestCleanupStale(t *testing.T) {
	qdir := t.TempDir()
	now := time.Now()
	oldReq := filepath.Join(qdir, "request.1")
	oldRes := filepath.Join(qdir, "result.1")
	freshReq := filepath.Join(qdir, "request.2")
	otherFile := filepath.Join(qdir, "keep.txt")

	for _, p := range []string{oldReq, oldRes, freshReq, otherFile} {
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-5 * time.Minute)
	_ = os.Chtimes(oldReq, oldTime, oldTime)
	_ = os.Chtimes(oldRes, oldTime, oldTime)
	_ = os.Chtimes(otherFile, oldTime, oldTime)

	w := NewWorker(Options{
		QueueDir: qdir,
		StaleTTL: 2 * time.Minute,
		Now:      func() time.Time { return now },
	})
	w.CleanupStale()

	for _, gone := range []string{oldReq, oldRes} {
		if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be removed", gone)
		}
	}
	for _, kept := range []string{freshReq, otherFile} {
		if _, err := os.Stat(kept); err != nil {
			t.Errorf("expected %s to remain: %v", kept, err)
		}
	}
	if !strings.HasSuffix(freshReq, "request.2") {
		t.Fail()
	}
}

func TestWorkerWritesAndReadsHistory(t *testing.T) {
	qdir := t.TempDir()
	now := time.Unix(1700001000, 0)
	step := 0
	w := NewWorker(Options{
		QueueDir: qdir,
		Now: func() time.Time {
			step++
			return now.Add(time.Duration(step) * time.Second)
		},
		Prober: func(_ context.Context, host string) error {
			switch host {
			case "ok.example":
				return nil
			case "fail.example":
				return errors.New("read tcp: connection\treset\nby peer")
			default:
				return &net.DNSError{Err: "no such host", Name: host}
			}
		},
	})

	writeReq := func(id, askey, hostkey, strat, host string) string {
		p := filepath.Join(qdir, "request."+id)
		if err := os.WriteFile(p, []byte(id+"\t"+askey+"\t"+hostkey+"\t"+strat+"\t"+host+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	if st, err := w.ProcessFile(context.Background(), writeReq("1", "3", "ok.example", "4", "ok.example")); err != nil || st != StatusOK {
		t.Fatalf("ok probe = (%q, %v)", st, err)
	}
	if st, err := w.ProcessFile(context.Background(), writeReq("2", "3", "fail.example", "5", "fail.example")); err != nil || st != StatusFail {
		t.Fatalf("fail probe = (%q, %v)", st, err)
	}
	if st, err := w.ProcessFile(context.Background(), writeReq("3", "9", "dns.example", "2", "dns.example")); err != nil || st != StatusError {
		t.Fatalf("dns probe = (%q, %v)", st, err)
	}

	// CleanupStale не должен удалять history.tsv.
	w.CleanupStale()

	hist := ReadHistory(qdir)
	if len(hist) != 3 {
		t.Fatalf("len(ReadHistory) = %d, want 3", len(hist))
	}
	if hist[0].Host != "dns.example" || hist[0].Profile != 9 || hist[0].Status != StatusError || !strings.Contains(hist[0].Error, "no such host") {
		t.Errorf("hist[0] = %+v", hist[0])
	}
	if hist[1].Host != "fail.example" || hist[1].Profile != 3 || hist[1].Status != StatusFail || hist[1].Error != "read tcp: connection reset by peer" {
		t.Errorf("hist[1] = %+v", hist[1])
	}
	if hist[2].Host != "ok.example" || hist[2].Strategy != 4 || hist[2].Status != StatusOK || hist[2].Error != "" {
		t.Errorf("hist[2] = %+v", hist[2])
	}
}

func TestWorkerClassifyDNSSinkhole(t *testing.T) {
	qdir := t.TempDir()
	now := time.Unix(1_700_000_000, 0)

	w := NewWorker(Options{
		QueueDir: qdir,
		Now:      func() time.Time { return now },
		Prober: func(_ context.Context, host string) error {
			switch host {
			case "sinkhole.example":
				return fmt.Errorf("%w: %s -> 0.0.0.0", ErrDNSSinkhole, host)
			case "unspec.example":
				return &net.OpError{
					Op:   "dial",
					Net:  "tcp",
					Addr: &net.TCPAddr{IP: net.IPv4zero, Port: 443},
					Err:  errors.New("connect: connection refused"),
				}
			default:
				return errors.New("connect: connection refused")
			}
		},
	})

	run := func(id, host string) Status {
		p := filepath.Join(qdir, "request."+id)
		if err := os.WriteFile(p, []byte(id+"\t3\t"+host+"\t1\t"+host+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		st, err := w.ProcessFile(context.Background(), p)
		if err != nil {
			t.Fatalf("ProcessFile(%s) err = %v", host, err)
		}
		return st
	}

	if st := run("1", "sinkhole.example"); st != StatusError {
		t.Fatalf("ErrDNSSinkhole status = %q, want %q", st, StatusError)
	}
	if st := run("2", "unspec.example"); st != StatusError {
		t.Fatalf("0.0.0.0 dial status = %q, want %q", st, StatusError)
	}
	if st := run("3", "other.example"); st != StatusFail {
		t.Fatalf("real connection refused status = %q, want %q", st, StatusFail)
	}
	if err := checkSinkholeAddr(context.Background(), "127.0.0.1:443"); err != nil {
		t.Fatalf("raw loopback IP should skip DNS sinkhole check, got %v", err)
	}
}

func TestCleanupStaleRemovesOrphanedTimeoutFiles(t *testing.T) {
	qdir := t.TempDir()
	now := time.Unix(1_700_005_000, 0)
	staleTo := filepath.Join(qdir, "to.example.com.1")
	freshTo := filepath.Join(qdir, "to.fresh.example.1")
	histFile := filepath.Join(qdir, HistoryFileName)

	for _, p := range []string{staleTo, freshTo, histFile} {
		if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	staleTime := now.Add(-DefaultTimeoutTTL - time.Minute)
	if err := os.Chtimes(staleTo, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}
	freshTime := now.Add(-time.Minute)
	if err := os.Chtimes(freshTo, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}

	w := NewWorker(Options{
		QueueDir: qdir,
		Now:      func() time.Time { return now },
		Prober:   func(context.Context, string) error { return nil },
	})
	w.CleanupStale()

	if _, err := os.Stat(staleTo); !os.IsNotExist(err) {
		t.Fatalf("expected stale to.* to be removed, err=%v", err)
	}
	if _, err := os.Stat(freshTo); err != nil {
		t.Fatalf("expected fresh to.* to remain, err=%v", err)
	}
	if _, err := os.Stat(histFile); err != nil {
		t.Fatalf("expected history.tsv to remain, err=%v", err)
	}
}

func TestValidatorConcurrencyAndPollIntervals(t *testing.T) {
	if got := validatorConcurrencyForHost(1, []byte("MemTotal: 524288 kB\n")); got != lowMemConcurrency {
		t.Fatalf("1 CPU concurrency = %d, want %d", got, lowMemConcurrency)
	}
	if got := validatorConcurrencyForHost(2, []byte("MemTotal: 131072 kB\n")); got != lowMemConcurrency {
		t.Fatalf("128MB RAM concurrency = %d, want %d", got, lowMemConcurrency)
	}
	if got := validatorConcurrencyForHost(2, []byte("MemTotal: 262144 kB\n")); got != lowMemConcurrency {
		t.Fatalf("256MB RAM concurrency = %d, want %d", got, lowMemConcurrency)
	}
	if got := validatorConcurrencyForHost(2, []byte("MemTotal: 524288 kB\n")); got != DefaultConcurrency {
		t.Fatalf("2 CPU / 512MB concurrency = %d, want %d", got, DefaultConcurrency)
	}

	idle, active := pollIntervals(DefaultPollInterval)
	if idle != 1000*time.Millisecond || active != 250*time.Millisecond {
		t.Fatalf("default pollIntervals = (%s, %s), want (1s, 250ms)", idle, active)
	}
	idleFast, activeFast := pollIntervals(20 * time.Millisecond)
	if idleFast != 20*time.Millisecond || activeFast != 20*time.Millisecond {
		t.Fatalf("fast test pollIntervals = (%s, %s), want (20ms, 20ms)", idleFast, activeFast)
	}
}
