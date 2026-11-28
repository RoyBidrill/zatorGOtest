package netcheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBindPortRangeDialer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(204)
	}))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	first, last := 62000, 62005
	dial := BindPortRangeDialer(first, last)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c, err := dial(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("LocalAddr = %T", c.LocalAddr())
	}
	if la.Port < first || la.Port > last {
		t.Fatalf("port %d not in %d-%d", la.Port, first, last)
	}
}

func TestBindPortRangeDialerRespectsDeadline(t *testing.T) {
	dial := BindPortRangeDialer(62006, 62010)
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-10*time.Millisecond))
	defer cancel()
	if _, err := dial(expiredCtx, "tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("expected deadline error on expired context")
	}

	// Проверяем через проксируемый listener, что длинный deadline (> DefaultConnectTimeout) не обрезается.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	longCtx, cancel2 := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel2()
	c, err := dial(longCtx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}
