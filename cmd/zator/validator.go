package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AloofLibra/zator/internal/validator"
)

func cmdValidator(args []string, stdout, stderr io.Writer) int {
	_ = stdout
	defaultQueue := strings.TrimSpace(os.Getenv("Z2R_VALIDATION_QUEUE"))
	if defaultQueue == "" {
		defaultQueue = validator.DefaultQueueDir
	}
	defaultWorkers := 0
	if raw := strings.TrimSpace(os.Getenv("Z2R_VALIDATOR_CONCURRENCY")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			defaultWorkers = n
		}
	}
	defaultInsecure := strings.TrimSpace(os.Getenv("Z2R_VALIDATOR_INSECURE")) == "1"

	fs := flag.NewFlagSet("validator", flag.ContinueOnError)
	fs.SetOutput(stderr)
	daemon := fs.Bool("daemon", false, "работать в фоновом режиме демона очереди")
	queueDir := fs.String("queue", defaultQueue, "каталог очереди request/result")
	workers := fs.Int("workers", defaultWorkers, "число параллельных воркеров (1..16)")
	pollInterval := fs.Duration("poll", validator.DefaultPollInterval, "интервал сканирования очереди")
	connectTimeout := fs.Duration("connect-timeout", validator.DefaultConnectTimeout, "таймаут TCP-подключения")
	maxTime := fs.Duration("max-time", validator.DefaultMaxTime, "полный таймаут HTTPS-пробы")
	insecure := fs.Bool("insecure", defaultInsecure, "отключить проверку TLS-сертификатов")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var logMu sync.Mutex
	logf := func(format string, a ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		ts := time.Now().Format("2006/01/02 15:04:05")
		fmt.Fprintf(stderr, "%s %s\n", ts, fmt.Sprintf(format, a...))
	}

	w := validator.NewWorker(validator.Options{
		QueueDir:       *queueDir,
		PollInterval:   *pollInterval,
		Concurrency:    *workers,
		ConnectTimeout: *connectTimeout,
		MaxTime:        *maxTime,
		Insecure:       *insecure,
		Logf:           logf,
	})

	if *daemon {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		logf("strategy-validator: started daemon queue=%s workers=%d poll=%s", *queueDir, *workers, *pollInterval)
		if err := w.Run(ctx); err != nil {
			fmt.Fprintf(stderr, "strategy-validator: %v\n", err)
			return 1
		}
		return 0
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "использование: zator validator [--daemon] | <request-file>")
		return 2
	}
	if err := w.EnsureQueueDir(); err != nil {
		fmt.Fprintf(stderr, "strategy-validator: %v\n", err)
		return 1
	}
	if _, err := w.ProcessFile(context.Background(), fs.Arg(0)); err != nil {
		fmt.Fprintf(stderr, "strategy-validator: %v\n", err)
		return 1
	}
	return 0
}
