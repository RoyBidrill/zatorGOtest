package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/AloofLibra/zator/internal/app"
	"github.com/AloofLibra/zator/internal/blockcheck"
	"github.com/AloofLibra/zator/internal/service"
)

func cmdBlockcheck(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "-y" {
		fmt.Fprintln(stderr, "Blockcheck2 temporarily stops zapret2; run: zator blockcheck2 -y <domain>")
		return 2
	}
	a, err := app.Load()
	if err != nil {
		fmt.Fprintf(stderr, "ошибка конфигурации: %v\n", err)
		return 1
	}
	params := blockcheck.DefaultParams()
	params.Target = args[1]
	if _, _, err := blockcheck.NormalizeTarget(args[1]); err != nil {
		fmt.Fprintln(stderr, "некорректный адрес проверки")
		return 2
	}
	ctl, err := service.New(service.Config{Platform: a.Platform, Paths: a.Paths})
	if err != nil {
		fmt.Fprintf(stderr, "управление zapret2 недоступно: %v\n", err)
		return 1
	}
	mgr := blockcheck.New(blockcheck.Config{
		Paths:   a.Paths,
		Service: ctl,
		BeforeStop: func(context.Context) {
			a.PersistAutoLocked()
			a.SetNfqwsWantRunning(false)
			a.StopNfqwsWatchdog()
		},
		RestartZapret: func(ctx context.Context) error {
			return a.RestartZapretTransactional(ctx, func(c context.Context) error {
				return ctl.Restart(c, service.UnitZapret2)
			})
		},
		AfterRestore: func(_ context.Context, restoreErr error) {
			if restoreErr != nil {
				a.WriteServiceWarnings([]string{"blockcheck2 restore: " + restoreErr.Error()})
				return
			}
			a.StartNfqwsWatchdog()
			a.ClearServiceWarnings()
		},
		LiveStdout: stdout,
		LiveStderr: stderr,
	})
	if _, _, err := blockcheck.ValidateParams(params, a.Paths.ZapretRoot); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(stdout, "запускаю Blockcheck2 для https://%s (TLS 1.2/1.3)…\n", params.Target)
	if err := mgr.Start(ctx, params); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	st, runErr := mgr.Wait()
	if st.State == blockcheck.StateCancelled {
		fmt.Fprintln(stderr, "Blockcheck2 отменён")
		if runErr != nil {
			fmt.Fprintln(stderr, runErr)
		}
		return 1
	}
	if runErr != nil {
		fmt.Fprintln(stderr, runErr)
		return 1
	}
	fmt.Fprintf(stdout, "SUMMARY сохранён: %s\n", mgr.SummaryPath())
	fmt.Fprint(stdout, st.Summary)
	return 0
}

func waitForState(ctx context.Context, want bool, isRunning func() bool) error {
	return blockcheck.WaitForState(ctx, want, isRunning)
}

func writeBlockcheckSummary(logPath, summaryPath string) bool {
	return blockcheck.ExtractSummary(logPath, summaryPath)
}
