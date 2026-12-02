package app

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/validator"
)

// StartEmbeddedValidator запускает фоновый HTTPS-валидатор в отдельной горутине
// внутри процесса zator webui до отмены ctx. Повторные вызовы при уже активном
// воркере игнорируются.
func (a *App) StartEmbeddedValidator(ctx context.Context, logf func(string, ...any)) {
	if a == nil || !a.validatorRunning.CompareAndSwap(false, true) {
		return
	}

	queueDir := strings.TrimSpace(os.Getenv("Z2R_VALIDATION_QUEUE"))
	if queueDir == "" {
		queueDir = validator.DefaultQueueDir
	}
	concurrency := 0
	if raw := strings.TrimSpace(os.Getenv("Z2R_VALIDATOR_CONCURRENCY")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			concurrency = n
		}
	}
	insecure := strings.TrimSpace(os.Getenv("Z2R_VALIDATOR_INSECURE")) == "1"

	w := validator.NewWorker(validator.Options{
		QueueDir:    queueDir,
		Concurrency: concurrency,
		Insecure:    insecure,
		Logf:        logf,
	})

	go func() {
		defer a.validatorRunning.Store(false)
		w.Run(ctx)
	}()
}

// ValidatorRunning сообщает, работает ли встроенный HTTPS-валидатор в текущем процессе.
func (a *App) ValidatorRunning() bool {
	return a != nil && a.validatorRunning.Load()
}
