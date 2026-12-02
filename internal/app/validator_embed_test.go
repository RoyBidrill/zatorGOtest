package app

import (
	"context"
	"testing"
	"time"
)

func TestStartEmbeddedValidatorLifecycle(t *testing.T) {
	t.Setenv("Z2R_VALIDATION_QUEUE", t.TempDir())
	t.Setenv("Z2R_VALIDATOR_CONCURRENCY", "1")

	a := New()
	if a.ValidatorRunning() {
		t.Fatal("expected ValidatorRunning=false before start")
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.StartEmbeddedValidator(ctx, nil)
	if !a.ValidatorRunning() {
		t.Fatal("expected ValidatorRunning=true after StartEmbeddedValidator")
	}

	// Повторный запуск при активном воркере не должен паниковать или сбрасывать флаг.
	a.StartEmbeddedValidator(ctx, nil)
	if !a.ValidatorRunning() {
		t.Fatal("expected ValidatorRunning=true after duplicate call")
	}

	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !a.ValidatorRunning() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected ValidatorRunning=false after context cancellation")
}
