package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/validator"
)

func validationQueueDir() string {
	queueDir := strings.TrimSpace(os.Getenv("Z2R_VALIDATION_QUEUE"))
	if queueDir == "" {
		queueDir = validator.DefaultQueueDir
	}
	return queueDir
}

func (a *App) autoBgProbeConfigFlag() bool {
	if a == nil || strings.TrimSpace(a.Paths.ZapretConfig) == "" {
		return true
	}
	cfg, err := config.Load(a.Paths.ZapretConfig)
	if err != nil {
		return true
	}
	return cfg.AutoBgProbe()
}

// StartEmbeddedValidator запускает фоновый HTTPS-валидатор в отдельной горутине
// внутри процесса zator webui до отмены ctx. Повторные вызовы при уже активном
// воркере игнорируются.
func (a *App) StartEmbeddedValidator(ctx context.Context, logf func(string, ...any)) {
	if a == nil || !a.validatorRunning.CompareAndSwap(false, true) {
		return
	}

	queueDir := validationQueueDir()
	concurrency := 0
	if raw := strings.TrimSpace(os.Getenv("Z2R_VALIDATOR_CONCURRENCY")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			concurrency = n
		}
	}
	insecure := strings.TrimSpace(os.Getenv("Z2R_VALIDATOR_INSECURE")) == "1"
	bgProbeEnabled := a.autoBgProbeConfigFlag()

	w := validator.NewWorker(validator.Options{
		QueueDir:         queueDir,
		Concurrency:      concurrency,
		Insecure:         insecure,
		Logf:             logf,
		BgProbeEnabled:   &bgProbeEnabled,
		AutoLockedPath:   paths.LiveAutoLockedTSV(),
		AutoBlockedPath:  paths.LiveAutoBlockedTSV(),
		IsManuallyLocked: a.IsManuallyLocked,
		OnBgProbeLocked:  a.CommitBgProbeAutoLock,
	})

	a.validatorMu.Lock()
	a.validatorWorker = w
	a.validatorMu.Unlock()

	go func() {
		defer func() {
			a.validatorMu.Lock()
			if a.validatorWorker == w {
				a.validatorWorker = nil
			}
			a.validatorMu.Unlock()
			a.validatorRunning.Store(false)
		}()
		w.Run(ctx)
	}()
}

// ValidatorRunning сообщает, работает ли встроенный HTTPS-валидатор в текущем процессе.
func (a *App) ValidatorRunning() bool {
	return a != nil && a.validatorRunning.Load()
}

func (a *App) activeValidatorWorker() *validator.Worker {
	if a == nil {
		return nil
	}
	a.validatorMu.Lock()
	defer a.validatorMu.Unlock()
	return a.validatorWorker
}

// SetBgProbeEnabled мгновенно включает/выключает фоновый подбор стратегий и
// синхронизирует маркер bgprobe.disabled для Lua.
func (a *App) SetBgProbeEnabled(on bool) {
	if a == nil {
		return
	}
	if w := a.activeValidatorWorker(); w != nil {
		w.SetBgProbeEnabled(on)
		return
	}
	queueDir := validationQueueDir()
	disabledPath := filepath.Join(queueDir, validator.BgProbeDisabledFile)
	if on {
		_ = os.Remove(disabledPath)
		return
	}
	_ = os.MkdirAll(queueDir, 0o777)
	_ = fsutil.AtomicWriteFile(disabledPath, []byte("1\n"), 0o644)
	_ = os.Remove(filepath.Join(queueDir, validator.BgProbeOverrideFile))
}

// CancelBgProbe снимает задачу с очереди/кулдауна и прерывает активный подбор.
func (a *App) CancelBgProbe(askey, hostkey string) {
	if w := a.activeValidatorWorker(); w != nil {
		w.CancelBgProbe(askey, hostkey)
	}
}

// EnqueueBgProbe добавляет домен в очередь фонового подбора активного воркера.
func (a *App) EnqueueBgProbe(task validator.BgProbeTask) bool {
	if w := a.activeValidatorWorker(); w != nil {
		return w.EnqueueBgProbe(task)
	}
	return false
}

// BgProbeSnapshot возвращает текущее состояние фонового подбора для API/UI.
func (a *App) BgProbeSnapshot() validator.BgProbeSnapshot {
	if w := a.activeValidatorWorker(); w != nil {
		return w.BgProbeSnapshot()
	}
	return validator.BgProbeSnapshot{
		Enabled: a.autoBgProbeConfigFlag(),
	}
}

// IsManuallyLocked проверяет, зафиксирован ли домен вручную в locked.tsv (default scope).
func (a *App) IsManuallyLocked(_, hostkey string) bool {
	if a == nil || strings.TrimSpace(hostkey) == "" {
		return false
	}
	dir := a.Paths.StateOrchestraDir()
	if strings.TrimSpace(dir) == "" {
		return false
	}
	orch := orchestra.NewStore(dir)
	st, err := orch.GetLock(orchestra.ScopeDefault, hostkey, string(orchestra.ProtoTLS))
	return err == nil && !st.IsAuto()
}

// CommitBgProbeAutoLock сохраняет найденную фоновым подбором стратегию в live и state
// auto_locked.tsv и уведомляет запущенный nfqws2.
func (a *App) CommitBgProbeAutoLock(askey, hostkey string, strategy int) error {
	if a == nil {
		return fmt.Errorf("app: nil receiver")
	}
	normHost, ok := googlevideo.ValidAutoLockHostKey(hostkey)
	if !ok {
		return fmt.Errorf("app: invalid bgprobe hostkey %q", hostkey)
	}
	lock := googlevideo.AutoLock{
		Askey:    askey,
		Scope:    orchestra.ScopeDefault,
		Host:     normHost,
		Strategy: strategy,
		Source:   googlevideo.SourceLearned,
	}
	livePath := paths.LiveAutoLockedTSV()
	if err := googlevideo.UpsertAutoLock(livePath, lock); err != nil {
		return err
	}
	fsutil.EnsureWritableByUser(livePath, a.nfqwsUser(), "nobody", "daemon")
	if statePath := a.Paths.AutoLockedTSV; statePath != "" && statePath != livePath {
		if err := googlevideo.UpsertAutoLock(statePath, lock); err != nil {
			return err
		}
	}
	a.touchAutoLockedReloadStamp(false)
	return nil
}
