package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/paths"
)

// DefaultAutoLockedBackupInterval — периодичность копирования /tmp/auto_locked.tsv на flash.
const DefaultAutoLockedBackupInterval = 30 * time.Minute

// SyncAutoLockedPersist восстанавливает /tmp/auto_locked.tsv из StateDir
// после reboot (если live пуст) и копирует live → state, если данные изменились.
func (a *App) SyncAutoLockedPersist() {
	if a == nil {
		return
	}
	live := paths.LiveAutoLockedTSV()
	state := a.Paths.AutoLockedTSV
	if state == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(state), 0o755)

	liveData, liveErr := os.ReadFile(live)
	stateData, stateErr := os.ReadFile(state)

	liveOK := liveErr == nil && len(liveData) > 0
	stateOK := stateErr == nil && len(stateData) > 0

	switch {
	case liveOK:
		if !stateOK || !bytes.Equal(liveData, stateData) {
			_ = fsutil.AtomicWriteFile(state, liveData, 0o644)
		}
	case stateOK && !liveOK:
		_ = os.MkdirAll(filepath.Dir(live), 0o755)
		_ = fsutil.AtomicWriteFile(live, stateData, 0o644)
	}
	fsutil.EnsureWritableByUser(live, a.nfqwsUser(), "nobody", "daemon")
	a.syncLiveStatePair(paths.LiveAutoBlockedTSV(), a.Paths.AutoBlockedTSV)
}

// syncLiveStatePair двусторонне синхронизирует live- и state-файлы (приоритет у live).
func (a *App) syncLiveStatePair(live, state string) {
	if live == "" || state == "" {
		return
	}
	liveData, liveErr := os.ReadFile(live)
	stateData, stateErr := os.ReadFile(state)
	liveOK := liveErr == nil
	stateOK := stateErr == nil

	switch {
	case liveOK:
		if !stateOK || !bytes.Equal(liveData, stateData) {
			_ = fsutil.AtomicWriteFile(state, liveData, 0o644)
		}
	case stateOK && !liveOK:
		_ = os.MkdirAll(filepath.Dir(live), 0o755)
		_ = fsutil.AtomicWriteFile(live, stateData, 0o644)
	}
	fsutil.EnsureWritableByUser(live, a.nfqwsUser(), "nobody", "daemon")
}

func (a *App) nfqwsUser() string {
	if a == nil || a.Paths.ZapretConfig == "" {
		return ""
	}
	cfg, err := config.Load(a.Paths.ZapretConfig)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(cfg.GetDefault("WS_USER", ""))
}

// PersistAutoLocked копирует live → state (вызывать на stop или по таймеру),
// пропуская запись во flash при совпадении содержимого.
func (a *App) PersistAutoLocked() {
	if a == nil {
		return
	}
	live := paths.LiveAutoLockedTSV()
	state := a.Paths.AutoLockedTSV
	if state == "" {
		return
	}
	data, err := os.ReadFile(live)
	if err != nil || len(data) == 0 {
		return
	}
	if stateData, stateErr := os.ReadFile(state); stateErr == nil && bytes.Equal(data, stateData) {
		return
	}
	_ = os.MkdirAll(filepath.Dir(state), 0o755)
	_ = fsutil.AtomicWriteFile(state, data, 0o644)
}

// StartAutoLockedPersister запускает фоновый периодический бэкап /tmp/auto_locked.tsv
// в StateDir, снимая синхронную запись во flash с горячего пути Lua.
func (a *App) StartAutoLockedPersister(ctx context.Context, interval time.Duration) func() {
	if a == nil || a.Paths.AutoLockedTSV == "" {
		return func() {}
	}
	if interval <= 0 {
		interval = DefaultAutoLockedBackupInterval
	}

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	var once sync.Once

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				a.PersistAutoLocked()
			case <-ctx.Done():
				a.PersistAutoLocked()
				return
			case <-stopCh:
				a.PersistAutoLocked()
				return
			}
		}
	}()

	return func() {
		once.Do(func() {
			close(stopCh)
			<-doneCh
		})
	}
}
