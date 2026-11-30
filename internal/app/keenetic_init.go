package app

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/uiembed"
)

// SyncKeeneticInit синхронизирует Keenetic/Netcraze Entware-оверрайд init-скрипта
// в <ZapretRoot>/init.d/sysv/zapret2 для авто-инъекции --bind-fix4/--bind-fix6
// на multi-WAN / Keenetic PBR. На всех остальных платформах — no-op.
func (a *App) SyncKeeneticInit() (bool, error) {
	if !a.Platform.IsKeeneticFamily() || a.Paths.ZapretRoot == "" {
		return false, nil
	}
	if _, err := os.Stat(a.Paths.ZapretRoot); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	src, err := fs.ReadFile(uiembed.InitAt(a.Paths), "entware/zapret")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	dst := filepath.Join(a.Paths.ZapretRoot, "init.d", "sysv", "zapret2")
	if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, src) {
		if info, stErr := os.Stat(dst); stErr == nil && (runtime.GOOS == "windows" || info.Mode()&0o111 != 0) {
			return false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false, err
	}
	if err := fsutil.AtomicWriteFile(dst, src, 0o755); err != nil {
		return false, err
	}
	_ = os.Chmod(dst, 0o755)
	return true, nil
}
