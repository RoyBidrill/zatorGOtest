package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/paths"
	"github.com/AloofLibra/zator/internal/platform"
)

func TestLegacyZapretInit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zapret2")
	if legacyZapretInit(path) {
		t.Fatal("missing init must not be treated as the Zator override")
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n# z2r: оверрайды апстримных\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !legacyZapretInit(path) {
		t.Fatal("Zator-owned init override was not detected")
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n# upstream zapret2 init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if legacyZapretInit(path) {
		t.Fatal("upstream init was classified as the Zator override")
	}
}

func TestNeedsZapretReinstallOpenRCRepair(t *testing.T) {
	zr := t.TempDir()
	for rel, body := range map[string]string{
		"init.d/sysv/functions":  "# sysv\n",
		"init.d/sysv/zapret2":    "#!/bin/sh\n",
		"init.d/openrc/zapret2":  "#!/sbin/openrc-run\n. \"$EXEDIR/functions\"\n",
		"init.d/openrc/functions": "# fn\n",
	} {
		p := filepath.Join(zr, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plat := platform.Platform{Kind: platform.KindVPS, InitSystem: platform.InitOpenRC, OSID: "alpine"}
	if needsZapretReinstall(plat, zr) {
		t.Fatal("valid OpenRC layout should not require reinstall")
	}

	// Поломка от v0.1.43-test15: openrc/zapret2 перезаписан SysV-скриптом.
	if err := os.WriteFile(filepath.Join(zr, "init.d", "openrc", "zapret2"), []byte("#!/bin/sh\n. \"$EXEDIR/functions\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !needsZapretReinstall(plat, zr) {
		t.Fatal("corrupted openrc/zapret2 must trigger reinstall")
	}

	// Восстанавливаем openrc/zapret2, но удаляем openrc/functions.
	if err := os.WriteFile(filepath.Join(zr, "init.d", "openrc", "zapret2"), []byte("#!/sbin/openrc-run\n. \"$EXEDIR/functions\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(zr, "init.d", "openrc", "functions")); err != nil {
		t.Fatal(err)
	}
	if !needsZapretReinstall(plat, zr) {
		t.Fatal("missing openrc/functions must trigger reinstall")
	}
}

func TestSyncKeeneticInitAndNeedsReinstall(t *testing.T) {
	// 1. На VPS / OpenWrt / generic Entware (не Keenetic/Netcraze) — no-op.
	for _, plat := range []platform.Platform{
		{Kind: platform.KindVPS, InitSystem: platform.InitSystemd},
		{Kind: platform.KindOpenWRT, InitSystem: platform.InitProcd},
		{Kind: platform.KindEntware, InitSystem: platform.InitEntware, Hardware: platform.HardwareMerlin},
		{Kind: platform.KindEntware, InitSystem: platform.InitEntware, Hardware: platform.HardwareNone},
	} {
		root := t.TempDir()
		zr := filepath.Join(root, "zapret2")
		_ = os.MkdirAll(zr, 0o755)
		a := NewWith(paths.New(filepath.Join(root, "zator"), zr), plat)
		changed, err := a.SyncKeeneticInit()
		if err != nil || changed {
			t.Fatalf("platform %+v: SyncKeeneticInit = (%v, %v), want (false, nil)", plat, changed, err)
		}
		if _, err := os.Stat(filepath.Join(zr, "init.d", "sysv", "zapret2")); !os.IsNotExist(err) {
			t.Fatalf("platform %+v must not write init override", plat)
		}
	}

	// 2. Keenetic и Netcraze — деплой Entware/zapret, идемпотентность и отсутствие ложного reinstall.
	for _, hw := range []platform.Hardware{platform.HardwareKeenetic, platform.HardwareNetcraze} {
		root := t.TempDir()
		zr := filepath.Join(root, "zapret2")
		for rel, body := range map[string]string{
			"init.d/sysv/functions": "# sysv\n",
			"init.d/sysv/zapret2":   "#!/bin/sh\n# upstream\n",
		} {
			p := filepath.Join(zr, filepath.FromSlash(rel))
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			_ = os.WriteFile(p, []byte(body), 0o755)
		}
		plat := platform.Platform{Kind: platform.KindEntware, InitSystem: platform.InitEntware, Hardware: hw}
		a := NewWith(paths.New(filepath.Join(root, "zator"), zr), plat)

		changed, err := a.SyncKeeneticInit()
		if err != nil || !changed {
			t.Fatalf("hw=%s first sync = (%v, %v), want (true, nil)", hw, changed, err)
		}
		dst := filepath.Join(zr, "init.d", "sysv", "zapret2")
		data, err := os.ReadFile(dst)
		if err != nil || !strings.Contains(string(data), "z2r_bindfix_wanted") {
			t.Fatalf("hw=%s expected Keenetic init override, err=%v", hw, err)
		}
		// Идемпотентность: повторный вызов без изменений возвращает false.
		changed2, err := a.SyncKeeneticInit()
		if err != nil || changed2 {
			t.Fatalf("hw=%s second sync = (%v, %v), want (false, nil)", hw, changed2, err)
		}
		// Поломка содержимого детектируется и чинится.
		_ = os.WriteFile(dst, []byte("#!/bin/sh\n# stale\n"), 0o644)
		changed3, err := a.SyncKeeneticInit()
		if err != nil || !changed3 {
			t.Fatalf("hw=%s repair sync = (%v, %v), want (true, nil)", hw, changed3, err)
		}
		if needsZapretReinstall(plat, zr) {
			t.Fatalf("hw=%s valid Keenetic override must not trigger zapret2 reinstall", hw)
		}
	}
}
