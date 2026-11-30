package app

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/config"
	"github.com/AloofLibra/zator/internal/uiembed"
)

func TestNfqwsWatchdogHasBackoffAndRestartFW(t *testing.T) {
	data, err := fs.ReadFile(uiembed.Init(), "entware/nfqws-watchdog")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, needle := range []string{
		"restart-fw",
		"MAX_INTERVAL",
		"MAX_PER_HOUR",
		"bump_backoff",
		"rate-limit",
		"LOG_MAX_BYTES",
	} {
		if !strings.Contains(s, needle) {
			t.Errorf("watchdog missing %q", needle)
		}
	}
}

func TestWebUIWatchdogAsset(t *testing.T) {
	data, err := fs.ReadFile(uiembed.Init(), "entware/webui-watchdog")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, needle := range []string{"S92zator-webui", "MAX_PER_HOUR", "webui.want_running", "bump_backoff"} {
		if !strings.Contains(s, needle) {
			t.Errorf("webui-watchdog missing %q", needle)
		}
	}
}

func TestKeeneticInitAsset(t *testing.T) {
	data, err := fs.ReadFile(uiembed.Init(), "entware/zapret")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "\r\n") {
		t.Error("entware/zapret must use LF line endings")
	}
	if strings.Contains(s, "&>") {
		t.Error("entware/zapret must not contain bashism &>")
	}
	for _, needle := range []string{
		"PATH=/opt/sbin:",
		"z2r_bindfix_wanted",
		"z2r_bindfix_args",
		"*nfqws2)",
		"--bind-fix4",
		"--bind-fix6",
		"Z2R_KEENETIC_BINDFIX",
		"status)",
		"/tmp/${DAEMONBASE}_$1.err",
	} {
		if !strings.Contains(s, needle) {
			t.Errorf("entware/zapret missing %q", needle)
		}
	}
}

func TestConfigDefaultHasKeeneticBindfix(t *testing.T) {
	data, err := uiembed.ConfigDefault()
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Parse(string(data))
	if v, ok := cfg.Get(config.KeeneticBindfixVar); !ok || v != "auto" {
		t.Fatalf("config.default %s = %q (ok=%v), want auto", config.KeeneticBindfixVar, v, ok)
	}
	for _, ln := range cfg.Lines() {
		if strings.HasPrefix(strings.TrimSpace(ln), "--bind-fix") {
			t.Fatalf("config.default must not hardcode --bind-fix*: %q", ln)
		}
	}
}
