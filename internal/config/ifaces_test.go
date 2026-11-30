package config

import (
	"strings"
	"testing"
)

func TestSetIfaceUncommentsTemplate(t *testing.T) {
	c := Parse(`#IFACE_LAN=eth0
#IFACE_WAN=eth1
INIT_APPLY_FW=1
`)
	if err := c.SetIfaces("br0", "eth3"); err != nil {
		t.Fatal(err)
	}
	lan, ok := c.GetIface(IfaceLAN)
	if !ok || lan != "br0" {
		t.Fatalf("LAN=%q ok=%v", lan, ok)
	}
	wan, ok := c.GetIface(IfaceWAN)
	if !ok || wan != "eth3" {
		t.Fatalf("WAN=%q ok=%v", wan, ok)
	}
	text := c.String()
	if containsLine(text, "#IFACE_LAN=eth0") || containsLine(text, "#IFACE_WAN=eth1") {
		t.Fatalf("template comments remain:\n%s", text)
	}
	if wan6, ok := c.GetIface(IfaceWAN6); ok || wan6 != "" {
		t.Fatalf("SetIfaces must not copy IPv4 WAN to IFACE_WAN6: %q ok=%v", wan6, ok)
	}
}

func TestGetIfaceQuotesCommentsAndLastWins(t *testing.T) {
	c := Parse(`#IFACE_WAN=eth1
IFACE_WAN='ppp0'
IFACE_WAN="  ppp0   ppp1  " # both providers
IFACE_LAN=br0 # primary lan
`)
	wan, ok := c.GetIface(IfaceWAN)
	if !ok || wan != "ppp0 ppp1" {
		t.Fatalf("GetIface(IFACE_WAN) = %q, %v", wan, ok)
	}
	lan, ok := c.GetIface(IfaceLAN)
	if !ok || lan != "br0" {
		t.Fatalf("GetIface(IFACE_LAN) = %q, %v", lan, ok)
	}

	cSingle := Parse("IFACE_WAN='ppp0 ppp1'\n")
	if wan, ok := cSingle.GetIface(IfaceWAN); !ok || wan != "ppp0 ppp1" {
		t.Fatalf("single quotes GetIface = %q, %v", wan, ok)
	}

	cCommentOnly := Parse("#IFACE_WAN=eth1\n")
	if wan, ok := cCommentOnly.GetIface(IfaceWAN); ok || wan != "" {
		t.Fatalf("commented IFACE_WAN must be ignored: %q, %v", wan, ok)
	}
}

func TestSetIfaceMultiWANAndDedupAndUnset(t *testing.T) {
	c := Parse(`#IFACE_LAN=br0
#IFACE_WAN=eth3
#IFACE_WAN6="ipsec0 wireguard0 he_net"
IFACE_WAN=ppp0
IFACE_WAN=ppp9
`)
	if err := c.SetWANIfaces("br0", "ppp0   ppp1", "ppp0"); err != nil {
		t.Fatal(err)
	}
	if countPrefix(c.String(), "IFACE_WAN=") != 1 {
		t.Fatalf("expected deduplicated active IFACE_WAN:\n%s", c.String())
	}
	if got, _ := c.GetIface(IfaceWAN); got != "ppp0 ppp1" {
		t.Fatalf("IFACE_WAN = %q", got)
	}
	if !containsLine(c.String(), `IFACE_WAN="ppp0 ppp1"`) {
		t.Fatalf("expected quoted multi-WAN:\n%s", c.String())
	}
	if got, _ := c.GetIface(IfaceWAN6); got != "ppp0" {
		t.Fatalf("IFACE_WAN6 = %q", got)
	}
	if err := c.UnsetIface(IfaceWAN6); err != nil {
		t.Fatal(err)
	}
	if got, ok := c.GetIface(IfaceWAN6); ok || got != "" {
		t.Fatalf("after UnsetIface expected empty/false, got %q, %v", got, ok)
	}
	if err := c.SetIface(IfaceWAN, "ppp0 ANY"); err == nil {
		t.Fatal("placeholder ANY must be rejected")
	}
}

func TestNeedsIfaceAutodetect(t *testing.T) {
	c := Parse(`#IFACE_LAN=eth0
#IFACE_WAN=eth1
`)
	if !c.NeedsIfaceAutodetect() {
		t.Fatal("commented should need detect")
	}
	_ = c.SetIfaces("br0", "eth3")
	if c.NeedsIfaceAutodetect() {
		t.Fatal("set ifaces should not need detect")
	}
	c2 := Parse("IFACE_LAN=eth0\nIFACE_WAN=eth1\n")
	if !c2.NeedsIfaceAutodetect() {
		t.Fatal("eth0/eth1 template should need detect")
	}
	c3 := Parse("IFACE_LAN=br0\nIFACE_WAN=ANY\n")
	if !c3.NeedsIfaceAutodetect() {
		t.Fatal("ANY placeholder should need detect")
	}
}

func TestKeeneticBindfixModeAndSet(t *testing.T) {
	c := Parse("POLICY_NAME=\nPOLICY_MARK=\nPOLICY_EXCLUDE=0\n")
	if got := c.KeeneticBindfixMode(); got != "auto" {
		t.Fatalf("default mode = %q, want auto", got)
	}
	if err := c.SetKeeneticBindfix("off"); err != nil {
		t.Fatal(err)
	}
	if got := c.KeeneticBindfixMode(); got != "0" {
		t.Fatalf("mode after off = %q, want 0", got)
	}
	if !containsLine(c.String(), "Z2R_KEENETIC_BINDFIX=0") {
		t.Fatalf("expected Z2R_KEENETIC_BINDFIX=0 in:\n%s", c.String())
	}
	if err := c.SetKeeneticBindfix("yes"); err != nil {
		t.Fatal(err)
	}
	if got := c.KeeneticBindfixMode(); got != "1" {
		t.Fatalf("mode after yes = %q, want 1", got)
	}
	if err := c.SetKeeneticBindfix("invalid"); err == nil {
		t.Fatal("invalid mode must fail")
	}
}

func containsLine(text, want string) bool {
	for _, ln := range splitLines(text) {
		if ln == want {
			return true
		}
	}
	return false
}

func countPrefix(text, prefix string) int {
	n := 0
	for _, ln := range splitLines(text) {
		if strings.HasPrefix(ln, prefix) {
			n++
		}
	}
	return n
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
