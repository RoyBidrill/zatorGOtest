package config

import (
	"strings"
	"testing"
)

func TestEnsureProfile2AllowNoHost(t *testing.T) {
	c := Parse(`NFQWS2_OPT="
#Z2R_AUTO_STANDARD_2_BEGIN
--in-range=-s32768 --lua-desync=circular_locked:key=2:soft_success_in=0:exclude_substrings=x
#Z2R_AUTO_STANDARD_2_END
"
`)
	changed, err := c.EnsureProfile2AllowNoHost()
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	opt, _ := c.NFQWS2Opt()
	if !strings.Contains(opt, "circular_locked:key=2:allow_nohost=1:soft_success_in=0:exclude_substrings=x") {
		t.Fatalf("profile 2 args = %s", opt)
	}
	changed, err = c.EnsureProfile2AllowNoHost()
	if err != nil || changed {
		t.Fatalf("second call changed=%v err=%v", changed, err)
	}
}

func TestEnsureProfile2AllowNoHostPreservesOtherHandlers(t *testing.T) {
	c := Parse(`NFQWS2_OPT="
#Z2R_AUTO_STANDARD_2_BEGIN
--lua-desync=circular_quality:key=2
#Z2R_AUTO_STANDARD_2_END
#Z2R_AUTO_STANDARD_3_BEGIN
--lua-desync=circular_locked:key=3
#Z2R_AUTO_STANDARD_3_END
"
`)
	changed, err := c.EnsureProfile2AllowNoHost()
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}

func TestEnsureProfile2AllowNoHostUpdatesWssizeRstGuard(t *testing.T) {
	c := Parse(`NFQWS2_OPT="
#Z2R_AUTO_STANDARD_BEGIN
--filter-l3=ipv4 --filter-tcp=443 --filter-mark=0x04000000/0x04000000
--lua-desync=wssize_ramp:mode=full:wsize=1:scale=1:open=1
--in-range=-s32768 --lua-desync=rst_guard_locked:key=2:exclude_substrings=/opt/zator/lists/netrogat_substrings.txt:payload=tls_client_hello
--new
# --lua-desync=rst_guard_locked:key=2:exclude_substrings=commented
--lua-desync=circular_locked:key=20:exclude_substrings=other
--lua-desync=circular_locked:key=2:allow_nohost=0:exclude_substrings=z
"
`)
	changed, err := c.EnsureProfile2AllowNoHost()
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	opt, _ := c.NFQWS2Opt()
	if !strings.Contains(opt, "--in-range=-s32768 --lua-desync=rst_guard_locked:key=2:allow_nohost=1:exclude_substrings=/opt/zator/lists/netrogat_substrings.txt:payload=tls_client_hello") {
		t.Fatalf("wssize rst_guard_locked missing allow_nohost=1:\n%s", opt)
	}
	if !strings.Contains(opt, "--lua-desync=circular_locked:key=2:allow_nohost=1:exclude_substrings=z") {
		t.Fatalf("allow_nohost=0 not normalized to 1:\n%s", opt)
	}
	if strings.Contains(opt, "key=20:allow_nohost") {
		t.Fatalf("key=20 unexpectedly modified:\n%s", opt)
	}
	if !strings.Contains(opt, "# --lua-desync=rst_guard_locked:key=2:exclude_substrings=commented") {
		t.Fatalf("commented line unexpectedly modified:\n%s", opt)
	}
	changed, err = c.EnsureProfile2AllowNoHost()
	if err != nil || changed {
		t.Fatalf("second call changed=%v err=%v", changed, err)
	}
}
