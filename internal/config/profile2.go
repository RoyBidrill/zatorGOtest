package config

import (
	"regexp"
	"strings"
)

var (
	profile2AllowNoHostArg = regexp.MustCompile(`:allow_nohost=[^:\s]+`)
	profile2LockedHandlers = []string{
		"--lua-desync=circular_locked:key=2",
		"--lua-desync=rst_guard_locked:key=2",
	}
)

// EnsureProfile2AllowNoHost lets both stable profile-2 handlers
// (circular_locked and rst_guard_locked in the WSSIZE profile) apply their SNI
// lock when nfqws2 has no conntrack metadata. In that case Lua uses a local
// per-packet record; the handler and strategy order stay unchanged.
func (c *Config) EnsureProfile2AllowNoHost() (bool, error) {
	if c == nil {
		return false, nil
	}
	opt, ok := c.NFQWS2Opt()
	if !ok {
		return false, nil
	}
	lines := strings.Split(opt, "\n")
	changed := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		updated := line
		for _, arg := range strings.Fields(line) {
			for _, handler := range profile2LockedHandlers {
				if !strings.HasPrefix(arg, handler) {
					continue
				}
				suffix := strings.TrimPrefix(arg, handler)
				if suffix != "" && !strings.HasPrefix(suffix, ":") {
					continue
				}
				updatedArg := arg
				if profile2AllowNoHostArg.MatchString(arg) {
					updatedArg = profile2AllowNoHostArg.ReplaceAllString(arg, ":allow_nohost=1")
				} else {
					updatedArg = handler + ":allow_nohost=1" + suffix
				}
				if updatedArg != arg {
					updated = strings.Replace(updated, arg, updatedArg, 1)
				}
				break
			}
		}
		if updated != line {
			lines[i] = updated
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	return true, c.SetNFQWS2Opt(strings.Join(lines, "\n"))
}
