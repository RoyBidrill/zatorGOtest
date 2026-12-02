package config

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// reparse проверяет, что результат правок переживает Save/Load.
func reparse(t *testing.T, c *Config) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	if err := c.SaveTo(path); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// toggleCase описывает пару «установить / прочитать» для переключателя.
type toggleCase struct {
	name string
	set  func(*Config, bool) error
	text func(*Config) string
	on   string
	off  string
}

func toggleCases() []toggleCase {
	return []toggleCase{
		{"fallback", (*Config).SetFallback, (*Config).FallbackText, "включен", "выключен"},
		{"wireguard", (*Config).SetWireGuard, (*Config).WireGuardText, "включено", "выключено"},
		{"dns_desync", (*Config).SetDNSDesync, (*Config).DNSDesyncText, "Включен", "Выключен"},
		{"udp_games", (*Config).SetUDPGames, (*Config).UDPGamesText, "Включен", "Выключен"},
		{"rst_guard", (*Config).SetRSTGuard, (*Config).RSTGuardText, "включен", "выключен"},
		{"reasm", (*Config).SetReasm, (*Config).ReasmText, "включено", "выключено"},
	}
}

func TestToggleRoundTrip(t *testing.T) {
	for _, tc := range toggleCases() {
		t.Run(tc.name, func(t *testing.T) {
			c := loadDefault(t)
			// Сначала включаем, затем выключаем, затем снова включаем:
			// повторные вызовы идемпотентны, текст читается после перезагрузки.
			for _, step := range []struct {
				on   bool
				want string
			}{{true, tc.on}, {true, tc.on}, {false, tc.off}, {false, tc.off}, {true, tc.on}} {
				if err := tc.set(c, step.on); err != nil {
					t.Fatalf("set(%v): %v", step.on, err)
				}
				if got := tc.text(c); got != step.want {
					t.Fatalf("после set(%v): %q, want %q", step.on, got, step.want)
				}
				if got := tc.text(reparse(t, c)); got != step.want {
					t.Fatalf("после перезагрузки: %q, want %q", got, step.want)
				}
			}
		})
	}
}

func TestToggleOffRestoresOriginalText(t *testing.T) {
	for _, tc := range toggleCases() {
		t.Run(tc.name, func(t *testing.T) {
			c := loadDefault(t)
			orig := tc.text(c)
			on := orig == tc.on
			if err := tc.set(c, !on); err != nil {
				t.Fatal(err)
			}
			if err := tc.set(c, on); err != nil {
				t.Fatal(err)
			}
			if got := tc.text(c); got != orig {
				t.Fatalf("после возврата: %q, want %q", got, orig)
			}
		})
	}
}

func TestTogglesWithoutBlocksReturnError(t *testing.T) {
	c := Parse("NFQWS2_PORTS_TCP=\"80,443\"\nNFQWS2_PORTS_UDP=\"443\"\n")
	if err := c.SetFallback(true); err == nil {
		t.Error("SetFallback без блоков должен вернуть ошибку")
	}
	if err := c.SetWireGuard(true); err == nil {
		t.Error("SetWireGuard без блока должен вернуть ошибку")
	}
	if err := c.SetDNSDesync(true); err == nil {
		t.Error("SetDNSDesync без блока должен вернуть ошибку")
	}
	if err := c.SetUDPGames(true); err == nil {
		t.Error("SetUDPGames без блока должен вернуть ошибку")
	}
}

func TestDNSDesyncAndUDPGamesTouchPorts(t *testing.T) {
	c := loadDefault(t)
	if err := c.SetDNSDesync(true); err != nil {
		t.Fatal(err)
	}
	if !CSVContains(c.PortsFor("udp").Full, DNSPorts) {
		t.Errorf("порт %s не добавлен: %q", DNSPorts, c.PortsFor("udp").Full)
	}
	if err := c.SetDNSDesync(false); err != nil {
		t.Fatal(err)
	}
	if CSVContains(c.PortsFor("udp").Full, DNSPorts) {
		t.Errorf("порт %s не убран: %q", DNSPorts, c.PortsFor("udp").Full)
	}
	if err := c.SetUDPGames(true); err != nil {
		t.Fatal(err)
	}
	if !CSVContains(c.PortsFor("udp").Full, UDPGamesPorts) {
		t.Errorf("диапазон %s не добавлен: %q", UDPGamesPorts, c.PortsFor("udp").Full)
	}
	if err := c.SetUDPGames(false); err != nil {
		t.Fatal(err)
	}
	if CSVContains(c.PortsFor("udp").Full, UDPGamesPorts) {
		t.Errorf("диапазон %s не убран: %q", UDPGamesPorts, c.PortsFor("udp").Full)
	}
}

func TestSetHostlistAuto(t *testing.T) {
	c := loadDefault(t)
	if err := c.SetHostlistAuto(true); err != nil {
		t.Fatal(err)
	}
	if !c.HostlistAuto() || !reparse(t, c).HostlistAuto() {
		t.Fatal("hostlist=авто не включился")
	}
	if err := c.SetHostlistAuto(false); err != nil {
		t.Fatal(err)
	}
	if c.HostlistAuto() {
		t.Fatal("hostlist=авто не выключился")
	}
}

func TestSetAutoModeRoundTrip(t *testing.T) {
	c := loadDefault(t)
	orig := c.String()
	if err := c.SetAutoMode(true); err != nil {
		t.Fatal(err)
	}
	if c.AutoModeText() != "включен" {
		t.Fatalf("AutoModeText = %q", c.AutoModeText())
	}
	if c.FallbackText() != "недоступен" {
		t.Errorf("при авторежиме fallback = %q, want недоступен", c.FallbackText())
	}
	if c.String() == orig {
		t.Error("авторежим не изменил конфиг")
	}
	if got := reparse(t, c).AutoModeText(); got != "включен" {
		t.Errorf("после перезагрузки: %q", got)
	}
	if err := c.SetAutoMode(false); err != nil {
		t.Fatal(err)
	}
	if c.AutoModeText() != "выключен" {
		t.Fatalf("AutoModeText = %q", c.AutoModeText())
	}
	// Выключенный авторежим возвращает исходное содержимое.
	if c.String() != orig {
		t.Error("выключение авторежима не вернуло исходный конфиг")
	}
}

func TestSetAutoModeNoMarker(t *testing.T) {
	c := Parse("FOO=1\n")
	if err := c.SetAutoMode(true); err == nil {
		t.Error("без маркера #Z2R_AUTO_MODE ожидалась ошибка")
	}
}

func TestSetAutoModeProfilesSelectiveAndRoundTrip(t *testing.T) {
	c := loadDefault(t)
	orig := c.String()

	if err := c.SetAutoMode(true); err != nil {
		t.Fatal(err)
	}
	if got := FormatAutoProfiles(c.ActiveAutoProfiles()); got != "3,4,9" {
		t.Fatalf("ActiveAutoProfiles default = %q, want 3,4,9", got)
	}
	for _, id := range []string{"1", "2"} {
		b, ok := c.AutoStandardBlock(id)
		if !ok || strings.Contains(b.Text(), "--skip --filter-tcp") {
			t.Errorf("AUTO_STANDARD_%s должен оставаться активным по умолчанию:\n%s", id, b.Text())
		}
		ab, ok := c.AutoBlock(id)
		if !ok || !strings.Contains(ab.Text(), "--skip --filter-tcp") {
			t.Errorf("AUTO_%s должен оставаться с --skip по умолчанию:\n%s", id, ab.Text())
		}
	}
	if b3s, ok := c.AutoStandardBlock("3S"); !ok || !strings.Contains(b3s.Text(), "--skip --filter-tcp") {
		t.Errorf("AUTO_STANDARD_3S должен быть пропущен при авторотации P3:\n%s", b3s.Text())
	}

	if err := c.SetAutoModeProfiles(true, []int{1, 3}); err != nil {
		t.Fatal(err)
	}
	if got := FormatAutoProfiles(c.ActiveAutoProfiles()); got != "1,3" {
		t.Fatalf("ActiveAutoProfiles = %q, want 1,3", got)
	}
	if b1, _ := c.AutoBlock("1"); strings.Contains(b1.Text(), "--skip --filter-tcp") {
		t.Errorf("AUTO_1 не активирован:\n%s", b1.Text())
	}
	if b4, _ := c.AutoBlock("4"); !strings.Contains(b4.Text(), "--skip --filter-tcp") {
		t.Errorf("AUTO_4 должен быть выключен (--skip):\n%s", b4.Text())
	}
	if b4Std, _ := c.AutoStandardBlock("4"); strings.Contains(b4Std.Text(), "--skip --filter-tcp") {
		t.Errorf("AUTO_STANDARD_4 должен снова быть активен:\n%s", b4Std.Text())
	}

	if err := c.SetAutoModeProfiles(false, DefaultAutoProfiles); err != nil {
		t.Fatal(err)
	}
	if c.String() != orig {
		t.Error("возврат к умолчанию и выключение авторотации не восстановило исходный конфиг")
	}
}

func TestSetAutoModeProfilesLegacyInjectsP1P2(t *testing.T) {
	c := loadDefault(t)
	raw := c.String()
	// Удаляем маркер #Z2R_AUTO_PROFILES и блоки AUTO_1/AUTO_2 (имитация старого /opt/zapret2/config).
	b3, ok := c.AutoBlock("3")
	if !ok {
		t.Fatal("AUTO_3 missing in default")
	}
	b1, ok := c.AutoBlock("1")
	if !ok {
		t.Fatal("AUTO_1 missing in default")
	}
	lines := c.Lines()
	stripped := make([]string, 0, len(lines))
	for i, ln := range lines {
		if i >= b1.Begin && i < b3.Begin {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(ln), "#Z2R_AUTO_PROFILES=") {
			continue
		}
		stripped = append(stripped, ln)
	}
	legacy := Parse(strings.Join(stripped, "\n") + "\n")
	if got := FormatAutoProfiles(legacy.AutoModeProfiles()); got != "3,4,9" {
		t.Fatalf("legacy AutoModeProfiles = %q, want 3,4,9 (raw len=%d)", got, len(raw))
	}
	if err := legacy.SetAutoModeProfiles(true, []int{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if got := FormatAutoProfiles(legacy.ActiveAutoProfiles()); got != "1,2,3" {
		t.Fatalf("legacy ActiveAutoProfiles = %q, want 1,2,3", got)
	}
	reparsed := reparse(t, legacy)
	for _, id := range []string{"1", "2"} {
		ab, ok := reparsed.AutoBlock(id)
		if !ok || strings.Contains(ab.Text(), "--skip --filter-tcp") {
			t.Errorf("legacy AUTO_%s не добавлен или не активен:\n%s", id, ab.Text())
		}
	}
}

func TestSetAutoModeUpgradesLegacyParams(t *testing.T) {
	legacyText := strings.Join([]string{
		"#Z2R_AUTO_MODE=0",
		"#Z2R_AUTO_PROFILES=2,3,9",
		"#Z2R_AUTO_2_BEGIN",
		"--skip --filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=2:allow_nohost=1:soft_success_in=0:soft_success_bytes=65536:fails=3:time=60:lock_successes=3:lock_tests=5:lock_rate=0.6",
		"#Z2R_AUTO_2_END",
		"#Z2R_AUTO_3_BEGIN",
		"--skip --filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=3:fails=3:time=60:lock_successes=3:lock_tests=5:lock_rate=0.6",
		"#Z2R_AUTO_3_END",
		"#Z2R_AUTO_9_BEGIN",
		"--skip --filter-tcp=80 --filter-l7=http",
		"--in-range=-s32768 --lua-desync=circular_quality:key=9:fails=3:time=60:lock_successes=3:lock_tests=5:lock_rate=0.6",
		"#Z2R_AUTO_9_END",
		"",
	}, "\n")
	c := Parse(legacyText)
	if err := c.SetAutoMode(true); err != nil {
		t.Fatal(err)
	}
	b2, _ := c.AutoBlock("2")
	if strings.Contains(b2.Text(), ":nld=2") {
		t.Errorf("AUTO_2 не должен получать nld=2:\n%s", b2.Text())
	}
	if !strings.Contains(b2.Text(), ":fails=2:time=120:") || !strings.Contains(b2.Text(), ":lock_successes=2:lock_tests=2:") {
		t.Errorf("AUTO_2 параметры не обновились:\n%s", b2.Text())
	}
	b3, _ := c.AutoBlock("3")
	if !strings.Contains(b3.Text(), ":key=3:nld=2:fails=2:time=120:") || !strings.Contains(b3.Text(), ":lock_successes=2:lock_tests=2:") {
		t.Errorf("AUTO_3 параметры не обновились:\n%s", b3.Text())
	}
	b9, _ := c.AutoBlock("9")
	if !strings.Contains(b9.Text(), ":key=9:nld=2:fails=2:time=120:") || !strings.Contains(b9.Text(), ":lock_successes=2:lock_tests=3:") {
		t.Errorf("AUTO_9 параметры не обновились:\n%s", b9.Text())
	}
}

func TestRSTGuardIgnoresComments(t *testing.T) {
	c := Parse("# rst_guard_locked:key=foo\nX=1\n")
	if got := c.RSTGuardText(); got != "выключен" {
		t.Errorf("закомментированная строка: %q", got)
	}
	c = Parse("  --lua-desync=rst_guard_locked:key=foo\nX=1\n")
	if got := c.RSTGuardText(); got != "включен" {
		t.Errorf("активная строка: %q", got)
	}
	if err := c.SetRSTGuard(false); err != nil {
		t.Fatal(err)
	}
	if got := c.RSTGuardText(); got != "выключен" {
		t.Errorf("после выключения: %q", got)
	}
	got := c.String()
	if !strings.Contains(got, rstGuardOffMarker+"\n  --lua-desync=circular_locked:key=foo\n") {
		t.Errorf("при выключении должен ставиться маркер и circular_locked:\n%s", got)
	}
	if err := c.SetRSTGuard(true); err != nil {
		t.Fatal(err)
	}
	if got := c.RSTGuardText(); got != "включен" {
		t.Errorf("после включения: %q", got)
	}
	if !strings.Contains(c.String(), "  --lua-desync=rst_guard_locked:key=foo\n") || strings.Contains(c.String(), rstGuardOffMarker) {
		t.Errorf("после включения не восстановилась исходная строка:\n%s", c.String())
	}
}

func TestSetRSTGuardPreservesCircularLockedAndRoundTrips(t *testing.T) {
	c := loadDefault(t)
	orig := c.String()
	if err := c.SetRSTGuard(false); err != nil {
		t.Fatal(err)
	}
	if got := c.RSTGuardText(); got != "выключен" {
		t.Fatalf("RSTGuardText = %q, want выключен", got)
	}
	args := strings.Join(c.BuildNfqws2Args(), " ")
	want := "--lua-desync=circular_locked:key=2:allow_nohost=1:exclude_substrings=/opt/zator/lists/netrogat_substrings.txt:payload=tls_client_hello"
	if !strings.Contains(args, want) {
		t.Fatalf("BuildNfqws2Args missing %q:\n%s", want, args)
	}
	if strings.Contains(args, "rst_guard_locked") {
		t.Fatalf("BuildNfqws2Args still contains rst_guard_locked:\n%s", args)
	}
	if err := c.SetRSTGuard(true); err != nil {
		t.Fatal(err)
	}
	if got := c.RSTGuardText(); got != "включен" {
		t.Fatalf("RSTGuardText = %q, want включен", got)
	}
	if c.String() != orig {
		t.Fatal("SetRSTGuard(false) -> SetRSTGuard(true) не вернул исходный config")
	}
}

func TestSetRSTGuardEnablesLegacyCommentedLine(t *testing.T) {
	c := Parse("#--in-range=-s32768 --lua-desync=rst_guard_locked:key=2:payload=tls_client_hello\n")
	if err := c.SetRSTGuard(true); err != nil {
		t.Fatal(err)
	}
	if got := c.RSTGuardText(); got != "включен" {
		t.Fatalf("RSTGuardText = %q, want включен", got)
	}
	if strings.TrimSpace(c.String()) != "--in-range=-s32768 --lua-desync=rst_guard_locked:key=2:payload=tls_client_hello" {
		t.Fatalf("unexpected uncommented config: %q", c.String())
	}
}

func TestSetReasmIsIdempotent(t *testing.T) {
	c := loadDefault(t)
	if err := c.SetReasm(true); err != nil {
		t.Fatal(err)
	}
	once := c.String()
	if err := c.SetReasm(true); err != nil {
		t.Fatal(err)
	}
	if c.String() != once {
		t.Error("повторное включение reasm изменило конфиг")
	}
	if n := strings.Count(c.String(), "--reasm-disable"); n != 1 {
		t.Errorf("--reasm-disable встречается %d раз(а)", n)
	}
	if err := c.SetReasm(false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.String(), "--reasm-disable") {
		t.Error("--reasm-disable не удалён")
	}
}

func TestAddUserPorts(t *testing.T) {
	c := Parse("NFQWS2_PORTS_TCP=\"80,443,2053\"\nNFQWS2_PORTS_UDP=\"443\"\n")
	added, skipped, err := c.AddUserPorts("tcp", []string{"8080", "9000-9100", "443"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(added, []string{"8080", "9000-9100"}) || !reflect.DeepEqual(skipped, []string{"443"}) {
		t.Fatalf("added=%v skipped=%v", added, skipped)
	}
	p := c.PortsFor("tcp")
	if !reflect.DeepEqual(p.User, []string{"8080", "9000-9100"}) || p.Base != "80,443,2053" {
		t.Fatalf("ports = %+v", p)
	}
	if c.PortsText() != "добавлено портов: 2" {
		t.Errorf("PortsText = %q", c.PortsText())
	}
	// Повторное добавление пропускается.
	added, skipped, err = c.AddUserPorts("tcp", []string{"8080"})
	if err != nil || len(added) != 0 || !reflect.DeepEqual(skipped, []string{"8080"}) {
		t.Fatalf("повтор: added=%v skipped=%v err=%v", added, skipped, err)
	}
	if got := reparse(t, c).PortsFor("tcp").User; !reflect.DeepEqual(got, []string{"8080", "9000-9100"}) {
		t.Errorf("после перезагрузки: %v", got)
	}
}

func TestRemoveUserPort(t *testing.T) {
	c := Parse("NFQWS2_PORTS_TCP=\"8080,9000-9100,80,443\"\nNFQWS2_PORTS_UDP=\"443\"\n")
	found, err := c.RemoveUserPort("tcp", "8080")
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if got := c.PortsFor("tcp"); !reflect.DeepEqual(got.User, []string{"9000-9100"}) || got.Base != "80,443" {
		t.Fatalf("ports = %+v", got)
	}
	// Штатный порт не является пользовательским и не удаляется.
	found, err = c.RemoveUserPort("tcp", "443")
	if err != nil || found {
		t.Fatalf("штатный порт: found=%v err=%v", found, err)
	}
	if c.PortsFor("tcp").Base != "80,443" {
		t.Errorf("штатные порты изменены: %q", c.PortsFor("tcp").Full)
	}
	if found, _ := c.RemoveUserPort("tcp", "12345"); found {
		t.Error("несуществующий порт найден")
	}
}

func TestSetPortToken(t *testing.T) {
	c := Parse("NFQWS2_PORTS_UDP=\"443\"\n")
	if err := c.SetPortToken("udp", "53", true); err != nil {
		t.Fatal(err)
	}
	if !CSVContains(c.PortsFor("udp").Full, "53") {
		t.Fatalf("порт не добавлен: %q", c.PortsFor("udp").Full)
	}
	if err := c.SetPortToken("udp", "53", true); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(","+c.PortsFor("udp").Full+",", ",53,"); n != 1 {
		t.Errorf("порт продублирован (%d): %q", n, c.PortsFor("udp").Full)
	}
	if err := c.SetPortToken("udp", "53", false); err != nil {
		t.Fatal(err)
	}
	if CSVContains(c.PortsFor("udp").Full, "53") {
		t.Errorf("порт не убран: %q", c.PortsFor("udp").Full)
	}
}

func TestSetAutoDirectCheck(t *testing.T) {
	c := loadDefault(t)
	if !c.AutoDirectCheck() {
		t.Fatal("AutoDirectCheck должен быть включён по умолчанию")
	}
	for _, id := range []string{"3", "9"} {
		blk, ok := c.AutoBlock(id)
		if !ok || !strings.Contains(blk.Text(), ":direct_first=1") {
			t.Errorf("AUTO_%s должен содержать :direct_first=1:\n%s", id, blk.Text())
		}
	}
	for _, id := range []string{"1", "2", "4"} {
		blk, ok := c.AutoBlock(id)
		if ok && strings.Contains(blk.Text(), ":direct_first=") {
			t.Errorf("AUTO_%s не должен получать :direct_first=:\n%s", id, blk.Text())
		}
	}

	if err := c.SetAutoDirectCheck(false); err != nil {
		t.Fatal(err)
	}
	if c.AutoDirectCheck() {
		t.Error("AutoDirectCheck остался true после выключения")
	}
	reparsed := reparse(t, c)
	if reparsed.AutoDirectCheck() {
		t.Error("AutoDirectCheck не сохранился false после reparse")
	}
	for _, id := range []string{"3", "9"} {
		blk, _ := reparsed.AutoBlock(id)
		if !strings.Contains(blk.Text(), ":direct_first=0") || strings.Contains(blk.Text(), ":direct_first=1") {
			t.Errorf("AUTO_%s должен содержать :direct_first=0:\n%s", id, blk.Text())
		}
	}

	if err := reparsed.SetAutoDirectCheck(true); err != nil {
		t.Fatal(err)
	}
	if !reparsed.AutoDirectCheck() {
		t.Error("AutoDirectCheck не включился обратно")
	}
	for _, id := range []string{"3", "9"} {
		blk, _ := reparsed.AutoBlock(id)
		if n := strings.Count(blk.Text(), ":direct_first=1"); n != 1 {
			t.Errorf("AUTO_%s :direct_first=1 count=%d:\n%s", id, n, blk.Text())
		}
	}

	// Legacy-конфиг без маркера #Z2R_AUTO_DIRECT: включение авторежима добавляет :direct_first=1 в P3 и P9.
	legacy := Parse(strings.Join([]string{
		"#Z2R_AUTO_MODE=0",
		"#Z2R_AUTO_PROFILES=2,3,9",
		"#Z2R_AUTO_2_BEGIN",
		"--skip --filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=2:fails=3:time=60",
		"#Z2R_AUTO_2_END",
		"#Z2R_AUTO_3_BEGIN",
		"--skip --filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=3:fails=3:time=60",
		"#Z2R_AUTO_3_END",
		"#Z2R_AUTO_9_BEGIN",
		"--skip --filter-tcp=80 --filter-l7=http",
		"--in-range=-s32768 --lua-desync=circular_quality:key=9:fails=3:time=60",
		"#Z2R_AUTO_9_END",
		"",
	}, "\n"))
	if !legacy.AutoDirectCheck() {
		t.Error("legacy AutoDirectCheck по умолчанию должен быть true")
	}
	if err := legacy.SetAutoMode(true); err != nil {
		t.Fatal(err)
	}
	b2, _ := legacy.AutoBlock("2")
	if strings.Contains(b2.Text(), ":direct_first=") {
		t.Errorf("legacy AUTO_2 не должен получать :direct_first=:\n%s", b2.Text())
	}
	for _, id := range []string{"3", "9"} {
		blk, _ := legacy.AutoBlock(id)
		if !strings.Contains(blk.Text(), ":direct_first=1") {
			t.Errorf("legacy AUTO_%s не получил :direct_first=1:\n%s", id, blk.Text())
		}
	}
}

func TestEnsureAutoDirectCheck(t *testing.T) {
	legacy := Parse(strings.Join([]string{
		"#Z2R_AUTO_MODE=1",
		"#Z2R_AUTO_PROFILES=3,4,9",
		"#Z2R_AUTO_2_BEGIN",
		"--skip --filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=2:fails=2:time=120",
		"#Z2R_AUTO_2_END",
		"#Z2R_AUTO_3_BEGIN",
		"--filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=3:nld=2:fails=2:time=120",
		"#Z2R_AUTO_3_END",
		"#Z2R_AUTO_4_BEGIN",
		"--filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=4:nld=2:fails=2:time=120",
		"#Z2R_AUTO_4_END",
		"#Z2R_AUTO_9_BEGIN",
		"--filter-tcp=80 --filter-l7=http",
		"--in-range=-s32768 --lua-desync=circular_quality:key=9:nld=2:fails=2:time=120",
		"#Z2R_AUTO_9_END",
		"",
	}, "\n"))

	if !legacy.EnsureAutoDirectCheck() {
		t.Fatal("первый EnsureAutoDirectCheck должен вернуть changed=true")
	}
	if legacy.EnsureAutoDirectCheck() {
		t.Fatal("повторный EnsureAutoDirectCheck должен вернуть changed=false")
	}
	if !strings.Contains(legacy.String(), "#Z2R_AUTO_DIRECT=1") {
		t.Errorf("отсутствует маркер #Z2R_AUTO_DIRECT=1:\n%s", legacy.String())
	}
	for _, id := range []string{"3", "9"} {
		blk, _ := legacy.AutoBlock(id)
		if !strings.Contains(blk.Text(), ":direct_first=1") {
			t.Errorf("AUTO_%s не получил :direct_first=1:\n%s", id, blk.Text())
		}
	}
	for _, id := range []string{"2", "4"} {
		blk, _ := legacy.AutoBlock(id)
		if strings.Contains(blk.Text(), ":direct_first=") {
			t.Errorf("AUTO_%s не должен получать :direct_first=:\n%s", id, blk.Text())
		}
	}

	disabled := Parse(strings.Join([]string{
		"#Z2R_AUTO_MODE=1",
		"#Z2R_AUTO_DIRECT=0",
		"#Z2R_AUTO_3_BEGIN",
		"--filter-tcp=443 --filter-l7=tls",
		"--in-range=-s32768 --lua-desync=circular_quality:key=3:nld=2:fails=2:time=120",
		"#Z2R_AUTO_3_END",
		"",
	}, "\n"))
	if !disabled.EnsureAutoDirectCheck() {
		t.Fatal("EnsureAutoDirectCheck при #Z2R_AUTO_DIRECT=0 должен прописать :direct_first=0")
	}
	b3, _ := disabled.AutoBlock("3")
	if !strings.Contains(b3.Text(), ":direct_first=0") || strings.Contains(b3.Text(), ":direct_first=1") {
		t.Errorf("AUTO_3 должен получить :direct_first=0:\n%s", b3.Text())
	}
}

func TestAutoBgProbeMarker(t *testing.T) {
	c := Parse("#Z2R_AUTO_MODE=1\n#Z2R_AUTO_PROFILES=3,4,9\n")
	if !c.AutoBgProbe() {
		t.Fatal("AutoBgProbe по умолчанию должен быть true")
	}
	if err := c.SetAutoBgProbeMarker(false); err != nil {
		t.Fatal(err)
	}
	if c.AutoBgProbe() {
		t.Error("AutoBgProbe остался true после выключения")
	}
	reparsed := reparse(t, c)
	if reparsed.AutoBgProbe() {
		t.Error("AutoBgProbe не сохранился false после reparse")
	}
	if !strings.Contains(reparsed.String(), "#Z2R_AUTO_BG_PROBE=0") {
		t.Errorf("отсутствует маркер #Z2R_AUTO_BG_PROBE=0:\n%s", reparsed.String())
	}
	if err := reparsed.SetAutoBgProbeMarker(true); err != nil {
		t.Fatal(err)
	}
	if !reparsed.AutoBgProbe() {
		t.Error("AutoBgProbe не включился обратно")
	}
	if !strings.Contains(reparsed.String(), "#Z2R_AUTO_BG_PROBE=1") {
		t.Errorf("отсутствует маркер #Z2R_AUTO_BG_PROBE=1:\n%s", reparsed.String())
	}
}
