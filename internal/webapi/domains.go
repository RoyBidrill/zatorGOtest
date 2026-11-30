package webapi

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/googlevideo"
	"github.com/AloofLibra/zator/internal/netcheck"
	"github.com/AloofLibra/zator/internal/orchestra"
	"github.com/AloofLibra/zator/internal/paths"
)

const (
	listKindDomain    = "domain"
	listKindSubstring = "substring"

	autoHostlistMsg = "Автосбор списков включён: домены RKN zapret2 определяет автоматически. " +
		"Выключите автосбор в настройках, чтобы пополнять список вручную."
)

// listDef описывает один из четырёх управляемых списков.
type listDef struct {
	name, title, description, kind string
	file                           func(s *Server) string
	custom                         bool
}

var domainLists = map[string]listDef{
	"netrogat": {
		name: "netrogat", title: "Исключения (netrogat.txt)", kind: listKindDomain,
		description: "Домены, исключаемые из обработки zapret2 (--hostlist-exclude).",
		file:        func(s *Server) string { return filepath.Join(s.paths.ListsDir, "netrogat.txt") },
	},
	"custom_rkn": {
		name: "custom_rkn", title: "Свои домены (TLS / QUIC)", kind: listKindDomain, custom: true,
		description: "Персональные стратегии TLS (P3) и QUIC/UDP (P5) для отдельных доменов · файл TCP_Custom.txt.",
		file:        func(s *Server) string { return filepath.Join(s.paths.ExtraStratsDir, "TCP_Custom.txt") },
	},
	"substring": {
		name: "substring", title: "Подстроки RKN (TCP_RKN_domains_by_substring.txt)", kind: listKindSubstring,
		description: "Домены RKN, выбираемые по подстроке имени.",
		file: func(s *Server) string {
			return filepath.Join(s.paths.ExtraStratsDir, "TCP_RKN_domains_by_substring.txt")
		},
	},
	"netrogat_substring": {
		name: "netrogat_substring", title: "Исключения-подстроки (netrogat_substrings.txt)", kind: listKindSubstring,
		description: "Подстроки имени, исключаемые из обработки (Lua exclude_substrings).",
		file:        func(s *Server) string { return filepath.Join(s.paths.ListsDir, "netrogat_substrings.txt") },
	},
	"googlevideo": {
		name: "googlevideo", title: "автосбор Googlevideo", kind: listKindDomain,
		description: "Media CDN YouTube: ^rr\\d+---sn-[a-z0-9-]+\\.googlevideo\\.com$ (SNI + DNS). Файл lists/googlevideo-hosts.txt.",
		file:        func(s *Server) string { return s.paths.GooglevideoHostsFile() },
	},
}

func googlevideoNormalize(v string) (string, bool) {
	return googlevideo.ParseHostInput(v)
}

// normalizeDomain приводит ввод к имени хоста: убирает схему, путь, порт,
// ведущие «*.»/«.» и хвостовую точку; результат в нижнем регистре.
func normalizeDomain(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndex(v, "@"); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndex(v, ":"); i >= 0 {
		if _, err := strconv.Atoi(v[i+1:]); err == nil {
			v = v[:i]
		}
	}
	v = strings.TrimPrefix(v, "*.")
	v = strings.Trim(v, ".")
	if !strings.Contains(v, ".") || !netcheck.ValidDomain(v) {
		return "", false
	}
	return v, true
}

// listNormalize нормализует значение по виду списка.
func (d listDef) normalize(v string) (string, error) {
	v = strings.TrimSpace(v)
	if d.kind == listKindSubstring {
		if v == "" {
			return "", errf(http.StatusBadRequest, "Пустая подстрока")
		}
		return v, nil
	}
	if v == "" {
		return "", errf(http.StatusBadRequest, "Не указан домен")
	}
	if d.name == "googlevideo" {
		n, ok := googlevideoNormalize(v)
		if !ok {
			return "", errf(http.StatusBadRequest, "Нужен media CDN host rrN---sn-….googlevideo.com: "+v)
		}
		return n, nil
	}
	n, ok := normalizeDomain(v)
	if !ok {
		return "", errf(http.StatusBadRequest, "Некорректный домен: "+v)
	}
	return n, nil
}

func readListLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

func writeListLines(path string, lines []string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data := ""
	if len(lines) > 0 {
		data = strings.Join(lines, "\n") + "\n"
	}
	return fsutil.AtomicWriteFile(path, []byte(data), 0o644)
}

func isEntry(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return "", false
	}
	return t, true
}

func listEntries(lines []string) []string {
	var out []string
	for _, ln := range lines {
		if e, ok := isEntry(ln); ok {
			out = append(out, e)
		}
	}
	return out
}

func containsEntry(lines []string, v string) bool {
	for _, e := range listEntries(lines) {
		if e == v {
			return true
		}
	}
	return false
}

// customRknRestore возвращает в TCP_Custom домены, оставшиеся только в locked.tsv.
func restoreCustomRkn(path string, lines []string, recs []orchestra.Record) ([]string, bool) {
	seen := make(map[string]struct{}, len(lines))
	for _, line := range listEntries(lines) {
		seen[line] = struct{}{}
	}
	changed := false
	for _, r := range recs {
		if !orchestra.IsCustomDomain(r.Profile) {
			continue
		}
		if _, ok := seen[r.Profile]; ok {
			continue
		}
		seen[r.Profile] = struct{}{}
		lines = append(lines, r.Profile)
		changed = true
	}
	if changed {
		_ = writeListLines(path, lines)
	}
	return lines, changed
}

func (s *Server) customMax() int {
	cfg, _ := s.readConfig()
	if n := cfg.ProfileMaxStrategyOrDefault(3); n > 0 {
		return n
	}
	return 19
}

func (s *Server) customUDPMax() int {
	cfg, _ := s.readConfig()
	if n := cfg.ProfileMaxStrategyOrDefault(5); n > 0 {
		return n
	}
	return 32
}

// --- GET ---

func (s *Server) domainsList(d listDef, scope string) (map[string]any, error) {
	if d.name == "googlevideo" {
		return s.googlevideoList(d)
	}
	path := d.file(s)
	lines, err := readListLines(path)
	if err != nil {
		return nil, err
	}
	var locks []orchestra.Record
	if d.custom {
		locks, err = s.store.ListLocks(scope)
		if err != nil {
			locks = nil
		}
		restoreLocks := locks
		if scope != orchestra.ScopeDefault {
			restoreLocks, _ = s.store.ListLocks(orchestra.ScopeDefault)
		}
		lines, _ = restoreCustomRkn(path, lines, restoreLocks)
	}
	strategies := make(map[string]orchestra.Strategy, len(locks))
	udpStrategies := make(map[string]orchestra.Strategy, len(locks))
	for _, lock := range locks {
		if !orchestra.IsCustomDomain(lock.Profile) {
			continue
		}
		switch lock.Proto {
		case orchestra.ProtoTLS:
			if current, ok := strategies[lock.Profile]; ok && current != lock.Strategy {
				strategies[lock.Profile] = orchestra.StrategyAuto
			} else if !ok {
				strategies[lock.Profile] = lock.Strategy
			}
		case orchestra.ProtoUDP:
			if current, ok := udpStrategies[lock.Profile]; ok && current != lock.Strategy {
				udpStrategies[lock.Profile] = orchestra.StrategyAuto
			} else if !ok {
				udpStrategies[lock.Profile] = lock.Strategy
			}
		}
	}
	items := []map[string]any{}
	for _, e := range listEntries(lines) {
		item := map[string]any{"value": e}
		if d.custom {
			n := 0
			key := strings.ToLower(e)
			if st, ok := strategies[key]; ok && !st.IsAuto() {
				n = int(st)
			}
			item["strategy"] = n
			var udpPtr *int
			if st, ok := udpStrategies[key]; ok && !st.IsAuto() {
				v := int(st)
				udpPtr = &v
			}
			item["udp_strategy"] = udpPtr
		}
		items = append(items, item)
	}
	max := 0
	maxUDP := 0
	if d.custom {
		max = s.customMax()
		maxUDP = s.customUDPMax()
	}
	return map[string]any{
		"list": d.name, "title": d.title, "description": d.description, "kind": d.kind,
		"is_custom_rkn": d.custom, "max_strategy": max, "max_udp_strategy": maxUDP, "items": items,
	}, nil
}

func (s *Server) googlevideoList(d listDef) (map[string]any, error) {
	_, _ = s.app.SyncGooglevideoHosts()
	hosts, err := s.app.GooglevideoHosts().List()
	if err != nil {
		return nil, err
	}
	byHost := indexGooglevideoLocalRows(s.app.GooglevideoCollector().Local())
	items := make([]map[string]any, 0, len(hosts))
	for _, h := range hosts {
		item := map[string]any{"value": h, "source": "file"}
		if r, ok := byHost[h]; ok {
			item["ip"] = r.IP
			if r.Observed > 0 {
				item["observed_at"] = r.Observed
			}
			item["source"] = "dns"
		}
		items = append(items, item)
	}
	autoLocks := s.googlevideoAutoLocks()
	seed := s.app.GooglevideoSeedStatus()
	return map[string]any{
		"list": d.name, "title": d.title, "description": d.description, "kind": d.kind,
		"is_custom_rkn": false, "max_strategy": 0, "items": items,
		"collection":         s.app.GooglevideoCollectionStatus(),
		"auto_locks":         autoLocks,
		"auto_locks_enabled": s.app.GooglevideoAutoLocksEnabled(),
		"seed": map[string]any{
			"state": seed.State, "host_key": seed.HostKey, "strategy": seed.Strategy,
			"last_host": seed.LastHost, "last_strategy": seed.LastStrat,
			"last_result": seed.LastResult, "last_error": seed.LastError,
			"updated_at": seed.UpdatedAt, "pending": seed.Pending,
		},
	}, nil
}

func indexGooglevideoLocalRows(rows []googlevideo.LocalRow) map[string]googlevideo.LocalRow {
	byHost := make(map[string]googlevideo.LocalRow, len(rows))
	for _, row := range rows {
		host, ok := googlevideo.NormalizeHostname(row.Host)
		if !ok {
			continue
		}
		row.Host = host
		prev, exists := byHost[host]
		if !exists || row.Observed >= prev.Observed {
			byHost[host] = row
		}
	}
	return byHost
}

// googlevideoAutoLocks читает выученные sn→strat для профиля 2 (live + state backup).
func (s *Server) googlevideoAutoLocks() []map[string]any {
	live, _ := googlevideo.ParseAutoLockedTSV(paths.LiveAutoLockedTSV())
	backup, _ := googlevideo.ParseAutoLockedTSV(s.paths.AutoLockedTSV)
	merged := googlevideo.FilterAskey(googlevideo.MergeAutoLocked(live, backup), "2")
	sort.Slice(merged, func(i, j int) bool {
		if merged[i].Host != merged[j].Host {
			return merged[i].Host < merged[j].Host
		}
		return merged[i].Scope < merged[j].Scope
	})
	out := make([]map[string]any, 0, len(merged))
	for _, l := range merged {
		src := l.Source
		if src == "" {
			src = googlevideo.SourceLearned
		}
		out = append(out, map[string]any{
			"host": l.Host, "strategy": l.Strategy, "scope": l.Scope, "askey": l.Askey,
			"source": src,
		})
	}
	return out
}

// GET|POST /cgi-bin/domains.cgi
func (s *Server) handleDomains(w http.ResponseWriter, r *http.Request, p params) {
	if !requireMethod(w, r, http.MethodGet, http.MethodPost) {
		return
	}
	d, ok := domainLists[p.Get("list")]
	if !ok {
		writeError(w, http.StatusBadRequest, "Неизвестный список")
		return
	}
	scope, err := scopeParam(p)
	if err != nil {
		writeErr(w, err)
		return
	}
	s.listMu.Lock()
	defer s.listMu.Unlock()
	if r.Method == http.MethodGet {
		v, err := s.domainsList(d, scope)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Не удалось прочитать список: "+err.Error())
			return
		}
		writeJSON(w, http.StatusOK, v)
		return
	}
	out, err := s.domainsAction(r, d, p, scope)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// autoGuard запрещает ручное пополнение RKN-списков при hostlist=авто.
func (s *Server) autoGuard(d listDef) error {
	if d.name != "custom_rkn" && d.name != "substring" {
		return nil
	}
	cfg, _ := s.readConfig()
	if cfg.HostlistAuto() {
		return errf(http.StatusConflict, autoHostlistMsg)
	}
	return nil
}

func (s *Server) checkDomain(r *http.Request, domain string) netcheck.CheckResponse {
	ctx, cancel := s.checkCtx(r)
	defer cancel()
	res := s.checker.CheckTarget(ctx, domain, "https://"+domain+"/")
	return netcheck.CheckResponse{Results: []netcheck.TargetResult{res}}
}

func (s *Server) domainsAction(r *http.Request, d listDef, p params, scope string) (map[string]any, error) {
	if d.name == "googlevideo" {
		return s.googlevideoAction(p)
	}
	path := d.file(s)
	action := p.Get("action")
	lines, err := readListLines(path)
	if err != nil {
		return nil, errf(http.StatusInternalServerError, "Не удалось прочитать список: "+err.Error())
	}
	if d.custom {
		if locks, err := s.store.ListLocks(orchestra.ScopeDefault); err == nil {
			lines, _ = restoreCustomRkn(path, lines, locks)
		}
	}
	save := func(l []string) error {
		if err := writeListLines(path, l); err != nil {
			return errf(http.StatusInternalServerError, "Не удалось записать список: "+err.Error())
		}
		return nil
	}

	switch action {
	case "add":
		value, err := d.normalize(p.Get("domain"))
		if err != nil {
			return nil, err
		}
		if err := s.autoGuard(d); err != nil {
			return nil, err
		}
		if containsEntry(lines, value) {
			out := map[string]any{"ok": true, "duplicate": true}
			if d.custom {
				out["check"] = s.checkDomain(r, value)
			}
			return out, nil
		}
		if err := save(append(lines, value)); err != nil {
			return nil, err
		}
		out := map[string]any{"ok": true, "duplicate": false}
		if d.custom {
			out["check"] = s.checkDomain(r, value)
		}
		return out, nil

	case "remove":
		if err := s.autoGuard(d); err != nil {
			return nil, err
		}
		value, err := d.normalize(p.Get("domain"))
		if err != nil {
			return nil, err
		}
		var keep []string
		for _, ln := range lines {
			if e, ok := isEntry(ln); ok && e == value {
				continue
			}
			keep = append(keep, ln)
		}
		if err := save(keep); err != nil {
			return nil, err
		}
		out := map[string]any{"ok": true}
		if d.custom {
			var failed []string
			for _, proto := range []string{"tls", "udp"} {
				if err := s.store.ClearEverywhere(value, proto); err != nil {
					failed = append(failed, proto+": "+err.Error())
				}
			}
			if len(failed) > 0 {
				out["warning"] = "Домен удалён из списка, но лок стратегии не снят: " + strings.Join(failed, "; ")
			}
		}
		return out, nil

	case "rename":
		if err := s.autoGuard(d); err != nil {
			return nil, err
		}
		old, err := d.normalize(p.Get("domain"))
		if err != nil {
			return nil, err
		}
		next, err := d.normalize(p.Get("new_domain"))
		if err != nil {
			return nil, err
		}
		if !containsEntry(lines, old) {
			return nil, errf(http.StatusBadRequest, "Записи нет в списке")
		}
		if old == next {
			return map[string]any{"ok": true, "domain": old}, nil
		}
		if containsEntry(lines, next) {
			return nil, errf(http.StatusConflict, "Запись "+next+" уже есть в списке")
		}
		out := make([]string, len(lines))
		for i, ln := range lines {
			if e, ok := isEntry(ln); ok && e == old {
				out[i] = next
			} else {
				out[i] = ln
			}
		}
		if err := save(out); err != nil {
			return nil, err
		}
		if d.custom {
			if err := s.renameLocks(old, next); err != nil {
				_ = save(lines) // откат имени в списке — лок не перенесён
				return nil, errf(http.StatusInternalServerError, "Не удалось перенести стратегию домена: "+err.Error())
			}
		}
		return map[string]any{"ok": true, "domain": next}, nil

	case "import":
		if err := s.autoGuard(d); err != nil {
			return nil, err
		}
		return s.importDomains(d, p.Raw("domain"), lines, save)

	case "clear":
		if err := s.autoGuard(d); err != nil {
			return nil, err
		}
		entries := listEntries(lines)
		if err := save(nil); err != nil {
			return nil, err
		}
		out := map[string]any{"ok": true, "cleared": len(entries)}
		if d.custom {
			var failed int
			for _, e := range entries {
				for _, proto := range []string{"tls", "udp"} {
					if err := s.store.ClearEverywhere(e, proto); err != nil {
						failed++
					}
				}
			}
			if failed > 0 {
				out["warning"] = fmt.Sprintf("Список очищен, но не снято локов: %d", failed)
			}
		}
		return out, nil

	case "set_strategy":
		if !d.custom {
			return nil, errf(http.StatusBadRequest, "Стратегия применяется только к TCP_Custom")
		}
		domain, err := d.normalize(p.Get("domain"))
		if err != nil {
			return nil, err
		}
		proto := strings.ToLower(p.Get("proto"))
		if proto == "" {
			proto = "tls"
		}
		if proto != "tls" && proto != "udp" {
			return nil, errf(http.StatusBadRequest, "Некорректный протокол: "+proto)
		}
		raw := p.Get("strategy")
		if !strategyRe.MatchString(raw) {
			return nil, errf(http.StatusBadRequest, "Некорректная стратегия")
		}
		if !containsEntry(lines, domain) {
			return nil, errf(http.StatusBadRequest, "Домена нет в списке")
		}
		n, _ := strconv.Atoi(raw)
		if proto == "udp" {
			maxUDP := s.customUDPMax()
			if n < 0 || n > maxUDP {
				return nil, errf(http.StatusBadRequest, fmt.Sprintf("Стратегия вне диапазона (0..%d)", maxUDP))
			}
			if err := s.store.SetLock(scope, domain, "udp", orchestra.Strategy(n)); err != nil {
				return nil, errf(http.StatusInternalServerError, "Не удалось сохранить стратегию: "+err.Error())
			}
			return map[string]any{"ok": true, "proto": "udp", "udp_strategy": n}, nil
		}
		max := s.customMax()
		if n < 1 || n > max {
			return nil, errf(http.StatusBadRequest, fmt.Sprintf("Стратегия вне диапазона (1..%d)", max))
		}
		if err := s.store.SetLock(scope, domain, "tls", orchestra.Strategy(n)); err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось сохранить стратегию: "+err.Error())
		}
		return map[string]any{"ok": true, "strategy": n, "check": s.checkDomain(r, domain)}, nil

	case "clear_strategy":
		if !d.custom {
			return nil, errf(http.StatusBadRequest, "Стратегия применяется только к TCP_Custom")
		}
		domain, err := d.normalize(p.Get("domain"))
		if err != nil {
			return nil, err
		}
		proto := strings.ToLower(p.Get("proto"))
		if proto == "" {
			proto = "tls"
		}
		if proto != "tls" && proto != "udp" {
			return nil, errf(http.StatusBadRequest, "Некорректный протокол: "+proto)
		}
		if err := s.store.ClearLock(scope, domain, proto); err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось сбросить стратегию: "+err.Error())
		}
		return map[string]any{"ok": true, "proto": proto}, nil

	case "check":
		if !d.custom {
			return nil, errf(http.StatusBadRequest, "Проверка применяется только к TCP_Custom")
		}
		domain, err := d.normalize(p.Get("domain"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "check": s.checkDomain(r, domain)}, nil
	}
	return nil, errf(http.StatusBadRequest, "Неизвестное действие: "+action)
}

func (s *Server) importDomains(d listDef, raw string, lines []string, save func([]string) error) (map[string]any, error) {
	added, dups, skipped := 0, 0, 0
	known := make(map[string]struct{}, len(lines))
	for _, entry := range listEntries(lines) {
		known[entry] = struct{}{}
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == '\t' || r == ' ' || r == ',' || r == ';'
	})
	for _, field := range fields {
		if strings.HasPrefix(field, "#") {
			continue
		}
		value, err := d.normalize(field)
		if err != nil {
			skipped++
			continue
		}
		if _, ok := known[value]; ok {
			dups++
			continue
		}
		known[value] = struct{}{}
		lines = append(lines, value)
		added++
	}
	if added > 0 {
		if err := save(lines); err != nil {
			return nil, err
		}
	}
	return map[string]any{"ok": true, "added": added, "duplicates": dups, "skipped": skipped}, nil
}

func (s *Server) googlevideoAction(p params) (map[string]any, error) {
	h := s.app.GooglevideoHosts()
	switch p.Get("action") {
	case "refresh":
		n, err := s.app.SyncGooglevideoHosts()
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось обновить список: "+err.Error())
		}
		return map[string]any{"ok": true, "added": n}, nil
	case "refresh_ips":
		force := p.Get("force") == "1" || strings.EqualFold(p.Get("force"), "true")
		ctx := context.Background()
		res, err := s.app.RefreshGooglevideoIPv4(ctx, force)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось обновить googlevideo-ipv4: "+err.Error())
		}
		sniAdded, _ := s.app.SyncGooglevideoHosts()
		sniRes, _ := s.app.ResolveGooglevideoHosts(ctx, force)
		return map[string]any{
			"ok": true, "status": res.Status, "count": res.Count, "generated": res.Generated,
			"sni_hosts_added": sniAdded, "sni_resolved_ips": sniRes.Resolved, "local_ips": len(sniRes.LiveIPs),
		}, nil
	case "remove_auto_lock":
		rawHost := p.Get("host")
		if rawHost == "" {
			rawHost = p.Get("domain")
		}
		host, ok := googlevideo.ValidAutoLockHostKey(rawHost)
		if !ok {
			return nil, errf(http.StatusBadRequest, "Некорректный POP-ключ автолока")
		}
		scope, err := scopeParam(p)
		if err != nil {
			return nil, err
		}
		removed, err := s.app.RemoveGooglevideoAutoLock(scope, host)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось снять автолок: "+err.Error())
		}
		return map[string]any{"ok": true, "removed": removed}, nil
	case "clear_auto_locks":
		lockScope := ""
		if raw := strings.TrimSpace(p.Get("lock_scope")); raw != "" {
			sc := strings.ToLower(raw)
			if !orchestra.ValidScope(sc) {
				return nil, errf(http.StatusBadRequest, "Некорректный scope: "+raw)
			}
			lockScope = sc
		}
		removed, err := s.app.ClearGooglevideoAutoLocks(lockScope)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось сбросить автолоки: "+err.Error())
		}
		return map[string]any{"ok": true, "removed": removed}, nil
	case "set_auto_locks_enabled":
		raw := strings.TrimSpace(p.Get("value"))
		var enabled bool
		switch strings.ToLower(raw) {
		case "1", "true":
			enabled = true
		case "0", "false":
			enabled = false
		default:
			return nil, errf(http.StatusBadRequest, "Некорректное значение: "+raw)
		}
		if err := s.app.SetGooglevideoAutoLocksEnabled(enabled); err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось переключить POP-автолоки: "+err.Error())
		}
		return map[string]any{"ok": true, "auto_locks_enabled": enabled}, nil
	case "add":
		host, ok := googlevideoNormalize(p.Get("domain"))
		if !ok {
			return nil, errf(http.StatusBadRequest, "Нужен media CDN host rrN---sn-….googlevideo.com: "+p.Get("domain"))
		}
		added, aerr := h.Add(host)
		if aerr != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось записать: "+aerr.Error())
		}
		return map[string]any{"ok": true, "duplicate": !added}, nil
	case "remove":
		host, ok := googlevideoNormalize(p.Get("domain"))
		if !ok {
			return nil, errf(http.StatusBadRequest, "Нужен media CDN host rrN---sn-….googlevideo.com: "+p.Get("domain"))
		}
		if _, err := h.Remove(host); err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось удалить: "+err.Error())
		}
		return map[string]any{"ok": true}, nil
	case "clear":
		if err := h.Clear(); err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось очистить: "+err.Error())
		}
		return map[string]any{"ok": true}, nil
	case "import":
		raw := p.Get("domain")
		var lines []string
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ';'
		}) {
			lines = append(lines, strings.TrimSpace(part))
		}
		n, err := h.MergeFrom(lines)
		if err != nil {
			return nil, errf(http.StatusInternalServerError, "Не удалось импортировать: "+err.Error())
		}
		return map[string]any{"ok": true, "added": n}, nil
	}
	return nil, errf(http.StatusBadRequest, "Неизвестное действие: "+p.Get("action"))
}

// renameLocks переносит фиксации домена (default и per-mark, tls и udp) на новое имя.
// При ошибке SetLock откатывает уже записанные new-локи и не трогает old.
func (s *Server) renameLocks(old, next string) error {
	scopes, err := s.store.ListScopes()
	if err != nil {
		return err
	}
	type moved struct {
		scope string
		proto string
		st    orchestra.Strategy
	}
	var done []moved
	for _, sc := range scopes {
		for _, proto := range []string{"tls", "udp"} {
			st, err := s.store.GetLock(sc, old, proto)
			if err != nil || st.IsAuto() {
				continue
			}
			if err := s.store.SetLock(sc, next, proto, st); err != nil {
				for _, m := range done {
					_ = s.store.ClearLock(m.scope, next, m.proto)
				}
				return err
			}
			done = append(done, moved{scope: sc, proto: proto, st: st})
		}
	}
	for _, proto := range []string{"tls", "udp"} {
		if err := s.store.ClearEverywhere(old, proto); err != nil {
			return err
		}
	}
	return nil
}
