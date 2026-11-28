package blockcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/AloofLibra/zator/internal/fetch"
	"github.com/AloofLibra/zator/internal/fsutil"
	"github.com/AloofLibra/zator/internal/zapret"
)

const (
	defaultGitHubAPIBase = "https://api.github.com"
	defaultGitHubRawBase = "https://raw.githubusercontent.com"

	maxScriptFileBytes     = 512 << 10
	maxStandardScriptBytes = 256 << 10
	maxAPIListingBytes     = 256 << 10
	maxStandardFiles       = 128
)

var (
	safeStandardFileRe = regexp.MustCompile(`(?i)^[A-Za-z0-9][A-Za-z0-9._-]*\.(sh|inc|in|txt|lua|conf|list|bin)$`)
	cgitHrefRe         = regexp.MustCompile(`(?i)href=['"]([^'"]+)['"]`)
)

// InstallResult — итог установки blockcheck2.sh и пресета standard.
type InstallResult struct {
	ScriptInstalled bool   `json:"script_installed"`
	StandardFiles   int    `json:"standard_files"`
	Source          string `json:"source"`
	Ref             string `json:"ref"`
	Offline         bool   `json:"offline,omitempty"`
	Warning         string `json:"warning,omitempty"`
}

type sourceRef struct {
	owner string
	ref   string
}

// Install загружает (или извлекает из локального архива vendor/) blockcheck2.sh
// и модули blockcheck2.d/standard/*.sh, не затрагивая blockcheck2.d/z4r.
func (m *Manager) Install(ctx context.Context) (InstallResult, error) {
	m.mu.Lock()
	if m.running || m.installing {
		m.mu.Unlock()
		return InstallResult{}, ErrBusy
	}
	m.installing = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.installing = false
		m.updatedAt = m.cfg.Now()
		m.mu.Unlock()
	}()

	zapretRoot := filepath.Clean(m.cfg.Paths.ZapretRoot)
	if err := os.MkdirAll(zapretRoot, 0o755); err != nil {
		return InstallResult{}, fmt.Errorf("не удалось создать каталог zapret2: %w", err)
	}

	var installed *zapret.Installed
	if info, err := zapret.ReadInstalled(zapretRoot); err == nil {
		installed = &info
	}

	stage, err := os.MkdirTemp(zapretRoot, ".bc2-install-*")
	if err != nil {
		return InstallResult{}, fmt.Errorf("не удалось создать временный каталог: %w", err)
	}
	defer os.RemoveAll(stage)

	if archivePath, ok := m.findLocalArchive(zapretRoot, installed); ok {
		res, aerr := m.installFromArchive(archivePath, stage, zapretRoot, installed)
		if aerr == nil {
			return res, nil
		}
	}

	return m.installOnline(ctx, stage, zapretRoot, installed)
}

func (m *Manager) vendorDirs(zapretRoot string) []string {
	raw := []string{
		m.cfg.VendorDir,
		os.Getenv(zapret.EnvVendorDir),
		filepath.Join(filepath.Dir(zapretRoot), "vendor"),
		filepath.Join(zapretRoot, "vendor"),
	}
	var dirs []string
	seen := make(map[string]bool, len(raw))
	for _, d := range raw {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		if !seen[clean] {
			seen[clean] = true
			dirs = append(dirs, clean)
		}
	}
	return dirs
}

func (m *Manager) findLocalArchive(zapretRoot string, installed *zapret.Installed) (string, bool) {
	dirs := m.vendorDirs(zapretRoot)
	if installed != nil && installed.Version != "" {
		exact := zapret.AssetName(installed.Version, false)
		for _, dir := range dirs {
			p := filepath.Join(dir, exact)
			if nonEmptyFile(p) && archiveHasBlockcheck(p) {
				return p, true
			}
		}
	}
	var candidates []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasPrefix(name, "zapret2-") || !strings.HasSuffix(name, ".tar.gz") {
				continue
			}
			if strings.Contains(name, "-openwrt-embedded") {
				continue
			}
			p := filepath.Join(dir, name)
			if nonEmptyFile(p) {
				candidates = append(candidates, p)
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		return filepath.Base(candidates[i]) > filepath.Base(candidates[j])
	})
	for _, p := range candidates {
		if archiveHasBlockcheck(p) {
			return p, true
		}
	}
	return "", false
}

func archiveHasBlockcheck(archivePath string) bool {
	names, err := fetch.ListTarGz(archivePath)
	if err != nil {
		return false
	}
	for _, name := range names {
		if rel, ok := stageRelBlockcheck(name, os.FileMode(0o755)); ok && rel == "blockcheck2.sh" {
			return true
		}
	}
	return false
}

func stageRelBlockcheck(name string, mode os.FileMode) (string, bool) {
	if mode.IsDir() || (!mode.IsRegular() && mode != 0) {
		return "", false
	}
	parts := strings.Split(name, "/")
	if len(parts) > 1 && strings.HasPrefix(parts[0], "zapret2") {
		parts = parts[1:]
	}
	if len(parts) == 1 && parts[0] == "blockcheck2.sh" {
		return "blockcheck2.sh", true
	}
	if len(parts) == 3 && parts[0] == "blockcheck2.d" && parts[1] == "standard" && isSafeStandardFileName(parts[2]) {
		return path.Join("blockcheck2.d", "standard", parts[2]), true
	}
	return "", false
}

func (m *Manager) installFromArchive(archivePath, stage, zapretRoot string, installed *zapret.Installed) (InstallResult, error) {
	stdCount := 0
	err := fetch.SafeUntarFilteredValidated(archivePath, stage, func(name string, mode os.FileMode) (string, bool) {
		if !mode.IsRegular() {
			return "", false
		}
		rel, ok := stageRelBlockcheck(name, mode)
		if !ok {
			return "", false
		}
		if strings.HasPrefix(rel, "blockcheck2.d/standard/") {
			if stdCount >= maxStandardFiles {
				return "", false
			}
			stdCount++
		}
		return rel, true
	})
	if err != nil {
		return InstallResult{}, err
	}

	scriptBytes, err := readBoundedScript(filepath.Join(stage, "blockcheck2.sh"), maxScriptFileBytes, true)
	if err != nil {
		return InstallResult{}, err
	}
	if err := fsutil.AtomicWriteFile(m.ScriptPath(), scriptBytes, 0o755); err != nil {
		return InstallResult{}, fmt.Errorf("не удалось записать blockcheck2.sh: %w", err)
	}

	installedStd := 0
	stdStage := filepath.Join(stage, "blockcheck2.d", "standard")
	if entries, err := os.ReadDir(stdStage); err == nil {
		var validCount int
		for _, e := range entries {
			if e.IsDir() || !isSafeStandardFileName(e.Name()) {
				continue
			}
			fp := filepath.Join(stdStage, e.Name())
			if _, rerr := readBoundedScript(fp, maxStandardScriptBytes, false); rerr == nil {
				_ = os.Chmod(fp, standardFileMode(e.Name()))
				validCount++
			}
		}
		if validCount > 0 {
			if err := replaceStandardDir(stdStage, m.standardDir()); err != nil {
				return InstallResult{}, err
			}
			installedStd = validCount
		}
	}

	ref := "archive"
	if installed != nil && installed.Version != "" {
		ref = "v" + installed.Version
	}
	res := InstallResult{
		ScriptInstalled: true,
		StandardFiles:   installedStd,
		Source:          "file://" + filepath.ToSlash(archivePath),
		Ref:             ref,
		Offline:         true,
	}
	if installedStd == 0 {
		res.Warning = "blockcheck2.sh извлечён из локального архива (пресет z4r готов), но файлы blockcheck2.d/standard в архиве не найдены"
	}
	return res, nil
}

func (m *Manager) installOnline(ctx context.Context, stage, zapretRoot string, installed *zapret.Installed) (InstallResult, error) {
	client := m.resolveFetchClient()
	apiBase := strings.TrimRight(firstNonEmpty(m.cfg.GitHubAPIBase, defaultGitHubAPIBase), "/")
	rawBase := strings.TrimRight(firstNonEmpty(m.cfg.GitHubRawBase, defaultGitHubRawBase), "/")
	pxBase := strings.TrimRight(firstNonEmpty(m.cfg.PxMirrorBase, fetch.PxMirrorBase+"/zapret2"), "/")

	refs := buildSourceRefs(installed)

	// 1. Загружаем blockcheck2.sh (приоритетно с установленной версии/источника, затем bol-van/master и зеркало).
	scriptStage := filepath.Join(stage, "blockcheck2.sh")
	var (
		winningRef  sourceRef
		scriptBytes []byte
		dlErrs      []error
	)
	for _, r := range refs {
		urls := []string{rawGitHubFileURL(rawBase, r.owner, r.ref, "blockcheck2.sh")}
		if pxBase != "" {
			urls = append(urls, fetch.PxRawURL(pxBase, r.ref, "blockcheck2.sh"))
		}
		if err := client.DownloadAny(ctx, urls, scriptStage, ""); err != nil {
			dlErrs = append(dlErrs, err)
			continue
		}
		b, rerr := readBoundedScript(scriptStage, maxScriptFileBytes, true)
		if rerr != nil {
			dlErrs = append(dlErrs, rerr)
			_ = os.Remove(scriptStage)
			continue
		}
		scriptBytes = b
		winningRef = r
		break
	}
	if len(scriptBytes) == 0 {
		return InstallResult{}, fmt.Errorf("не удалось скачать blockcheck2.sh: %w", errors.Join(dlErrs...))
	}
	if err := fsutil.AtomicWriteFile(m.ScriptPath(), scriptBytes, 0o755); err != nil {
		return InstallResult{}, fmt.Errorf("не удалось сохранить blockcheck2.sh: %w", err)
	}

	res := InstallResult{
		ScriptInstalled: true,
		Source:          "https://github.com/" + winningRef.owner + "/zapret2",
		Ref:             winningRef.ref,
	}

	// 2. Пытаемся загрузить модули blockcheck2.d/standard/*.sh (считая уже успешным script).
	stdRefs := prioritizeRef(refs, winningRef)
	httpClient := client.HTTP
	if httpClient == nil {
		httpClient = fetch.NewClient().HTTP
	}

	var (
		names   []string
		listRef sourceRef
		listErr error
	)
	for _, r := range stdRefs {
		found, err := listStandardScripts(ctx, httpClient, apiBase, pxBase, r.owner, r.ref)
		if err == nil && len(found) > 0 {
			names = found
			listRef = r
			break
		}
		if err != nil {
			listErr = err
		}
	}
	if len(names) == 0 {
		if listErr == nil {
			listErr = errors.New("список модулей standard пуст")
		}
		res.Warning = fmt.Sprintf("blockcheck2.sh установлен (пресет z4r готов), но каталог blockcheck2.d/standard не загружен: %v", listErr)
		return res, nil
	}

	stdStage := filepath.Join(stage, "blockcheck2.d", "standard")
	if err := os.MkdirAll(stdStage, 0o755); err != nil {
		res.Warning = fmt.Sprintf("blockcheck2.sh установлен, но не удалось подготовить каталог standard: %v", err)
		return res, nil
	}
	for _, name := range names {
		relPath := "blockcheck2.d/standard/" + name
		urls := []string{rawGitHubFileURL(rawBase, listRef.owner, listRef.ref, relPath)}
		if pxBase != "" {
			urls = append(urls, fetch.PxRawURL(pxBase, listRef.ref, relPath))
		}
		if listRef.owner != "bol-van" || listRef.ref != "master" {
			urls = append(urls, rawGitHubFileURL(rawBase, "bol-van", "master", relPath))
			if pxBase != "" {
				urls = append(urls, fetch.PxRawURL(pxBase, "master", relPath))
			}
		}
		dst := filepath.Join(stdStage, name)
		if err := client.DownloadAny(ctx, urls, dst, ""); err != nil {
			res.Warning = fmt.Sprintf("blockcheck2.sh установлен (пресет z4r готов), но не удалось скачать %s: %v", name, err)
			return res, nil
		}
		if _, err := readBoundedScript(dst, maxStandardScriptBytes, false); err != nil {
			res.Warning = fmt.Sprintf("blockcheck2.sh установлен (пресет z4r готов), но модуль %s повреждён: %v", name, err)
			return res, nil
		}
		_ = os.Chmod(dst, standardFileMode(name))
	}
	if err := os.MkdirAll(filepath.Join(zapretRoot, "blockcheck2.d"), 0o755); err != nil {
		res.Warning = fmt.Sprintf("blockcheck2.sh установлен, но не удалось создать blockcheck2.d: %v", err)
		return res, nil
	}
	if err := replaceStandardDir(stdStage, m.standardDir()); err != nil {
		res.Warning = fmt.Sprintf("blockcheck2.sh установлен, но не удалось обновить blockcheck2.d/standard: %v", err)
		return res, nil
	}
	res.StandardFiles = len(names)
	return res, nil
}

func (m *Manager) resolveFetchClient() *fetch.Client {
	if m.cfg.FetchClient != nil {
		return m.cfg.FetchClient
	}
	return fetch.NewClient()
}

func buildSourceRefs(installed *zapret.Installed) []sourceRef {
	var refs []sourceRef
	if installed != nil && installed.Version != "" {
		owner := installed.Source.Owner()
		if owner == "" {
			owner = zapret.DefaultSource.Owner()
		}
		refs = append(refs, sourceRef{owner: owner, ref: "v" + installed.Version})
	}
	master := sourceRef{owner: zapret.SourceOfficial.Owner(), ref: "master"}
	if len(refs) == 0 || refs[0] != master {
		refs = append(refs, master)
	}
	return refs
}

func prioritizeRef(all []sourceRef, first sourceRef) []sourceRef {
	out := []sourceRef{first}
	for _, r := range all {
		if r != first {
			out = append(out, r)
		}
	}
	return out
}

func rawGitHubFileURL(rawBase, owner, ref, rel string) string {
	return rawBase + "/" + owner + "/zapret2/" + url.PathEscape(ref) + "/" + strings.TrimLeft(rel, "/")
}

func listStandardScripts(ctx context.Context, hc *http.Client, apiBase, pxBase, owner, ref string) ([]string, error) {
	if apiBase != "" {
		apiURL := fmt.Sprintf("%s/repos/%s/zapret2/contents/blockcheck2.d/standard?ref=%s",
			apiBase, url.PathEscape(owner), url.QueryEscape(ref))
		if names, err := fetchGitHubDirNames(ctx, hc, apiURL); err == nil && len(names) > 0 {
			return names, nil
		}
	}
	if pxBase != "" {
		treeURL := strings.TrimRight(pxBase, "/") + "/tree/blockcheck2.d/standard?h=" + url.QueryEscape(ref)
		if names, err := fetchCgitDirNames(ctx, hc, treeURL); err == nil && len(names) > 0 {
			return names, nil
		}
	}
	return nil, errors.New("не удалось получить список файлов blockcheck2.d/standard")
}

func fetchGitHubDirNames(ctx context.Context, hc *http.Client, rawURL string) ([]string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "zator-fetch/1")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIListingBytes))
	if err != nil {
		return nil, err
	}
	var entries []struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var names []string
	for _, e := range entries {
		if e.Type != "file" || !isSafeStandardFileName(e.Name) || seen[e.Name] {
			continue
		}
		seen[e.Name] = true
		names = append(names, e.Name)
		if len(names) >= maxStandardFiles {
			break
		}
	}
	sort.Strings(names)
	return names, nil
}

func fetchCgitDirNames(ctx context.Context, hc *http.Client, rawURL string) ([]string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "zator-fetch/1")

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIListingBytes))
	if err != nil {
		return nil, err
	}
	matches := cgitHrefRe.FindAllStringSubmatch(string(body), -1)
	seen := make(map[string]bool)
	var names []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		rawHref := strings.TrimSpace(m[1])
		if strings.Contains(rawHref, "..") || strings.Contains(rawHref, `\`) {
			continue
		}
		u, perr := url.Parse(rawHref)
		if perr != nil {
			continue
		}
		cleaned := path.Clean(u.Path)
		const marker = "/blockcheck2.d/standard/"
		idx := strings.Index(cleaned, marker)
		if idx < 0 {
			continue
		}
		base := cleaned[idx+len(marker):]
		if !isSafeStandardFileName(base) || seen[base] {
			continue
		}
		seen[base] = true
		names = append(names, base)
		if len(names) >= maxStandardFiles {
			break
		}
	}
	sort.Strings(names)
	return names, nil
}

func isSafeStandardFileName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return false
	}
	return safeStandardFileRe.MatchString(name)
}

func standardFileMode(name string) os.FileMode {
	if strings.HasSuffix(strings.ToLower(name), ".sh") {
		return 0o755
	}
	return 0o644
}

func readBoundedScript(path string, maxBytes int64, requireShebang bool) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxBytes {
		return nil, fmt.Errorf("некорректный размер файла %s (%d байт)", filepath.Base(path), st.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) == 0 || int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("некорректный размер содержимого %s", filepath.Base(path))
	}
	if requireShebang && !bytes.HasPrefix(data, []byte("#!")) {
		return nil, fmt.Errorf("файл %s не начинается с #!", filepath.Base(path))
	}
	return data, nil
}

func replaceStandardDir(srcDir, dstDir string) error {
	if err := os.MkdirAll(filepath.Dir(dstDir), 0o755); err != nil {
		return err
	}
	if err := os.RemoveAll(dstDir); err != nil {
		return err
	}
	if err := os.Rename(srcDir, dstDir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if rerr != nil {
			return rerr
		}
		if werr := fsutil.AtomicWriteFile(filepath.Join(dstDir, e.Name()), data, standardFileMode(e.Name())); werr != nil {
			return werr
		}
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
