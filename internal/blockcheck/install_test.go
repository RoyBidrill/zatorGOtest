package blockcheck

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AloofLibra/zator/internal/fetch"
	"github.com/AloofLibra/zator/internal/paths"
)

func fastFetchClient() *fetch.Client {
	c := fetch.NewClient()
	c.Retries = 1
	c.RetryDelay = 0
	return c
}

func TestInstallOnlineGitHubAndPreserveZ4R(t *testing.T) {
	root := t.TempDir()
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))
	z4rList := filepath.Join(p.ZapretRoot, "blockcheck2.d", "z4r", "10-list.sh")
	if err := os.MkdirAll(filepath.Dir(z4rList), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(z4rList, []byte("# z4r keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.ZapretRoot, "zator-zapret.version"),
		[]byte("version=1.0.8\nsource=official\narch=linux-mipsel\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bol-van/zapret2/v1.0.8/blockcheck2.sh":
			_, _ = w.Write([]byte("#!/usr/bin/env bash\necho '* SUMMARY'\n"))
		case "/repos/bol-van/zapret2/contents/blockcheck2.d/standard":
			if r.URL.Query().Get("ref") != "v1.0.8" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"name": "def.inc", "type": "file"},
				{"name": "10-base.sh", "type": "file"},
				{"name": "../evil.sh", "type": "file"},
				{"name": "subdir", "type": "dir"},
				{"name": "20-http.sh", "type": "file"},
			})
		case "/bol-van/zapret2/v1.0.8/blockcheck2.d/standard/def.inc":
			_, _ = w.Write([]byte("DESYNC=fake\n"))
		case "/bol-van/zapret2/v1.0.8/blockcheck2.d/standard/10-base.sh":
			_, _ = w.Write([]byte("pktws_check_https_tls12() { return 0; }\n"))
		case "/bol-van/zapret2/v1.0.8/blockcheck2.d/standard/20-http.sh":
			_, _ = w.Write([]byte("pktws_check_http() { return 0; }\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mgr := New(Config{
		Paths:         p,
		FindBash:      func() (string, error) { return "/bin/bash", nil },
		FetchClient:   fastFetchClient(),
		GitHubAPIBase: srv.URL,
		GitHubRawBase: srv.URL,
		PxMirrorBase:  srv.URL + "/px",
		LogDir:        filepath.Join(root, "logs"),
		TempDir:       filepath.Join(root, "tmp"),
	})

	res, err := mgr.Install(context.Background())
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !res.ScriptInstalled || res.StandardFiles != 3 || res.Ref != "v1.0.8" || res.Offline {
		t.Fatalf("unexpected InstallResult: %+v", res)
	}
	if gotDef, err := os.ReadFile(filepath.Join(p.ZapretRoot, "blockcheck2.d", "standard", "def.inc")); err != nil || string(gotDef) != "DESYNC=fake\n" {
		t.Fatalf("def.inc missing or mismatch: %q, %v", gotDef, err)
	}
	gotZ4R, err := os.ReadFile(z4rList)
	if err != nil || string(gotZ4R) != "# z4r keep me\n" {
		t.Fatalf("z4r file altered or removed: %q, %v", gotZ4R, err)
	}
	if _, err := os.Stat(filepath.Join(p.ZapretRoot, "evil.sh")); !os.IsNotExist(err) {
		t.Fatal("unsafe filename ../evil.sh must be skipped")
	}

	st := mgr.Status()
	if !st.Installed || !st.StandardReady || !st.BashFound {
		t.Fatalf("unexpected Status after install: %+v", st)
	}
}

func TestInstallOnlineFallbackToPxMirrorWhenGitHubBlocked(t *testing.T) {
	root := t.TempDir()
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/repos/"):
			http.Error(w, "rate limit", http.StatusForbidden)
		case r.URL.Path == "/bol-van/zapret2/master/blockcheck2.sh":
			http.Error(w, "blocked", http.StatusBadGateway)
		case r.URL.Path == "/px/plain/blockcheck2.sh":
			_, _ = w.Write([]byte("#!/bin/bash\necho ok\n"))
		case r.URL.Path == "/px/tree/blockcheck2.d/standard":
			_, _ = w.Write([]byte(`<a href="/zapret2/tree/blockcheck2.d/standard/def.inc?h=master">def.inc</a>
<a href="/zapret2/tree/blockcheck2.d/standard/10-mirror.sh?h=master">10-mirror.sh</a>
<a href="/zapret2/tree/blockcheck2.d/standard/../bad.sh?h=master">bad</a>`))
		case r.URL.Path == "/px/plain/blockcheck2.d/standard/def.inc":
			_, _ = w.Write([]byte("# mirror def.inc\n"))
		case r.URL.Path == "/px/plain/blockcheck2.d/standard/10-mirror.sh":
			_, _ = w.Write([]byte("# mirror module\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mgr := New(Config{
		Paths:         p,
		FetchClient:   fastFetchClient(),
		GitHubAPIBase: srv.URL,
		GitHubRawBase: srv.URL,
		PxMirrorBase:  srv.URL + "/px",
		LogDir:        filepath.Join(root, "logs"),
		TempDir:       filepath.Join(root, "tmp"),
	})

	res, err := mgr.Install(context.Background())
	if err != nil {
		t.Fatalf("Install via mirror fallback failed: %v", err)
	}
	if !res.ScriptInstalled || res.StandardFiles != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !mgr.Status().StandardReady {
		t.Fatal("expected StandardReady=true after mirror install with def.inc")
	}
	got, err := os.ReadFile(filepath.Join(p.ZapretRoot, "blockcheck2.d", "standard", "10-mirror.sh"))
	if err != nil || string(got) != "# mirror module\n" {
		t.Fatalf("mirror module mismatch: %q, %v", got, err)
	}
}

func TestInstallOfflineFromVendorArchive(t *testing.T) {
	root := t.TempDir()
	vendorDir := filepath.Join(root, "vendor")
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := paths.New(filepath.Join(root, "zator"), filepath.Join(root, "zapret2"))
	if err := os.MkdirAll(p.ZapretRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.ZapretRoot, "zator-zapret.version"),
		[]byte("version=1.0.9\nsource=fork\narch=linux-arm64\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, item := range []struct {
		name string
		body string
		mode int64
	}{
		{"zapret2-v1.0.9/blockcheck2.sh", "#!/bin/sh\necho archive\n", 0o755},
		{"zapret2-v1.0.9/blockcheck2.d/standard/def.inc", "# archive def.inc\n", 0o644},
		{"zapret2-v1.0.9/blockcheck2.d/standard/10-arch.sh", "# archive std\n", 0o755},
		{"zapret2-v1.0.9/blockcheck2.d/z4r/10-list.sh", "# should ignore z4r inside archive\n", 0o644},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: item.name, Typeflag: tar.TypeReg, Mode: item.mode, Size: int64(len(item.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(item.body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()

	if err := os.WriteFile(filepath.Join(vendorDir, "zapret2-v1.0.9.tar.gz"), buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	z4rFile := filepath.Join(p.ZapretRoot, "blockcheck2.d", "z4r", "10-list.sh")
	_ = os.MkdirAll(filepath.Dir(z4rFile), 0o755)
	_ = os.WriteFile(z4rFile, []byte("# existing z4r\n"), 0o644)

	mgr := New(Config{
		Paths:         p,
		VendorDir:     vendorDir,
		GitHubAPIBase: "http://127.0.0.1:1",
		GitHubRawBase: "http://127.0.0.1:1",
		PxMirrorBase:  "http://127.0.0.1:1",
		LogDir:        filepath.Join(root, "logs"),
		TempDir:       filepath.Join(root, "tmp"),
	})

	res, err := mgr.Install(context.Background())
	if err != nil {
		t.Fatalf("offline Install: %v", err)
	}
	if !res.Offline || !res.ScriptInstalled || res.StandardFiles != 2 {
		t.Fatalf("unexpected offline result: %+v", res)
	}
	if gotDef, err := os.ReadFile(filepath.Join(p.ZapretRoot, "blockcheck2.d", "standard", "def.inc")); err != nil || string(gotDef) != "# archive def.inc\n" {
		t.Fatalf("offline def.inc missing: %q, %v", gotDef, err)
	}
	if got, _ := os.ReadFile(z4rFile); string(got) != "# existing z4r\n" {
		t.Fatalf("existing z4r overwritten by archive: %q", got)
	}
}
