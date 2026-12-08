package toolchain

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeBinary is what the test server hands out. If anything ever executed an unverified download,
// this script would create the marker file the checksum test looks for.
const fakeBinary = "#!/bin/sh\ntouch \"$SHIPWISE_TEST_MARKER\"\necho fake-tool\n"

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func tarGz(t *testing.T, entries map[string][]byte, typ byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range entries {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(data)), Typeflag: typ}
		if typ == tar.TypeSymlink {
			hdr.Size, hdr.Linkname = 0, "/etc/passwd"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write(data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type fixture struct {
	m    *Manager
	hits *atomic.Int32
	srv  *httptest.Server
}

// newFixture serves body at /asset over TLS and pins "tool" to it with the given checksum.
func newFixture(t *testing.T, body []byte, status int, kind Kind, checksum string) fixture {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	m := &Manager{
		CacheDir: t.TempDir(),
		Client:   srv.Client(),
		GOOS:     "linux",
		GOARCH:   "amd64",
		Pins: map[string]Pin{"tool": {
			Tool: "tool", Version: "1.0.0", Binary: "tool",
			Assets: map[string]Asset{"linux/amd64": {URL: srv.URL + "/asset", SHA256: checksum, Kind: kind}},
		}},
		LookPath: func(string) (string, error) { return "/usr/bin/tool", nil },
	}
	return fixture{m: m, hits: hits, srv: srv}
}

func plainServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	t.Cleanup(s.Close)
	return s
}

func setURL(f fixture, u string) {
	a := f.m.Pins["tool"].Assets["linux/amd64"]
	a.URL = u
	f.m.Pins["tool"].Assets["linux/amd64"] = a
}

func (f fixture) versionDir() string { return filepath.Join(f.m.CacheDir, "tool", "1.0.0") }

// assertNoFiles proves a failed install left nothing behind: no binary, no sidecar, no temp file.
func assertNoFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("leftover file after failed install: %s", e.Name())
	}
}

func TestEnsureRawDownloadsVerifiesAndReusesCache(t *testing.T) {
	body := []byte(fakeBinary)
	f := newFixture(t, body, http.StatusOK, KindRaw, sum(body))

	path, err := f.m.Ensure(context.Background(), "tool")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(f.versionDir(), "tool") {
		t.Fatalf("path = %s", path)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, body) {
		t.Fatal("installed binary differs from download")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("binary not executable: %v", fi.Mode())
	}

	if _, err := f.m.Ensure(context.Background(), "tool"); err != nil {
		t.Fatal(err)
	}
	if n := f.hits.Load(); n != 1 {
		t.Fatalf("cache not reused: %d downloads", n)
	}
}

func TestEnsureTarGzExtractsOnlyTheBinary(t *testing.T) {
	archive := tarGz(t, map[string][]byte{"tool": []byte(fakeBinary), "LICENSE": []byte("MIT")}, tar.TypeReg)
	f := newFixture(t, archive, http.StatusOK, KindTarGz, sum(archive))

	path, err := f.m.Ensure(context.Background(), "tool")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != fakeBinary {
		t.Fatalf("extracted %q", got)
	}
	entries, _ := os.ReadDir(f.versionDir())
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "tool,tool.sha256" {
		t.Fatalf("cache dir holds %v, want only the binary and its sidecar", names)
	}
}

func TestEnsureChecksumMismatchDeletesAndNeverExecutes(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "executed")
	t.Setenv("SHIPWISE_TEST_MARKER", marker)
	body := []byte(fakeBinary)
	f := newFixture(t, body, http.StatusOK, KindRaw, strings.Repeat("0", 64))

	_, err := f.m.Ensure(context.Background(), "tool")
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("err = %v, want ErrChecksumMismatch", err)
	}
	assertNoFiles(t, f.versionDir())
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("unverified download was executed")
	}
}

func TestEnsureFailurePaths(t *testing.T) {
	good := []byte(fakeBinary)
	cases := []struct {
		name    string
		setup   func(t *testing.T) fixture
		wantErr error
	}{
		{"http 404", func(t *testing.T) fixture {
			return newFixture(t, []byte("not found"), http.StatusNotFound, KindRaw, sum(good))
		}, ErrDownload},
		{"no network", func(t *testing.T) fixture {
			f := newFixture(t, good, http.StatusOK, KindRaw, sum(good))
			f.srv.Close() // connection refused
			return f
		}, ErrDownload},
		{"plain http refused", func(t *testing.T) fixture {
			// A plain-http server that serves the correct bytes: only the scheme check can refuse it.
			f := newFixture(t, good, http.StatusOK, KindRaw, sum(good))
			plain := plainServer(t, good)
			f.m.Client = plain.Client()
			setURL(f, plain.URL+"/asset")
			return f
		}, ErrDownload},
		{"redirect to http refused", func(t *testing.T) fixture {
			plain := plainServer(t, good)
			f := newFixture(t, nil, http.StatusOK, KindRaw, sum(good))
			redir := httptest.NewTLSServer(http.RedirectHandler(plain.URL+"/asset", http.StatusFound))
			t.Cleanup(redir.Close)
			f.m.Client = redir.Client()
			setURL(f, redir.URL+"/asset")
			return f
		}, ErrDownload},
		{"oversized tar entry", func(t *testing.T) fixture {
			a := tarGz(t, map[string][]byte{"tool": bytes.Repeat([]byte("x"), 4096)}, tar.TypeReg)
			f := newFixture(t, a, http.StatusOK, KindTarGz, sum(a))
			f.m.MaxBytes = int64(len(a)) + 1 // the archive fits, the entry inside does not
			return f
		}, ErrTooLarge},
		{"oversized body", func(t *testing.T) fixture {
			f := newFixture(t, good, http.StatusOK, KindRaw, sum(good))
			f.m.MaxBytes = 8
			return f
		}, ErrTooLarge},
		{"unsupported os/arch", func(t *testing.T) fixture {
			f := newFixture(t, good, http.StatusOK, KindRaw, sum(good))
			f.m.GOOS, f.m.GOARCH = "plan9", "mips"
			return f
		}, ErrUnsupportedPlatform},
		{"archive without binary", func(t *testing.T) fixture {
			a := tarGz(t, map[string][]byte{"README": good}, tar.TypeReg)
			return newFixture(t, a, http.StatusOK, KindTarGz, sum(a))
		}, ErrBinaryNotInArchive},
		{"binary only as symlink", func(t *testing.T) fixture {
			a := tarGz(t, map[string][]byte{"tool": nil}, tar.TypeSymlink)
			return newFixture(t, a, http.StatusOK, KindTarGz, sum(a))
		}, ErrBinaryNotInArchive},
		{"verified asset is not gzip", func(t *testing.T) fixture {
			return newFixture(t, good, http.StatusOK, KindTarGz, sum(good))
		}, ErrBinaryNotInArchive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.setup(t)
			path, err := f.m.Ensure(context.Background(), "tool")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if path != "" {
				t.Fatalf("returned path %q on error", path)
			}
			assertNoFiles(t, f.versionDir())
		})
	}
}

func TestEnsureTarTraversalCannotEscape(t *testing.T) {
	// A crafted entry name must never be used as a path. Only the base name is matched.
	archive := tarGz(t, map[string][]byte{"../../../../escaped/tool": []byte(fakeBinary)}, tar.TypeReg)
	f := newFixture(t, archive, http.StatusOK, KindTarGz, sum(archive))
	path, err := f.m.Ensure(context.Background(), "tool")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != f.versionDir() {
		t.Fatalf("binary installed outside cache: %s", path)
	}
	if _, err := os.Stat(filepath.Join(f.m.CacheDir, "..", "escaped")); !os.IsNotExist(err) {
		t.Fatal("archive entry escaped the cache dir")
	}
}

func TestEnsureReinstallsCorruptCache(t *testing.T) {
	body := []byte(fakeBinary)
	f := newFixture(t, body, http.StatusOK, KindRaw, sum(body))
	path, err := f.m.Ensure(context.Background(), "tool")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho tampered\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Ensure(context.Background(), "tool"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, body) {
		t.Fatal("corrupt cache entry was reused")
	}
	if n := f.hits.Load(); n != 2 {
		t.Fatalf("downloads = %d, want 2 (reinstall)", n)
	}
}

func TestEnsurePinChangeInvalidatesCache(t *testing.T) {
	// Same version, new checksum (e.g. upstream re-released): the old binary must not be reused.
	old := []byte(fakeBinary)
	f := newFixture(t, old, http.StatusOK, KindRaw, sum(old))
	if _, err := f.m.Ensure(context.Background(), "tool"); err != nil {
		t.Fatal(err)
	}
	a := f.m.Pins["tool"].Assets["linux/amd64"]
	a.SHA256 = strings.Repeat("a", 64)
	f.m.Pins["tool"].Assets["linux/amd64"] = a
	if _, err := f.m.Ensure(context.Background(), "tool"); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("err = %v, want the old cache rejected and the download re-checked", err)
	}
	if n := f.hits.Load(); n != 2 {
		t.Fatalf("downloads = %d, want 2", n)
	}
}

func TestCachedNeverDeletes(t *testing.T) {
	// Another process may have written the sidecar but not yet renamed its binary into place;
	// cached() must report a miss without removing that process's files.
	dir := t.TempDir()
	final := filepath.Join(dir, "tool")
	asset := Asset{SHA256: sum([]byte(fakeBinary)), Kind: KindRaw}
	side := final + ".sha256"
	if err := os.WriteFile(side, []byte(asset.SHA256+" "+asset.SHA256+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cached(final, asset) {
		t.Fatal("cache hit without a binary")
	}
	if _, err := os.Stat(side); err != nil {
		t.Fatalf("sidecar removed: %v", err)
	}
	if err := os.WriteFile(final, []byte("other"), 0o755); err != nil {
		t.Fatal(err)
	}
	if cached(final, asset) {
		t.Fatal("cache hit on a binary that does not match")
	}
	if _, err := os.Stat(final); err != nil {
		t.Fatalf("binary removed: %v", err)
	}
}

func TestEnsurePathToolsOnlyWithOptIn(t *testing.T) {
	body := []byte(fakeBinary)
	f := newFixture(t, body, http.StatusOK, KindRaw, sum(body))

	path, err := f.m.Ensure(context.Background(), "tool")
	if err != nil || path == "/usr/bin/tool" {
		t.Fatalf("PATH tool trusted without opt-in: %q %v", path, err)
	}

	f.m.UsePath = true
	if path, err = f.m.Ensure(context.Background(), "tool"); err != nil || path != "/usr/bin/tool" {
		t.Fatalf("opt-in ignored: %q %v", path, err)
	}
}

func TestEnsurePathOnlyTool(t *testing.T) {
	// A tool with no verifiable build (semgrep) must never be downloaded, and runs from PATH only
	// with the opt-in; without it the error carries the install hint.
	m := &Manager{
		CacheDir: t.TempDir(),
		Pins:     map[string]Pin{"semgrep": Pins["semgrep"]},
		GOOS:     "linux", GOARCH: "amd64",
		LookPath: func(string) (string, error) { return "/usr/bin/semgrep", nil },
	}
	_, err := m.Ensure(context.Background(), "semgrep")
	if !errors.Is(err, ErrNoVerifiedBuild) || !strings.Contains(err.Error(), "pipx install semgrep") {
		t.Fatalf("err = %v", err)
	}
	m.UsePath = true
	if p, err := m.Ensure(context.Background(), "semgrep"); err != nil || p != "/usr/bin/semgrep" {
		t.Fatalf("opt-in ignored: %q %v", p, err)
	}
	m.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := m.Ensure(context.Background(), "semgrep"); !errors.Is(err, ErrNoVerifiedBuild) {
		t.Fatalf("missing PATH tool: %v", err)
	}
}

func TestEnsureUnknownTool(t *testing.T) {
	f := newFixture(t, nil, http.StatusOK, KindRaw, "")
	if _, err := f.m.Ensure(context.Background(), "nope"); !errors.Is(err, ErrUnknownTool) {
		t.Fatalf("err = %v", err)
	}
}

func TestDefaultReadsOptIn(t *testing.T) {
	t.Setenv(EnvUsePathTools, "")
	m, err := Default()
	if err != nil || m.UsePath {
		t.Fatalf("UsePath on by default: %v %v", m, err)
	}
	if !strings.HasSuffix(m.CacheDir, filepath.Join(".cache", "shipwise", "tools")) {
		t.Fatalf("cache dir %s", m.CacheDir)
	}
	t.Setenv(EnvUsePathTools, "1")
	if m, _ = Default(); !m.UsePath {
		t.Fatal("SHIPWISE_USE_PATH_TOOLS=1 ignored")
	}
}

// TestPinsComplete guards the table itself: every tool covers the four platforms the product
// supports, over https, with a well-formed sha256.
func TestPinsComplete(t *testing.T) {
	for _, tool := range []string{"gitleaks", "osv-scanner", "ruff", "biome"} {
		p, ok := Pins[tool]
		if !ok {
			t.Fatalf("%s not pinned", tool)
		}
		for _, plat := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
			a, ok := p.Assets[plat]
			if !ok {
				t.Errorf("%s: no asset for %s", tool, plat)
				continue
			}
			if !strings.HasPrefix(a.URL, "https://") || !strings.Contains(a.URL, p.Version) {
				t.Errorf("%s %s: bad URL %s", tool, plat, a.URL)
			}
			if b, err := hex.DecodeString(a.SHA256); err != nil || len(b) != 32 || a.SHA256 != strings.ToLower(a.SHA256) {
				t.Errorf("%s %s: bad sha256 %q", tool, plat, a.SHA256)
			}
		}
	}
}
