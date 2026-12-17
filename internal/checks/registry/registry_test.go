package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func offlineCtx() context.Context {
	return engine.WithScanOptions(context.Background(), engine.ScanOptions{Offline: true})
}

func onlineCtx() context.Context {
	return engine.WithScanOptions(context.Background(), engine.ScanOptions{Offline: false})
}

// fakeRegistry serves npm and PyPI existence checks. Known packages return 200, everything else
// 404; failing packages return 500.
type fakeRegistry struct {
	mu       sync.Mutex
	known    map[string]bool
	failing  map[string]bool
	requests []string
	srv      *httptest.Server
}

func newFakeRegistry(t *testing.T, known ...string) *fakeRegistry {
	t.Helper()
	f := &fakeRegistry{known: map[string]bool{}, failing: map[string]bool{}}
	for _, k := range known {
		f.known[k] = true
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		f.mu.Lock()
		f.requests = append(f.requests, p)
		f.mu.Unlock()
		name := ""
		switch {
		case strings.HasPrefix(p, "/pypi/"):
			name = strings.TrimSuffix(strings.TrimPrefix(p, "/pypi/"), "/json")
		default:
			name = strings.TrimPrefix(p, "/")
		}
		f.mu.Lock()
		fail := f.failing[name]
		ok := f.known[name]
		f.mu.Unlock()
		switch {
		case fail:
			http.Error(w, "boom", http.StatusInternalServerError)
		case ok:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) check() *Check {
	return &Check{Client: f.srv.Client(), NPMBase: f.srv.URL, PyPIBase: f.srv.URL}
}

func (f *fakeRegistry) saw(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.requests {
		if strings.Contains(r, substr) {
			return true
		}
	}
	return false
}

func TestOfflineDoesNotTouchNetworkAndIsNotChecked(t *testing.T) {
	f := newFakeRegistry(t, "next", "express")
	dir := writeFiles(t, map[string]string{
		"package.json": `{"dependencies":{"next":"14.1.0","express":"4.21.2"}}`,
	})
	c := f.check()
	if !c.Applies(engine.Project{Root: dir}) {
		t.Fatal("Applies should be true with a package.json")
	}
	res := c.Scan(offlineCtx(), engine.Project{Root: dir})
	if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "--online") {
		t.Fatalf("result = %s %q", res.Status, res.Reason)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings in offline mode: %+v", res.Findings)
	}
	if len(f.requests) != 0 {
		t.Fatalf("offline scan contacted the registry: %v", f.requests)
	}
}

func TestMissingNPMPackage(t *testing.T) {
	f := newFakeRegistry(t, "@supabase/supabase-js", "next", "react", "react-dom", "zod")
	pkg := `{
  "name": "fixture",
  "dependencies": {
    "@shipwise-fixture/react-auth-helperz": "1.0.0",
    "@supabase/supabase-js": "2.49.1",
    "next": "14.1.0"
  },
  "devDependencies": {
    "react": "18.2.0",
    "zod": "3.24.2"
  }
}`
	dir := writeFiles(t, map[string]string{"package.json": pkg})
	res := f.check().Scan(onlineCtx(), engine.Project{Root: dir})
	if res.Status != engine.StatusFail || len(res.Findings) != 1 {
		t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
	}
	got := res.Findings[0]
	if got.Tool != Tool || got.RuleID != RulePackageNotFound || got.Category != engine.CategoryDependency || got.Severity != engine.SeverityMedium {
		t.Errorf("metadata = %+v", got)
	}
	if got.Location.File != "package.json" || got.Location.Line != 4 {
		t.Errorf("location = %+v, want package.json:4", got.Location)
	}
	if !strings.Contains(got.Title, "@shipwise-fixture/react-auth-helperz") || !strings.Contains(got.Title, "npm") {
		t.Errorf("title = %q", got.Title)
	}
	if got.Risk == "" || got.Solution == "" || !slices.Contains(got.CWE, "CWE-1357") || got.Subject == "" {
		t.Errorf("incomplete finding: %+v", got)
	}
	if !f.saw("react-auth-helperz") {
		t.Errorf("registry was never asked about the missing package: %v", f.requests)
	}
}

func TestMissingPyPIPackage(t *testing.T) {
	f := newFakeRegistry(t, "requests", "flask")
	dir := writeFiles(t, map[string]string{
		"requirements.txt":         "# web deps\nrequests==2.31.0\nnot-a-real-package-xyz==1.0 # hallucinated\n-r base.txt\nflask[async]>=2\n",
		"sub/requirements-dev.txt": "another-missing-pkg>=3\n",
	})
	res := f.check().Scan(onlineCtx(), engine.Project{Root: dir})
	if res.Status != engine.StatusFail || len(res.Findings) != 2 {
		t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
	}
	var files []string
	for _, fd := range res.Findings {
		files = append(files, fd.Location.File)
		if !strings.Contains(fd.Title, "PyPI") {
			t.Errorf("title = %q, want PyPI", fd.Title)
		}
		if fd.Location.Line == 0 {
			t.Errorf("missing line: %+v", fd)
		}
	}
	slices.Sort(files)
	want := []string{"requirements.txt", "sub/requirements-dev.txt"}
	if !slices.Equal(files, want) {
		t.Errorf("files = %v, want %v", files, want)
	}
}

func TestAllPackagesPresentPasses(t *testing.T) {
	f := newFakeRegistry(t, "next", "react", "requests")
	dir := writeFiles(t, map[string]string{
		"package.json":     `{"dependencies":{"next":"14.1.0"},"devDependencies":{"react":"18.2.0"},"optionalDependencies":{"react":"18.2.0"}}`,
		"requirements.txt": "requests>=2\n",
	})
	res := f.check().Scan(onlineCtx(), engine.Project{Root: dir})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
	}
}

func TestLocalSpecsAndTestFoldersSkipped(t *testing.T) {
	f := newFakeRegistry(t, "express")
	dir := writeFiles(t, map[string]string{
		"package.json": `{
			"dependencies": {
				"@my/monorepo-pkg": "workspace:*",
				"local-lib": "file:../local-lib",
				"git-lib": "git+https://example.invalid/x.git",
				"alias": "npm:real-package@1.0.0",
				"express": "4.21.2"
			}
		}`,
		"testdata/fixtures/other/package.json": `{"dependencies":{"made-up-fixture-pkg":"1.0.0"}}`,
		"e2e/package.json":                     `{"dependencies":{"made-up-e2e-pkg":"1.0.0"}}`,
	})
	res := f.check().Scan(onlineCtx(), engine.Project{Root: dir})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
	}
	for _, name := range []string{"made-up-fixture-pkg", "made-up-e2e-pkg", "local-lib", "git-lib"} {
		if f.saw(name) {
			t.Errorf("registry was asked about skipped package %q", name)
		}
	}
}

func TestRegistryErrorsAndHTTP(t *testing.T) {
	t.Run("500 is not_checked, never pass", func(t *testing.T) {
		f := newFakeRegistry(t)
		f.failing["flaky-pkg"] = true
		dir := writeFiles(t, map[string]string{"package.json": `{"dependencies":{"flaky-pkg":"1.0.0"}}`})
		res := f.check().Scan(onlineCtx(), engine.Project{Root: dir})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "could not ask the package registry") || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
		}
	})
	t.Run("finding plus error fails and notes the gap", func(t *testing.T) {
		f := newFakeRegistry(t)
		f.failing["flaky-pkg"] = true
		dir := writeFiles(t, map[string]string{"package.json": `{"dependencies":{"flaky-pkg":"1.0.0","gone-pkg":"1.0.0"}}`})
		res := f.check().Scan(onlineCtx(), engine.Project{Root: dir})
		if res.Status != engine.StatusFail || len(res.Findings) != 1 || !strings.Contains(res.Reason, "partly not checked") {
			t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
		}
	})
	t.Run("non-https base is refused", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"package.json": `{"dependencies":{"next":"14.1.0"}}`})
		c := &Check{NPMBase: "http://127.0.0.1:1", PyPIBase: "http://127.0.0.1:1"}
		res := c.Scan(onlineCtx(), engine.Project{Root: dir})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "not https") || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
		}
	})
}

func TestManifestEdgeCases(t *testing.T) {
	t.Run("no manifests", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.go": "package main\n"})
		c := New()
		if c.Applies(engine.Project{Root: dir}) {
			t.Fatal("Applies should be false with no manifest")
		}
		res := c.Scan(onlineCtx(), engine.Project{Root: dir})
		if res.Status != engine.StatusNotChecked || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
		}
	})
	t.Run("malformed package.json is not_checked", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"package.json": `{not json`})
		res := New().Scan(onlineCtx(), engine.Project{Root: dir})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "unreadable package.json") {
			t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
		}
	})
	t.Run("no declared deps is not_checked", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"package.json": `{"name":"x","scripts":{"dev":"next dev"}}`})
		res := New().Scan(onlineCtx(), engine.Project{Root: dir})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "declare no npm/PyPI dependencies") {
			t.Fatalf("result = %s %q findings %+v", res.Status, res.Reason, res.Findings)
		}
	})
}
