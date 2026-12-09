package toolchain

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// writeDBZip writes an all.zip whose entries are OSV advisories affecting the given packages.
func writeDBZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(entries[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func zipEntries(t *testing.T, path string) []string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var out []string
	for _, f := range zr.File {
		out = append(out, f.Name)
	}
	return out
}

func advisory(pkgs ...string) string {
	s := `{"id":"X","affected":[`
	for i, p := range pkgs {
		if i > 0 {
			s += ","
		}
		s += `{"package":{"name":"` + p + `","ecosystem":"npm"}}`
	}
	return s + `]}`
}

func TestWriteFilteredKeepsExactlyMatchingAdvisories(t *testing.T) {
	db := &VulnDB{Dir: t.TempDir()}
	writeDBZip(t, db.ZipPath("npm"), map[string]string{
		"GHSA-lodash-1.json":   advisory("lodash", "lodash-es"),
		"GHSA-lodash-2.json":   advisory("lodash"),
		"GHSA-lodashes-1.json": advisory("lodash-es"), // sibling only: osv-scanner would not load it
		"GHSA-react.json":      advisory("react"),
		"GHSA-scoped.json":     advisory("@babel/traverse"),
		"README.txt":           "not an advisory",
	})
	dst := filepath.Join(t.TempDir(), "osv-scalibr", "npm", "all.zip")
	if err := db.WriteFiltered("npm", []string{"lodash", "@babel/traverse", "not-vulnerable"}, dst); err != nil {
		t.Fatal(err)
	}
	got := zipEntries(t, dst)
	want := []string{"GHSA-lodash-1.json", "GHSA-lodash-2.json", "GHSA-scoped.json"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered entries = %v, want %v", got, want)
	}
	if _, err := os.Stat(db.indexPath("npm")); err != nil {
		t.Fatalf("index not cached: %v", err)
	}
}

func TestIndexRebuiltWhenDatabaseChanges(t *testing.T) {
	db := &VulnDB{Dir: t.TempDir()}
	writeDBZip(t, db.ZipPath("npm"), map[string]string{"A.json": advisory("lodash")})
	dst := filepath.Join(t.TempDir(), "all.zip")
	if err := db.WriteFiltered("npm", []string{"lodash"}, dst); err != nil {
		t.Fatal(err)
	}
	// The daily refresh replaced all.zip: a stale index must not be used.
	writeDBZip(t, db.ZipPath("npm"), map[string]string{"A.json": advisory("lodash"), "B.json": advisory("lodash")})
	if err := db.WriteFiltered("npm", []string{"lodash"}, dst); err != nil {
		t.Fatal(err)
	}
	if got := zipEntries(t, dst); !reflect.DeepEqual(got, []string{"A.json", "B.json"}) {
		t.Fatalf("stale index used: %v", got)
	}
}

func TestWriteFilteredFailures(t *testing.T) {
	db := &VulnDB{Dir: t.TempDir()}
	dst := filepath.Join(t.TempDir(), "all.zip")
	if err := db.WriteFiltered("npm", []string{"lodash"}, dst); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("missing database: %v", err)
	}
	writeDBZip(t, db.ZipPath("npm"), map[string]string{"bad.json": `{"affected":[`})
	if err := db.WriteFiltered("npm", []string{"lodash"}, dst); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("unreadable advisory must not give a quietly incomplete index: %v", err)
	}
	if err := db.WriteFiltered("../x", nil, dst); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("bad ecosystem: %v", err)
	}
}

func TestAdvisories(t *testing.T) {
	db := &VulnDB{Dir: t.TempDir()}
	lodash1, lodash2 := advisory("lodash", "lodash-es"), advisory("lodash")
	writeDBZip(t, db.ZipPath("npm"), map[string]string{
		"GHSA-lodash-1.json":   lodash1,
		"GHSA-lodash-2.json":   lodash2,
		"GHSA-lodashes-1.json": advisory("lodash-es"),
		"README.txt":           "not an advisory",
	})
	got, err := db.Advisories("npm", []string{"lodash", "Lodash"})
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, b := range got {
		s = append(s, string(b))
	}
	sort.Strings(s)
	want := []string{lodash1, lodash2}
	sort.Strings(want)
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("advisories = %v, want %v", s, want)
	}
	if got, err := db.Advisories("npm", []string{"not-vulnerable"}); err != nil || len(got) != 0 {
		t.Fatalf("unknown package: %v %v", got, err)
	}
	if _, err := db.Advisories("PyPI", []string{"flask"}); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("missing database: %v", err)
	}
	if _, err := db.Advisories("../x", nil); !errors.Is(err, ErrNoIndex) {
		t.Fatalf("bad ecosystem: %v", err)
	}
}

func TestWriteEmpty(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "osv-scalibr", "PyPI", "all.zip")
	if err := WriteEmpty(dst); err != nil {
		t.Fatal(err)
	}
	if got := zipEntries(t, dst); len(got) != 0 {
		t.Fatalf("entries = %v", got)
	}
}
