package scanners

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// filterFakeDB is a fakeDB that can also write filtered databases (the toolchain.VulnDB fast path).
type filterFakeDB struct {
	fakeDB
	filtered map[string][]string // ecosystem → names asked for
	fail     error
}

func (f *filterFakeDB) WriteFiltered(eco string, names []string, dst string) error {
	if f.fail != nil {
		return f.fail
	}
	if f.filtered == nil {
		f.filtered = map[string][]string{}
	}
	f.filtered[eco] = names
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, nil, 0o600)
}

func dbEnv(r fakeRun) string {
	for _, e := range r.gotEnv {
		if v, ok := strings.CutPrefix(e, "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="); ok {
			return v
		}
	}
	return ""
}

const lodashPackages = `{"results":[{"source":{"path":"package-lock.json"},"packages":[
	{"package":{"name":"lodash","version":"4.17.15","ecosystem":"npm"}}]}]}`

func TestOSVFastPathFiltersDatabase(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingNpm := []byte("could not load db for npm ecosystem: no offline version of the OSV database is available")
	runs := &seqRun{results: []fakeRun{
		{stdout: []byte(lodashPackages), stderr: missingNpm, code: 127}, // list against empty dir: asks for npm
		{stdout: []byte(lodashPackages)},                                // list again: all packages
		{stdout: readFixture(t, "osv-lodash.json"), code: 1},            // real scan on the filtered db
		{},
	}}
	db := &filterFakeDB{}
	o := &OSV{ensure: okEnsure, run: runs.run, db: db, dbDir: "/cache/osv-db"}
	res := o.Scan(context.Background(), engine.Project{Root: dir})
	if res.Status != engine.StatusFail || len(res.Findings) != 1 {
		t.Fatalf("result = %+v", res)
	}
	if runs.calls != 3 {
		t.Fatalf("osv runs = %d, want 3", runs.calls)
	}
	for i := 0; i < 2; i++ {
		if args := strings.Join(runs.results[i].gotArgs, " "); !strings.Contains(args, "--all-packages") || !strings.Contains(args, "--offline") {
			t.Errorf("listing run %d argv %q", i, args)
		}
	}
	scan := runs.results[2]
	if args := strings.Join(scan.gotArgs, " "); strings.Contains(args, "--all-packages") || !strings.Contains(args, "--offline") {
		t.Errorf("scan argv %q", args)
	}
	if got := dbEnv(scan); got == "/cache/osv-db" || !strings.HasSuffix(got, "filtered") {
		t.Errorf("scan used database dir %q, want the filtered one", got)
	}
	if !reflect.DeepEqual(db.filtered["npm"], []string{"lodash"}) {
		t.Errorf("filtered names = %v", db.filtered)
	}
	if _, err := os.Stat(dbEnv(scan)); !os.IsNotExist(err) {
		t.Errorf("filtered database left behind: %v", err)
	}
}

func TestOSVFastPathFallsBackToFullDatabase(t *testing.T) {
	gitPkg := `{"results":[{"packages":[{"package":{"name":"https://github.com/x/y","ecosystem":"GIT"}}]}]}`
	cases := []struct {
		name string
		list fakeRun
		db   *filterFakeDB
	}{
		{"git packages match by repository, not name", fakeRun{stdout: []byte(gitPkg)}, &filterFakeDB{}},
		{"filtered database cannot be written", fakeRun{stdout: []byte(lodashPackages)}, &filterFakeDB{fail: errors.New("disk full")}},
		{"listing fails", fakeRun{code: 127, stderr: []byte("boom")}, &filterFakeDB{}},
		{"listing output unreadable", fakeRun{stdout: []byte("oops")}, &filterFakeDB{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runs := &seqRun{results: []fakeRun{tc.list, {stdout: []byte(`{"results":[]}`)}, {}}}
			o := &OSV{ensure: okEnsure, run: runs.run, db: tc.db, dbDir: "/cache/osv-db"}
			res := o.Scan(context.Background(), engine.Project{Root: t.TempDir()})
			if res.Status != engine.StatusPass || runs.calls != 2 {
				t.Fatalf("result = %+v after %d runs", res, runs.calls)
			}
			if got := dbEnv(runs.results[1]); got != "/cache/osv-db" {
				t.Fatalf("scan used %q, want the full database", got)
			}
		})
	}
}

func TestPackagesByEcosystem(t *testing.T) {
	out := `{"results":[
		{"packages":[{"package":{"name":"Flask_Login","ecosystem":"PyPI"}},{"package":{"name":"lodash","ecosystem":"npm"}}]},
		{"packages":[{"package":{"name":"openssl","ecosystem":"Debian:12"}}]}]}`
	got, ok := packagesByEcosystem([]byte(out))
	if !ok {
		t.Fatal("not ok")
	}
	want := map[string][]string{
		// every spelling an advisory might use: extra advisories are harmless, a missed one is not
		"PyPI":   {"Flask_Login", "flask-login", "flask_login"},
		"npm":    {"lodash"},
		"Debian": {"openssl"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{`{}`, `oops`, `{"results":[{"packages":[{"package":{"name":"x"}}]}]}`} {
		if _, ok := packagesByEcosystem([]byte(bad)); ok {
			t.Errorf("%s accepted", bad)
		}
	}
}
