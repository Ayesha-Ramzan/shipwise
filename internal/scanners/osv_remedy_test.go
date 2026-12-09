package scanners

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// dirDB serves advisories from testdata/osv-db/<ecosystem>/*.json, matching affected names the
// way toolchain.VulnDB's index does (exact names).
type dirDB struct {
	t     *testing.T
	extra map[string][]string // ecosystem → extra raw advisories
	err   error
}

func (d dirDB) Advisories(ecosystem string, names []string) ([][]byte, error) {
	if d.err != nil {
		return nil, d.err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	files, _ := filepath.Glob(filepath.Join("testdata", "osv-db", ecosystem, "*.json"))
	var raw [][]byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			d.t.Fatal(err)
		}
		raw = append(raw, b)
	}
	for _, s := range d.extra[ecosystem] {
		raw = append(raw, []byte(s))
	}
	var out [][]byte
	for _, b := range raw {
		var v struct {
			Affected []osvAffected `json:"affected"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			d.t.Fatal(err)
		}
		for _, af := range v.Affected {
			if want[af.Package.Name] {
				out = append(out, b)
				break
			}
		}
	}
	return out, nil
}

func remediesOf(t *testing.T, db advisoryDB) (map[string]*engine.Remedy, map[string]string) {
	t.Helper()
	remedies, solutions := map[string]*engine.Remedy{}, map[string]string{}
	for _, fixture := range []string{"osv.json", "osv-lodash.json"} {
		fs, err := parseOSV(readFixture(t, fixture), root, db)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			remedies[f.RuleID], solutions[f.RuleID] = f.Remedy, f.Solution
		}
	}
	return remedies, solutions
}

// #37: osv-scanner reports only the advisories that affect 4.17.15, whose lowest full fix is
// 4.18.0; but GHSA-f23m (introduced 4.17.23, fixed 4.18.1) hits 4.18.0. The recorded database
// holds the real lodash advisories, so the target must be 4.18.1.
func TestOSVRemedyCleanTarget(t *testing.T) {
	remedies, solutions := remediesOf(t, dirDB{t: t})
	want := map[string]*engine.Remedy{
		"lodash@4.17.15": {Kind: engine.RemedyUpgrade, Ecosystem: "npm", Package: "lodash", From: "4.17.15", To: "4.18.1"},
		// No PyPI database recorded: only the reported advisories, which 1.0 clears.
		"flask@0.12.2": {Kind: engine.RemedyUpgrade, Ecosystem: "PyPI", Package: "flask", From: "0.12.2", To: "1.0"},
		// OSV-TEST-NOFIX-1 has no fixed version: upgrading leaves it open, so no Remedy.
		"jinja2@2.10": nil,
	}
	if !reflect.DeepEqual(remedies, want) {
		for k, v := range remedies {
			t.Logf("%s: %+v", k, v)
		}
		t.Fatalf("remedies differ from %v", want)
	}
	s := solutions["lodash@4.17.15"]
	if !strings.HasPrefix(s, "Upgrade lodash from 4.17.15 to 4.18.1, the lowest version that no known advisory affects (4.18.0 fixes these but is itself affected by GHSA-f23m-r3pf-42rh)") {
		t.Errorf("lodash solution = %q", s)
	}
}

func TestOSVRemedyNoCleanVersion(t *testing.T) {
	// A hole introduced in 4.18.1 with no fix: every candidate newer than 4.17.15 is affected.
	nofix := `{"id":"GHSA-test-nofix","affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"4.18.1"}]}]}]}`
	remedies, solutions := remediesOf(t, dirDB{t: t, extra: map[string][]string{"npm": {nofix}}})
	if remedies["lodash@4.17.15"] != nil {
		t.Fatalf("remedy = %+v, want nil", remedies["lodash@4.17.15"])
	}
	if s := solutions["lodash@4.17.15"]; !strings.Contains(s, "no upgrade is known to be clean") {
		t.Errorf("solution = %q", s)
	}
}

func TestOSVRemedyIgnoresWithdrawnAndOtherPackages(t *testing.T) {
	extra := []string{
		// Withdrawn: not a known hole any more.
		`{"id":"GHSA-test-withdrawn","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
		// Lists lodash, but the hole is in lodash-es only.
		`{"id":"GHSA-test-sibling","affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.0.0"}]}]},{"package":{"name":"lodash-es","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
	}
	remedies, _ := remediesOf(t, dirDB{t: t, extra: map[string][]string{"npm": extra}})
	if r := remedies["lodash@4.17.15"]; r == nil || r.To != "4.18.1" {
		t.Fatalf("remedy = %+v, want To 4.18.1", r)
	}
}

// No database, or one that cannot answer: the target is unchecked, so there is no Remedy and the
// Solution stays the reported-advisory advice.
func TestOSVRemedyNeedsDatabase(t *testing.T) {
	for name, db := range map[string]advisoryDB{"nil": nil, "error": dirDB{t: t, err: errors.New("no index")}} {
		remedies, solutions := remediesOf(t, db)
		for id, r := range remedies {
			if r != nil {
				t.Errorf("%s: %s has Remedy %+v", name, id, r)
			}
		}
		if s := solutions["lodash@4.17.15"]; !strings.HasPrefix(s, "Upgrade lodash from 4.17.15 to 4.18.0") {
			t.Errorf("%s: solution = %q", name, s)
		}
	}
}

func TestOSVRemedyRules(t *testing.T) {
	cases := []struct {
		name        string
		eco, target string
		unfixed     []string
		want        bool
	}{
		{"complete fix", "npm", "4.18.0", nil, true},
		{"an advisory stays open", "npm", "4.18.0", []string{"GHSA-x"}, false},
		{"no fixed version", "npm", "", []string{"GHSA-x"}, false},
		{"no ecosystem from osv-scanner", "", "4.18.0", nil, false},
	}
	for _, tc := range cases {
		if got := osvRemedy(tc.eco, "pkg", "1.0.0", tc.target, tc.unfixed); (got != nil) != tc.want {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

func TestLowestCleanExplicitVersions(t *testing.T) {
	rng := func(intro, fixed string) osvRange {
		return osvRange{{"introduced": intro}, {"fixed": fixed}}
	}
	all := []advisoryRanges{
		{"A", []osvRange{rng("0", "1.1.0")}},
		{"B", exactVersions([]string{"1.1.0"})}, // listed only as an explicit version
		{"C", []osvRange{rng("1.1.0", "1.2.0")}},
	}
	if got := lowestClean("1.0.0", all); got != "1.2.0" {
		t.Fatalf("lowestClean = %q, want 1.2.0", got)
	}
	if got := affectingIDs("1.1.0", all); !reflect.DeepEqual(got, []string{"B", "C"}) {
		t.Fatalf("affectingIDs = %v", got)
	}
}

// A finding without a deterministic fix carries no "remedy" key at all in JSON output.
func TestOSVRemedyJSON(t *testing.T) {
	fs, err := parseOSV(readFixture(t, "osv.json"), root, dirDB{t: t})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		b, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		has := strings.Contains(string(b), `"remedy":`)
		if has != (f.Remedy != nil) {
			t.Errorf("%s: remedy in JSON = %v, Remedy = %+v", f.RuleID, has, f.Remedy)
		}
		if f.RuleID == "flask@0.12.2" && !strings.Contains(string(b), `"remedy":{"kind":"upgrade","ecosystem":"PyPI","package":"flask","from":"0.12.2","to":"1.0"}`) {
			t.Errorf("flask JSON = %s", b)
		}
	}
}
