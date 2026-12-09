package scanners

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func TestOSVRemedy(t *testing.T) {
	remedies := map[string]*engine.Remedy{}
	for _, fixture := range []string{"osv.json", "osv-lodash.json"} {
		fs, err := parseOSV(readFixture(t, fixture), root)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			remedies[f.RuleID] = f.Remedy
		}
	}
	want := map[string]*engine.Remedy{
		// One version fixes all five advisories.
		"lodash@4.17.15": {Kind: engine.RemedyUpgrade, Ecosystem: "npm", Package: "lodash", From: "4.17.15", To: "4.18.0"},
		// Both advisories fixed by 1.0.
		"flask@0.12.2": {Kind: engine.RemedyUpgrade, Ecosystem: "PyPI", Package: "flask", From: "0.12.2", To: "1.0"},
		// OSV-TEST-NOFIX-1 has no fixed version: upgrading to 2.10.1 leaves it open, so no Remedy.
		"jinja2@2.10": nil,
	}
	if !reflect.DeepEqual(remedies, want) {
		for k, v := range remedies {
			t.Logf("%s: %+v", k, v)
		}
		t.Fatalf("remedies differ from %v", want)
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

// A finding without a deterministic fix carries no "remedy" key at all in JSON output.
func TestOSVRemedyJSON(t *testing.T) {
	fs, err := parseOSV(readFixture(t, "osv.json"), root)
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
