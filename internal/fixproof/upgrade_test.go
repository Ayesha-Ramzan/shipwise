package fixproof

import (
	"errors"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// lodashFinding is the OSV finding shape scanners #31 produces for the node-express fixture.
func lodashFinding(lockfile string) engine.Finding {
	return engine.Finding{
		ID: "osv-scanner|" + lockfile + "|lodash@4.17.15", Tool: "osv-scanner", RuleID: "lodash@4.17.15",
		Severity: engine.SeverityCritical, Category: engine.CategoryDependency,
		Location: engine.Location{File: lockfile},
		Remedy:   &engine.Remedy{Kind: engine.RemedyUpgrade, Ecosystem: "npm", Package: "lodash", From: "4.17.15", To: "4.17.21"},
	}
}

func TestPlanUpgrade(t *testing.T) {
	pkg := func(section, spec string) string {
		return `{"name":"x","` + section + `":{"lodash":"` + spec + `","express":"4.21.2"}}`
	}
	withRemedy := func(mod func(*engine.Remedy)) engine.Finding {
		f := lodashFinding("package-lock.json")
		r := *f.Remedy
		mod(&r)
		f.Remedy = &r
		return f
	}
	cases := []struct {
		name    string
		files   map[string]string
		finding engine.Finding
		errHas  string // "" = plan expected
		argvHas []string
	}{
		{name: "exact dependency", files: map[string]string{"package.json": pkg("dependencies", "4.17.15")},
			finding: lodashFinding("package-lock.json"), argvHas: []string{"--ignore-scripts", "--save-exact", "--save-prod", "lodash@4.17.21"}},
		{name: "caret dev dependency", files: map[string]string{"package.json": pkg("devDependencies", "^4.17.0")},
			finding: lodashFinding("package-lock.json"), argvHas: []string{"--save-prefix=^", "--save-dev"}},
		{name: "tilde optional in a subdir", files: map[string]string{"web/package.json": pkg("optionalDependencies", "~4.17.15")},
			finding: lodashFinding("web/package-lock.json"), argvHas: []string{"--save-prefix=~", "--save-optional"}},
		{name: "no remedy", files: map[string]string{"package.json": pkg("dependencies", "4.17.15")},
			finding: func() engine.Finding { f := lodashFinding("package-lock.json"); f.Remedy = nil; return f }(), errHas: "knows no automatic fix"},
		{name: "pypi", finding: withRemedy(func(r *engine.Remedy) { r.Ecosystem = "PyPI" }), errHas: "npm only"},
		{name: "yarn", finding: lodashFinding("yarn.lock"), errHas: "not automated yet"},
		{name: "transitive", files: map[string]string{"package.json": `{"dependencies":{"express":"4.21.2"}}`},
			finding: lodashFinding("package-lock.json"), errHas: "transitive"},
		{name: "unusual spec", files: map[string]string{"package.json": pkg("dependencies", "latest")},
			finding: lodashFinding("package-lock.json"), errHas: "version spec"},
		{name: "exact but different version", files: map[string]string{"package.json": pkg("dependencies", "4.17.11")},
			finding: lodashFinding("package-lock.json"), errHas: "version spec"},
		{name: "flag-like version from the database", files: map[string]string{"package.json": pkg("dependencies", "4.17.15")},
			finding: withRemedy(func(r *engine.Remedy) { r.To = "--registry=http://evil" }), errHas: "unexpected package name or version"},
		{name: "bad package name", finding: withRemedy(func(r *engine.Remedy) { r.Package = "lodash --global" }), errHas: "unexpected package name"},
		{name: "lockfile outside the project", finding: lodashFinding("../package-lock.json"), errHas: "outside the project"},
		{name: "no manifest", finding: lodashFinding("package-lock.json"), errHas: "cannot read package.json"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			writeFiles(t, root, c.files)
			plan, err := PlanUpgrade(root, c.finding)
			if c.errHas != "" {
				if !errors.Is(err, ErrNoAutoFix) || !strings.Contains(err.Error(), c.errHas) {
					t.Fatalf("err = %v, want ErrNoAutoFix containing %q", err, c.errHas)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			argv := strings.Join(plan.installArgv(), " ")
			for _, want := range c.argvHas {
				if !strings.Contains(argv, want) {
					t.Errorf("argv %q missing %q", argv, want)
				}
			}
			if strings.Contains(argv, "npx") {
				t.Error("never npx")
			}
		})
	}
}
