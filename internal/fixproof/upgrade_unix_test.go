//go:build unix

package fixproof

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// fakeNpm never touches the network. `install` rewrites 4.17.15 to the requested version in the
// manifest and lockfile and records its argv; `test` prints node --test (TAP) totals.
// FAKE_NPM_INSTALL_FAIL / FAKE_NPM_TEST_FAIL make those steps fail.
const fakeNpm = `#!/bin/sh
case "$1" in
install)
  if [ -n "$FAKE_NPM_INSTALL_FAIL" ]; then echo "npm ERR! 404 Not Found" >&2; exit 1; fi
  for a in "$@"; do last="$a"; done
  ver="${last##*@}"
  sed -e "s/\"4\.17\.15\"/\"$ver\"/g" package.json > package.json.new && mv package.json.new package.json
  sed -e "s/\"4\.17\.15\"/\"$ver\"/g" package-lock.json > lock.new && mv lock.new package-lock.json
  mkdir -p node_modules
  echo "$*" > "$FAKE_NPM_LOG"
  ;;
test)
  if [ -n "$FAKE_NPM_TEST_FAIL" ]; then echo "# pass 1"; echo "# fail 1"; exit 1; fi
  echo "# pass 2"; echo "# fail 0"
  ;;
*) exit 2 ;;
esac
`

// installFakeNpm puts fakeNpm first on PATH and returns the file its install argv is logged to.
func installFakeNpm(t *testing.T) string {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(fakeNpm), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	log := filepath.Join(t.TempDir(), "npm-args")
	t.Setenv("FAKE_NPM_LOG", log)
	return log
}

// osvStub reports the lodash finding while the lockfile still has 4.17.15.
type osvStub struct{}

func (osvStub) Name() string                { return "osv-scanner" }
func (osvStub) Applies(engine.Project) bool { return true }
func (osvStub) Scan(_ context.Context, p engine.Project) engine.Result {
	b, err := os.ReadFile(filepath.Join(p.Root, "package-lock.json"))
	if err != nil {
		return engine.Result{Tool: "osv-scanner", Status: engine.StatusNotChecked, Reason: err.Error()}
	}
	if strings.Contains(string(b), `"4.17.15"`) {
		return engine.Result{Tool: "osv-scanner", Status: engine.StatusFail, Findings: []engine.Finding{lodashFinding("package-lock.json")}}
	}
	return engine.Result{Tool: "osv-scanner", Status: engine.StatusPass, Categories: []engine.Category{engine.CategoryDependency}}
}

var nodeFixture = map[string]string{
	"package.json":        "{\n  \"scripts\": {\n    \"test\": \"node --test\"\n  },\n  \"dependencies\": {\n    \"lodash\": \"4.17.15\"\n  }\n}\n",
	"package-lock.json":   "{\n  \"packages\": {\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.15\"\n    }\n  }\n}\n",
	"users.js":            "module.exports = {}\n",
	"node_modules/old.js": "installed before\n",
}

func TestProveUpgrade(t *testing.T) {
	cases := []struct {
		name      string
		env       string
		proven    bool
		reasonHas string
	}{
		{name: "proven in the copy", proven: true},
		{name: "install fails", env: "FAKE_NPM_INSTALL_FAIL", reasonHas: "install (npm) fail"},
		{name: "tests fail after the upgrade", env: "FAKE_NPM_TEST_FAIL", reasonHas: "tests (npm) failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			log := installFakeNpm(t)
			if c.env != "" {
				t.Setenv(c.env, "1")
			}
			root := newRepo(t, nodeFixture)
			before := treeState(t, root)
			plan, err := PlanUpgrade(root, lodashFinding("package-lock.json"))
			if err != nil {
				t.Fatal(err)
			}
			base := []engine.Finding{lodashFinding("package-lock.json")}
			up, err := ProveUpgrade(context.Background(), engine.Project{Root: root}, plan, base, Options{Scanners: []engine.Scanner{osvStub{}}})
			if err != nil {
				t.Fatal(err)
			}
			// Decision #22.3: the user's tree, node_modules included, is never touched by the proof.
			assertSameTree(t, root, before)
			if up.Proven != c.proven {
				t.Fatalf("Proven = %v, want %v; install %+v; reasons %q", up.Proven, c.proven, up.Install, up.Outcome.Reasons)
			}
			if c.reasonHas != "" && !strings.Contains(strings.Join(up.Outcome.Reasons, "|"), c.reasonHas) {
				t.Fatalf("reasons %q, want %q", up.Outcome.Reasons, c.reasonHas)
			}
			if !c.proven {
				if up.Patch != nil {
					t.Fatal("an unproven upgrade must not offer a patch")
				}
				return
			}
			if args, _ := os.ReadFile(log); !strings.Contains(string(args), "--ignore-scripts") {
				t.Fatalf("npm install ran without --ignore-scripts: %q", args)
			}
			if strings.Join(up.Changed, ",") != "package.json,package-lock.json" || len(up.Outcome.Fixed) != 1 {
				t.Fatalf("changed %v, fixed %v", up.Changed, up.Outcome.Fixed)
			}
			// The patch applies to the real tree and touches only manifest + lockfile.
			u, err := Apply(context.Background(), root, up.Patch, ApplyOptions{JournalDir: t.TempDir()})
			if err != nil {
				t.Fatalf("patch does not apply: %v\n%s", err, up.Patch)
			}
			u.Commit()
			if !strings.Contains(readFile(t, root, "package.json"), `"lodash": "4.17.21"`) ||
				!strings.Contains(readFile(t, root, "package-lock.json"), `"4.17.21"`) ||
				readFile(t, root, "node_modules/old.js") != "installed before\n" {
				t.Fatal("real tree after apply is wrong")
			}
		})
	}
}
