//go:build unix

package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// fakeNpm stands in for npm so these tests never use the network; see fixproof's upgrade tests.
const fakeNpm = `#!/bin/sh
case "$1" in
install)
  echo "$*" >> "$FAKE_NPM_LOG"
  for a in "$@"; do last="$a"; done
  ver="${last##*@}"
  sed -e "s/\"4\.17\.15\"/\"$ver\"/g" package.json > p.new && mv p.new package.json
  sed -e "s/\"4\.17\.15\"/\"$ver\"/g" package-lock.json > l.new && mv l.new package-lock.json
  mkdir -p node_modules
  ;;
test)
  if [ -n "$FAKE_NPM_TEST_FAIL" ]; then echo "# pass 0"; echo "# fail 1"; exit 1; fi
  echo "# pass 2"; echo "# fail 0"
  ;;
*) exit 2 ;;
esac
`

const lodashID = "osv-scanner|package-lock.json|lodash@4.17.15"

type osvStub struct{}

func (osvStub) Name() string                { return "osv-scanner" }
func (osvStub) Applies(engine.Project) bool { return true }
func (osvStub) Scan(_ context.Context, p engine.Project) engine.Result {
	b, _ := os.ReadFile(filepath.Join(p.Root, "package-lock.json"))
	if !strings.Contains(string(b), `"4.17.15"`) {
		return engine.Result{Tool: "osv-scanner", Status: engine.StatusPass, Categories: []engine.Category{engine.CategoryDependency}}
	}
	return engine.Result{Tool: "osv-scanner", Status: engine.StatusFail, Findings: []engine.Finding{{
		ID: lodashID, Tool: "osv-scanner", RuleID: "lodash@4.17.15", Title: "lodash@4.17.15: known vulnerabilities",
		Severity: engine.SeverityCritical, Category: engine.CategoryDependency, Location: engine.Location{File: "package-lock.json"},
		Remedy: &engine.Remedy{Kind: engine.RemedyUpgrade, Ecosystem: "npm", Package: "lodash", From: "4.17.15", To: "4.17.21"},
	}}}
}

func nodeRepo(t *testing.T, pkgJSON string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}
	root := t.TempDir()
	files := map[string]string{
		"package.json":        pkgJSON,
		"package-lock.json":   "{\n  \"packages\": {\n    \"node_modules/lodash\": {\n      \"version\": \"4.17.15\"\n    }\n  }\n}\n",
		"node_modules/old.js": "installed before\n",
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return root
}

const directDep = "{\n  \"scripts\": {\n    \"test\": \"node --test\"\n  },\n  \"dependencies\": {\n    \"lodash\": \"4.17.15\"\n  }\n}\n"

func TestFixUpgrade(t *testing.T) {
	cases := []struct {
		name     string
		pkg      string
		args     []string
		stdin    string
		env      string
		setup    func(t *testing.T, root string)
		code     int
		upgraded bool
		npmRan   bool
		inStdout []string
		inStderr string
	}{
		{
			name: "--yes: proven in a copy, written, before/after, manual step", pkg: directDep, args: []string{"--yes"},
			code: ExitOK, upgraded: true, npmRan: true,
			inStdout: []string{"Proposed fix for " + lodashID, "from 4.17.15 to 4.17.21", "install (npm)", "1 fixed, 0 new",
				"+    \"lodash\": \"4.17.21\"", "Fix kept", "Before", "run `npm install` in ."},
		},
		{
			name: "both answers yes at the prompts", pkg: directDep, stdin: "y\ny\n",
			code: ExitOK, upgraded: true, npmRan: true, inStdout: []string{"Package names and versions are sent; your code is not", "Write these changes"},
		},
		{
			name: "network consent declined: npm never runs", pkg: directDep, stdin: "n\n",
			code: ExitNotKept, inStdout: []string{"Nothing was downloaded or changed."},
		},
		{
			name: "proven, but writing declined", pkg: directDep, stdin: "y\nn\n",
			code: ExitNotKept, npmRan: true, inStdout: []string{"Not written. Nothing was changed in your project."},
		},
		{
			name: "tests fail in the copy", pkg: directDep, args: []string{"--yes"}, env: "FAKE_NPM_TEST_FAIL",
			code: ExitNotKept, npmRan: true, inStdout: []string{"tests (npm)", "fail", "Upgrade not proven: nothing was written"},
		},
		{
			name: "dirty manifest is refused before any download", pkg: directDep, args: []string{"--yes"},
			setup: func(t *testing.T, root string) {
				os.WriteFile(filepath.Join(root, "package.json"), []byte(strings.Replace(directDep, "node --test", "node --test --x", 1)), 0o644)
			},
			code: ExitUsage, inStderr: "uncommitted changes",
		},
		{
			name: "transitive dependency is not automated", pkg: "{\n  \"dependencies\": {\n    \"express\": \"4.21.2\"\n  }\n}\n", args: []string{"--yes"},
			code: ExitUsage, inStderr: "transitive dependency",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bin := t.TempDir()
			os.WriteFile(filepath.Join(bin, "npm"), []byte(fakeNpm), 0o755)
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			log := filepath.Join(t.TempDir(), "npm.log")
			t.Setenv("FAKE_NPM_LOG", log)
			if c.env != "" {
				t.Setenv(c.env, "1")
			}
			journalDir = t.TempDir()
			t.Cleanup(func() { journalDir = "" })
			root := nodeRepo(t, c.pkg)
			if c.setup != nil {
				c.setup(t, root)
			}
			manifest, _ := os.ReadFile(filepath.Join(root, "package.json"))

			args := append(append([]string{}, c.args...), "--finding", lodashID, root)
			var out, errb bytes.Buffer
			code := Fix(context.Background(), args, []engine.Scanner{osvStub{}}, strings.NewReader(c.stdin), &out, &errb)
			if code != c.code {
				t.Fatalf("exit %d, want %d\nstdout:\n%s\nstderr:\n%s", code, c.code, out.String(), errb.String())
			}
			for _, s := range c.inStdout {
				if !strings.Contains(out.String(), s) {
					t.Errorf("stdout missing %q:\n%s", s, out.String())
				}
			}
			if !strings.Contains(errb.String(), c.inStderr) {
				t.Errorf("stderr missing %q: %s", c.inStderr, errb.String())
			}
			after, _ := os.ReadFile(filepath.Join(root, "package.json"))
			if upgraded := strings.Contains(string(after), `"4.17.21"`); upgraded != c.upgraded {
				t.Fatalf("package.json upgraded = %v, want %v", upgraded, c.upgraded)
			}
			if !c.upgraded && !bytes.Equal(manifest, after) {
				t.Fatal("package.json changed although the fix was not kept")
			}
			if b, _ := os.ReadFile(filepath.Join(root, "node_modules", "old.js")); string(b) != "installed before\n" {
				t.Fatal("node_modules in the user's tree was touched")
			}
			if _, err := os.Stat(log); (err == nil) != c.npmRan {
				t.Fatalf("npm ran = %v, want %v", err == nil, c.npmRan)
			}
		})
	}
}
