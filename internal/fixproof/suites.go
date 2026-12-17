package fixproof

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// command is a planned build/test invocation. reason set = it cannot run (not_checked).
type command struct {
	name   string
	argv   []string
	reason string
	count  countFunc
	// notChecked inspects a finished run and names a reason when the run did not actually check
	// anything (pytest missing, no tests collected) — otherwise "".
	notChecked func(exit int, out string) string
	// display turns machine output (go test -json) back into what a person reads; nil = as is.
	display func(out []byte) []byte
}

// suite is one ecosystem's build and test commands at the project root.
type suite interface {
	build(changed []string) *command // nil = this ecosystem has no build step
	full() command
	related(changed []string) *command // nil = cannot select related tests
}

// detectSuites recognizes the build and test suites declared by one package.
func detectSuites(root, workspace string) []suite {
	var out []suite
	has := func(name string) bool { _, err := os.Stat(filepath.Join(root, name)); return err == nil }
	if has("go.mod") {
		out = append(out, goSuite{})
	}
	if has("package.json") {
		node := newNodeSuite(root)
		for dir := root; ; dir = filepath.Dir(dir) {
			if exists(filepath.Join(dir, "node_modules")) {
				node.hasModules = true
				break
			}
			if dir == workspace || dir == filepath.Dir(dir) || dir == "." {
				break
			}
		}
		out = append(out, node)
	}
	if has("pyproject.toml") || has("requirements.txt") || has("setup.py") || has("setup.cfg") || has("pytest.ini") {
		out = append(out, pySuite{root: root, py: pythonFor(root)})
	}
	if has("Cargo.toml") {
		out = append(out, cargoSuite{})
	}
	return out
}

// --- Go ---

type goSuite struct{}

// build compiles every package and discards the output. Plain `go build ./...` writes the
// executable into the project root when the pattern matches a single main package, so even a
// restored fix left a new file in the user's tree (#45). os.DevNull also works on Windows (NUL).
func (goSuite) build([]string) *command {
	return &command{name: "build (go)", argv: []string{"go", "build", "-buildvcs=false", "-o", os.DevNull, "./..."}}
}

func (goSuite) full() command {
	return command{name: "tests (go)", argv: []string{"go", "test", "-json", "-count=1", "./..."}, count: countGoJSON, display: goJSONText}
}

// related tests the packages that contain changed .go files. A go.mod/go.sum change can affect
// every package, so it selects nothing and the full suite runs.
func (goSuite) related(changed []string) *command {
	var pkgs []string
	for _, f := range changed {
		if f == "go.mod" || f == "go.sum" {
			return nil
		}
		if strings.HasSuffix(f, ".go") {
			pkgs = append(pkgs, "./"+path.Dir(f))
		}
	}
	if len(pkgs) == 0 {
		return nil
	}
	slices.Sort(pkgs)
	argv := append([]string{"go", "test", "-json", "-count=1"}, slices.Compact(pkgs)...)
	return &command{name: "tests (go)", argv: argv, count: countGoJSON, display: goJSONText}
}

// goJSONText rebuilds the plain `go test` output from -json events. Lines that are not events
// (build errors are printed as plain text) are kept as they are.
func goJSONText(out []byte) []byte {
	var b strings.Builder
	for _, line := range strings.Split(string(out), "\n") {
		var ev struct{ Action, Output string }
		if json.Unmarshal([]byte(line), &ev) != nil {
			if line != "" {
				b.WriteString(line + "\n")
			}
			continue
		}
		if ev.Action == "output" {
			b.WriteString(ev.Output)
		}
	}
	return []byte(b.String())
}

func countGoJSON(out string) (int, int) {
	passed, failed := 0, 0
	for _, line := range strings.Split(out, "\n") {
		var ev struct{ Action, Test string }
		if json.Unmarshal([]byte(line), &ev) != nil || ev.Test == "" {
			continue
		}
		switch ev.Action {
		case "pass":
			passed++
		case "fail":
			failed++
		}
	}
	return passed, failed
}

// --- Node ---

type nodeSuite struct {
	root       string
	pm         string // npm, pnpm or yarn
	scripts    map[string]string
	hasDeps    bool
	hasModules bool
	workspaces bool
}

func newNodeSuite(root string) nodeSuite {
	s := nodeSuite{root: root, pm: "npm"}
	switch {
	case exists(filepath.Join(root, "pnpm-lock.yaml")):
		s.pm = "pnpm"
	case exists(filepath.Join(root, "yarn.lock")):
		s.pm = "yarn"
	}
	var pkg struct {
		Scripts         map[string]string `json:"scripts"`
		Workspaces      json.RawMessage   `json:"workspaces"`
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if data, err := os.ReadFile(filepath.Join(root, "package.json")); err == nil {
		_ = json.Unmarshal(data, &pkg) // malformed → no scripts → not_checked, said plainly
	}
	s.scripts = pkg.Scripts
	s.workspaces = (len(pkg.Workspaces) > 0 && string(pkg.Workspaces) != "null") || exists(filepath.Join(root, "pnpm-workspace.yaml"))
	s.hasDeps = len(pkg.Dependencies)+len(pkg.DevDependencies) > 0
	s.hasModules = exists(filepath.Join(root, "node_modules"))
	return s
}

func (s nodeSuite) delegatesTests() bool {
	return s.workspaces && (s.scripts["test"] == "" || strings.Contains(s.scripts["test"], npmPlaceholder))
}

func (s nodeSuite) build([]string) *command {
	if s.scripts["build"] == "" {
		return nil
	}
	c := &command{name: "build (" + s.pm + ")", argv: []string{s.pm, "run", "build"}}
	if s.hasDeps && !s.hasModules {
		c.reason = "dependencies are not installed (node_modules missing)"
	}
	return c
}

// npmPlaceholder is the test script `npm init` writes; it is not a test suite.
const (
	npmPlaceholder          = "no test specified"
	reasonNoNodeTestScript  = "no test script in package.json"
	reasonNoPythonTestFiles = "no tests found (no test_*.py or *_test.py)"
	reasonNoPytestTests     = "pytest collected no tests"
)

func (s nodeSuite) full() command {
	c := command{name: "tests (" + s.pm + ")", argv: []string{s.pm, "test"}, count: countNode, notChecked: nodeNoTests}
	switch t := s.scripts["test"]; {
	case t == "" || strings.Contains(t, npmPlaceholder):
		c.reason = reasonNoNodeTestScript
	case s.hasDeps && !s.hasModules:
		c.reason = "dependencies are not installed (node_modules missing)"
	}
	return c
}

var jsSource = regexp.MustCompile(`\.(c|m)?(j|t)sx?$`)

// related uses the project's own jest or vitest from node_modules/.bin, never npx, which could
// download and run a package the project does not have.
func (s nodeSuite) related(changed []string) *command {
	var files []string
	for _, f := range changed {
		if jsSource.MatchString(f) && exists(filepath.Join(s.root, filepath.FromSlash(f))) {
			files = append(files, asArg(f))
		}
	}
	script := s.scripts["test"]
	if len(files) == 0 || !s.hasModules {
		return nil
	}
	bin := func(name string) string { return filepath.Join(s.root, "node_modules", ".bin", name) }
	switch {
	case strings.Contains(script, "vitest") && exists(bin("vitest")):
		argv := append([]string{bin("vitest"), "related", "--run", "--passWithNoTests"}, files...)
		return &command{name: "tests (vitest)", argv: argv, count: countNode, notChecked: nodeNoTests}
	case strings.Contains(script, "jest") && exists(bin("jest")):
		argv := append([]string{bin("jest"), "--ci", "--passWithNoTests", "--findRelatedTests"}, files...)
		return &command{name: "tests (jest)", argv: argv, count: countNode, notChecked: nodeNoTests}
	}
	return nil
}

var reNodeNoTests = regexp.MustCompile(`No tests found|No test files found`)

// nodeNoTests catches jest/vitest runs that selected nothing: with --passWithNoTests they exit 0
// and print no "Tests:" summary, so the count would be unknown and the step would look passed.
func nodeNoTests(_ int, out string) string {
	if reNodeNoTests.MatchString(out) {
		return reasonNoTests
	}
	return ""
}

// asArg makes a changed path safe to pass to a test runner: "./" keeps a file named "--config=x"
// from being parsed as a flag.
func asArg(rel string) string { return "./" + rel }

var (
	reFailed  = regexp.MustCompile(`(\d+) (?:failed|failing)`)
	rePassed  = regexp.MustCompile(`(\d+) (?:passed|passing)`)
	reTapPass = regexp.MustCompile(`(?m)^# pass (\d+)`)
	reTapFail = regexp.MustCompile(`(?m)^# fail (\d+)`)
)

// countNode reads the summary of jest/vitest ("Tests: 1 failed, 4 passed"), node --test / TAP
// ("# pass 4") or mocha ("4 passing"). Unknown formats give -1, and the exit code decides.
func countNode(out string) (int, int) {
	if m := reTapPass.FindAllStringSubmatch(out, -1); m != nil {
		p, _ := strconv.Atoi(m[len(m)-1][1])
		f := 0
		if mf := reTapFail.FindAllStringSubmatch(out, -1); mf != nil {
			f, _ = strconv.Atoi(mf[len(mf)-1][1])
		}
		return p, f
	}
	for _, line := range slices.Backward(strings.Split(out, "\n")) {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "Tests:") || strings.HasPrefix(l, "Tests ") {
			return numOr0(rePassed, l), numOr0(reFailed, l)
		}
	}
	if rePassed.MatchString(out) || reFailed.MatchString(out) { // mocha
		return lastNum(rePassed, out), lastNum(reFailed, out)
	}
	return -1, -1
}

// --- Python ---

type pySuite struct {
	root string
	py   string
}

// pythonFor prefers the project's own virtualenv: that is where its test dependencies live.
func pythonFor(root string) string {
	for _, venv := range []string{".venv", "venv"} {
		if p := filepath.Join(root, venv, "bin", "python"); exists(p) {
			return p
		}
	}
	if _, err := exec.LookPath("python3"); err == nil {
		return "python3"
	}
	return "python"
}

// build byte-compiles the changed Python files: the closest thing to a build Python has, and it
// catches the syntax errors a bad patch makes.
func (s pySuite) build(changed []string) *command {
	var files []string
	for _, f := range changed {
		if strings.HasSuffix(f, ".py") && exists(filepath.Join(s.root, filepath.FromSlash(f))) {
			files = append(files, asArg(f))
		}
	}
	if len(files) == 0 {
		return nil
	}
	return &command{name: "build (python compile)", argv: append([]string{s.py, "-m", "py_compile"}, files...)}
}

func (s pySuite) full() command {
	c := command{name: "tests (pytest)", argv: []string{s.py, "-m", "pytest", "-q", "-p", "no:cacheprovider"}, count: countPytest, notChecked: pytestNotChecked}
	if len(s.testFiles()) == 0 && !exists(filepath.Join(s.root, "pytest.ini")) && !exists(filepath.Join(s.root, "conftest.py")) {
		c.reason = reasonNoPythonTestFiles
	}
	return c
}

// related maps each changed module to test_<name>.py / <name>_test.py anywhere in the project;
// changed test files select themselves.
func (s pySuite) related(changed []string) *command {
	tests := s.testFiles()
	var pick []string
	for _, f := range changed {
		if !strings.HasSuffix(f, ".py") {
			continue
		}
		base := strings.TrimSuffix(path.Base(f), ".py")
		if isPyTest(path.Base(f)) {
			pick = append(pick, asArg(f))
			continue
		}
		for _, t := range tests {
			tb := path.Base(t)
			if tb == "test_"+base+".py" || tb == base+"_test.py" {
				pick = append(pick, asArg(t))
			}
		}
	}
	if len(pick) == 0 {
		return nil
	}
	slices.Sort(pick)
	c := s.full()
	c.argv = append(c.argv, slices.Compact(pick)...)
	return &c
}

func (s pySuite) testFiles() []string {
	var out []string
	_ = filepath.WalkDir(s.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			n := d.Name()
			if p != s.root && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "venv" || n == "__pycache__" || n == "site-packages" || n == "build" || n == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if isPyTest(d.Name()) && len(out) < 10000 {
			rel, _ := filepath.Rel(s.root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out
}

func isPyTest(name string) bool {
	return strings.HasSuffix(name, ".py") && (strings.HasPrefix(name, "test_") || strings.HasSuffix(name, "_test.py"))
}

var rePyErrors = regexp.MustCompile(`(\d+) errors?\b`)

func countPytest(out string) (int, int) {
	for _, line := range slices.Backward(strings.Split(out, "\n")) {
		if strings.Contains(line, " in ") && (rePassed.MatchString(line) || reFailed.MatchString(line) || rePyErrors.MatchString(line)) {
			return numOr0(rePassed, line), numOr0(reFailed, line) + numOr0(rePyErrors, line)
		}
	}
	return -1, -1
}

// pytest exit 5 = no tests collected; a missing pytest module is not a failing test suite.
func pytestNotChecked(exit int, out string) string {
	switch {
	case exit == 5:
		return reasonNoPytestTests
	case strings.Contains(out, "No module named pytest"):
		return "pytest is not installed for this project's Python"
	}
	return ""
}

// --- Rust ---

type cargoSuite struct{}

func (cargoSuite) build([]string) *command {
	return &command{name: "build (cargo)", argv: []string{"cargo", "build", "--quiet"}}
}

func (cargoSuite) full() command {
	return command{name: "tests (cargo)", argv: []string{"cargo", "test", "--quiet"}, count: countCargo}
}

func (cargoSuite) related([]string) *command { return nil }

var reCargo = regexp.MustCompile(`test result: \w+\. (\d+) passed; (\d+) failed`)

func countCargo(out string) (int, int) {
	m := reCargo.FindAllStringSubmatch(out, -1)
	if m == nil {
		return -1, -1
	}
	p, f := 0, 0
	for _, x := range m {
		a, _ := strconv.Atoi(x[1])
		b, _ := strconv.Atoi(x[2])
		p, f = p+a, f+b
	}
	return p, f
}

// --- helpers ---

func numOr0(re *regexp.Regexp, s string) int {
	if m := re.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

func lastNum(re *regexp.Regexp, s string) int {
	m := re.FindAllStringSubmatch(s, -1)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[len(m)-1][1])
	return n
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
