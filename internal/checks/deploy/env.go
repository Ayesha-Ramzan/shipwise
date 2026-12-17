package deploy

import (
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
)

// --- env files ------------------------------------------------------------------------------------

// envFileKind classifies a base name: "secret" for files that hold real values (.env, .env.local,
// .env.production, …), "template" for documented examples (.env.example, example.env, …), "" for
// anything else. .env.test is left alone: it conventionally holds dummy values and is committed.
func envFileKind(name string) string {
	l := strings.ToLower(name)
	switch {
	case l == ".env.test" || strings.HasSuffix(l, ".env.test"):
		return ""
	case l == ".env" || strings.HasPrefix(l, ".env."):
		last := l[strings.LastIndex(l, ".")+1:]
		switch last {
		case "example", "sample", "template", "dist", "defaults", "tpl":
			return "template"
		}
		return "secret"
	case strings.HasSuffix(l, ".env"):
		base := strings.TrimSuffix(l, ".env")
		switch base {
		case "example", "sample", "template", "dist", "defaults":
			return "template"
		}
		return ""
	}
	return ""
}

// assignment is one NAME=value line of an env file.
type assignment struct {
	Name     string
	Value    string
	Line     int
	HasValue bool
}

var envLine = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$`)

// parseEnvFile reads KEY=value lines (comments and blanks skipped; `export` allowed).
func parseEnvFile(src string) []assignment {
	var out []assignment
	for i, line := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if m := envLine.FindStringSubmatch(line); m != nil {
			v := strings.Trim(m[2], `"'`)
			out = append(out, assignment{Name: m[1], Value: v, Line: i + 1, HasValue: v != ""})
		}
	}
	return out
}

// --- env reads in code ------------------------------------------------------------------------------

// envRead is one environment variable the code reads.
type envRead struct {
	Name string
	File string
	Line int
}

// ambient variables are set by the system, the platform or the toolchain, not by the project's
// owner, so a missing entry in .env.example is not a documentation gap.
var ambient = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "USERNAME": true, "PWD": true, "SHELL": true, "LANG": true,
	"TERM": true, "TZ": true, "HOSTNAME": true, "TMPDIR": true, "TEMP": true, "TMP": true, "CI": true,
	"NODE_ENV": true, "DEBUG": true, "PORT": true, "NODE_OPTIONS": true, "PYTHONPATH": true,
	"PYTHONUNBUFFERED": true, "VIRTUAL_ENV": true, "FLASK_APP": true, "FLASK_ENV": true, "FLASK_DEBUG": true,
	"APPDATA": true, "LOCALAPPDATA": true, "USERPROFILE": true, "COLORTERM": true, "FORCE_COLOR": true, "NO_COLOR": true,
}

func ambientVar(name string) bool {
	if ambient[name] || strings.HasPrefix(name, "LC_") || strings.HasPrefix(name, "npm_") ||
		strings.HasPrefix(name, "GITHUB_") || strings.HasPrefix(name, "RUNNER_") {
		return true
	}
	return false
}

// testFile reports test code: its variables are test setup, not deployment configuration.
func testFile(rel string) bool {
	l := strings.ToLower(rel)
	base := path.Base(l)
	if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || base == "conftest.py" {
		return true
	}
	for _, d := range strings.Split(path.Dir(l), "/") {
		switch d {
		case "test", "tests", "__tests__", "testdata", "e2e", "spec", "specs", "mocks", "__mocks__":
			return true
		}
	}
	return false
}

// readsJS finds process.env.X, process.env["X"], import.meta.env.X and `const { A, B } = process.env`.
func readsJS(rel string, toks []lex.Tok) []envRead {
	var out []envRead
	for i := 0; i+3 < len(toks); i++ {
		base := -1 // index of the "env" token
		switch {
		case toks[i].IsIdent("process") && toks[i+1].IsPunct(".") && toks[i+2].IsIdent("env"):
			base = i + 2
		case toks[i].IsIdent("meta") && toks[i+1].IsPunct(".") && toks[i+2].IsIdent("env") && i > 1 && toks[i-1].IsPunct(".") && toks[i-2].IsIdent("import"):
			base = i + 2
		}
		if base < 0 {
			continue
		}
		next := toks[base+1:]
		switch {
		case len(next) >= 2 && next[0].IsPunct(".") && next[1].Kind == lex.Ident:
			out = append(out, envRead{next[1].Text, rel, next[1].Line})
		case len(next) >= 3 && next[0].IsPunct("[") && next[1].Kind == lex.Str && next[2].IsPunct("]"):
			out = append(out, envRead{next[1].Text, rel, next[1].Line})
		}
		// const { A, B: renamed, C = "default" } = process.env
		if p := i - 1; p >= 1 && toks[p].IsPunct("=") && toks[p-1].IsPunct("}") {
			open := p - 2
			for open >= 0 && !toks[open].IsPunct("{") && p-open < 200 {
				open--
			}
			if open >= 0 && toks[open].IsPunct("{") {
				expectName := true
				for _, t := range toks[open+1 : p-1] {
					switch {
					case t.IsPunct(","):
						expectName = true
					case expectName && t.Kind == lex.Ident:
						out = append(out, envRead{t.Text, rel, t.Line})
						expectName = false
					default:
						expectName = false
					}
				}
			}
		}
	}
	return out
}

// readsPy finds os.environ["X"], os.environ.get("X"), os.getenv("X") (also without the os. prefix,
// as after `from os import environ, getenv`).
func readsPy(rel string, toks []lex.Tok) []envRead {
	var out []envRead
	str := func(i int) (lex.Tok, bool) {
		if i < len(toks) && toks[i].Kind == lex.Str {
			return toks[i], true
		}
		return lex.Tok{}, false
	}
	for i := 0; i < len(toks); i++ {
		j := i
		if toks[j].IsIdent("os") && j+2 < len(toks) && toks[j+1].IsPunct(".") {
			j += 2
		} else if i >= 2 && toks[i-1].IsPunct(".") && toks[i-2].IsIdent("os") {
			continue // the os.-prefixed form was handled when i pointed at "os"
		}
		switch {
		case toks[j].IsIdent("environ") && j+2 < len(toks) && toks[j+1].IsPunct("["):
			if s, ok := str(j + 2); ok {
				out = append(out, envRead{s.Text, rel, s.Line})
			}
		case toks[j].IsIdent("environ") && j+4 < len(toks) && toks[j+1].IsPunct(".") && toks[j+2].IsIdent("get") && toks[j+3].IsPunct("("):
			if s, ok := str(j + 4); ok {
				out = append(out, envRead{s.Text, rel, s.Line})
			}
		case toks[j].IsIdent("getenv") && j+2 < len(toks) && toks[j+1].IsPunct("("):
			if s, ok := str(j + 2); ok {
				out = append(out, envRead{s.Text, rel, s.Line})
			}
		}
	}
	return out
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// distinctReads keeps the first read of each real configuration variable, in file/line order.
func distinctReads(reads []envRead) []envRead {
	sort.SliceStable(reads, func(i, j int) bool {
		if reads[i].File != reads[j].File {
			return reads[i].File < reads[j].File
		}
		return reads[i].Line < reads[j].Line
	})
	seen := map[string]bool{}
	var out []envRead
	for _, r := range reads {
		if !envName.MatchString(r.Name) || ambientVar(r.Name) || seen[r.Name] {
			continue
		}
		seen[r.Name] = true
		out = append(out, r)
	}
	return out
}
