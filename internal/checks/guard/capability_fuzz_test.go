package guard

import (
	"strings"
	"testing"
	"time"
)

// The lexers and analyzers read untrusted code: whatever the input, no panic and no endless loop.
// A hostile file of the largest allowed size must not make the checks quadratic: thousands of
// unbalanced calls whose arguments never close, brackets to walk back over, many module strings.
// The limit is generous (CI machines and -race are slow); the unbounded scan took minutes.
func TestCheckSourceHostileLargeInput(t *testing.T) {
	const limit = maxSourceBytes / 2
	inputs := map[string]string{
		"js unbalanced spawn":           "import { spawn } from \"child_process\";\n" + strings.Repeat("spawn(", limit/6),
		"js many child_process strings": strings.Repeat("} \"child_process\" ", limit/18),
		"py unbalanced run":             "import subprocess\n" + strings.Repeat("subprocess.run(", limit/15),
		"py many imports":               strings.Repeat("from os import (\n", limit/17),
	}
	for name, src := range inputs {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			kind := "js"
			if strings.HasPrefix(name, "py") {
				kind = "py"
			}
			_, note := checkSourceNote("f."+kind, kind, src)
			if d := time.Since(start); d > 20*time.Second {
				t.Fatalf("took %s on %d bytes", d, len(src))
			}
			// Hitting the work budget is stated, not silent.
			if strings.Contains(name, "unbalanced") {
				if !strings.Contains(note, "analysis limit reached") {
					t.Errorf("note = %q, want the analysis-limit note", note)
				}
			}
		})
	}
}

func FuzzCheckSource(f *testing.F) {
	for _, s := range []string{
		"", "`", "`${", "`${`${}`}`", "/", "/*", "'", "\"\\", "'''", "f'{", "rb\"", "import {", "from x import (",
		"const { a as } = require(\"child_process\")", "require(\"child_process\").", "import cp, { from \"child_process\"",
		"subprocess.run(", "os.system", "new Function(", "a = /[/", "x = 1 / 2 / 3", "\x00\xff\xfe",
		"import { exec } from \"child_process\"; exec(", "from os import (", "import subprocess as",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		checkSource("f.js", "js", src)
		checkSource("f.py", "py", src)
		checkPackageScripts("package.json", []byte(src))
	})
}
