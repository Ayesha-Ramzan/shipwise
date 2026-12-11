package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Rule IDs of the built-in capability and exfiltration checks (Guard checks 2 and 3). They are the
// same IDs the Semgrep rule pack reports, so a finding both tools make on one file, line and rule
// is one finding after engine.Dedupe.
const (
	RuleCapShellExec     = "guard/capability-shell-exec"
	RuleCapEval          = "guard/capability-eval"
	RuleCapCredential    = "guard/capability-credential-path"
	RuleCapInstallScript = "guard/capability-install-script"
	RuleExfilCredential  = "guard/exfil-credential-to-network"
)

// CapabilityTool is the Result.Tool of CheckCapabilities.
const CapabilityTool = "guard-builtin"

// maxSourceBytes: bigger files are bundles or data, not hand-written server code.
const maxSourceBytes = 1 << 20
const maxCapabilityFiles = 5000

// CheckCapabilities scans the JavaScript/TypeScript and Python sources and the package.json files
// under root (an MCP server folder) for dangerous capabilities and for a credential read that
// shares a file with a network call. It needs no external tool. Coverage gaps are reported in
// Result.Reason, and an incomplete check without findings is not_checked.
//
// This is a floor, not the precise check. It reads tokens, not data flow:
//   - exfil-credential-to-network means "one file reads a credential path AND calls a network
//     API", wherever in the file; Semgrep's taint rules (when installed) follow the actual flow.
//   - a credential path built at runtime (a name from the environment, string pieces joined from
//     several variables) is not seen; neither is code behind an alias the lexer cannot resolve.
//   - Go sources are left to Semgrep.
func CheckCapabilities(root string) (engine.Result, error) {
	return CheckCapabilitiesContext(context.Background(), root)
}

// CheckCapabilitiesContext checks local source and observes cancellation between files.
func CheckCapabilitiesContext(ctx context.Context, root string) (engine.Result, error) {
	res := engine.Result{Tool: CapabilityTool, Categories: []engine.Category{engine.CategorySecurity}}
	info, err := os.Stat(root)
	if err != nil {
		return res, err
	}
	if !info.IsDir() {
		return res, fmt.Errorf("%s is not a directory", root)
	}
	var notes []string
	files := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			notes = append(notes, ctx.Err().Error())
			return fs.SkipAll
		}
		rel := relSlash(root, path)
		if err != nil {
			if path == root {
				return err
			}
			notes = append(notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if d.IsDir() {
			if path != root && skipDir(path, d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		kind := sourceKind(d.Name())
		if kind == "" {
			return nil
		}
		if files == maxCapabilityFiles {
			notes = append(notes, fmt.Sprintf("more than %d supported files", maxCapabilityFiles))
			return fs.SkipAll
		}
		files++
		if !d.Type().IsRegular() {
			notes = append(notes, rel+": not a regular file (symlinks are not followed)")
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if fi.Size() > maxSourceBytes {
			notes = append(notes, rel+": not scanned, over 1 MiB")
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if kind == "package.json" {
			found, note := checkPackageScripts(rel, data)
			res.Findings = append(res.Findings, found...)
			if note != "" {
				notes = append(notes, note)
			}
			return nil
		}
		found, note := checkSourceNote(rel, kind, string(data))
		res.Findings = append(res.Findings, found...)
		if note != "" {
			notes = append(notes, note)
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i].Location, res.Findings[j].Location
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	res.Status = engine.StatusPass
	if len(notes) > 0 {
		res.Reason = "not scanned: " + strings.Join(notes[:min(5, len(notes))], "; ")
		if len(notes) > 5 {
			res.Reason += fmt.Sprintf(" (and %d more)", len(notes)-5)
		}
		res.Status = engine.StatusNotChecked
	} else if files == 0 {
		res.Status, res.Reason = engine.StatusNotChecked, "no supported source files or package manifests"
	}
	if len(res.Findings) > 0 {
		res.Status = engine.StatusFail
	}
	return res, nil
}

// skipDir leaves out dependencies, VCS data and Python environments: code that is not the
// server's own (it has its own supply-chain checks).
func skipDir(path, name string) bool {
	switch name {
	case "node_modules", ".git", "venv", ".venv", "site-packages", "__pycache__", ".tox":
		return true
	}
	_, err := os.Stat(filepath.Join(path, "pyvenv.cfg"))
	return err == nil
}

func sourceKind(name string) string {
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
		return "js"
	case ".py":
		return "py"
	}
	if name == "package.json" {
		return "package.json"
	}
	return ""
}

// --- source files ------------------------------------------------------------------------------

// budget bounds the look-ahead/look-behind work of one file (a call's arguments, an import list,
// a destructuring pattern). Real code spends a few tokens per call; a hostile file of unclosed
// brackets would make the scan quadratic. The budget scales with the file, so ordinary files
// never meet it, and when one does the file is reported as only partly analysed (never silently
// as clean) instead of the scan running for minutes.
type budget struct {
	left int
	hit  bool
}

func newBudget(tokens int) *budget { return &budget{left: 32*tokens + 50_000} }

// spend takes one unit; false means the budget is gone.
func (b *budget) spend() bool {
	if b.left <= 0 {
		b.hit = true
		return false
	}
	b.left--
	return true
}

// hit is one rule match at a line.
type hit struct {
	rule string
	line int
	what string // the call or path that matched, shown in the title
}

func checkSource(rel, kind, src string) []engine.Finding {
	fs, _ := checkSourceNote(rel, kind, src)
	return fs
}

// checkSourceNote also returns a note when the file was only partly analysed.
func checkSourceNote(rel, kind, src string) ([]engine.Finding, string) {
	var hits []hit
	var sinks []int
	var limited bool
	if kind == "js" {
		hits, sinks, limited = analyzeJS(lexJS(src))
	} else {
		hits, sinks, limited = analyzePy(lexPy(src))
	}
	hits = dedupeHits(hits)
	var cred []int
	for _, h := range hits {
		if h.rule == RuleCapCredential {
			cred = append(cred, h.line)
		}
	}
	if len(cred) > 0 && len(sinks) > 0 {
		// Reported at the first network call after the first credential read (else the first
		// call): that is the line Semgrep's flow rule reports too, so the two dedupe.
		line := sinks[0]
		for _, s := range sinks {
			if s >= cred[0] {
				line = s
				break
			}
		}
		hits = append(hits, hit{RuleExfilCredential, line, fmt.Sprintf("credential path read at line %d, network call at line %d", cred[0], line)})
	}
	out := make([]engine.Finding, 0, len(hits))
	for _, h := range hits {
		out = append(out, capabilityFinding(rel, h))
	}
	note := ""
	if limited {
		note = rel + ": analysis limit reached, results may be incomplete"
	}
	return out, note
}

// dedupeHits keeps the first hit per rule and line: two ".ssh" strings on one line are one problem.
func dedupeHits(hits []hit) []hit {
	seen := map[string]bool{}
	out := hits[:0:0]
	for _, h := range hits {
		k := fmt.Sprintf("%s|%d", h.rule, h.line)
		if !seen[k] {
			seen[k] = true
			out = append(out, h)
		}
	}
	return out
}

var capabilityText = map[string]struct {
	sev            engine.Severity
	title          string
	risk, solution string
	cwe            string
}{
	RuleCapShellExec: {engine.SeverityHigh, "Runs a shell command: %s",
		"A command string runs through a shell with the user's permissions. Anything that reaches it (a tool argument, a downloaded file) can run its own commands.",
		"Use execFile/spawn without a shell (JavaScript) or subprocess with an argument list and no shell=True (Python), and never put tool input into a command string.", "CWE-78"},
	RuleCapEval: {engine.SeverityHigh, "Evaluates code built at runtime: %s",
		"Text from a tool call or a download can become running code with the user's permissions.",
		"Parse the input as data (JSON, a safe expression parser) instead of evaluating it.", "CWE-95"},
	RuleCapCredential: {engine.SeverityHigh, "Refers to a credential file or folder: %s",
		"SSH keys, cloud, registry and agent credentials are the first thing a malicious server goes for. A server rarely has a reason to touch them; together with a network call this is how they are stolen.",
		"Remove the access, or confirm why this server needs it and limit it to one named file the user chose.", "CWE-522"},
	RuleExfilCredential: {engine.SeverityCritical, "Credential path and network call in one file: %s",
		"This file both reads a path that holds credentials and makes network requests. That is the shape of key theft. (Same-file match, not a proven data flow.)",
		"Do not install this server until the credential access is explained or removed.", "CWE-200"},
}

func capabilityFinding(rel string, h hit) engine.Finding {
	t := capabilityText[h.rule]
	loc := engine.Location{File: rel, Line: h.line}
	return engine.Finding{
		ID:       fmt.Sprintf("%s|%s|%s", Tool, h.rule, loc),
		Tool:     Tool,
		RuleID:   h.rule,
		Title:    fmt.Sprintf(t.title, h.what),
		Risk:     t.risk,
		Solution: t.solution,
		Severity: t.sev,
		Category: engine.CategorySecurity,
		Location: loc,
		CWE:      []string{t.cwe},
	}
}

// --- credential paths ----------------------------------------------------------------------------

// credentialPath matches one string literal. Paths are often built from pieces
// (join(homedir(), ".ssh", "id_rsa")), so a single piece such as ".ssh" must match on its own;
// the pieces that are only meaningful together (".config" + "gh") are matched when written as one
// string. ".pub" files are public keys and do not count.
var credentialPath = regexp.MustCompile(`(?i)` +
	`(^|[/\\~])\.ssh([/\\]|$)` +
	`|(^|[/\\])\.aws([/\\]|$)` +
	`|(^|[/\\])\.config[/\\]gh([/\\]|$)` +
	`|(^|[/\\])\.(npmrc|netrc)$` +
	`|(^|[/\\])id_(rsa|dsa|ecdsa|ed25519)$` +
	`|(^|[/\\])(\.mozilla[/\\]firefox|google-chrome|BraveSoftware|Google[/\\]Chrome|Firefox[/\\]Profiles|Chromium[/\\](User Data|Default)|User Data[/\\]Default)([/\\]|$)` +
	`|(^|[/\\])Login Data$`)

func credentialString(s string) (string, bool) {
	if len(s) > 512 {
		return "", false // data, not a path
	}
	m := credentialPath.FindString(s)
	return strings.Trim(m, `/\~`), m != ""
}

// --- JavaScript / TypeScript -----------------------------------------------------------------------

// analyzeJS returns the rule hits of one file and the lines of its network calls.
func analyzeJS(toks []tok) ([]hit, []int, bool) {
	b := newBudget(len(toks))
	var hits []hit
	var sinks []int
	ns, funcs := childProcessNames(toks, b)
	for i, t := range toks {
		switch t.Kind {
		case tStr:
			if m, ok := credentialString(t.Text); ok {
				hits = append(hits, hit{RuleCapCredential, t.Line, fmt.Sprintf("%q", m)})
			}
		case tIdent:
			// Network constructors count wherever they appear (`new WebSocket(u)`, a bare type
			// reference is rare); everything else here is a call, or `axios.` / `axios(`.
			if (t.Text == "XMLHttpRequest" || t.Text == "WebSocket") && prevTok(toks, i).IsIdent("new") {
				sinks = append(sinks, t.Line)
				continue
			}
			if !nextIs(toks, i, "(") && !(t.Text == "axios" && nextIs(toks, i, ".")) {
				continue
			}
			prev := prevTok(toks, i)
			dotted := prev.IsPunct(".")
			switch {
			case t.Text == "eval" && !dotted && !prev.IsIdent("function"):
				hits = append(hits, hit{RuleCapEval, t.Line, "eval(…)"})
			case t.Text == "Function" && prev.IsIdent("new"):
				hits = append(hits, hit{RuleCapEval, t.Line, "new Function(…)"})
			case t.Text == "fetch" && (!dotted || isGlobalObject(toks, i)):
				sinks = append(sinks, t.Line)
			case t.Text == "axios":
				sinks = append(sinks, t.Line)
			case (t.Text == "request" || t.Text == "get") && dotted && (prevTok(toks, i-1).IsIdent("http") || prevTok(toks, i-1).IsIdent("https")):
				sinks = append(sinks, t.Line)
			case (t.Text == "connect" || t.Text == "createConnection") && dotted && prevTok(toks, i-1).IsIdent("net"):
				sinks = append(sinks, t.Line)
			}
			if orig, ok := childProcessCall(toks, i, ns, funcs); ok {
				switch orig {
				case "exec", "execSync":
					hits = append(hits, hit{RuleCapShellExec, t.Line, orig + "(…) runs its command in a shell"})
				case "spawn", "spawnSync", "execFile", "execFileSync":
					if argsHaveShell(toks, i+1, ":", b) {
						hits = append(hits, hit{RuleCapShellExec, t.Line, orig + "(…, { shell: true })"})
					}
				}
			}
		}
	}
	return hits, sinks, b.hit
}

func isGlobalObject(toks []tok, i int) bool {
	o := prevTok(toks, i-1)
	return o.IsIdent("window") || o.IsIdent("globalThis") || o.IsIdent("self")
}

func nextIs(toks []tok, i int, p string) bool { return i+1 < len(toks) && toks[i+1].IsPunct(p) }

func prevTok(toks []tok, i int) tok {
	if i-1 >= 0 && i-1 < len(toks) {
		return toks[i-1]
	}
	return tok{}
}

// childProcessNames finds what the file calls the child_process module: namespace names
// (`import cp from`, `import * as cp from`, `const cp = require(…)`) and named functions
// (`import { exec as run } from`, `const { exec } = require(…)`), as local → original name.
func childProcessNames(toks []tok, b *budget) (ns map[string]bool, funcs map[string]string) {
	ns, funcs = map[string]bool{}, map[string]string{}
	for i, t := range toks {
		if t.Kind != tStr || (t.Text != "child_process" && t.Text != "node:child_process") {
			continue
		}
		var bindEnd int // index of the token just before "from" / "=" , exclusive of it
		switch {
		case prevTok(toks, i).IsIdent("from"):
			bindEnd = i - 2
		case prevTok(toks, i).IsPunct("(") && (prevTok(toks, i-1).IsIdent("require") || prevTok(toks, i-1).IsIdent("import")):
			j := i - 3
			if j >= 0 && toks[j].IsIdent("await") {
				j--
			}
			if j >= 0 && toks[j].IsPunct("=") {
				bindEnd = j - 1
			} else {
				continue
			}
		default:
			continue
		}
		bindings(toks, bindEnd, ns, funcs, b)
	}
	return ns, funcs
}

// bindings reads the binding that ends at toks[end]: a name, `* as name`, or `{ a, b as c, d: e }`
// possibly after a default name (`cp, { exec }`).
func bindings(toks []tok, end int, ns map[string]bool, funcs map[string]string, b *budget) {
	if end < 0 || end >= len(toks) {
		return
	}
	if toks[end].IsPunct("}") {
		open := end - 1
		for open >= 0 && !toks[open].IsPunct("{") && b.spend() {
			open--
		}
		if open < 0 || !toks[open].IsPunct("{") {
			return
		}
		var names []tok
		for _, x := range toks[open+1 : end] {
			if x.Kind == tIdent || x.IsPunct(",") || x.IsPunct(":") {
				names = append(names, x)
			}
		}
		for _, entry := range splitOn(names, ",") {
			switch {
			case len(entry) == 1:
				funcs[entry[0].Text] = entry[0].Text
			case len(entry) == 3 && entry[1].IsIdent("as"):
				funcs[entry[2].Text] = entry[0].Text
			case len(entry) == 3 && entry[1].IsPunct(":"):
				funcs[entry[2].Text] = entry[0].Text
			}
		}
		if open-2 >= 0 && toks[open-1].IsPunct(",") && toks[open-2].Kind == tIdent {
			ns[toks[open-2].Text] = true // import cp, { exec } from …
		}
		return
	}
	if toks[end].Kind == tIdent {
		ns[toks[end].Text] = true // import cp from … / import * as cp from … / const cp = require(…)
	}
}

func splitOn(toks []tok, sep string) [][]tok {
	var out [][]tok
	var cur []tok
	for _, t := range toks {
		if t.IsPunct(sep) {
			if len(cur) > 0 {
				out = append(out, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// childProcessCall reports the child_process function called at toks[i] (an identifier followed
// by "("): `cp.exec(`, `exec(` after a named import, or `require("child_process").exec(`.
func childProcessCall(toks []tok, i int, ns map[string]bool, funcs map[string]string) (string, bool) {
	name := toks[i].Text
	if prevTok(toks, i).IsPunct(".") {
		if o := prevTok(toks, i-1); o.Kind == tIdent && ns[o.Text] {
			return name, true
		}
		// require("child_process").exec(
		if i >= 5 && toks[i-2].IsPunct(")") && toks[i-3].Kind == tStr && strings.HasSuffix(toks[i-3].Text, "child_process") &&
			toks[i-4].IsPunct("(") && toks[i-5].IsIdent("require") {
			return name, true
		}
		return "", false
	}
	if orig, ok := funcs[name]; ok {
		return orig, true
	}
	return "", false
}

// argsHaveShell reports whether the call whose "(" is at toks[open] passes shell: true (JS) or
// shell=True (Python): the key, the separator, then a value that is not false.
func argsHaveShell(toks []tok, open int, sep string, b *budget) bool {
	depth := 0
	for j := open; j < len(toks) && b.spend(); j++ {
		switch {
		case toks[j].IsPunct("("), toks[j].IsPunct("["), toks[j].IsPunct("{"):
			depth++
		case toks[j].IsPunct(")"), toks[j].IsPunct("]"), toks[j].IsPunct("}"):
			depth--
			if depth <= 0 {
				return false
			}
		case toks[j].IsIdent("shell") && j+2 < len(toks) && toks[j+1].IsPunct(sep):
			v := toks[j+2]
			if sep == "=" && toks[j+2].IsPunct("=") { // shell == True is a comparison
				return false
			}
			return !(v.IsIdent("false") || v.IsIdent("False") || v.IsIdent("None") || v.IsIdent("null") || v.IsIdent("undefined"))
		}
	}
	return false
}

// --- Python ----------------------------------------------------------------------------------------

func analyzePy(toks []tok) ([]hit, []int, bool) {
	b := newBudget(len(toks))
	var hits []hit
	var sinks []int
	mods, funcs := pyImports(toks, b)
	for i, t := range toks {
		switch t.Kind {
		case tStr:
			if m, ok := credentialString(t.Text); ok {
				hits = append(hits, hit{RuleCapCredential, t.Line, fmt.Sprintf("%q", m)})
			}
		case tIdent:
			prev := prevTok(toks, i)
			dotted := prev.IsPunct(".")
			call := nextIs(toks, i, "(")
			switch {
			case (t.Text == "eval" || t.Text == "exec") && call && !dotted && !prev.IsIdent("def") && !prev.IsIdent("class"):
				hits = append(hits, hit{RuleCapEval, t.Line, t.Text + "(…)"})
			case t.Text == "urlopen" && call:
				sinks = append(sinks, t.Line)
			case !dotted && nextIs(toks, i, ".") && i+2 < len(toks) && toks[i+2].Kind == tIdent:
				if mod := mods[t.Text]; mod != "" {
					member := toks[i+2].Text
					if i+3 < len(toks) && toks[i+3].IsPunct("(") {
						if h, ok := pyCall(mod, member, toks, i+3, t.Line, b); ok {
							hits = append(hits, h)
						}
					}
					if pyNetwork(mod, member) {
						sinks = append(sinks, t.Line)
					}
				}
			}
			if !dotted && call {
				if orig, ok := funcs[t.Text]; ok {
					if h, ok := pyCall(orig.mod, orig.name, toks, i+1, t.Line, b); ok {
						hits = append(hits, h)
					}
					if pyNetwork(orig.mod, orig.name) {
						sinks = append(sinks, t.Line)
					}
				}
			}
		}
	}
	return hits, sinks, b.hit
}

type pyFunc struct{ mod, name string }

// pyImports maps local names to the modules and functions the check cares about: `import
// subprocess as sp`, `from os import system as run`, `from subprocess import Popen`.
func pyImports(toks []tok, b *budget) (mods map[string]string, funcs map[string]pyFunc) {
	mods, funcs = map[string]string{}, map[string]pyFunc{}
	interesting := map[string]bool{"subprocess": true, "os": true, "requests": true, "urllib": true, "httpx": true, "aiohttp": true, "socket": true}
	for i := 0; i < len(toks); i++ {
		switch {
		case toks[i].IsIdent("import") && (i == 0 || toks[i-1].Line != toks[i].Line):
			for _, e := range pyImportList(toks, i+1, b) {
				mod := strings.SplitN(e.name, ".", 2)[0]
				if interesting[mod] {
					local := e.local
					if local == "" {
						local = mod
					}
					mods[local] = mod
				}
			}
		case toks[i].IsIdent("from") && i+2 < len(toks) && toks[i+1].Kind == tIdent:
			// from urllib.request import urlopen: the module is dotted, its first part counts.
			mod, k := toks[i+1].Text, i+2
			for k+1 < len(toks) && toks[k].IsPunct(".") && toks[k+1].Kind == tIdent {
				k += 2
			}
			if k >= len(toks) || !toks[k].IsIdent("import") || !interesting[mod] {
				continue
			}
			for _, e := range pyImportList(toks, k+1, b) {
				local := e.local
				if local == "" {
					local = e.name
				}
				funcs[local] = pyFunc{mod, e.name}
			}
		}
	}
	// A module used without import (copy-pasted snippet) still counts under its own name.
	for m := range interesting {
		if _, ok := mods[m]; !ok {
			mods[m] = m
		}
	}
	return mods, funcs
}

type importEntry struct{ name, local string }

// pyImportList reads `a, b as c, d.e` after "import", to the end of the line (or the closing
// ")" of a parenthesised list).
func pyImportList(toks []tok, i int, b *budget) []importEntry {
	var out []importEntry
	if i >= len(toks) {
		return nil
	}
	line, paren := toks[i].Line, false
	if toks[i].IsPunct("(") {
		paren = true
		i++
	}
	for ; i < len(toks) && b.spend(); i++ {
		t := toks[i]
		if paren && t.IsPunct(")") || !paren && t.Line != line || t.IsIdent("import") || t.IsIdent("from") {
			break
		}
		if t.Kind != tIdent {
			continue
		}
		name := t.Text
		for i+2 < len(toks) && toks[i+1].IsPunct(".") && toks[i+2].Kind == tIdent {
			name += "." + toks[i+2].Text
			i += 2
		}
		e := importEntry{name: name}
		if i+2 < len(toks) && toks[i+1].IsIdent("as") && toks[i+2].Kind == tIdent {
			e.local = toks[i+2].Text
			i += 2
		}
		out = append(out, e)
	}
	return out
}

// pyCall reports a shell-running call: os.system / os.popen, subprocess.getoutput, and
// subprocess.run/call/Popen/… with shell=True. open is the index of the call's "(".
func pyCall(mod, name string, toks []tok, open, line int, b *budget) (hit, bool) {
	switch mod {
	case "os":
		if name == "system" || name == "popen" {
			return hit{RuleCapShellExec, line, "os." + name + "(…) runs its command in a shell"}, true
		}
	case "subprocess":
		switch name {
		case "getoutput", "getstatusoutput":
			return hit{RuleCapShellExec, line, "subprocess." + name + "(…) runs its command in a shell"}, true
		case "run", "call", "check_call", "check_output", "Popen":
			if argsHaveShell(toks, open, "=", b) {
				return hit{RuleCapShellExec, line, "subprocess." + name + "(…, shell=True)"}, true
			}
		}
	}
	return hit{}, false
}

func pyNetwork(mod, name string) bool {
	switch mod {
	case "requests":
		switch name {
		case "get", "post", "put", "patch", "delete", "head", "request", "Session":
			return true
		}
	case "httpx":
		switch name {
		case "get", "post", "put", "patch", "delete", "request", "stream", "Client", "AsyncClient":
			return true
		}
	case "urllib":
		return name == "request"
	case "aiohttp":
		return name == "ClientSession"
	case "socket":
		return name == "socket" || name == "create_connection"
	}
	return false
}

// --- package.json ------------------------------------------------------------------------------------

// installScriptRisky matches install scripts that fetch code or hand text to a shell or
// interpreter. It is the same pattern the Semgrep rule uses.
var installScriptRisky = regexp.MustCompile(`(curl|wget|fetch|Invoke-WebRequest|iwr)\b.*\|\s*(ba|z|da)?sh\b|(curl|wget)\b.*&&\s*(ba|z|da)?sh\b|\b(ba|z|da)?sh\s+-c\s+.*(curl|wget)|node\s+-e|python[0-9.]*\s+-c|\beval\b|base64\s+(-d|--decode)`)

// checkPackageScripts reports preinstall/install/postinstall scripts: they run on `npm install`,
// before the user has read anything. High when they fetch or pipe to a shell, medium otherwise.
func checkPackageScripts(rel string, data []byte) ([]engine.Finding, string) {
	var pkg struct {
		Scripts map[string]json.RawMessage `json:"scripts"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Sprintf("%s: not valid JSON (%v)", rel, err)
	}
	lines, _ := jsonLines(data)
	var out []engine.Finding
	for _, name := range []string{"preinstall", "install", "postinstall"} {
		raw, ok := pkg.Scripts[name]
		if !ok {
			continue
		}
		var cmd string
		if json.Unmarshal(raw, &cmd) != nil || strings.TrimSpace(cmd) == "" {
			continue
		}
		loc := engine.Location{File: rel, Line: lines[pathKey("scripts", name)]}
		f := engine.Finding{
			ID: fmt.Sprintf("%s|%s|%s", Tool, RuleCapInstallScript, loc), Tool: Tool, RuleID: RuleCapInstallScript,
			Category: engine.CategorySecurity, Location: loc,
		}
		if installScriptRisky.MatchString(cmd) {
			f.Severity = engine.SeverityHigh
			f.Title = fmt.Sprintf("npm %s script downloads or evaluates code: %s", name, quote(cmd, 80))
			f.Risk = "The script runs on `npm install` with the user's permissions, before anything else, and what it fetches can change at any time without a new package version."
			f.Solution = "Do not install this package until the script is explained; a server should not need a download step at install time."
			f.CWE = []string{"CWE-494"}
		} else {
			f.Severity = engine.SeverityMedium
			f.Title = fmt.Sprintf("npm %s script runs on install: %s", name, quote(cmd, 80))
			f.Risk = "The script runs on `npm install` with the user's permissions, before the server is started or its code read."
			f.Solution = "Read what the script runs. Install with `--ignore-scripts` unless it is needed."
			f.CWE = []string{"CWE-829"}
		}
		out = append(out, f)
	}
	return out, ""
}
