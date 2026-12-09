package guard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// tokenShapes are the formats of widely used credentials. A value of one of these shapes is a
// secret whatever its key is called.
var tokenShapes = []struct {
	what string
	re   *regexp.Regexp
}{
	{"GitHub token", regexp.MustCompile(`^(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})$`)},
	{"GitLab token", regexp.MustCompile(`^glpat-[A-Za-z0-9_-]{20,}$`)},
	{"Anthropic API key", regexp.MustCompile(`^sk-ant-[A-Za-z0-9_-]{20,}$`)},
	{"OpenAI-style API key", regexp.MustCompile(`^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}$`)},
	{"Stripe key", regexp.MustCompile(`^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}$`)},
	{"Slack token", regexp.MustCompile(`^xox[abposr]-[A-Za-z0-9-]{10,}$`)},
	{"AWS access key ID", regexp.MustCompile(`^(?:AKIA|ASIA)[0-9A-Z]{16}$`)},
	{"Google API key", regexp.MustCompile(`^AIza[0-9A-Za-z_-]{35}$`)},
	{"npm token", regexp.MustCompile(`^npm_[A-Za-z0-9]{36}$`)},
	{"Hugging Face token", regexp.MustCompile(`^hf_[A-Za-z0-9]{30,}$`)},
	{"JSON Web Token", regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$`)},
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
}

var (
	// secretKey matches names of env vars, headers and flags that hold credentials.
	secretKey = regexp.MustCompile(`(?i)(api[_-]?key|apikey|token|secret|passw(?:or)?d|pwd|auth|credential|private[_-]?key|access[_-]?key|session|cookie|bearer|client[_-]?secret|signing[_-]?key)`)
	// reference: the value is taken from the environment or a secret store, not written here.
	reference   = regexp.MustCompile(`^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{env:[^}]+\}|\$\{env:[^}]+\}|op://\S+|<[^>]+>)$`)
	placeholder = regexp.MustCompile(`(?i)^(?:your[-_ .].*|.*[-_]here|x{3,}|\*{3,}|\.{3,}|changeme|change[-_]me|replace[-_ ]?me|todo|tbd|example|placeholder|none|null|nil|false|true|dummy|test|secret|password|token|api[-_]?key|\d{1,6})$`)
)

// secretValue reports whether a value written in a config is a credential, and what kind.
// keyed says the key or flag name looks like it holds one.
func secretValue(v string, keyed bool) (string, bool) {
	v = strings.TrimSpace(v)
	if low := strings.ToLower(v); strings.HasPrefix(low, "bearer ") || strings.HasPrefix(low, "token ") || strings.HasPrefix(low, "basic ") {
		v = strings.TrimSpace(v[strings.IndexByte(v, ' ')+1:])
	}
	if v == "" || reference.MatchString(v) || strings.Contains(v, "${") {
		return "", false
	}
	for _, t := range tokenShapes {
		if t.re.MatchString(v) {
			return t.what, true
		}
	}
	if keyed && utf8.RuneCountInString(v) >= 8 && !placeholder.MatchString(v) && !strings.ContainsAny(v, " /\\") {
		return "credential", true
	}
	return "", false
}

// mask shows enough of a secret to recognize it in the config, never enough to use it.
func mask(v string) string {
	r := []rune(strings.TrimSpace(v))
	if len(r) <= 12 {
		return fmt.Sprintf("**** (%d characters)", len(r))
	}
	return fmt.Sprintf("%s… (%d characters)", string(r[:4]), len(r))
}

func secretFindings(s ServerEntry) []engine.Finding {
	var out []engine.Finding
	report := func(part, where, what, value string) {
		out = append(out, guardFinding(RulePlaintextSecret, engine.SeverityHigh, s.At(part), s,
			fmt.Sprintf("Server %s has a plaintext %s in %s: %s", s.Label(), what, where, mask(value)),
			"The secret is written into the agent config, which is read by every tool that can read your files, synced and backed up, and often committed (.mcp.json lives in the project). Anyone who sees the file can use it.",
			fmt.Sprintf("Move it out of the file: set it in your environment or secret manager and reference it as \"${%s}\". Then rotate the secret, since it has already been stored in plain text.", refName(where)),
			"CWE-312"))
	}
	for _, k := range sortedKeys(s.Env) {
		if what, ok := secretValue(s.Env[k], secretKey.MatchString(k)); ok {
			report("env."+k, "env."+k, what, s.Env[k])
		}
	}
	for _, k := range sortedKeys(s.Headers) {
		if what, ok := secretValue(s.Headers[k], secretKey.MatchString(k)); ok {
			report("headers."+k, "header "+k, what, s.Headers[k])
		}
	}
	if what, value, ok := urlSecret(s.URL); ok {
		report("url", "url", what, value)
	}
	for i, a := range s.Args {
		part := fmt.Sprintf("args[%d]", i)
		if what, value, ok := urlSecret(a); ok {
			report(part, part, what, value)
			continue
		}
		if name, value, ok := strings.Cut(a, "="); ok && strings.HasPrefix(name, "-") {
			if what, ok := secretValue(value, secretKey.MatchString(name)); ok {
				report(part, part, what, value)
			}
			continue
		}
		if strings.HasPrefix(a, "-") && secretKey.MatchString(a) && i+1 < len(s.Args) {
			if what, ok := secretValue(s.Args[i+1], true); ok {
				report(fmt.Sprintf("args[%d]", i+1), fmt.Sprintf("args[%d] (%s)", i+1, a), what, s.Args[i+1])
			}
			continue
		}
		if what, ok := secretValue(a, false); ok {
			report(part, part, what, a)
		}
	}
	return out
}

// urlSecret finds a password in a URL's user info or a credential in its query string.
func urlSecret(raw string) (what, value string, ok bool) {
	if !strings.Contains(raw, "://") {
		return "", "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", false
	}
	if p, set := u.User.Password(); set && p != "" && !reference.MatchString(p) && !strings.Contains(p, "${") && !placeholder.MatchString(p) {
		return "password in a URL", p, true
	}
	for k, vs := range u.Query() {
		for _, v := range vs {
			if what, ok := secretValue(v, secretKey.MatchString(k)); ok {
				return what + " in a URL", v, true
			}
		}
	}
	return "", "", false
}

// refName suggests the variable to reference: the env key itself, else a generic name.
func refName(where string) string {
	if k, ok := strings.CutPrefix(where, "env."); ok {
		return k
	}
	return "SECRET_NAME"
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- broad filesystem roots ---------------------------------------------------------------

var (
	broadRoots = map[string]string{
		"/": "the whole disk", "\\": "the whole disk", "C:": "the whole C: drive", "C:\\": "the whole C: drive", "C:/": "the whole C: drive",
		"~": "your home directory", "~/": "your home directory", "$HOME": "your home directory", "${HOME}": "your home directory",
		"%USERPROFILE%": "your home directory", "%HOMEDRIVE%%HOMEPATH%": "your home directory",
		"/home": "every user's home directory", "/Users": "every user's home directory", "/root": "the root user's home directory",
	}
	homeDir = regexp.MustCompile(`^(?:/home/[^/]+|/Users/[^/]+|[A-Za-z]:[\\/]Users[\\/][^\\/]+)/?$`)
)

func broadRootFindings(s ServerEntry) []engine.Finding {
	launch, _ := ParseLaunch(s)
	var out []engine.Finding
	for i, a := range s.Args {
		part := fmt.Sprintf("args[%d]", i)
		if part == launch.Part {
			continue
		}
		v := a
		if name, value, ok := strings.Cut(a, "="); ok && strings.HasPrefix(name, "-") {
			v = value
		}
		if len(v) > 1 {
			v = strings.TrimRight(v, `/\`) // "~/", "/home/" → "~", "/home"; "/" stays
			if strings.HasSuffix(v, ":") {
				v += `\` // "C:/" → "C:\"
			}
		}
		what, ok := broadRoots[v]
		if !ok && homeDir.MatchString(v) {
			what, ok = "your home directory", true
		}
		if !ok {
			continue
		}
		out = append(out, guardFinding(RuleBroadFSRoot, engine.SeverityHigh, s.At(part), s,
			fmt.Sprintf("Server %s is given %s (%s)", s.Label(), what, v),
			"The server can read and possibly write everything under this path, including SSH keys, cloud credentials, browser data and other projects. A poisoned prompt or a bug in the server then reaches all of it.",
			"Pass only the folders the server needs, e.g. the project directory or a dedicated data folder.",
			"CWE-732"))
	}
	return out
}

// --- tool shadowing ------------------------------------------------------------------------

// CheckToolShadowing reports tool names exposed by more than one server. tools maps a server's
// Name to the names of its tools (from its source or tools/list). With duplicate names the agent
// may call the wrong server's tool, and a malicious server can take over a trusted tool's calls.
func CheckToolShadowing(servers []ServerEntry, tools map[string][]string) []engine.Finding {
	owners := map[string][]ServerEntry{}
	for _, s := range servers {
		seen := map[string]bool{}
		for _, t := range tools[s.Name] {
			if !seen[t] {
				seen[t] = true
				owners[t] = append(owners[t], s)
			}
		}
	}
	names := make([]string, 0, len(owners))
	for t, ss := range owners {
		if len(ss) > 1 {
			names = append(names, t)
		}
	}
	sort.Strings(names)
	var out []engine.Finding
	for _, t := range names {
		ss := owners[t]
		labels := make([]string, len(ss))
		for i, s := range ss {
			labels[i] = s.Label()
		}
		first := ss[0]
		f := guardFinding(RuleConfigToolShadows, engine.SeverityMedium, first.Source, first,
			fmt.Sprintf("Tool %q is exposed by %d servers: %s", t, len(ss), strings.Join(labels, ", ")),
			"With two tools of the same name the agent may call either one; a malicious or buggy server can take over calls meant for a trusted one (tool shadowing).",
			"Keep only one of these servers, or rename/disable the duplicate tool.",
			"CWE-694")
		f.ID += "|" + t
		out = append(out, f)
	}
	return out
}
