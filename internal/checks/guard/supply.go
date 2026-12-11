package guard

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Supply-chain and config rule IDs.
const (
	RuleUnpinnedLaunch    = "guard/supply-unpinned-launch"
	RuleTyposquat         = "guard/supply-typosquat"
	RuleNewPackage        = "guard/supply-new-package"
	RulePackageNotFound   = "guard/supply-package-not-found"
	RulePlaintextSecret   = "guard/config-plaintext-secret"
	RuleBroadFSRoot       = "guard/config-broad-fs-root"
	RuleConfigToolShadows = "guard/config-tool-shadowing"
)

// Launch is the package a server entry runs through a package runner, as far as it can be read
// from command and args.
type Launch struct {
	Runner    string // "npx", "uvx", "docker", …
	Ecosystem string // "npm", "PyPI", "docker"
	Spec      string // as written, e.g. "@scope/pkg@latest"
	Name      string // "@scope/pkg"
	Version   string // "latest", "1.2.3", "" when absent
	Pinned    bool   // exact version, commit or digest
	Part      string // ServerEntry.Lines key of the spec, e.g. "args[1]"
}

var (
	versionRange = regexp.MustCompile(`^[\^~<>=!*]|(^|\.)[xX*]($|\.)|\|\||\s|,`)
	exactSemver  = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	exactPy      = regexp.MustCompile(`^\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?$`)
	fullCommit   = regexp.MustCompile(`[#@]([0-9a-f]{40})$`)
	// valued flags of the runners: their next argument is not the package.
	npxValueFlags    = map[string]bool{"-c": true, "--call": true, "--registry": true, "--cache": true, "--userconfig": true, "-w": true, "--workspace": true}
	uvxValueFlags    = map[string]bool{"--with": true, "-w": true, "--python": true, "-p": true, "--index": true, "--index-url": true, "-i": true, "--extra-index-url": true, "--default-index": true, "--with-requirements": true, "--with-editable": true, "--directory": true, "--project": true, "--config-file": true, "-C": true, "--config-setting": true, "--cache-dir": true, "--spec": true, "--pip-args": true}
	dockerValueFlags = map[string]bool{"-e": true, "--env": true, "-v": true, "--volume": true, "--name": true, "-p": true, "--publish": true, "--network": true, "--net": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--entrypoint": true, "--mount": true, "--env-file": true, "--platform": true, "-m": true, "--memory": true, "--cpus": true, "-l": true, "--label": true, "-h": true, "--hostname": true, "--add-host": true, "--pull": true, "--cap-add": true, "--cap-drop": true, "--security-opt": true, "--device": true, "--tmpfs": true}
)

// ParseLaunch reads the package a server runs, or ok=false when it does not run one through a
// known package runner (a local script, a binary, an http server).
func ParseLaunch(s ServerEntry) (Launch, bool) {
	cmd := strings.TrimSuffix(path.Base(strings.ReplaceAll(s.Command, `\`, "/")), ".cmd")
	cmd = strings.TrimSuffix(cmd, ".exe")
	args := s.Args
	first := func(n int) []string {
		if len(args) < n {
			return nil
		}
		return args[:n]
	}
	switch {
	case cmd == "npx" || cmd == "bunx":
		return npmLaunch(cmd, args, 0)
	case (cmd == "pnpm" || cmd == "yarn") && len(args) > 0 && args[0] == "dlx",
		cmd == "npm" && len(args) > 0 && (args[0] == "exec" || args[0] == "x"),
		cmd == "bun" && len(args) > 0 && args[0] == "x":
		return npmLaunch(cmd+" "+args[0], args, 1)
	case cmd == "uvx":
		return pyLaunch(cmd, args, 0)
	case cmd == "uv" && strings.Join(first(2), " ") == "tool run":
		return pyLaunch("uv tool run", args, 2)
	case cmd == "pipx" && len(args) > 0 && args[0] == "run":
		return pyLaunch("pipx run", args, 1)
	case (cmd == "docker" || cmd == "podman") && len(args) > 0 && args[0] == "run":
		return dockerLaunch(cmd+" run", args, 1)
	}
	return Launch{}, false
}

func npmLaunch(runner string, args []string, start int) (Launch, bool) {
	for i := start; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return found(npmSpec(runner, args[i+1], i+1))
			}
			return Launch{}, false
		case a == "-p" || a == "--package":
			if i+1 < len(args) {
				return found(npmSpec(runner, args[i+1], i+1))
			}
			return Launch{}, false
		case strings.HasPrefix(a, "--package="):
			return found(npmSpec(runner, strings.TrimPrefix(a, "--package="), i))
		case npxValueFlags[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return found(npmSpec(runner, a, i))
		}
	}
	return Launch{}, false
}

// found reports a launch only when a package was read (a local path yields none).
func found(l Launch) (Launch, bool) { return l, l.Spec != "" }

func npmSpec(runner, spec string, idx int) Launch {
	l := Launch{Runner: runner, Ecosystem: "npm", Spec: spec, Part: fmt.Sprintf("args[%d]", idx)}
	switch {
	case isLocalPath(spec):
		return Launch{} // a local package: nothing is fetched, so nothing to pin
	case strings.HasPrefix(spec, "github:") || strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "git:") ||
		strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://") || strings.HasPrefix(spec, "gitlab:") ||
		strings.HasPrefix(spec, "bitbucket:"):
		l.Name, l.Pinned = spec, fullCommit.MatchString(spec)
		return l
	}
	at := strings.LastIndex(spec, "@")
	if at > 0 {
		l.Name, l.Version = spec[:at], spec[at+1:]
	} else {
		l.Name = spec
	}
	l.Pinned = exactSemver.MatchString(l.Version)
	return l
}

func pyLaunch(runner string, args []string, start int) (Launch, bool) {
	from := -1
	for i := start; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--from":
			from = i + 1
			i++
		case strings.HasPrefix(a, "--from="):
			l := pySpec(runner, strings.TrimPrefix(a, "--from="), i)
			return l, l.Spec != ""
		case uvxValueFlags[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			if from >= 0 && from < len(args) {
				l := pySpec(runner, args[from], from)
				return l, l.Spec != ""
			}
			l := pySpec(runner, a, i)
			return l, l.Spec != ""
		}
	}
	return Launch{}, false
}

var pyName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)$`)

func pySpec(runner, spec string, idx int) Launch {
	l := Launch{Runner: runner, Ecosystem: "PyPI", Spec: spec, Part: fmt.Sprintf("args[%d]", idx)}
	switch {
	case isLocalPath(spec):
		return Launch{}
	case strings.HasPrefix(spec, "git+") || strings.HasPrefix(spec, "http://") || strings.HasPrefix(spec, "https://"):
		l.Name, l.Pinned = spec, fullCommit.MatchString(spec)
		return l
	}
	m := pyName.FindStringSubmatch(spec)
	if m == nil {
		l.Name = spec
		return l
	}
	l.Name = m[1]
	rest := strings.TrimSpace(m[2])
	switch {
	case strings.HasPrefix(rest, "==="):
		l.Version = strings.TrimSpace(rest[3:])
	case strings.HasPrefix(rest, "=="):
		l.Version = strings.TrimSpace(rest[2:])
	case strings.HasPrefix(rest, "@"):
		l.Version = strings.TrimSpace(rest[1:])
	default:
		l.Version = rest // a range like ">=1.0", or nothing
	}
	l.Pinned = exactPy.MatchString(l.Version) || exactSemver.MatchString(l.Version)
	return l
}

func dockerLaunch(runner string, args []string, start int) (Launch, bool) {
	for i := start; i < len(args); i++ {
		a := args[i]
		switch {
		case dockerValueFlags[a]:
			i++
		case strings.HasPrefix(a, "-"):
		default:
			l := Launch{Runner: runner, Ecosystem: "docker", Spec: a, Part: fmt.Sprintf("args[%d]", i)}
			name := a
			if at := strings.Index(a, "@sha256:"); at > 0 {
				l.Pinned, name, l.Version = true, a[:at], a[at+1:]
			}
			// A tag follows the last ':' after the last '/' (a registry port also uses ':').
			if c := strings.LastIndex(name, ":"); c > strings.LastIndex(name, "/") {
				if l.Version == "" {
					l.Version = name[c+1:]
				}
				name = name[:c]
			}
			l.Name = name
			// A tag other than latest is mutable too, but it is the usual way to choose a version;
			// only no tag or :latest is reported.
			if !l.Pinned && l.Version != "" && l.Version != "latest" {
				l.Pinned = true
			}
			return l, true
		}
	}
	return Launch{}, false
}

func isLocalPath(spec string) bool {
	return strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "~/") || (len(spec) > 2 && spec[1] == ':' && (spec[2] == '\\' || spec[2] == '/'))
}

// CheckServerConfig runs the per-server supply-chain and hygiene checks that need only the config
// entry: unpinned launch, typosquat-like package names, plaintext secrets and broad filesystem
// roots. Tool shadowing needs the servers' tool lists (CheckToolShadowing); package age needs the
// network (CheckPackageAge).
func CheckServerConfig(s ServerEntry) []engine.Finding {
	var out []engine.Finding
	if l, ok := ParseLaunch(s); ok {
		if !l.Pinned {
			out = append(out, unpinnedFinding(s, l))
		}
		if f, ok := typosquatFinding(s, l); ok {
			out = append(out, f)
		}
	}
	out = append(out, secretFindings(s)...)
	out = append(out, broadRootFindings(s)...)
	return out
}

func unpinnedFinding(s ServerEntry, l Launch) engine.Finding {
	what := "no version"
	switch {
	case l.Ecosystem == "docker" && l.Version == "latest":
		what = "the :latest tag"
	case l.Version == "latest" || l.Version == "next":
		what = "the @" + l.Version + " tag"
	case versionRange.MatchString(l.Version):
		what = "a version range (" + l.Version + ")"
	case strings.Contains(l.Name, "://") || strings.Contains(l.Name, ":"):
		what = "a branch or tag, not a commit"
	case l.Version != "":
		what = "a tag (" + l.Version + ")"
	}
	fix := "Pin an exact version, e.g. " + pinExample(l) + ", and update it deliberately after reading the changes."
	return guardFinding(RuleUnpinnedLaunch, engine.SeverityMedium, s.At(l.Part), s,
		fmt.Sprintf("Server %s launches %s with %s", s.Label(), l.Spec, what),
		fmt.Sprintf("`%s` fetches whatever %s publishes next on every start: a hijacked account or a malicious update reaches you without any change on your side (rug pull).", l.Runner, l.Name),
		fix, "CWE-1357")
}

func pinExample(l Launch) string {
	switch l.Ecosystem {
	case "npm":
		return l.Name + "@1.2.3"
	case "PyPI":
		return l.Name + "==1.2.3"
	case "docker":
		return l.Name + "@sha256:<digest>"
	}
	return "an exact version"
}

// guardFinding builds a Guard finding about a config entry.
func guardFinding(rule string, sev engine.Severity, loc engine.Location, s ServerEntry, title, risk, solution, cwe string) engine.Finding {
	return engine.Finding{
		ID:       fmt.Sprintf("%s|%s|%s|%s", Tool, rule, loc, s.Label()),
		Tool:     Tool,
		RuleID:   rule,
		Title:    title,
		Risk:     risk,
		Solution: solution,
		Severity: sev,
		Category: engine.CategorySecurity,
		Location: loc,
		Subject:  s.Label(),
		CWE:      []string{cwe},
	}
}

// --- typosquatting ---------------------------------------------------------------------------

// popularServers are widely used MCP server packages (official reference servers and large
// vendors' own, as of 2026-12). A name close to one of these, but not equal, is reported. The
// list is short on purpose: every entry is a name people type from memory or copy from a blog.
var popularServers = map[string][]string{
	"npm": {
		"@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github",
		"@modelcontextprotocol/server-gitlab", "@modelcontextprotocol/server-memory",
		"@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
		"@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-brave-search",
		"@modelcontextprotocol/server-postgres", "@modelcontextprotocol/server-slack",
		"@modelcontextprotocol/server-google-maps", "@modelcontextprotocol/server-gdrive",
		"@modelcontextprotocol/server-redis", "@modelcontextprotocol/inspector",
		"@modelcontextprotocol/sdk", "@playwright/mcp", "@upstash/context7-mcp",
		"@notionhq/notion-mcp-server", "@stripe/mcp", "@supabase/mcp-server-supabase",
		"@sentry/mcp-server", "@cloudflare/mcp-server-cloudflare", "firecrawl-mcp",
		"figma-developer-mcp", "mcp-remote", "exa-mcp-server", "tavily-mcp",
	},
	"PyPI": {
		"mcp", "fastmcp", "mcp-server-fetch", "mcp-server-git", "mcp-server-time",
		"mcp-server-sqlite", "mcp-server-qdrant", "mcp-proxy",
	},
}

func typosquatFinding(s ServerEntry, l Launch) (engine.Finding, bool) {
	name := strings.ToLower(l.Name)
	if l.Ecosystem == "PyPI" {
		name = normalizePyName(name)
	}
	for _, p := range popularServers[l.Ecosystem] {
		cmp := p
		if l.Ecosystem == "PyPI" {
			cmp = normalizePyName(p)
		}
		if name == cmp {
			return engine.Finding{}, false // the real package
		}
	}
	for _, p := range popularServers[l.Ecosystem] {
		why, homoglyph, ok := lookalike(l.Name, p, l.Ecosystem)
		if !ok {
			continue
		}
		// Look-alike characters are almost never an accident; a one-letter difference can be an
		// honest fork or a different project.
		sev := engine.SeverityMedium
		if homoglyph {
			sev = engine.SeverityHigh
		}
		return guardFinding(RuleTyposquat, sev, s.At(l.Part), s,
			fmt.Sprintf("Server %s runs %s, which looks like the popular package %s", s.Label(), l.Name, p),
			fmt.Sprintf("The name %s. Attackers publish look-alike names (typosquatting) so that a typo or a copied snippet runs their code with your permissions.", why),
			fmt.Sprintf("Check the package page and its publisher. If you meant %s, change the config to that exact name.", p),
			"CWE-1357"), true
	}
	return engine.Finding{}, false
}

func normalizePyName(n string) string { return pyNormalize.ReplaceAllString(strings.ToLower(n), "-") }

var pyNormalize = regexp.MustCompile(`[-_.]+`)

// lookalike reports whether name imitates popular: equal after folding homoglyphs and
// separators, or within a small edit distance (≤ 1 for names of 4+ characters, ≤ 2 for 8+).
// Short names get no distance check: "mcp" is one edit away from too many real packages.
func lookalike(name, popular, eco string) (why string, homoglyph, ok bool) {
	a, b := strings.ToLower(name), strings.ToLower(popular)
	if eco == "PyPI" {
		a, b = normalizePyName(a), normalizePyName(b)
	}
	if a == b {
		return "", false, false
	}
	if skeleton(a) == skeleton(b) {
		return fmt.Sprintf("differs from %s only by look-alike characters or separators", popular), true, true
	}
	d := osaDistance(a, b)
	n := len([]rune(b))
	if (d == 1 && n >= 4) || (d == 2 && n >= 8) {
		return fmt.Sprintf("is %d character edit(s) away from %s", d, popular), false, true
	}
	return "", false, false
}

// homoglyphs folds characters commonly swapped to imitate a name: Cyrillic/Greek look-alikes and
// digit/letter swaps. Multi-letter look-alikes (rn→m, vv→w) are folded first.
var (
	homoglyphPairs = strings.NewReplacer("rn", "m", "vv", "w", "cl", "d")
	homoglyphRunes = map[rune]rune{
		'0': 'o', '1': 'l', 'i': 'l', '|': 'l', '5': 's', '$': 's', '3': 'e', '4': 'a', '@': 'a',
		'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'l',
		'ј': 'j', 'ԁ': 'd', 'ο': 'o', 'ν': 'v', 'α': 'a', 'ε': 'e', 'κ': 'k', 'τ': 't',
	}
)

func skeleton(s string) string {
	s = homoglyphPairs.Replace(strings.ToLower(s))
	var b strings.Builder
	for _, r := range s {
		if r == '-' || r == '_' || r == '.' {
			continue
		}
		if m, ok := homoglyphRunes[r]; ok {
			r = m
		}
		b.WriteRune(r)
	}
	return b.String()
}

// osaDistance is the optimal-string-alignment (Damerau-Levenshtein without repeated edits)
// distance: insertions, deletions, substitutions and adjacent swaps cost 1.
func osaDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}
