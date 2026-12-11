package deploy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// instruction is one Dockerfile instruction, continuation lines joined; Line is where it starts.
type instruction struct {
	Cmd  string // upper-case: FROM, ENV, USER, …
	Args string
	Line int
}

// parseDockerfile splits a Dockerfile into instructions. Comments and blank lines are dropped,
// "\" continues a line (a comment line inside a continuation is skipped, as Docker does). Heredoc
// bodies are not specially handled: they are rare in the instructions these rules read.
func parseDockerfile(src string) []instruction {
	var out []instruction
	var cur strings.Builder
	start := 0
	escape := byte('\\')
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if i < 10 && strings.HasPrefix(line, "#") { // parser directive: # escape=`
			if m := escapeDirective.FindStringSubmatch(line); m != nil {
				escape = m[1][0]
			}
		}
		if strings.HasPrefix(line, "#") || (line == "" && cur.Len() == 0) {
			continue
		}
		if cur.Len() == 0 {
			start = i + 1
		}
		if strings.HasSuffix(line, string(escape)) {
			cur.WriteString(strings.TrimSuffix(line, string(escape)))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(line)
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		if text == "" {
			continue
		}
		cmd, args, _ := strings.Cut(text, " ")
		out = append(out, instruction{Cmd: strings.ToUpper(cmd), Args: strings.TrimSpace(args), Line: start})
	}
	if t := strings.TrimSpace(cur.String()); t != "" { // file ends inside a continuation
		cmd, args, _ := strings.Cut(t, " ")
		out = append(out, instruction{Cmd: strings.ToUpper(cmd), Args: strings.TrimSpace(args), Line: start})
	}
	return out
}

var escapeDirective = regexp.MustCompile(`(?i)^#\s*escape\s*=\s*(\\|` + "`" + `)\s*$`)

// stage is the instructions from one FROM to the next.
type stage struct {
	Image string // as written after FROM (flags removed)
	Alias string
	From  instruction
	Body  []instruction
}

func stages(ins []instruction) []stage {
	var out []stage
	for _, in := range ins {
		if in.Cmd == "FROM" {
			img, alias := fromParts(in.Args)
			out = append(out, stage{Image: img, Alias: alias, From: in})
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].Body = append(out[len(out)-1].Body, in)
		}
		// ARG before the first FROM only feeds FROM lines; it is checked below via argsBefore.
	}
	return out
}

// fromParts reads `[--platform=x] image [AS name]`.
func fromParts(args string) (image, alias string) {
	f := strings.Fields(args)
	for len(f) > 0 && strings.HasPrefix(f[0], "--") {
		f = f[1:]
	}
	if len(f) == 0 {
		return "", ""
	}
	image = f[0]
	if len(f) >= 3 && strings.EqualFold(f[1], "as") {
		alias = f[2]
	}
	return image, alias
}

// --- rules --------------------------------------------------------------------------------------

const (
	RuleDockerRoot        = "deploy/docker-root-user"
	RuleDockerLatest      = "deploy/docker-latest-tag"
	RuleDockerSecret      = "deploy/docker-secret-in-env"
	RuleDockerHealthcheck = "deploy/docker-no-healthcheck"
	RuleDockerIgnore      = "deploy/docker-no-dockerignore"
)

// checkDockerfile applies the Dockerfile rules to one file. hasDockerignore says whether a
// .dockerignore sits next to it (or at the project root).
func checkDockerfile(rel, src string, hasDockerignore bool) []engine.Finding {
	ins := parseDockerfile(src)
	st := stages(ins)
	if len(st) == 0 {
		return nil // not a Dockerfile we can read (empty, or no FROM)
	}
	var out []engine.Finding
	add := func(rule string, sev engine.Severity, line int, title, risk, solution, cwe string) {
		out = append(out, finding(rule, sev, engine.CategoryDeploy, engine.Location{File: rel, Line: line}, title, risk, solution, cwe))
	}

	aliases := map[string]bool{}
	for _, s := range st {
		if why := movingTag(s.Image, aliases); why != "" {
			add(RuleDockerLatest, engine.SeverityMedium, s.From.Line,
				fmt.Sprintf("Base image %s %s", s.Image, why),
				"A moving tag gives a different image on every build: builds are not reproducible and a compromised or broken upstream image reaches production without any change in this repository.",
				"Pin the image to a version tag (for example node:22.11-slim) or, stricter, a digest (image@sha256:…), and update it deliberately.", "CWE-1104")
		}
		if s.Alias != "" {
			aliases[strings.ToLower(s.Alias)] = true
		}
		for _, in := range s.Body {
			switch in.Cmd {
			case "ENV", "ARG":
				// One finding per instruction (two on a line would share a Key and dedupe away).
				var sev engine.Severity
				var titles []string
				for _, kv := range envPairs(in) {
					if s, title := secretEnv(in.Cmd, kv); title != "" {
						sev = max(sev, s)
						titles = append(titles, title)
					}
				}
				if len(titles) > 0 {
					add(RuleDockerSecret, sev, in.Line, strings.Join(titles, "; "),
						"The value is stored in the image layers (and, for ARG, in the build history): anyone who can pull or inspect the image can read it.",
						"Pass secrets at run time (environment from the orchestrator, a mounted secret file) or use BuildKit `RUN --mount=type=secret`; never write them into the Dockerfile.", "CWE-798")
				}
			}
		}
	}

	final := st[len(st)-1]
	if !nonRootBase(final.Image) {
		user, line := finalUser(final)
		if user == "" || user == "root" || user == "0" {
			if line == 0 {
				line = final.From.Line
			}
			add(RuleDockerRoot, engine.SeverityMedium, line,
				"The container runs as root",
				"If the application is compromised, the attacker is root inside the container, which makes escaping it and tampering with mounted files much easier.",
				"Create an unprivileged user and switch to it before the final CMD/ENTRYPOINT (`RUN adduser …` then `USER app`), or use an image that ships a non-root user.", "CWE-250")
		}
	}
	if !hasHealthcheck(final) {
		add(RuleDockerHealthcheck, engine.SeverityLow, final.From.Line,
			"No HEALTHCHECK in the final image",
			"Without a health check, the platform can only tell that the process exists, not that it serves requests, so a hung container keeps receiving traffic.",
			"Add a HEALTHCHECK that calls the app's health endpoint (or have the orchestrator define a probe, then ignore this hint).", "CWE-693")
	}
	if !hasDockerignore {
		add(RuleDockerIgnore, engine.SeverityLow, 1,
			"No .dockerignore next to the Dockerfile",
			"`COPY . .` then sends everything in the folder into the image: .git history, .env files, local credentials and node_modules.",
			"Add a .dockerignore listing at least .git, .env*, node_modules and build output.", "CWE-538")
	}
	return out
}

// movingTag explains why a FROM image is not pinned, or "" when it is (or cannot be judged).
func movingTag(image string, aliases map[string]bool) string {
	img := strings.TrimSpace(image)
	switch {
	case img == "", strings.EqualFold(img, "scratch"), aliases[strings.ToLower(img)], strings.Contains(img, "$"):
		return "" // scratch, an earlier stage, or chosen by an ARG (judged at build time)
	case strings.Contains(img, "@sha256:"):
		return ""
	}
	name := img
	if i := strings.LastIndex(img, "/"); i >= 0 {
		name = img[i+1:]
	}
	tag := ""
	if i := strings.Index(name, ":"); i >= 0 {
		tag = name[i+1:]
	}
	switch strings.ToLower(tag) {
	case "":
		return "has no tag, which means :latest"
	case "latest":
		return "uses the :latest tag"
	}
	return ""
}

// nonRootBase: images whose default user is not root, by their published tag.
func nonRootBase(image string) bool {
	l := strings.ToLower(image)
	return strings.Contains(l, "distroless") && strings.Contains(l, "nonroot") || strings.Contains(l, ":nonroot")
}

// finalUser is the last USER of the stage (name only) and its line; "" when there is none.
func finalUser(s stage) (string, int) {
	user, line := "", 0
	for _, in := range s.Body {
		if in.Cmd == "USER" {
			f := strings.Fields(in.Args)
			if len(f) > 0 {
				user, _, _ = strings.Cut(strings.ToLower(f[0]), ":")
				line = in.Line
			}
		}
	}
	if strings.HasPrefix(user, "$") {
		return "app", line // chosen by an ARG; cannot tell, do not claim root
	}
	return user, line
}

func hasHealthcheck(s stage) bool {
	for _, in := range s.Body {
		if in.Cmd == "HEALTHCHECK" && !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(in.Args)), "NONE") {
			return true
		}
	}
	return false
}

// kv is one NAME[=value] of an ENV or ARG instruction.
type kv struct {
	Key, Value string
	HasValue   bool
}

// envPairs reads `ENV A=1 B="two words"`, the legacy `ENV A value`, and `ARG A[=1]`.
func envPairs(in instruction) []kv {
	args := strings.TrimSpace(in.Args)
	if in.Cmd == "ENV" && !strings.Contains(firstWord(args), "=") {
		k, v, _ := strings.Cut(args, " ") // legacy form: the rest of the line is the value
		return []kv{{Key: k, Value: unquote(strings.TrimSpace(v)), HasValue: strings.TrimSpace(v) != ""}}
	}
	var out []kv
	for _, w := range splitWords(args) {
		k, v, has := strings.Cut(w, "=")
		if k != "" {
			out = append(out, kv{Key: k, Value: unquote(v), HasValue: has})
		}
	}
	return out
}

func firstWord(s string) string {
	w, _, _ := strings.Cut(s, " ")
	return w
}

// splitWords splits on spaces outside quotes.
func splitWords(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			cur.WriteRune(r)
			if r == quote {
				quote = 0
			}
		case r == '"' || r == '\'':
			quote = r
			cur.WriteRune(r)
		case r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// secretName matches variable names that hold credentials. Names that point at a file or a
// place (*_FILE, *_PATH, …) hold no secret themselves.
var secretName = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth[_-]?key)`)
var notSecretSuffix = regexp.MustCompile(`(?i)_(file|path|dir|url|name|id|enabled|ttl|length|header)$`)

// secretEnv judges one ENV/ARG pair; title is "" when it is fine. The value is never put in the
// title: the finding must not repeat the secret it reports.
func secretEnv(cmd string, p kv) (engine.Severity, string) {
	if !secretName.MatchString(p.Key) || notSecretSuffix.MatchString(p.Key) {
		return 0, ""
	}
	literal := p.HasValue && p.Value != "" && !strings.HasPrefix(p.Value, "$") && !placeholderValue(p.Value)
	switch {
	case cmd == "ENV" && literal:
		return engine.SeverityHigh, fmt.Sprintf("ENV %s sets a secret value in the image", p.Key)
	case cmd == "ARG" && literal:
		return engine.SeverityHigh, fmt.Sprintf("ARG %s has a secret default value in the Dockerfile", p.Key)
	case cmd == "ARG" && !p.HasValue:
		return engine.SeverityMedium, fmt.Sprintf("ARG %s passes a secret through build arguments (kept in the image history)", p.Key)
	}
	return 0, ""
}

var placeholder = regexp.MustCompile(`(?i)^(changeme|change-me|change_me|todo|xxx+|\*+|<.*>|your[-_ ].*|example.*|placeholder.*|none|null|false|true)$`)

func placeholderValue(v string) bool { return placeholder.MatchString(strings.TrimSpace(v)) }
