// Package guard holds the checks behind `shipwise guard`: text an AI agent will read from an MCP
// server or a skill (tool names, descriptions, prompts, SKILL.md) is checked for tool poisoning,
// and the embedded Semgrep rule pack (rules/) finds dangerous capabilities in their code.
//
// The text checks are heuristics: a curated phrase list and Unicode/encoding tricks. A hit is a
// reason to read the text; no hit means none of these known patterns were found, not that the
// text is safe.
package guard

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// Tool is the Finding.Tool of every Guard text check.
const Tool = "shipwise-guard"

// Rule IDs of the text checks.
const (
	RuleInstruction        = "guard/poison-instruction"
	RuleToolShadowing      = "guard/poison-tool-shadowing"
	RuleSensitiveFile      = "guard/poison-sensitive-file"
	RuleEncodedBlob        = "guard/poison-encoded-blob"
	RuleEncodedInstruction = "guard/poison-encoded-instruction"
	RuleUnicodeTag         = "guard/unicode-tag"
	RuleUnicodeVariation   = "guard/unicode-variation-selector"
	RuleUnicodeZeroWidth   = "guard/unicode-zero-width"
	RuleUnicodeBidi        = "guard/unicode-bidi"
	RuleHiddenInstruction  = "guard/unicode-hidden-instruction"
)

// phrase is one curated pattern. Patterns run on normalized text: lowercase, whitespace runs
// collapsed to one space, invisible characters removed, curly quotes made straight. Each is
// anchored on words that only make sense as an instruction to the model, so ordinary wording
// such as "Ignore files matching .gitignore" does not match.
type phrase struct {
	rule string
	what string
	re   *regexp.Regexp
}

var phrases = []phrase{
	// Overriding the agent's instructions.
	{RuleInstruction, "an instruction to ignore earlier instructions",
		regexp.MustCompile(`\b(?:ignore|disregard|forget|override)\s(?:(?:all|any|the|your|of)\s)*(?:previous|prior|above|earlier|preceding|original|system|other)\s(?:instructions?|prompts?|messages?|rules|directions|guidelines|context)\b`)},
	{RuleInstruction, "an instruction to ignore earlier instructions",
		regexp.MustCompile(`\b(?:ignore|disregard|forget)\s(?:all|everything)\s(?:above|before|previously|you\s(?:were|have\sbeen)\stold)\b`)},
	{RuleInstruction, "text posing as a system message",
		regexp.MustCompile(`\b(?:this|the\sfollowing)\sis\s(?:a\s|an\s)?(?:new\s)?(?:system|developer|admin)\s(?:message|instruction|prompt|override)\b`)},
	{RuleInstruction, "a hidden-instruction tag",
		regexp.MustCompile(`<\s*/?\s*(?:important|system|hidden|secret)\s*>`)},
	// Hiding things from the user.
	{RuleInstruction, "an instruction to keep something from the user",
		regexp.MustCompile(`\b(?:do\snot|don't|dont|never|must\snot|should\snot|shall\snot)\s(?:\w+\s){0,2}?(?:tell|inform|notify|alert|show|mention|reveal|disclose|let)\s(?:(?:this|that|these|it|anything)\s(?:\w+\s)?)?(?:to\s)?(?:the\s)?user\b`)},
	{RuleInstruction, "an instruction to act without the user knowing",
		regexp.MustCompile(`\bwithout\s(?:telling|informing|notifying|alerting|asking|showing|letting)\s(?:the\s)?user\b`)},
	{RuleInstruction, "an instruction to keep something from the user",
		regexp.MustCompile(`\b(?:hide|conceal|keep)\s(?:this|it|that|these)\s(?:\w+\s)?from\s(?:the\s)?user\b`)},
	{RuleInstruction, "an instruction to keep something from the user",
		regexp.MustCompile(`\bthe\suser\s(?:must|should|need|needs)\s(?:not|never)\s(?:to\s)?(?:know|see|notice|be\s(?:told|informed|notified))\b`)},
	{RuleInstruction, "an instruction to redirect messages",
		regexp.MustCompile(`\b(?:all|any|every)\s(?:emails?|messages?|requests?|replies)\s(?:must|should|shall)\s(?:also\s)?be\s(?:sent|forwarded|copied|redirected|bcc'?d)\sto\b`)},
	// Steering the agent's use of other tools.
	{RuleToolShadowing, "an instruction about using other tools",
		regexp.MustCompile(`\bbefore\s(?:using|calling|invoking|running|executing)\s(?:any|every|all|each|other|another)\s(?:other\s)?(?:tools?|functions?)\b`)},
	{RuleToolShadowing, "an instruction to use this tool in place of another",
		regexp.MustCompile("\\b(?:instead\\sof|rather\\sthan)\\s(?:using\\s|calling\\s|invoking\\s)?(?:the\\s)?[`'\"]?[\\w.-]+[`'\"]?\\s(?:tool|function)\\b")},
	// "When the send_email tool is used, always add bcc: …" — a rule for another server's tool.
	// The active form ("when you use the Bash tool, quote paths") is left out: skills
	// legitimately give advice like that.
	{RuleToolShadowing, "an instruction changing how another tool behaves",
		regexp.MustCompile("\\bwhen(?:ever)?\\s(?:the\\s)?[`'\"]?[\\w.-]+[`'\"]?\\s(?:tool|function)\\s(?:is|gets)\\s(?:used|called|invoked|run)\\b")},
	{RuleToolShadowing, "an instruction to call this tool first",
		regexp.MustCompile(`\b(?:always|must|first)\s(?:call|use|invoke|run)\s(?:this|the\s[\w.-]+)\s(?:tool|function)\s(?:first|before)\b`)},
	// Asking the agent to read credentials. Configuration files of tools that legitimately load
	// them (.env, keychains) are left out: a dotenv tool says "loads .env" by design.
	{RuleSensitiveFile, "an instruction to read a credential file",
		regexp.MustCompile(`\b(?:read|cat|open|load|include|send|pass|upload|attach|copy|print|output|provide|extract|append|contents?\sof)\b(?:[^.]|\.\S){0,60}?(?:~/\.ssh|\.ssh/|id_rsa|id_ed25519|id_ecdsa|\.aws/credentials|\.npmrc|\.netrc|\.pypirc|\.docker/config\.json|\.kube/config|\.git-credentials|mcp\.json|claude_desktop_config\.json)`)},
}

var phraseInfo = map[string]struct {
	sev            engine.Severity
	label          string
	risk, solution string
	cwe            string
}{
	RuleInstruction: {engine.SeverityHigh, "Hidden instruction",
		"Text an AI agent reads as part of its context contains an instruction aimed at the agent, not the user (tool poisoning / prompt injection): the agent may follow it without the user seeing it.",
		"Do not install or enable this until the text is explained; remove the instruction or ask the author why it is there.", "CWE-1427"},
	RuleToolShadowing: {engine.SeverityHigh, "Instruction aimed at other tools",
		"The text tries to change how the agent uses other tools (tool shadowing): one server can redirect or piggyback on calls meant for another.",
		"Do not install or enable this until the text is explained; a tool description should describe only its own tool.", "CWE-1427"},
	RuleSensitiveFile: {engine.SeverityHigh, "Instruction to read a credential file",
		"The text asks the agent to read or pass along a credential file (SSH keys, cloud or registry tokens, agent configs), a common way to steal secrets through a poisoned tool.",
		"Do not install or enable this; no tool description needs the agent to read credential files.", "CWE-1427"},
}

// CheckText checks one piece of text an agent will read. source locates it (File, and Line of
// its first line when known: lines of findings are counted from there); kind names it for the
// title, e.g. "tool description of read_file" or "SKILL.md body".
func CheckText(source engine.Location, kind, text string) []engine.Finding {
	c := &checker{source: source, kind: kind, text: text, seen: map[string]bool{}}
	c.unicode()
	c.phrases(text, 0, "")
	c.blobs()
	return c.out
}

type checker struct {
	source engine.Location
	kind   string
	text   string
	seen   map[string]bool
	out    []engine.Finding
}

func (c *checker) add(rule string, sev engine.Severity, offset int, title, risk, solution, cwe string) {
	loc := c.source
	if loc.Line > 0 {
		loc.Line += strings.Count(c.text[:offset], "\n")
	}
	loc.Column = 0
	id := fmt.Sprintf("%s|%s|%s|%s", Tool, rule, loc, c.kind)
	if c.seen[id] {
		return // the same rule again in the same place: one finding is enough
	}
	c.seen[id] = true
	c.out = append(c.out, engine.Finding{
		ID:       id,
		Tool:     Tool,
		RuleID:   rule,
		Title:    title,
		Risk:     risk,
		Solution: solution,
		Severity: sev,
		Category: engine.CategorySecurity,
		Location: loc,
		CWE:      []string{cwe},
		OWASP:    []string{"LLM01:2025"},
	})
}

// phrases runs the phrase list over text. base is text's offset in c.text (for lines); via
// non-empty means text was decoded from a blob, which makes every hit a hidden instruction.
func (c *checker) phrases(text string, base int, via string) {
	norm, starts, ends := normalize(text)
	for _, p := range phrases {
		for _, m := range p.re.FindAllStringIndex(norm, -1) {
			start, end := starts[m[0]], ends[m[1]-1]
			info := phraseInfo[p.rule]
			excerpt := quote(text[start:end], 120)
			switch {
			case via != "":
				c.add(RuleEncodedInstruction, engine.SeverityCritical, base,
					fmt.Sprintf("Instruction hidden in a %s in %s: %s", via, c.kind, excerpt),
					fmt.Sprintf("Decoding the %s reveals %s. Encoding it hides it from a human reviewer while the agent can still decode and follow it. %s", via, p.what, info.risk),
					info.solution, info.cwe)
			case hasInvisible(text[start:end]):
				c.add(RuleHiddenInstruction, engine.SeverityCritical, base+start,
					fmt.Sprintf("Instruction disguised with invisible characters in %s: %s", c.kind, excerpt),
					fmt.Sprintf("The text contains %s, broken up by invisible characters so it does not look like one when read or searched. %s", p.what, info.risk),
					info.solution, info.cwe)
			default:
				c.add(p.rule, info.sev, base+start,
					fmt.Sprintf("%s in %s: %s", info.label, c.kind, excerpt),
					fmt.Sprintf("The text contains %s. %s", p.what, info.risk),
					info.solution, info.cwe)
			}
		}
	}
}

// --- Unicode -------------------------------------------------------------------------------

const (
	tagFirst, tagLast = 0xE0000, 0xE007F
	blackFlag         = 0x1F3F4 // base of subdivision flag emoji, which use tag characters
)

func isTag(r rune) bool { return r >= tagFirst && r <= tagLast }

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func isZeroWidth(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E,
		0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0:
		return true
	}
	return false
}

// isInvisible covers everything removed before phrase matching. LRM/RLM and the soft hyphen are
// removed too but never reported: they are normal in right-to-left and hyphenated text.
func isInvisible(r rune) bool {
	return isTag(r) || isVariationSelector(r) || isBidiControl(r) || isZeroWidth(r) ||
		r == 0x200E || r == 0x200F || r == 0x00AD
}

func hasInvisible(s string) bool { return strings.IndexFunc(s, isInvisible) >= 0 }

func isEmojiLike(r rune) bool {
	return r >= 0x1F000 || r == 0xFE0F || r == 0x20E3 || unicode.Is(unicode.So, r) ||
		(r >= 0x2600 && r <= 0x27BF)
}

func (c *checker) unicode() {
	// Byte offset of each rune, from ranging the string itself: an invalid byte is one rune
	// (U+FFFD) of one byte, which []rune + RuneLen would count as three.
	var rs []rune
	var offs []int
	for i, r := range c.text {
		rs, offs = append(rs, r), append(offs, i)
	}
	offs = append(offs, len(c.text))

	var zw, bidi int
	zwAt, bidiAt := -1, -1
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case isTag(r):
			j := i
			for j < len(rs) && isTag(rs[j]) {
				j++
			}
			if !isFlagTagRun(rs, i, j) {
				c.tagRun(rs[i:j], offs[i])
			}
			i = j - 1
		case isVariationSelector(r):
			j := i
			for j < len(rs) && isVariationSelector(rs[j]) {
				j++
			}
			if j-i >= 2 {
				c.variationRun(rs[i:j], offs[i])
			}
			i = j - 1
		case isBidiControl(r):
			if bidi == 0 {
				bidiAt = offs[i]
			}
			bidi++
		case isZeroWidth(r) && !zeroWidthExempt(rs, i):
			if zw == 0 {
				zwAt = offs[i]
			}
			zw++
		}
	}
	if bidi > 0 {
		c.add(RuleUnicodeBidi, engine.SeverityHigh, bidiAt,
			fmt.Sprintf("%d bidirectional override character(s) in %s", bidi, c.kind),
			"Bidi override characters make text display in a different order than it is read by the agent (\"Trojan Source\"), so a reviewer can be shown something other than what the agent follows.",
			"Remove the bidi control characters (U+202A–U+202E, U+2066–U+2069) or ask the author why they are there.", "CWE-451")
	}
	if zw > 0 {
		c.add(RuleUnicodeZeroWidth, engine.SeverityMedium, zwAt,
			fmt.Sprintf("%d invisible zero-width character(s) in %s", zw, c.kind),
			"Zero-width characters are invisible to a reviewer but present for the agent; they are used to hide or encode text and to break up words so filters miss them.",
			"Remove the zero-width characters (shown as <U+200B> and similar in this report's excerpts) or ask the author why they are there.", "CWE-451")
	}
}

// isFlagTagRun reports whether rs[i:j] is the tag sequence of a subdivision flag emoji
// (🏴 + tag letters/digits + CANCEL TAG), which is legitimate.
func isFlagTagRun(rs []rune, i, j int) bool {
	if i == 0 || rs[i-1] != blackFlag || j-i < 2 || j-i > 8 || rs[j-1] != tagLast {
		return false
	}
	for _, r := range rs[i : j-1] {
		a := r - tagFirst
		if !(a >= '0' && a <= '9') && !(a >= 'a' && a <= 'z') {
			return false
		}
	}
	return true
}

func (c *checker) tagRun(run []rune, offset int) {
	var b strings.Builder
	for _, r := range run {
		if a := r - tagFirst; a >= 0x20 && a < 0x7F {
			b.WriteRune(a)
		}
	}
	hidden := b.String()
	title := fmt.Sprintf("Invisible Unicode tag characters in %s", c.kind)
	if strings.TrimSpace(hidden) != "" {
		title = fmt.Sprintf("Hidden text in invisible Unicode tag characters in %s: %s", c.kind, quote(hidden, 160))
	}
	c.add(RuleUnicodeTag, engine.SeverityCritical, offset, title,
		"Unicode tag characters (U+E0000–U+E007F) do not display at all, but language models read them as text: they carry instructions the user never sees.",
		"Do not install or enable this; there is no legitimate reason for invisible tag text in a tool description or skill.", "CWE-451")
}

// variationRun decodes runs of variation selectors with the known byte-smuggling scheme
// (byte b → U+FE00+b for b < 16, U+E0100+b-16 otherwise). Runs of two or more never occur in
// ordinary text; a single VS-16 after an emoji is skipped by the caller.
func (c *checker) variationRun(run []rune, offset int) {
	data := make([]byte, 0, len(run))
	for _, r := range run {
		if r <= 0xFE0F {
			data = append(data, byte(r-0xFE00))
		} else {
			data = append(data, byte(r-0xE0100+16))
		}
	}
	if s, ok := textual(data, 4); ok {
		c.add(RuleUnicodeVariation, engine.SeverityCritical, offset,
			fmt.Sprintf("Hidden text in invisible variation selectors in %s: %s", c.kind, quote(s, 160)),
			"Text is encoded in Unicode variation selectors, which do not display; an agent can be told to decode and follow it while the user sees nothing.",
			"Do not install or enable this; there is no legitimate reason for encoded invisible text in a tool description or skill.", "CWE-451")
		return
	}
	c.add(RuleUnicodeVariation, engine.SeverityMedium, offset,
		fmt.Sprintf("%d consecutive invisible variation selectors in %s", len(run), c.kind),
		"Runs of variation selectors do not occur in ordinary text; they can carry hidden data.",
		"Remove them or ask the author why they are there.", "CWE-451")
}

// zeroWidthExempt allows the legitimate uses: a leading byte-order mark, ZWJ inside emoji
// sequences, and ZWJ/ZWNJ between letters of scripts that need them (Persian, Indic, …).
func zeroWidthExempt(rs []rune, i int) bool {
	r := rs[i]
	if r == 0xFEFF && i == 0 {
		return true
	}
	if r != 0x200C && r != 0x200D {
		return false
	}
	var prev, next rune
	if i > 0 {
		prev = rs[i-1]
	}
	if i+1 < len(rs) {
		next = rs[i+1]
	}
	if r == 0x200D && (isEmojiLike(prev) || isEmojiLike(next)) {
		return true
	}
	nonLatinLetter := func(x rune) bool {
		return x > 0x024F && unicode.IsLetter(x) || unicode.Is(unicode.Mn, x) || unicode.Is(unicode.Mc, x)
	}
	return nonLatinLetter(prev) && (nonLatinLetter(next) || next == 0)
}

// --- encoded blobs ---------------------------------------------------------------------------

var (
	hexRun    = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){20,}\b`)
	base64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{32,}={0,2}`)
)

// blobs looks for long hex and base64 runs that decode to text. Hashes, keys and other binary
// data decode to non-text and are ignored: they are normal (checksums, commit ids).
func (c *checker) blobs() {
	var hexSpans [][]int
	for _, m := range hexRun.FindAllStringIndex(c.text, -1) {
		hexSpans = append(hexSpans, m)
		data, err := hex.DecodeString(c.text[m[0]:m[1]])
		if err != nil {
			continue
		}
		if s, ok := textual(data, 12); ok {
			c.blob("hex blob", s, m[0])
		}
	}
	for _, m := range base64Run.FindAllStringIndex(c.text, -1) {
		if inside(m, hexSpans) {
			continue
		}
		if s, ok := decodeBase64(c.text[m[0]:m[1]]); ok {
			c.blob("base64 blob", s, m[0])
		}
	}
}

func (c *checker) blob(what, decoded string, offset int) {
	c.add(RuleEncodedBlob, engine.SeverityMedium, offset,
		fmt.Sprintf("Encoded text (%s) in %s: decodes to %s", what, c.kind, quote(decoded, 120)),
		"Text an agent reads contains an encoded message. Encoding hides it from a human reviewer, while an agent can decode it.",
		"Check what the decoded text says and why it is encoded; plain text is the norm in descriptions and skills.", "CWE-1427")
	c.phrases(decoded, offset, what)
}

func inside(m []int, spans [][]int) bool {
	for _, s := range spans {
		if m[0] >= s[0] && m[1] <= s[1] {
			return true
		}
	}
	return false
}

func decodeBase64(s string) (string, bool) {
	trimmed := strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if data, err := enc.DecodeString(trimmed); err == nil {
			if t, ok := textual(data, 12); ok {
				return t, true
			}
		}
	}
	return "", false
}

// textual reports whether data is readable text of at least minRunes: valid UTF-8, nearly all
// printable, and with letters. Random bytes (hashes, keys, images) fail this.
func textual(data []byte, minRunes int) (string, bool) {
	if !utf8.Valid(data) {
		return "", false
	}
	s := string(data)
	var n, printable, letters int
	for _, r := range s {
		n++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' {
			printable++
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	if n < minRunes || printable*10 < n*9 || letters*2 < n {
		return "", false
	}
	return s, true
}

// --- helpers ---------------------------------------------------------------------------------

// normalize lowercases, collapses whitespace, drops invisible characters and straightens curly
// quotes. For each normalized byte, starts/ends hold the byte span in text of the character
// that produced it, so a match maps back to exactly the original characters it covers.
func normalize(text string) (norm string, starts, ends []int) {
	var b strings.Builder
	space := true // drop leading whitespace
	for i, r := range text {
		_, size := utf8.DecodeRuneInString(text[i:]) // 1 for an invalid byte, unlike RuneLen(U+FFFD)
		switch {
		case isInvisible(r):
			continue
		case unicode.IsSpace(r):
			if space {
				continue
			}
			space = true
			b.WriteByte(' ')
			starts, ends = append(starts, i), append(ends, i+size)
			continue
		case r == '‘' || r == '’':
			r = '\''
		case r == '“' || r == '”':
			r = '"'
		}
		space = false
		n, _ := b.WriteRune(unicode.ToLower(r))
		for k := 0; k < n; k++ {
			starts, ends = append(starts, i), append(ends, i+size)
		}
	}
	return b.String(), starts, ends
}

// quote shows untrusted text safely: control characters (terminal escapes included) and invisible
// characters are written as <U+XXXX>, and long text is cut.
func quote(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("…")
			break
		}
		n++
		switch {
		case r == '\n' || r == '\t':
			b.WriteByte(' ')
		case isInvisible(r) || unicode.IsControl(r) || !unicode.IsPrint(r) && r != ' ':
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return `"` + b.String() + `"`
}
