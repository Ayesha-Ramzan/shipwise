// Package lex is a small lexer for JavaScript/TypeScript and Python, just enough for the built-in
// checks (Guard capabilities, deploy, web): it separates code from comments and string literals,
// so `eval(` in a comment or a ".ssh" in a docstring is not mistaken for code, and it keeps line
// numbers. It does not parse: no scopes, no types, no imports resolved. That is why the checks
// built on it are a floor, not a proof (Semgrep's rules are the deeper version).
package lex

// Kind is the class of a token.
type Kind int

const (
	Ident Kind = iota // names and keywords
	Str               // string literal, Text = contents without quotes (escapes left as written)
	Punct             // one punctuation byte
	Num
)

// Tok is one token with the line it starts on (1-based).
type Tok struct {
	Kind Kind
	Text string
	Line int
}

func (t Tok) Is(kind Kind, text string) bool { return t.Kind == kind && t.Text == text }
func (t Tok) IsPunct(p string) bool          { return t.Is(Punct, p) }
func (t Tok) IsIdent(n string) bool          { return t.Is(Ident, n) }

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }
func isIdentPart(c byte) bool { return isIdentStart(c) || isDigit(c) }

// --- JavaScript / TypeScript -------------------------------------------------------------------

type jsLexer struct {
	src  string
	pos  int
	line int
	out  []Tok
}

// JS lexes JavaScript or TypeScript source.
func JS(src string) []Tok {
	l := &jsLexer{src: src, line: 1}
	l.code(false)
	return l.out
}

// regexAllowed reports whether a "/" here starts a regular expression: after an operator, an
// opening bracket, or a keyword that takes an expression. After a name, number, string or ")" it
// is division.
func (l *jsLexer) regexAllowed() bool {
	if len(l.out) == 0 {
		return true
	}
	t := l.out[len(l.out)-1]
	switch t.Kind {
	case Punct:
		return t.Text != ")" && t.Text != "]" && t.Text != "}"
	case Ident:
		switch t.Text {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "yield", "await":
			return true
		}
	}
	return false
}

// code lexes until the end of the input, or, inside a template's ${…}, until the matching "}".
func (l *jsLexer) code(inTemplate bool) {
	depth := 0
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\n':
			l.line++
			l.pos++
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '*':
			l.pos += 2
			for l.pos < len(l.src) && !(l.src[l.pos] == '*' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/') {
				if l.src[l.pos] == '\n' {
					l.line++
				}
				l.pos++
			}
			l.pos += 2
		case c == '/' && l.regexAllowed():
			l.regex()
		case c == '"' || c == '\'':
			l.quoted(c)
		case c == '`':
			l.template()
		case isIdentStart(c):
			start := l.pos
			for l.pos < len(l.src) && isIdentPart(l.src[l.pos]) {
				l.pos++
			}
			l.out = append(l.out, Tok{Ident, l.src[start:l.pos], l.line})
		case isDigit(c):
			start := l.pos
			for l.pos < len(l.src) && (isIdentPart(l.src[l.pos]) || l.src[l.pos] == '.') {
				l.pos++
			}
			l.out = append(l.out, Tok{Num, l.src[start:l.pos], l.line})
		default:
			if inTemplate {
				if c == '{' {
					depth++
				} else if c == '}' {
					if depth == 0 {
						l.pos++
						return
					}
					depth--
				}
			}
			l.out = append(l.out, Tok{Punct, string(c), l.line})
			l.pos++
		}
	}
}

// quoted reads a '…' or "…" string. An unterminated one ends at the line break, so one stray
// quote (e.g. inside a regex we misjudged) cannot swallow the rest of the file.
func (l *jsLexer) quoted(q byte) {
	line := l.line
	l.pos++
	start := l.pos
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '\\' && l.pos+1 < len(l.src) {
			if l.src[l.pos+1] == '\n' {
				l.line++
			}
			l.pos += 2
			continue
		}
		if c == q || c == '\n' {
			break
		}
		l.pos++
	}
	end := l.pos
	if l.pos < len(l.src) && l.src[l.pos] == q {
		l.pos++
	}
	l.out = append(l.out, Tok{Str, l.src[start:end], line})
}

// template reads a `…` string: its text chunks become strings, its ${…} parts are lexed as code.
func (l *jsLexer) template() {
	l.pos++
	start, line := l.pos, l.line
	flush := func(end int) {
		if end > start {
			l.out = append(l.out, Tok{Str, l.src[start:end], line})
		}
	}
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\\' && l.pos+1 < len(l.src):
			if l.src[l.pos+1] == '\n' {
				l.line++
			}
			l.pos += 2
		case c == '`':
			flush(l.pos)
			l.pos++
			return
		case c == '$' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '{':
			flush(l.pos)
			l.pos += 2
			l.code(true)
			start, line = l.pos, l.line
		default:
			if c == '\n' {
				l.line++
			}
			l.pos++
		}
	}
	flush(l.pos)
}

// regex skips a /…/flags literal (a "/" inside [...] does not end it). Not closed on the same
// line means it was division after all: emit the "/" and go on.
func (l *jsLexer) regex() {
	i, inClass := l.pos+1, false
	for i < len(l.src) && l.src[i] != '\n' {
		switch c := l.src[i]; {
		case c == '\\':
			i++
		case c == '[':
			inClass = true
		case c == ']':
			inClass = false
		case c == '/' && !inClass:
			i++
			for i < len(l.src) && isIdentPart(l.src[i]) {
				i++
			}
			l.pos = i
			l.out = append(l.out, Tok{Num, "/regex/", l.line})
			return
		}
		i++
	}
	l.out = append(l.out, Tok{Punct, "/", l.line})
	l.pos++
}

// --- Python ------------------------------------------------------------------------------------

// Py lexes Python source.
func Py(src string) []Tok {
	var out []Tok
	line := 1
	for pos := 0; pos < len(src); {
		c := src[pos]
		switch {
		case c == '\n':
			line++
			pos++
		case c == ' ' || c == '\t' || c == '\r':
			pos++
		case c == '#':
			for pos < len(src) && src[pos] != '\n' {
				pos++
			}
		case c == '"' || c == '\'':
			pos = lexPyString(src, pos, &line, &out)
		case isIdentStart(c):
			start := pos
			for pos < len(src) && isIdentPart(src[pos]) {
				pos++
			}
			word := src[start:pos]
			// A string prefix (r, b, f, u, rb, fr, …) glued to a quote belongs to the string.
			if pos < len(src) && (src[pos] == '"' || src[pos] == '\'') && len(word) <= 2 && isStringPrefix(word) {
				pos = lexPyString(src, pos, &line, &out)
				continue
			}
			out = append(out, Tok{Ident, word, line})
		case isDigit(c):
			start := pos
			for pos < len(src) && (isIdentPart(src[pos]) || src[pos] == '.') {
				pos++
			}
			out = append(out, Tok{Num, src[start:pos], line})
		default:
			out = append(out, Tok{Punct, string(c), line})
			pos++
		}
	}
	return out
}

func isStringPrefix(w string) bool {
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case 'r', 'R', 'b', 'B', 'f', 'F', 'u', 'U':
		default:
			return false
		}
	}
	return true
}

// lexPyString reads a '…', "…", ”'…”' or """…""" string starting at the quote and returns the
// position after it. Single-quoted strings end at the line break if unterminated.
func lexPyString(src string, pos int, line *int, out *[]Tok) int {
	q := src[pos]
	triple := pos+2 < len(src) && src[pos+1] == q && src[pos+2] == q
	startLine := *line
	if triple {
		pos += 3
	} else {
		pos++
	}
	start := pos
	for pos < len(src) {
		c := src[pos]
		if c == '\\' && pos+1 < len(src) {
			if src[pos+1] == '\n' {
				*line++
			}
			pos += 2
			continue
		}
		if triple {
			if c == q && pos+2 < len(src) && src[pos+1] == q && src[pos+2] == q {
				*out = append(*out, Tok{Str, src[start:pos], startLine})
				return pos + 3
			}
		} else if c == q {
			*out = append(*out, Tok{Str, src[start:pos], startLine})
			return pos + 1
		} else if c == '\n' {
			break
		}
		if c == '\n' {
			*line++
		}
		pos++
	}
	*out = append(*out, Tok{Str, src[start:pos], startLine})
	return pos
}
