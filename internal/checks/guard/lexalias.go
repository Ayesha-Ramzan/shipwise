package guard

import "github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"

// The lexer lives in internal/checks/lex (shared with the deploy and web checks); these aliases
// keep the capability analysis readable.
type tok = lex.Tok

const (
	tIdent = lex.Ident
	tStr   = lex.Str
	tPunct = lex.Punct
	tNum   = lex.Num
)

func lexJS(src string) []tok { return lex.JS(src) }
func lexPy(src string) []tok { return lex.Py(src) }
