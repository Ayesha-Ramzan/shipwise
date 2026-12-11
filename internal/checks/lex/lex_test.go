package lex

import (
	"slices"
	"testing"
)

func texts(toks []Tok) []string {
	var out []string
	for _, tk := range toks {
		out = append(out, tk.Text)
	}
	return out
}

func TestJS(t *testing.T) {
	js := JS("a = /[/\"]+/g; b = x / y; c = `t ${ f(\"s\") } u`; // tail \"\n d")
	want := []string{"a", "=", "/regex/", ";", "b", "=", "x", "/", "y", ";", "c", "=", "t ", "f", "(", "s", ")", " u", ";", "d"}
	if got := texts(js); !slices.Equal(got, want) {
		t.Fatalf("js tokens = %q\nwant        %q", got, want)
	}
	if js[len(js)-1].Line != 2 {
		t.Errorf("line after comment = %d", js[len(js)-1].Line)
	}
	// An unterminated string ends at the line break instead of eating the file.
	if toks := JS("a = 'oops\nb = 1"); toks[len(toks)-3].Text != "b" {
		t.Errorf("unterminated string swallowed the next line: %v", toks)
	}
}

func TestPy(t *testing.T) {
	py := Py("x = rb'a\\'b' + '''m\nn''' # c 'q'\ny = f\"{a}\"")
	if want := []string{"x", "=", "a\\'b", "+", "m\nn", "y", "=", "{a}"}; !slices.Equal(texts(py), want) {
		t.Fatalf("py tokens = %q, want %q", texts(py), want)
	}
	if py[len(py)-1].Line != 3 {
		t.Errorf("py line = %d", py[len(py)-1].Line)
	}
}

func TestTokHelpers(t *testing.T) {
	toks := JS(`foo("x", 1)`)
	if !toks[0].IsIdent("foo") || !toks[1].IsPunct("(") || !toks[2].Is(Str, "x") || toks[4].Kind != Num {
		t.Fatalf("tokens = %+v", toks)
	}
}
