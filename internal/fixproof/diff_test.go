package fixproof

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// roundTrip asserts that the generated diff parses and turns a into exactly b.
func roundTrip(t *testing.T, name, a, b string) string {
	t.Helper()
	d := UnifiedDiff("f.txt", []byte(a), []byte(b))
	if a == b {
		if d != nil {
			t.Fatalf("%s: diff of equal content = %q", name, d)
		}
		return ""
	}
	fds, err := ParsePatch(d)
	if err != nil {
		t.Fatalf("%s: generated diff does not parse: %v\n%s", name, err, d)
	}
	if len(fds) != 1 || fds[0].Create != (a == "") || fds[0].Delete != (b == "") {
		t.Fatalf("%s: parsed %+v", name, fds)
	}
	got, err := applyHunks(a, fds[0])
	if err != nil || got != b {
		t.Fatalf("%s: apply = %q, %v; want %q\n%s", name, got, err, b, d)
	}
	return string(d)
}

func TestUnifiedDiffRoundTrip(t *testing.T) {
	big := func(change int, to string) string {
		var s strings.Builder
		for i := 1; i <= 200; i++ {
			if i == change {
				s.WriteString(to)
				continue
			}
			fmt.Fprintf(&s, "line %d\n", i)
		}
		return s.String()
	}
	cases := []struct{ name, a, b string }{
		{"equal", "a\n", "a\n"},
		{"create", "", "a\nb\n"},
		{"delete", "a\nb\n", ""},
		{"middle change", "a\nb\nc\n", "a\nB\nc\n"},
		{"insert at start", "b\nc\n", "a\nb\nc\n"},
		{"insert at end", "a\n", "a\nb\n"},
		{"delete first", "a\nb\nc\n", "b\nc\n"},
		{"add final newline", "a\nb", "a\nb\n"},
		{"drop final newline", "a\nb\n", "a\nb"},
		{"both without final newline", "a\nb", "a\nc"},
		{"crlf", "a\r\nb\r\n", "a\r\nc\r\n"},
		{"two far-apart changes", big(10, "X\n"), big(150, "Y\n")},
		{"one change in a big file", big(0, ""), big(100, "changed\n")},
		{"lockfile style", "{\n  \"lodash\": {\n    \"version\": \"4.17.15\"\n  }\n}\n", "{\n  \"lodash\": {\n    \"version\": \"4.17.21\",\n    \"integrity\": \"sha512-x\"\n  }\n}\n"},
	}
	for _, c := range cases {
		roundTrip(t, c.name, c.a, c.b)
	}

	// A one-line change in a large file is one small hunk, not a rewrite.
	d := roundTrip(t, "minimal", big(0, ""), big(100, "changed\n"))
	if strings.Count(d, "@@") != 2 || strings.Count(d, "\n") > 12 {
		t.Fatalf("diff is not minimal:\n%s", d)
	}
}

func TestUnifiedDiffOverEditLimit(t *testing.T) {
	var a, b strings.Builder
	for i := range maxEditDistance {
		fmt.Fprintf(&a, "old %d\n", i)
		fmt.Fprintf(&b, "new %d\n", i)
	}
	d := roundTrip(t, "full rewrite", a.String(), b.String())
	if strings.Count(d, "@@") != 2 {
		t.Fatalf("over the limit the file must become one replace-all hunk")
	}
}

func TestUnifiedDiffRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(21, 33))
	words := []string{"a\n", "b\n", "c\n", "d\n", "e\n", "a", "b"}
	gen := func() string {
		var s strings.Builder
		for n := r.IntN(30); n > 0; n-- {
			w := words[r.IntN(5)] // only the last line may lack a newline
			s.WriteString(w)
		}
		if r.IntN(4) == 0 {
			s.WriteString(words[5+r.IntN(2)])
		}
		return s.String()
	}
	for i := range 500 {
		roundTrip(t, fmt.Sprintf("random #%d", i), gen(), gen())
	}
}
