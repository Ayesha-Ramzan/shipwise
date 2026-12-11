package scanners

import (
	"slices"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// The built-in checks are in the scanner list, are not external wrappers (they need no download),
// and apply only to the stacks they understand.
func TestBuiltInChecksAreRegistered(t *testing.T) {
	var names []string
	byName := map[string]engine.Scanner{}
	for _, s := range All() {
		names = append(names, s.Name())
		byName[s.Name()] = s
	}
	for _, want := range []string{"deploy", "web-security"} {
		if !slices.Contains(names, want) {
			t.Fatalf("%q missing from All(): %v", want, names)
		}
	}
	if len(names) != len(slices.Compact(slices.Sorted(slices.Values(names)))) {
		t.Fatalf("duplicate scanner names: %v", names)
	}
	web := byName["web-security"]
	if web.Applies(engine.Project{Root: t.TempDir(), Languages: []string{"go"}}) {
		t.Error("web-security must not apply to a plain Go project")
	}
	if !web.Applies(engine.Project{Root: t.TempDir(), Frameworks: []string{"flask"}}) {
		t.Error("web-security must apply to Flask")
	}
}
