package scanners

import "github.com/Ayesha-Ramzan/shipwise/internal/engine"

// init registers every wrapper so `shipwise scan` runs it; cmd/shipwise blank-imports this package.
// Each wrapper decides for itself (Applies) whether it is relevant to the detected stack.
func init() {
	for _, s := range All() {
		engine.Register(s)
	}
}

// All returns a fresh instance of every scanner wrapper, in a stable order.
func All() []engine.Scanner {
	return []engine.Scanner{
		NewGitleaks(),
		NewOSV(),
		NewSemgrep(),
		NewBiome(),
		NewRuff(),
	}
}
