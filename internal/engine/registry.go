package engine

import (
	"fmt"
	"sync"
)

var (
	registryMu sync.Mutex
	registry   []Scanner
)

// Register adds a scanner to the set `shipwise scan` runs. Modules call it from init(); cmd/shipwise
// blank-imports them. A duplicate or empty name panics at startup, because two scanners with one
// name would make dedupe and the not-checked list ambiguous.
func Register(s Scanner) {
	if s == nil {
		panic("engine.Register: nil scanner")
	}
	name := s.Name()
	if name == "" {
		panic("engine.Register: scanner with empty name")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	for _, r := range registry {
		if r.Name() == name {
			panic(fmt.Sprintf("engine.Register: duplicate scanner %q", name))
		}
	}
	registry = append(registry, s)
}

// Registered returns the registered scanners in registration order.
func Registered() []Scanner {
	registryMu.Lock()
	defer registryMu.Unlock()
	return append([]Scanner(nil), registry...)
}
