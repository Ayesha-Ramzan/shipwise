package scanners

import (
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/abuse"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/clientsecret"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/crosslayer"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/deploy"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/idor"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/placeholder"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/registry"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/supabase"
	"github.com/Ayesha-Ramzan/shipwise/internal/checks/web"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// init registers every wrapper so `shipwise scan` runs it; cmd/shipwise blank-imports this package.
// Each wrapper decides for itself (Applies) whether it is relevant to the detected stack.
func init() {
	for _, s := range All() {
		engine.Register(s)
	}
}

// All returns a fresh instance of every scanner wrapper and built-in check, in a stable order.
// The built-in checks (deploy, web) need no external tool, so they run offline and never download.
func All() []engine.Scanner {
	return []engine.Scanner{
		NewGitleaks(),
		&Gitleaks{ensure: defaultEnsure, run: runArgv, history: true},
		NewOSV(),
		NewSemgrep(),
		NewBiome(),
		NewRuff(),
		deploy.New(),
		web.New(),
		crosslayer.New(),
		clientsecret.New(),
		supabase.New(),
		idor.New(),
		registry.New(),
		placeholder.New(),
		abuse.New(),
	}
}
