package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeList(t *testing.T, dir string, packages ...string) string {
	t.Helper()
	var entries []registryInput
	for _, p := range packages {
		entries = append(entries, registryInput{Package: p})
	}
	body, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "packages.json")
	if err := os.WriteFile(p, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runRegistry(t *testing.T, deps RegistryDeps, args ...string) (string, int) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Registry(context.Background(), args, deps, &out, &errb)
	return out.String() + errb.String(), code
}

func readIndex(t *testing.T, site string) registryIndex {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(site, registryIndexName))
	if err != nil {
		t.Fatal(err)
	}
	var index registryIndex
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatal(err)
	}
	return index
}

func TestRegistryBuildsPage(t *testing.T) {
	clean := fixture(t, "clean-server")
	shell := fixture(t, "shell-exec")
	listDir := t.TempDir()
	list := writeList(t, listDir, clean, shell)
	site := filepath.Join(t.TempDir(), "site")
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	deps := RegistryDeps{Guard: testGuardDeps(t, t.TempDir()), Now: func() time.Time { return now }}

	out, code := runRegistry(t, deps, "build", "--list", list, "--out", site)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	index := readIndex(t, site)
	if len(index.Entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(index.Entries))
	}
	for _, e := range index.Entries {
		if e.Withheld || e.Grade == "" || e.Status != "scanned" {
			t.Errorf("entry not published: %+v", e)
		}
	}
	page, err := os.ReadFile(filepath.Join(site, registryPageFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range index.Entries {
		if !strings.Contains(string(page), e.Package) {
			t.Errorf("page misses %s", e.Package)
		}
	}
	if strings.Contains(strings.ToLower(string(page)), "100% secure") {
		t.Error("page claims security")
	}
}

func TestRegistryHoldsCriticalFinding(t *testing.T) {
	exfil := fixture(t, "exfil-ssh")
	clean := fixture(t, "clean-server")
	listDir := t.TempDir()
	list := writeList(t, listDir, exfil, clean)
	site := filepath.Join(t.TempDir(), "site")
	day := func(n int) time.Time { return time.Date(2026, 12, 1+n, 9, 0, 0, 0, time.UTC) }
	now := day(0)
	deps := RegistryDeps{Guard: testGuardDeps(t, t.TempDir()), Now: func() time.Time { return now }}
	run := func() registryIndex {
		t.Helper()
		if _, code := runRegistry(t, deps, "build", "--list", list, "--out", site, "--hold-days", "30"); code != ExitOK {
			t.Fatalf("exit %d", code)
		}
		return readIndex(t, site)
	}
	exfilEntry := func(index registryIndex) registryEntry {
		for _, e := range index.Entries {
			if e.Package == exfil {
				return e
			}
		}
		t.Fatalf("no entry for %s", exfil)
		return registryEntry{}
	}

	e := exfilEntry(run())
	if !e.Withheld || e.Grade != "" || e.FirstSeen != "2026-12-01" || e.Score.Total != 0 || e.Severities != nil {
		t.Fatalf("first run: %+v, want held with no grade and no counts", e)
	}
	now = day(10)
	e = exfilEntry(run())
	if !e.Withheld || e.FirstSeen != "2026-12-01" {
		t.Fatalf("day 10: %+v, want still held", e)
	}
	now = day(31)
	e = exfilEntry(run())
	if e.Withheld || e.Grade == "" {
		t.Fatalf("day 31: %+v, want disclosed with a grade", e)
	}
}

func TestRegistryClearsHoldWhenFixed(t *testing.T) {
	exfil := fixture(t, "exfil-ssh")
	listDir := t.TempDir()
	list := writeList(t, listDir, exfil)
	site := filepath.Join(t.TempDir(), "site")
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	deps := RegistryDeps{Guard: testGuardDeps(t, t.TempDir()), Now: func() time.Time { return now }}
	runRegistry(t, deps, "build", "--list", list, "--out", site)
	if e := readIndex(t, site).Entries[0]; !e.Withheld {
		t.Fatalf("want held: %+v", e)
	}
	// The package is fixed: a clean scan clears the hold.
	list = writeList(t, listDir, fixture(t, "clean-server"))
	if _, code := runRegistry(t, deps, "build", "--list", list, "--out", site); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if e := readIndex(t, site).Entries[0]; e.Withheld {
		t.Fatalf("hold not cleared: %+v", e)
	}
}

func TestRegistryPackageNeedsOnline(t *testing.T) {
	list := writeList(t, t.TempDir(), "npm:left-pad@1.3.0")
	site := filepath.Join(t.TempDir(), "site")
	deps := RegistryDeps{Guard: testGuardDeps(t, t.TempDir()), Now: time.Now}
	out, code := runRegistry(t, deps, "build", "--list", list, "--out", site)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	e := readIndex(t, site).Entries[0]
	if e.Status != "not_checked" || !strings.Contains(e.Reason, "--online") {
		t.Fatalf("entry = %+v, want not_checked with an --online reason", e)
	}
}

func TestRegistryUsage(t *testing.T) {
	deps := RegistryDeps{Guard: testGuardDeps(t, t.TempDir()), Now: time.Now}
	for _, args := range [][]string{
		{},
		{"build"},
		{"build", "--list", filepath.Join(t.TempDir(), "missing.json")},
		{"build", "--list", writeList(t, t.TempDir())},
	} {
		if _, code := runRegistry(t, deps, args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
}
