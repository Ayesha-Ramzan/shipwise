package guard

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// rule is the part of a rule we check, read line by line (no YAML dependency for a test).
type rule struct {
	id, shipwiseID, shipwiseSeverity, languages, severity string
}

var (
	ruleStart = regexp.MustCompile(`^  - id: (\S+)$`)
	field     = regexp.MustCompile(`^\s+(languages|severity|shipwise-id|shipwise-severity): (.+)$`)
)

func parseRules(t *testing.T, name string, data string) []rule {
	t.Helper()
	var out []rule
	for _, line := range strings.Split(data, "\n") {
		if m := ruleStart.FindStringSubmatch(line); m != nil {
			out = append(out, rule{id: m[1]})
			continue
		}
		if m := field.FindStringSubmatch(line); m != nil && len(out) > 0 {
			r := &out[len(out)-1]
			switch m[1] {
			case "languages":
				if r.languages == "" {
					r.languages = m[2]
				}
			case "severity":
				if r.severity == "" {
					r.severity = m[2]
				}
			case "shipwise-id":
				r.shipwiseID = m[2]
			case "shipwise-severity":
				r.shipwiseSeverity = m[2]
			}
		}
	}
	if len(out) == 0 {
		t.Errorf("%s: no rules", name)
	}
	return out
}

// Every rule must say what Shipwise reports: semgrep check_ids carry the config path as a prefix,
// and its ERROR/WARNING/INFO cannot express critical.
func TestRulePackMetadata(t *testing.T) {
	ids := map[string]bool{}
	byShipwiseID := map[string]bool{}
	err := fs.WalkDir(Rules(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(Rules(), path)
		if err != nil {
			return err
		}
		for _, r := range parseRules(t, path, string(data)) {
			if ids[r.id] {
				t.Errorf("duplicate rule id %s", r.id)
			}
			ids[r.id] = true
			if !strings.HasPrefix(r.id, "guard-") || !strings.HasPrefix(r.shipwiseID, "guard/") {
				t.Errorf("%s: id %q / shipwise-id %q", path, r.id, r.shipwiseID)
			}
			if r.languages == "" || r.severity == "" {
				t.Errorf("%s: %s lacks languages or severity", path, r.id)
			}
			if sev := engine.ParseSeverity(r.shipwiseSeverity); sev.String() != r.shipwiseSeverity {
				t.Errorf("%s: %s has shipwise-severity %q", path, r.id, r.shipwiseSeverity)
			}
			if strings.HasPrefix(r.shipwiseID, "guard/exfil") && r.shipwiseSeverity != "critical" {
				t.Errorf("%s: exfiltration rule %s must be critical", path, r.id)
			}
			byShipwiseID[r.shipwiseID] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"guard/capability-shell-exec", "guard/capability-eval", "guard/capability-credential-path",
		"guard/capability-env-dump", "guard/capability-network", "guard/capability-install-script", "guard/exfil-credential-to-network"} {
		if !byShipwiseID[want] {
			t.Errorf("no rule reports %s", want)
		}
	}
}

// Every rule has an annotated semgrep --test target (package.json rules excepted: JSON has no
// comments, the testdata/guard fixtures cover them).
func TestRulePackHasTestTargets(t *testing.T) {
	targets, err := os.ReadDir(filepath.Join("testdata", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	var annotations strings.Builder
	for _, e := range targets {
		data, err := os.ReadFile(filepath.Join("testdata", "rules", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		annotations.Write(data)
	}
	all := annotations.String()
	err = fs.WalkDir(Rules(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path == "guard-npm.yaml" {
			return err
		}
		data, _ := fs.ReadFile(Rules(), path)
		for _, r := range parseRules(t, path, string(data)) {
			if !regexp.MustCompile(`ruleid: [^\n]*\b` + regexp.QuoteMeta(r.id) + `\b`).MatchString(all) {
				t.Errorf("rule %s has no `ruleid:` test line", r.id)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWriteRules(t *testing.T) {
	dir := t.TempDir()
	out, err := WriteRules(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"guard-js.yaml", "guard-py.yaml", "guard-go.yaml", "guard-npm.yaml"} {
		if fi, err := os.Stat(filepath.Join(out, name)); err != nil || fi.Size() == 0 {
			t.Errorf("%s not written: %v", name, err)
		}
	}
	if _, err := WriteRules(dir); err == nil {
		t.Error("writing into an existing rules directory must fail, not mix packs")
	}
}
