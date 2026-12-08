package skillpack

import (
	"regexp"
	"strings"
	"testing"
)

var frontmatter = regexp.MustCompile(`(?s)\A---\nname: ([a-z-]+)\ndescription: [^\n]+\n---\n`)

// Tools the skills may call: the MCP server's tools, plus verify_fix, which they must only use
// "when the server offers it".
var knownTools = []string{"detect_stack", "scan", "security_checklist", "explain_finding", "verify_fix"}

func TestSkills(t *testing.T) {
	want := []string{"shipwise-audit", "shipwise-fix", "shipwise-predeploy", "shipwise-review"}
	skills := Skills()
	if len(skills) != len(want) {
		t.Fatalf("skills = %d, want %d", len(skills), len(want))
	}
	for i, s := range skills {
		body := string(s.Content)
		if s.Name != want[i] {
			t.Errorf("skill %d = %s, want %s", i, s.Name, want[i])
		}
		m := frontmatter.FindStringSubmatch(body)
		if m == nil || m[1] != s.Name {
			t.Errorf("%s: frontmatter missing or name mismatch", s.Name)
		}
		if !strings.Contains(body, "not_checked") || !strings.Contains(body, "never a pass") {
			t.Errorf("%s: must say not_checked is never a pass", s.Name)
		}
		for _, call := range regexp.MustCompile("`([a-z_]+)`").FindAllStringSubmatch(body, -1) {
			if strings.Contains(call[1], "_") && !strings.HasPrefix(call[1], "not_") && !contains(knownTools, call[1]) {
				t.Errorf("%s: names unknown tool %q", s.Name, call[1])
			}
		}
		if strings.Contains(body, "verify_fix") && !strings.Contains(body, "when the server offers it") {
			t.Errorf("%s: verify_fix does not exist yet; skills may use it only when offered", s.Name)
		}
		for _, l := range strings.Split(body, "\n") {
			low := strings.ToLower(l)
			if strings.Contains(low, "100% secure") && !strings.Contains(low, "never") {
				t.Errorf("%s: claims 100%% secure: %q", s.Name, l)
			}
		}
	}
}

func TestAuditReportFormat(t *testing.T) {
	audit := string(Skills()[0].Content)
	for _, s := range []string{"before → after", "Problem:", "Risk:", "Solution:", "Status:", "Diff:", "Not checked", "Manual items"} {
		if !strings.Contains(audit, s) {
			t.Errorf("audit report format lacks %q", s)
		}
	}
}

func TestRules(t *testing.T) {
	r := Rules()
	for _, s := range []string{"scan", "not_checked", "100% secure", "revert"} {
		if !strings.Contains(r, s) {
			t.Errorf("rules lack %q", s)
		}
	}
	if strings.Contains(r, "shipwise:start") || !strings.HasSuffix(r, ".\n") || strings.HasSuffix(r, "\n\n") {
		t.Errorf("rules must be a bare block ending in one newline: %q", r[len(r)-20:])
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
