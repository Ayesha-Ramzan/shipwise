package skillpack

import (
	"regexp"
	"strings"
	"testing"
)

var frontmatter = regexp.MustCompile(`(?s)\A---\nname: ([a-z-]+)\ndescription: [^\n]+\n---\n`)

// Tools the skills may call: the MCP server's tools.
var knownTools = []string{"detect_stack", "scan", "security_checklist", "explain_finding", "verify_fix", "guard_config", "guard_server", "guard_package"}

// Tool arguments the skills may name in backticks.
var knownArgs = []string{"finding_id", "finding_ids"}

func TestSkills(t *testing.T) {
	want := []string{"shipwise-audit", "shipwise-fix", "shipwise-guard", "shipwise-predeploy", "shipwise-review", "shipwise-test"}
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
			if strings.Contains(call[1], "_") && !strings.HasPrefix(call[1], "not_") && !contains(knownTools, call[1]) && !contains(knownArgs, call[1]) {
				t.Errorf("%s: names unknown tool %q", s.Name, call[1])
			}
		}
		// verify_fix writes to the user's files: a skill that calls it must default to keep:false
		// and never use keep:true without the user's request.
		if strings.Contains(body, "`verify_fix`") && !strings.Contains(body, "keep:false") {
			t.Errorf("%s: verify_fix must be called with keep:false", s.Name)
		}
		if strings.Contains(body, "keep:true") && !strings.Contains(body, "unless the user asked") && !strings.Contains(body, "if the user asked") {
			t.Errorf("%s: keep:true only when the user asked", s.Name)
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

// The guard skill is a safety check on other people's code: it must never run the target, never
// call it safe, and never add it before the user has seen the result.
func TestGuardSkill(t *testing.T) {
	var body string
	for _, s := range Skills() {
		if s.Name == "shipwise-guard" {
			body = string(s.Content)
		}
	}
	if body == "" {
		t.Fatal("no shipwise-guard skill")
	}
	for _, want := range []string{
		"guard_config", "guard_server", "not supported yet", "Do not run the target",
		"Never say a server, skill or plugin is \"safe\"", "only after they agree", "N of M known checks pass", "Not checked",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("guard skill lacks %q", want)
		}
	}
}

func TestRules(t *testing.T) {
	r := Rules()
	for _, s := range []string{"scan", "not_checked", "100% secure", "verify_fix", "keep:false", "Shipwise Guard", "guard_config", "guard_server", "show the user the result"} {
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
