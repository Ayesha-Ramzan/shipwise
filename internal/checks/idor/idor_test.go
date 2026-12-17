package idor

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scan(t *testing.T, files map[string]string, fws ...string) engine.Result {
	t.Helper()
	dir := writeFiles(t, files)
	return New().Scan(context.Background(), engine.Project{Root: dir, Frameworks: fws})
}

func rules(res engine.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.RuleID)
	}
	slices.Sort(out)
	return out
}

const nextPkg = `{"dependencies":{"next":"14.1.0"}}`

const fixtureRoute = `import { supabase } from "../../../../lib/supabase";

export async function GET(_request, { params }) {
  const { data } = await supabase.from("notes").select("*").eq("id", params.id).single();
  return Response.json(data);
}

export async function DELETE(_request, { params }) {
  await supabase.from("notes").delete().eq("id", params.id);
  return Response.json({ ok: true });
}
`

func TestAppliesAndNotChecked(t *testing.T) {
	c := New()
	cases := []struct {
		name  string
		files map[string]string
		fws   []string
		want  bool
	}{
		{"next framework", map[string]string{"package.json": `{}`}, []string{"nextjs"}, true},
		{"next dependency", map[string]string{"package.json": nextPkg}, nil, true},
		{"express framework", map[string]string{"package.json": `{}`}, []string{"express"}, true},
		{"express dependency", map[string]string{"package.json": `{"dependencies":{"express":"4.21.2"}}`}, nil, true},
		{"plain react", map[string]string{"package.json": `{"dependencies":{"react":"18.2.0"}}`}, nil, false},
		{"go", map[string]string{"go.mod": "module x"}, []string{"go"}, false},
		{"empty", nil, nil, false},
	}
	for _, tc := range cases {
		dir := writeFiles(t, tc.files)
		p := engine.Project{Root: dir, Frameworks: tc.fws}
		if got := c.Applies(p); got != tc.want {
			t.Errorf("%s: Applies = %v, want %v", tc.name, got, tc.want)
		}
		if !tc.want {
			res := c.Scan(context.Background(), p)
			if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no Next.js or Express") || len(res.Findings) != 0 {
				t.Errorf("%s: got %s %q findings %d", tc.name, res.Status, res.Reason, len(res.Findings))
			}
		}
	}
}

func TestNextRouteMissingOwnerCheck(t *testing.T) {
	res := scan(t, map[string]string{
		"package.json":                nextPkg,
		"app/api/notes/[id]/route.js": fixtureRoute,
	}, "nextjs")
	if res.Status != engine.StatusFail {
		t.Fatalf("status = %s (reason %q)", res.Status, res.Reason)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("findings = %d: %+v", len(res.Findings), res.Findings)
	}
	for _, f := range res.Findings {
		if f.Tool != Tool || f.RuleID != RuleUnscopedID || f.Severity != engine.SeverityHigh || f.Category != engine.CategorySecurity {
			t.Errorf("unexpected finding metadata: %+v", f)
		}
		if !strings.Contains(f.Title, "heuristic") || !strings.Contains(f.Title, "IDOR") {
			t.Errorf("title must be labelled a heuristic and name IDOR: %q", f.Title)
		}
		if !strings.Contains(f.Title, `"notes"`) {
			t.Errorf("title should name the table: %q", f.Title)
		}
		if f.Risk == "" || f.Solution == "" || f.Location.File != "app/api/notes/[id]/route.js" || f.Location.Line == 0 {
			t.Errorf("incomplete finding: %+v", f)
		}
		if !slices.Contains(f.CWE, "CWE-639") {
			t.Errorf("CWE = %v, want CWE-639", f.CWE)
		}
		if f.Subject != "GET" && f.Subject != "DELETE" {
			t.Errorf("subject = %q, want GET or DELETE", f.Subject)
		}
	}
	if !strings.Contains(res.Findings[0].Title, "GET") && !strings.Contains(res.Findings[1].Title, "GET") {
		t.Errorf("expected a GET finding: %+v", res.Findings)
	}
	if !strings.Contains(res.Findings[0].Title, "DELETE") && !strings.Contains(res.Findings[1].Title, "DELETE") {
		t.Errorf("expected a DELETE finding: %+v", res.Findings)
	}
}

func TestOwnerCheckClearsFinding(t *testing.T) {
	cases := map[string]string{
		"server user lookup and scoped query": `export async function GET(request, { params }) {
			const { data: { user } } = await supabase.auth.getUser();
			const { data } = await supabase.from("notes").select("*").eq("id", params.id).eq("user_id", user.id).single();
			return Response.json(data);
		}`,
		"owner column in query": `export async function DELETE(_request, { params }) {
			await supabase.from("notes").delete().eq("id", params.id).eq("ownerId", req.user.id);
			return Response.json({ ok: true });
		}`,
		"session guard": `export async function GET(req, ctx) {
			const session = await getServerSession();
			return db.findOne({ where: { id: req.params.id, session } });
		}`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			res := scan(t, map[string]string{
				"package.json":                nextPkg,
				"app/api/notes/[id]/route.js": "export const x = 1;\n" + src,
			})
			if len(res.Findings) != 0 || res.Status != engine.StatusPass {
				t.Fatalf("result = %s %+v", res.Status, res.Findings)
			}
		})
	}
}

func TestNoRequestIDIsClean(t *testing.T) {
	res := scan(t, map[string]string{
		"package.json": nextPkg,
		"app/api/notes/[id]/route.js": `export async function GET() {
			const { data } = await supabase.from("settings").select("*").eq("id", "main").single();
			return Response.json(data);
		}`,
	})
	if res.Status != engine.StatusPass || len(res.Findings) != 0 {
		t.Fatalf("result = %s %+v", res.Status, res.Findings)
	}
}

func TestDestructuredIDAndOtherStacks(t *testing.T) {
	t.Run("destructured id with findById", func(t *testing.T) {
		res := scan(t, map[string]string{
			"package.json": nextPkg,
			"app/api/notes/[id]/route.js": `export async function GET(req) {
				const { id } = req.params;
				const note = await Note.findById(id);
				return Response.json(note);
			}`,
		})
		if len(res.Findings) != 1 {
			t.Fatalf("findings = %+v", res.Findings)
		}
	})
	t.Run("express delete by params id", func(t *testing.T) {
		res := scan(t, map[string]string{
			"package.json": `{"dependencies":{"express":"4.21.2"}}`,
			"routes/notes.js": `router.delete("/notes/:id", async (req, res) => {
				await db.collection("notes").deleteOne({ _id: req.params.id });
				res.json({ ok: true });
			});`,
		})
		if len(res.Findings) != 1 || !strings.Contains(res.Findings[0].Title, "DELETE") {
			t.Fatalf("findings = %+v", res.Findings)
		}
	})
	t.Run("test files skipped", func(t *testing.T) {
		res := scan(t, map[string]string{
			"package.json": nextPkg,
			"app/api/notes/[id]/route.test.js": `export async function GET(_req, { params }) {
				await supabase.from("notes").delete().eq("id", params.id);
			}`,
		})
		if res.Status != engine.StatusNotChecked || len(res.Findings) != 0 {
			t.Fatalf("result = %s %+v", res.Status, res.Findings)
		}
	})
}

func TestMissingPartsAreNotChecked(t *testing.T) {
	t.Run("no js files", func(t *testing.T) {
		res := scan(t, map[string]string{"package.json": nextPkg, "README.md": "hi"})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no JavaScript/TypeScript source") || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q %+v", res.Status, res.Reason, res.Findings)
		}
	})
	t.Run("no route handlers", func(t *testing.T) {
		res := scan(t, map[string]string{
			"package.json": nextPkg,
			"lib/util.js":  "export const x = 1;\n",
		})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no API route handlers") || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q %+v", res.Status, res.Reason, res.Findings)
		}
	})
}
