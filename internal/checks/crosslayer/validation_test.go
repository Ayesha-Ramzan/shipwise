package crosslayer

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func validationFindings(r engine.Result) []engine.Finding {
	var out []engine.Finding
	for _, f := range r.Findings {
		if f.RuleID == RuleClientOnlyValidation {
			out = append(out, f)
		}
	}
	return out
}

func TestClientOnlyValidationFixtureShape(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app/notes/page.jsx", `
"use client";
import { z } from "zod";
const Note = z.object({ body: z.string().min(1).max(500) });

export default function Notes() {
  async function save(body) {
    Note.parse(body);
    await fetch("/api/notes", { method: "POST", body: JSON.stringify(body) });
  }
  return null;
}
`)
	write(t, root, "app/api/notes/route.js", `
import { supabase } from "../../../lib/supabase";

export async function POST(request) {
  const body = await request.json();
  const { data, error } = await supabase.from("notes").insert(body).select();
  if (error) return Response.json({ error: error.message }, { status: 500 });
  return Response.json(data);
}
`)
	r := New().Scan(context.Background(), engineProject(root, "nextjs", "react"))
	got := validationFindings(r)
	if len(got) != 1 {
		t.Fatalf("validation findings = %+v (all %v)", got, titles(r))
	}
	f := got[0]
	if f.Severity != engine.SeverityHigh || f.Category != engine.CategorySecurity {
		t.Errorf("metadata = %+v", f)
	}
	if !strings.Contains(f.Title, "browser") || !strings.Contains(f.Title, "POST /api/notes") {
		t.Errorf("title = %q", f.Title)
	}
	if f.Location.File != "app/api/notes/route.js" || f.Location.Line == 0 {
		t.Errorf("location = %+v", f.Location)
	}
	if f.Risk == "" || f.Solution == "" || !slices.Contains(f.CWE, "CWE-602") {
		t.Errorf("incomplete finding: %+v", f)
	}
	if !strings.Contains(f.Solution, "safeParse") {
		t.Errorf("solution should show server-side schema validation: %q", f.Solution)
	}
	if f.Subject != "POST /api/notes" {
		t.Errorf("subject = %q", f.Subject)
	}
}

func TestServerValidationClearsFinding(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"zod safeParse", `
export async function POST(request) {
  const parsed = Note.safeParse(await request.json());
  if (!parsed.success) return Response.json({ error: parsed.error }, { status: 400 });
  return Response.json(await save(parsed.data));
}`},
		{"zod parse", `
export async function POST(request) {
  const body = Note.parse(await request.json());
  return Response.json(await save(body));
}`},
		{"inline schema", `
export async function POST(request) {
  const schema = z.object({ body: z.string() });
  const data = schema.parse(await request.json());
  return Response.json(data);
}`},
		{"typeof guard", `
export async function POST(request) {
  const body = await request.json();
  if (typeof body.body !== "string") return Response.json({ error: "bad" }, { status: 400 });
  return Response.json(await save(body));
}`},
		{"express-validator", `
import { body, validationResult } from "express-validator";
export async function POST(request) {
  await body("email").isEmail().run(request);
  return Response.json({ ok: true });
}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "app/notes/page.jsx", `
"use client";
import { z } from "zod";
const Note = z.object({ body: z.string() });
export default function Notes() {
  const save = (body) => { Note.parse(body); fetch("/api/notes", { method: "POST", body: JSON.stringify(body) }); };
  return null;
}`)
			write(t, root, "app/api/notes/route.js", tc.body)
			r := New().Scan(context.Background(), engineProject(root, "nextjs"))
			if got := validationFindings(r); len(got) != 0 {
				t.Fatalf("unexpected validation findings: %+v", got)
			}
		})
	}
}

func TestClientOnlyValidationSkipsNonValidationFiles(t *testing.T) {
	cases := []struct {
		name, page string
	}{
		{"plain fetch with no validation", `
export default function Notes() {
  fetch("/api/notes", { method: "POST", body: JSON.stringify({}) });
  return null;
}`},
		{"only JSON.parse", `
import { z } from "zod";
const Note = z.object({ body: z.string() });
export default function Notes() {
  const x = JSON.parse(localStorage.getItem("note"));
  fetch("/api/notes", { method: "POST", body: JSON.stringify(x) });
  return null;
}`},
		{"GET call only", `
import { z } from "zod";
const Note = z.object({ body: z.string() });
export default function Notes() {
  Note.parse({});
  fetch("/api/notes");
  return null;
}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "app/notes/page.jsx", tc.page)
			write(t, root, "app/api/notes/route.js", "export async function POST(request) { const body = await request.json(); return Response.json(body); }\n")
			r := New().Scan(context.Background(), engineProject(root, "nextjs"))
			if got := validationFindings(r); len(got) != 0 {
				t.Fatalf("unexpected validation findings: %+v", got)
			}
		})
	}
}

func TestClientOnlyValidationPerNextMethod(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app/notes/page.jsx", `
"use client";
import { z } from "zod";
const Note = z.object({ body: z.string() });
export default function Notes() {
  const id = "1";
  Note.parse({});
  fetch("/api/notes?id=" + id);
  fetch("/api/notes", { method: "POST", body: JSON.stringify({ body: "x" }) });
  return null;
}`)
	write(t, root, "app/api/notes/route.js", `
import { z } from "zod";
const Query = z.object({ id: z.string() });
export async function GET(request) {
  Query.parse(Object.fromEntries(request.nextUrl.searchParams));
  return Response.json([]);
}
export async function POST(request) {
  const body = await request.json();
  return Response.json(body);
}
`)
	r := New().Scan(context.Background(), engineProject(root, "nextjs"))
	got := validationFindings(r)
	if len(got) != 1 || got[0].Subject != "POST /api/notes" {
		t.Fatalf("validation findings = %+v, want only POST", got)
	}
}

func TestClientOnlyValidationExpressPerRoute(t *testing.T) {
	root := t.TempDir()
	write(t, root, "web/client.js", `
import { z } from "zod";
const Note = z.object({ body: z.string() });
function save(body) {
  Note.parse(body);
  fetch("/notes", { method: "POST", body: JSON.stringify(body) });
  fetch("/notes/1", { method: "PUT", body: JSON.stringify(body) });
}
`)
	write(t, root, "server.js", `
import { z } from "zod";
app.post("/notes", async (req, res) => {
  await db.notes.insert(req.body);
  res.json({ ok: true });
});
app.put("/notes/:id", async (req, res) => {
  const data = Note.parse(req.body);
  await db.notes.update(req.params.id, data);
  res.json({ ok: true });
});
`)
	r := New().Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"express", "react"}})
	got := validationFindings(r)
	if len(got) != 1 || got[0].Subject != "POST /notes" {
		t.Fatalf("validation findings = %+v, want only POST /notes", got)
	}
	if got[0].Location.File != "server.js" {
		t.Errorf("location = %+v", got[0].Location)
	}
}

func TestClientOnlyValidationFormAttributes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app/login/page.jsx", `
"use client";
export default function Login() {
  async function submit(e) {
    e.preventDefault();
    await fetch("/api/login", { method: "POST", body: JSON.stringify({ email: e.target.email.value }) });
  }
  return (
    <form onSubmit={submit}>
      <input type="email" name="email" required />
      <button type="submit">Log in</button>
    </form>
  );
}
`)
	write(t, root, "app/api/login/route.js", `
export async function POST(request) {
  const { email } = await request.json();
  return Response.json({ email });
}
`)
	r := New().Scan(context.Background(), engineProject(root, "nextjs", "react"))
	got := validationFindings(r)
	if len(got) != 1 || got[0].Subject != "POST /api/login" {
		t.Fatalf("validation findings = %+v", got)
	}
}

func TestClientOnlyValidationPythonBackendLeftAlone(t *testing.T) {
	root := t.TempDir()
	write(t, root, "web/client.js", `
import { z } from "zod";
const Note = z.object({ body: z.string() });
Note.parse({});
fetch("/api/notes", { method: "POST", body: "{}" });
`)
	write(t, root, "api.py", `
@app.post("/api/notes")
def create_note():
    return {"ok": True}
`)
	r := New().Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"fastapi", "react"}})
	if got := validationFindings(r); len(got) != 0 {
		t.Fatalf("python backend should not be guessed at: %+v", got)
	}
}
