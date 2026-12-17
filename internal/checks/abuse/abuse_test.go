package abuse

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

func scan(t *testing.T, files map[string]string) engine.Result {
	t.Helper()
	dir := writeFiles(t, files)
	return New().Scan(context.Background(), engine.Project{Root: dir})
}

func byRule(res engine.Result, rule string) []engine.Finding {
	var out []engine.Finding
	for _, f := range res.Findings {
		if f.RuleID == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestAppliesAndNoSource(t *testing.T) {
	c := New()
	if c.Applies(engine.Project{Root: writeFiles(t, map[string]string{"main.go": "package main\n"})}) {
		t.Error("Applies should be false for a Go-only project")
	}
	res := scan(t, map[string]string{"main.go": "package main\n"})
	if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no JavaScript/TypeScript or Python source") || len(res.Findings) != 0 {
		t.Fatalf("result = %s %q %+v", res.Status, res.Reason, res.Findings)
	}
	if !c.Applies(engine.Project{Root: writeFiles(t, map[string]string{"app.js": "const x = 1;\n"})}) {
		t.Error("Applies should be true with a JS file")
	}
}

const unsignedWebhook = `import { supabase } from "../../../../lib/supabase";

export async function POST(request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    await supabase.from("profiles").update({ plan: "pro" }).eq("id", event.data.object.client_reference_id);
  }
  return Response.json({ received: true });
}
`

func TestUnsignedStripeWebhook(t *testing.T) {
	res := scan(t, map[string]string{"app/api/stripe/webhook/route.js": unsignedWebhook})
	got := byRule(res, RuleUnsignedWebhook)
	if len(got) != 1 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	f := got[0]
	if f.Severity != engine.SeverityHigh || f.Category != engine.CategorySecurity || !slices.Contains(f.CWE, "CWE-347") {
		t.Errorf("metadata = %+v", f)
	}
	if !strings.Contains(f.Title, "signature") || !strings.Contains(f.Title, "Stripe") || f.Subject != "stripe" {
		t.Errorf("title/subject = %+.v %q", f, f.Title)
	}
	if f.Location.File != "app/api/stripe/webhook/route.js" || f.Location.Line != 4 {
		t.Errorf("location = %+v, want line 4", f.Location)
	}
	if !strings.Contains(f.Solution, "constructEvent") {
		t.Errorf("solution should name constructEvent: %q", f.Solution)
	}
}

func TestSignedWebhookIsClean(t *testing.T) {
	cases := []struct {
		name string
		file string
		src  string
	}{
		{"node constructEvent", "app/api/stripe/webhook/route.js", `import Stripe from "stripe";
const stripe = new Stripe(process.env.STRIPE_KEY);
export async function POST(request) {
  const raw = await request.text();
  const event = stripe.webhooks.constructEvent(raw, request.headers.get("stripe-signature"), process.env.STRIPE_WEBHOOK_SECRET);
  return Response.json({ received: true, type: event.type });
}`},
		{"python construct_event", "webhook.py", `import stripe
@app.route("/stripe/webhook", methods=["POST"])
def hook():
    event = stripe.Webhook.construct_event(request.data, request.headers.get("Stripe-Signature"), SECRET)
    return {"ok": True}
`},
		{"manual hmac check", "app/api/stripe/webhook/route.js", `import { createHmac } from "crypto";
export async function POST(request) {
  const body = await request.text();
  const sig = request.headers.get("stripe-signature");
  const expected = createHmac("sha256", secret).update(body).digest("hex");
  if (sig !== expected) return Response.json({ error: "bad" }, { status: 400 });
  return Response.json({ ok: true });
}`},
		{"github webhook is not a payment webhook", "app/api/github/webhook/route.js", `export async function POST(request) {
  const event = await request.json();
  if (event.action === "opened") await closeIssue(event.issue.number);
  return Response.json({ ok: true });
}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, map[string]string{tc.file: tc.src})
			if got := byRule(res, RuleUnsignedWebhook); len(got) != 0 {
				t.Fatalf("unexpected webhook finding: %+v", got)
			}
		})
	}
}

func TestRateLimitNextRoutes(t *testing.T) {
	login := `export async function POST(request) {
  const { email, password } = await request.json();
  return Response.json({ ok: true });
}`
	chat := `export async function POST(request) {
  const { prompt } = await request.json();
  const res = await fetch("http://127.0.0.1:9/v1/chat", { method: "POST", body: JSON.stringify({ prompt }) });
  return Response.json(await res.json());
}`
	res := scan(t, map[string]string{
		"app/api/login/route.js": login,
		"app/api/chat/route.js":  chat,
	})
	rl := byRule(res, RuleMissingRateLimit)
	if len(rl) != 2 {
		t.Fatalf("findings = %+v", res.Findings)
	}
	var auth, ai *engine.Finding
	for i := range rl {
		if strings.Contains(rl[i].Title, "heuristic") == false {
			t.Errorf("title must say heuristic: %q", rl[i].Title)
		}
		if strings.Contains(rl[i].Title, "Login") {
			auth = &rl[i]
		}
		if strings.Contains(rl[i].Title, "AI") {
			ai = &rl[i]
		}
	}
	if auth == nil || ai == nil {
		t.Fatalf("expected login + AI findings: %+v", rl)
	}
	if auth.Severity != engine.SeverityHigh || !slices.Contains(auth.CWE, "CWE-307") {
		t.Errorf("login finding = %+v", auth)
	}
	if ai.Severity != engine.SeverityMedium || !slices.Contains(ai.CWE, "CWE-770") {
		t.Errorf("ai finding = %+v", ai)
	}
	if !strings.Contains(auth.Title, "rate limit") || !strings.Contains(ai.Title, "rate limit") {
		t.Errorf("titles = %q / %q", auth.Title, ai.Title)
	}
}

func TestRateLimitClearedOrSkipped(t *testing.T) {
	t.Run("express inline limiter", func(t *testing.T) {
		res := scan(t, map[string]string{"server.js": `const rateLimit = require("express-rate-limit");
app.post("/login", rateLimit({ windowMs: 60000, max: 5 }), (req, res) => res.json({ ok: true }));
`})
		if got := byRule(res, RuleMissingRateLimit); len(got) != 0 {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("express global limiter", func(t *testing.T) {
		res := scan(t, map[string]string{"server.js": `const limiter = require("express-rate-limit")();
app.use(limiter);
app.post("/api/login", handler);
app.post("/api/chat", handler);
`})
		if got := byRule(res, RuleMissingRateLimit); len(got) != 0 {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("express login and ai without limiter", func(t *testing.T) {
		res := scan(t, map[string]string{"server.js": `app.post("/login", loginHandler);
app.post("/api/chat", chatHandler);
app.get("/users", usersHandler);
`})
		got := byRule(res, RuleMissingRateLimit)
		if len(got) != 2 {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("express limiter on one route only", func(t *testing.T) {
		res := scan(t, map[string]string{"server.js": `app.post("/login", rateLimit({ max: 5 }), loginHandler);
app.post("/signup", signupHandler);
`})
		got := byRule(res, RuleMissingRateLimit)
		if len(got) != 1 || !strings.Contains(got[0].Title, "Signup") {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("python flask routes", func(t *testing.T) {
		src := `from flask import Flask, request
app = Flask(__name__)
@app.route("/login", methods=["POST"])
def login():
    return {"ok": True}
@app.route("/users")
def users():
    return {"users": []}
`
		res := scan(t, map[string]string{"app.py": src})
		got := byRule(res, RuleMissingRateLimit)
		if len(got) != 1 || !strings.Contains(got[0].Title, "Login") {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("python with flask-limiter", func(t *testing.T) {
		res := scan(t, map[string]string{"app.py": `from flask_limiter import Limiter
limiter = Limiter(app)
@app.route("/login", methods=["POST"])
def login():
    return {"ok": True}
`})
		if got := byRule(res, RuleMissingRateLimit); len(got) != 0 {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("AI source on a generic route", func(t *testing.T) {
		res := scan(t, map[string]string{
			"app/api/ask/route.js": `export async function POST(request) {
  return fetch("https://api.openai.com/v1/chat/completions", { method: "POST" });
}`,
		})
		got := byRule(res, RuleMissingRateLimit)
		if len(got) != 1 || !strings.Contains(got[0].Title, "AI") {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("test files skipped", func(t *testing.T) {
		res := scan(t, map[string]string{
			"app/api/login/route.test.js": "export async function POST() { return new Response(); }\n",
			"tests/webhook.js":            `fetch("/stripe/webhook"); checkout.session.completed` + "\n",
		})
		if res.Status != engine.StatusNotChecked || len(res.Findings) != 0 {
			t.Fatalf("result = %s %+v", res.Status, res.Findings)
		}
	})
}
