package crosslayer

import (
	"context"
	"slices"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/lex"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func engineProject(root string, fws ...string) engine.Project {
	return engine.Project{Root: root, Languages: []string{"javascript"}, Frameworks: fws}
}

func routeKeys(rs []route) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.method+" "+r.path)
	}
	slices.Sort(out)
	return out
}

func TestNextRoutes(t *testing.T) {
	cases := []struct {
		name, rel, src string
		want           []string
	}{
		{"app router, one method", "app/api/notes/route.js", "export async function POST(req) {}", []string{"POST /api/notes"}},
		{"app router, several methods", "app/api/notes/route.ts", "export async function GET() {}\nexport function POST() {}\nexport const DELETE = async () => {};", []string{"DELETE /api/notes", "GET /api/notes", "POST /api/notes"}},
		{"src/app", "src/app/api/x/route.ts", "export const GET = () => {};", []string{"GET /api/x"}},
		{"dynamic segment", "app/api/notes/[id]/route.js", "export async function PUT() {}", []string{"PUT /api/notes/:"}},
		{"catch-all", "app/api/files/[...path]/route.js", "export function GET() {}", []string{"GET /api/files/:+"}},
		{"optional catch-all", "app/api/files/[[...path]]/route.js", "export function GET() {}", []string{"GET /api/files/:*"}},
		{"route group and slot are not in the URL", "app/(shop)/@modal/api/cart/route.js", "export function GET() {}", []string{"GET /api/cart"}},
		{"private folder is not routable", "app/_internal/route.js", "export function GET() {}", nil},
		{"root route", "app/route.js", "export function GET() {}", []string{"GET /"}},
		{"re-exported with as", "app/api/auth/[...nextauth]/route.js", "import h from './h';\nexport { h as GET, h as POST };", []string{"GET /api/auth/:+", "POST /api/auth/:+"}},
		{"destructured export", "app/api/auth/route.ts", "export const { GET, POST } = handlers;", []string{"GET /api/auth", "POST /api/auth"}},
		{"plain export list", "app/api/a/route.ts", "const GET = 1; export { GET };", []string{"GET /api/a"}},
		{"config exports are not methods", "app/api/a/route.ts", "export const dynamic = 'force-dynamic';\nexport const runtime = 'edge';\nexport async function GET() {}", []string{"GET /api/a"}},
		{"unreadable exports mean any method", "app/api/a/route.js", "module.exports = require('./impl');", []string{"ALL /api/a"}},
		{"lowercase is not a handler name", "app/api/a/route.js", "export function get() {}\nexport function POST() {}", []string{"POST /api/a"}},
		{"a page is not a route", "app/notes/page.jsx", "export default function P() {}", nil},
		{"route.js outside an app folder is not a route", "lib/route.js", "export function GET() {}", nil},
		// pages router
		{"pages api", "pages/api/notes.js", "export default function h() {}", []string{"ALL /api/notes"}},
		{"pages api index", "pages/api/notes/index.ts", "export default function h() {}", []string{"ALL /api/notes"}},
		{"pages api dynamic", "pages/api/notes/[id].js", "export default function h() {}", []string{"ALL /api/notes/:"}},
		{"pages api catch-all", "src/pages/api/[...slug].ts", "export default function h() {}", []string{"ALL /api/:+"}},
		{"pages api optional catch-all", "pages/api/[[...slug]].ts", "export default function h() {}", []string{"ALL /api/:*"}},
		{"pages api root", "pages/api/index.js", "export default function h() {}", []string{"ALL /api"}},
		{"pages that are not api", "pages/about.js", "export default function h() {}", nil},
		{"windows separators", "app\\api\\x\\route.js", "export function GET() {}", []string{"GET /api/x"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := routeKeys(nextRoutes(tc.rel, lex.JS(tc.src)))
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("routes = %v, want %v", got, want)
			}
		})
	}
}

func TestMatchCatchAll(t *testing.T) {
	cases := []struct {
		call, route string
		want        bool
	}{
		{"/api/files/a", "/api/files/:+", true},
		{"/api/files/a/b/c", "/api/files/:+", true},
		{"/api/files", "/api/files/:+", false},
		{"/api/files", "/api/files/:*", true},
		{"/api/files/a/b", "/api/files/:*", true},
		{"/api/other/a", "/api/files/:+", false},
		{"/api/files/:", "/api/files/:+", true}, // a templated call (`/api/files/${id}`)
		{"/api/notes/:", "/api/notes/:", true},
		{"/api/notes", "/api/notes/:", false},
		{"/api/notes/1/x", "/api/notes/:", false},
		{"/", "/:*", true},
	}
	for _, tc := range cases {
		if got := match(call{method: "GET", path: tc.call}, route{method: "GET", path: tc.route}); got != tc.want {
			t.Errorf("match(%q, %q) = %v, want %v", tc.call, tc.route, got, tc.want)
		}
	}
	if match(call{method: "POST", path: "/a"}, route{method: "GET", path: "/a"}) || !match(call{method: "POST", path: "/a"}, route{method: "ALL", path: "/a"}) {
		t.Error("method handling changed")
	}
}

// The shape of the qa fixture vibe-nextjs-supabase: the page posts to a route that exists and
// calls one that does not; only the second is a bug.
func TestNextAppRouterScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app/notes/page.jsx", `
"use client";
export default function Notes() {
  async function save(body) {
    await fetch("/api/notes", { method: "POST", body: JSON.stringify(body) });
    await fetch("/api/notes/" + body.id, { method: "DELETE" });
    await fetch(`+"`/api/notes/${body.id}`"+`);
    await fetch("/api/notes/export");
    await fetch("/api/files/a/b/c");
    await fetch("/api/legacy");
  }
  return null;
}
`)
	write(t, root, "app/api/notes/route.js", "export async function POST(request) { return Response.json([]); }\n")
	write(t, root, "app/api/notes/[id]/route.js", "export async function GET() {}\nexport async function DELETE() {}\n")
	write(t, root, "app/api/files/[...path]/route.js", "export async function GET() {}\n")
	write(t, root, "pages/api/legacy.js", "export default function handler(req, res) { res.end('ok'); }\n")
	p := engineProject(root, "nextjs", "react")
	res := New().Scan(context.Background(), p)
	got := titles(res)
	// "/api/notes/export" matches the dynamic [id] route for GET (Next serves it as id="export"),
	// which is correct: a static sibling would take priority, but none exists.
	if len(got) != 0 {
		t.Fatalf("findings = %v, want none (every call has an app-router or pages route)", got)
	}
}

func TestNextRoutesStillReportRealMisses(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app/notes/page.jsx", `
export default function Notes() {
  fetch("/api/notes", { method: "POST" });
  fetch("/api/notes", { method: "DELETE" });
  fetch("/api/missing");
  fetch("/api/notes/1/deep");
  return null;
}
`)
	write(t, root, "app/api/notes/route.js", "export async function POST() {}\nexport async function GET() {}\n")
	res := New().Scan(context.Background(), engineProject(root, "nextjs"))
	got := titles(res)
	slices.Sort(got)
	want := []string{
		"API call DELETE /api/notes has no matching backend route",
		"API call GET /api/missing has no matching backend route",
		"API call GET /api/notes/1/deep has no matching backend route",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	if res.Status != engine.StatusFail {
		t.Errorf("status = %s", res.Status)
	}
}
