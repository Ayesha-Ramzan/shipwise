package crosslayer

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestDiscoverRoutes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app.js", `
const app = express();
app.get("/api/health", h);
app.post("/api/items", h);
`)
	write(t, root, "server.py", `
from flask import Flask
app = Flask(__name__)

@app.route("/api/ping", methods=["GET", "POST"])
def ping():
    pass
`)
	write(t, root, "app/api/notes/route.js", `export async function GET() {}`)
	write(t, root, "pages/api/legacy.js", `export default function h() {}`)
	write(t, root, "app/api/ignored.test.js", `app.get("/api/ignored", h);`)

	routes, notes, err := DiscoverRoutes(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range routes {
		got = append(got, r.Method+" "+r.Path+" "+r.File)
	}
	want := []string{
		"GET /api/health app.js",
		"POST /api/items app.js",
		"ALL /api/legacy pages/api/legacy.js",
		"GET /api/notes app/api/notes/route.js",
		"GET /api/ping server.py",
		"POST /api/ping server.py",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("routes = %v, want %v", got, want)
	}
	if len(notes) != 0 {
		t.Fatalf("notes = %q", notes)
	}
}

func TestDiscoverRoutesEmpty(t *testing.T) {
	routes, notes, err := DiscoverRoutes(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 0 || !strings.Contains(strings.Join(notes, "|"), "no backend routes found") {
		t.Fatalf("routes = %v, notes = %q", routes, notes)
	}
}
