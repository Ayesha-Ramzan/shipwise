package crosslayer

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func scan(t *testing.T, fws ...string) engine.Result {
	t.Helper()
	c := New()
	p := engine.Project{Root: t.TempDir(), Frameworks: fws}
	if !c.Applies(p) {
		t.Fatal("check does not apply")
	}
	return c.Scan(context.Background(), p)
}

func titles(r engine.Result) []string {
	out := make([]string, len(r.Findings))
	for i, f := range r.Findings {
		out[i] = f.Title
	}
	return out
}

func TestApplies(t *testing.T) {
	c := New()
	if !c.Applies(engine.Project{Frameworks: []string{"express"}}) || !c.Applies(engine.Project{Frameworks: []string{"react"}}) {
		t.Fatal("should apply to a backend or a frontend")
	}
	if c.Applies(engine.Project{Frameworks: []string{"golang"}}) {
		t.Fatal("should not apply without a layer to compare")
	}
}

func TestExpressCallsAgainstRoutes(t *testing.T) {
	c := New()
	root := t.TempDir()
	write(t, root, "backend/app.js", `
const app = express();
const users = express.Router();
app.use("/api/users", users);
app.get("/api/health", (req, res) => res.send("ok"));
users.get("/:id", get);
users.post("/", create);
`)
	write(t, root, "web/client.js", `
fetch(`+"`/api/users/${id}`"+`);
fetch("/api/users", { method: "POST" });
axios.delete("/api/users/7");
fetch("/api/orders/1");
fetch("https://example.com/api/other");
fetch("/assets/app.js");
`)
	r := c.Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"express", "react"}})
	if r.Status != engine.StatusFail {
		t.Fatalf("status = %s, want fail: %+v", r.Status, r)
	}
	got := titles(r)
	want := []string{
		"API call DELETE /api/users/7 has no matching backend route",
		"API call GET /api/orders/1 has no matching backend route",
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
}

func TestFlaskAndFastAPIRoutes(t *testing.T) {
	c := New()
	root := t.TempDir()
	write(t, root, "server/api.py", `
from flask import Blueprint
bp = Blueprint("bp", __name__, url_prefix="/api")

@bp.route("/items", methods=["GET", "POST"])
def items():
    pass

app = FastAPI()
app.include_router(router, prefix="/v1")

@router.get("/things/{thing_id}")
def thing(thing_id: int):
    pass
`)
	write(t, root, "web/client.js", `
fetch("/api/items");
fetch("/v1/things/3");
fetch("/api/nope");
`)
	r := c.Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"flask", "fastapi"}})
	got := titles(r)
	if len(got) != 1 || !strings.Contains(got[0], "GET /api/nope") {
		t.Fatalf("findings = %v, want only /api/nope", got)
	}
}

func TestDatabaseTables(t *testing.T) {
	c := New()
	root := t.TempDir()
	write(t, root, "db/schema.sql", `CREATE TABLE users (id integer primary key);`)
	write(t, root, "models.py", `class Note:
    __tablename__ = "notes"
`)
	write(t, root, "app.py", `
db.execute("SELECT * FROM users")
db.execute("INSERT INTO orders (id) VALUES (1)")
db.execute("SELECT * FROM notes")
x = "from the user, not a query"
`)
	r := c.Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"flask"}})
	got := titles(r)
	if len(got) != 1 || !strings.Contains(got[0], `"orders"`) {
		t.Fatalf("findings = %v, want only orders", got)
	}
}

func TestNoSchemaIsNotChecked(t *testing.T) {
	c := New()
	root := t.TempDir()
	write(t, root, "app.py", `db.execute("SELECT * FROM users")`)
	r := c.Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"flask"}})
	if r.Status != engine.StatusNotChecked || !strings.Contains(r.Reason, "no schema") {
		t.Fatalf("status = %s reason %q, want not_checked with a schema note", r.Status, r.Reason)
	}
}

func TestCleanProjectPasses(t *testing.T) {
	c := New()
	root := t.TempDir()
	write(t, root, "app.js", `app.get("/api/x", h);`)
	write(t, root, "web.js", `fetch("/api/x");`)
	r := c.Scan(context.Background(), engine.Project{Root: root, Frameworks: []string{"express"}})
	if r.Status != engine.StatusPass {
		t.Fatalf("status = %s, want pass: %+v", r.Status, r)
	}
}
