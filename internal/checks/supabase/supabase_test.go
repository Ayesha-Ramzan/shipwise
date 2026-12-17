package supabase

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

func got(res engine.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.RuleID+"@"+f.Location.String())
	}
	slices.Sort(out)
	return out
}

const supabasePkg = `{"dependencies":{"@supabase/supabase-js":"2.49.1"}}`

func TestAppliesAndNotChecked(t *testing.T) {
	c := New()
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"supabase dir", map[string]string{"supabase/migrations/0001_init.sql": "create table t (id int);"}, true},
		{"supabase dependency", map[string]string{"package.json": supabasePkg}, true},
		{"neither", map[string]string{"package.json": `{"dependencies":{"next":"14.1.0"}}`}, false},
		{"empty", nil, false},
	}
	for _, tc := range cases {
		dir := writeFiles(t, tc.files)
		p := engine.Project{Root: dir}
		if got := c.Applies(p); got != tc.want {
			t.Errorf("%s: Applies = %v, want %v", tc.name, got, tc.want)
		}
		if !tc.want {
			res := c.Scan(context.Background(), p)
			if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "no supabase/ directory") || len(res.Findings) != 0 {
				t.Errorf("%s: got %s %q findings %d", tc.name, res.Status, res.Reason, len(res.Findings))
			}
		}
	}
}

func TestServiceRoleClient(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		want   []string
		status engine.CheckStatus
	}{
		{
			"browser-exposed service role in server-looking lib file",
			map[string]string{
				"package.json": supabasePkg,
				"lib/supabase.js": "import { createClient } from \"@supabase/supabase-js\";\n" +
					"export const supabase = createClient(\n  process.env.NEXT_PUBLIC_SUPABASE_URL,\n  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY,\n);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			[]string{RuleServiceRoleClient + "@lib/supabase.js:2"},
			engine.StatusFail,
		},
		{
			"server-only service role is allowed",
			map[string]string{
				"package.json":                 supabasePkg,
				"lib/admin.js":                 "export const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			nil,
			engine.StatusPass,
		},
		{
			"use client with service role identifier",
			map[string]string{
				"package.json":                 supabasePkg,
				"app/page.jsx":                 "\"use client\";\nconst cb = createClient(url, SERVICE_ROLE_KEY);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			[]string{RuleServiceRoleClient + "@app/page.jsx:2"},
			engine.StatusFail,
		},
		{
			"use client with anon key is clean",
			map[string]string{
				"package.json":                 supabasePkg,
				"app/page.jsx":                 "\"use client\";\nconst cb = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			nil,
			engine.StatusPass,
		},
		{
			"alias binding to browser-exposed service role",
			map[string]string{
				"package.json": supabasePkg,
				"lib/db.js": "const key = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n" +
					"export const db = createClient(url, key);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			[]string{RuleServiceRoleClient + "@lib/db.js:2"},
			engine.StatusFail,
		},
		{
			"vite src is client code",
			map[string]string{
				"package.json":                 `{"dependencies":{"vite":"5.0.0","@supabase/supabase-js":"2.49.1"}}`,
				"src/db.js":                    "export const db = createClient(url, SERVICE_ROLE_KEY);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			[]string{RuleServiceRoleClient + "@src/db.js:1"},
			engine.StatusFail,
		},
		{
			"test files are skipped",
			map[string]string{
				"package.json":                 supabasePkg,
				"lib/db.test.js":               "createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY);\n",
				"supabase/migrations/0001.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
			},
			nil,
			engine.StatusPass,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, tc.files)
			if g := got(res); !slices.Equal(g, tc.want) {
				t.Fatalf("findings = %v, want %v", g, tc.want)
			}
			if res.Status != tc.status && len(tc.want) > 0 {
				t.Fatalf("status = %s, want %s", res.Status, tc.status)
			}
			for _, f := range res.Findings {
				if f.Tool != Tool || f.Severity != engine.SeverityCritical || f.Category != engine.CategorySecurity || f.Title == "" || f.Risk == "" || f.Solution == "" || len(f.CWE) == 0 {
					t.Errorf("incomplete finding %+v", f)
				}
			}
		})
	}
}

func TestTableWithoutRLS(t *testing.T) {
	cases := []struct {
		name   string
		files  map[string]string
		want   []string
		status engine.CheckStatus
	}{
		{
			"table without enable",
			map[string]string{
				"supabase/migrations/0001_init.sql": "create table notes (\n  id uuid primary key\n);\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			[]string{RuleTableWithoutRLS + "@supabase/migrations/0001_init.sql:1"},
			engine.StatusFail,
		},
		{
			"table with enable in same migration",
			map[string]string{
				"supabase/migrations/0001_init.sql": "create table notes (id uuid);\nalter table notes enable row level security;\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			nil,
			engine.StatusPass,
		},
		{
			"enable in a later migration counts",
			map[string]string{
				"supabase/migrations/0001_init.sql": "create table notes (id uuid);\n",
				"supabase/migrations/0002_rls.sql":  "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			nil,
			engine.StatusPass,
		},
		{
			"disable is reported",
			map[string]string{
				"supabase/migrations/0001_init.sql": "CREATE TABLE notes (id uuid);\nALTER TABLE notes ENABLE ROW LEVEL SECURITY;\nALTER TABLE notes DISABLE ROW LEVEL SECURITY;\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			[]string{RuleTableWithoutRLS + "@supabase/migrations/0001_init.sql:3"},
			engine.StatusFail,
		},
		{
			"comments and strings are ignored",
			map[string]string{
				"supabase/migrations/0001_init.sql": "-- create table fake (id int);\n" +
					"/* alter table notes enable row level security; */\n" +
					"create table notes (id int);\n" +
					"select 'create table other (id int);';\n",
				"lib/app.js": "const x = 1;\n",
			},
			[]string{RuleTableWithoutRLS + "@supabase/migrations/0001_init.sql:3"},
			engine.StatusFail,
		},
		{
			"non-public schema is out of scope",
			map[string]string{
				"supabase/migrations/0001_init.sql": "create table extensions.logs (id int);\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			nil,
			engine.StatusPass,
		},
		{
			"quoted public schema and if not exists",
			map[string]string{
				"supabase/migrations/0001_init.sql": "create table if not exists \"public\".\"notes\" (id int);\nalter table \"notes\" enable row level security;\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			nil,
			engine.StatusPass,
		},
		{
			"schema.sql is read",
			map[string]string{
				"package.json": supabasePkg,
				"schema.sql":   "create table notes (id int);\n",
				"lib/app.js":   "const x = 1;\n",
			},
			[]string{RuleTableWithoutRLS + "@schema.sql:1"},
			engine.StatusFail,
		},
		{
			"unrelated sql file is ignored",
			map[string]string{
				"supabase/migrations/0001_init.sql": "alter table notes enable row level security;\n",
				"other/seed.sql":                    "create table unrelated (id int);\n",
				"lib/app.js":                        "const x = 1;\n",
			},
			nil,
			engine.StatusPass,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := scan(t, tc.files)
			if g := got(res); !slices.Equal(g, tc.want) {
				t.Fatalf("findings = %v, want %v", g, tc.want)
			}
			if res.Status != tc.status {
				t.Fatalf("status = %s, want %s (reason %q)", res.Status, tc.status, res.Reason)
			}
			for _, f := range res.Findings {
				if f.Tool != Tool || f.Severity != engine.SeverityHigh || f.Category != engine.CategorySecurity || f.Title == "" || f.Risk == "" || f.Solution == "" || len(f.CWE) == 0 {
					t.Errorf("incomplete finding %+v", f)
				}
			}
		})
	}
}

func TestMissingPartsAreNotChecked(t *testing.T) {
	t.Run("no sql files", func(t *testing.T) {
		res := scan(t, map[string]string{
			"package.json": supabasePkg,
			"lib/app.js":   "const x = 1;\n",
		})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "row level security was not checked") || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q %v", res.Status, res.Reason, got(res))
		}
	})
	t.Run("no js files", func(t *testing.T) {
		res := scan(t, map[string]string{
			"supabase/migrations/0001_init.sql": "create table notes (id int);\nalter table notes enable row level security;\n",
		})
		if res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "service_role use was not checked") || len(res.Findings) != 0 {
			t.Fatalf("result = %s %q %v", res.Status, res.Reason, got(res))
		}
	})
	t.Run("finding still fails and keeps the note", func(t *testing.T) {
		res := scan(t, map[string]string{
			"supabase/migrations/0001_init.sql": "create table notes (id int);\n",
		})
		if res.Status != engine.StatusFail || len(res.Findings) != 1 || !strings.Contains(res.Reason, "service_role use was not checked") {
			t.Fatalf("result = %s %q %v", res.Status, res.Reason, got(res))
		}
	})
}
