package detect

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDetect(t *testing.T) {
	cases := []struct {
		name       string
		files      map[string]string
		langs, fws []string
	}{
		{name: "empty", langs: []string{}, fws: []string{}},
		{
			name:  "next + prisma typescript",
			files: map[string]string{"package.json": `{"dependencies":{"next":"15","react":"19","@prisma/client":"6"},"devDependencies":{"typescript":"5"}}`},
			langs: []string{"javascript", "typescript"}, fws: []string{"nextjs", "prisma", "react"},
		},
		{
			name:  "express with tsconfig",
			files: map[string]string{"package.json": `{"dependencies":{"express":"4"}}`, "tsconfig.json": "{}"},
			langs: []string{"javascript", "typescript"}, fws: []string{"express"},
		},
		{
			name:  "malformed package.json is skipped",
			files: map[string]string{"package.json": `{not json`},
			langs: []string{}, fws: []string{},
		},
		{
			name:  "requirements.txt",
			files: map[string]string{"requirements.txt": "# web\n-r base.txt\nFlask==3.0\nDjango>=5 ; python_version>'3.10'\nrequests\n"},
			langs: []string{"python"}, fws: []string{"django", "flask"},
		},
		{
			name:  "pyproject PEP 621",
			files: map[string]string{"pyproject.toml": "[project]\nname = \"api\"\ndescription = \"A flask-like demo\"\ndependencies = [\n  \"fastapi[standard]>=0.110\",\n  \"uvicorn\",\n]\n"},
			langs: []string{"python"}, fws: []string{"fastapi"},
		},
		{
			name:  "pyproject poetry",
			files: map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.12\"\nDjango = \"^5.0\"\n"},
			langs: []string{"python"}, fws: []string{"django"},
		},
		{
			name:  "go and docker",
			files: map[string]string{"go.mod": "module x\n", "Dockerfile": "FROM scratch\n"},
			langs: []string{"go"}, fws: []string{"docker"},
		},
		{
			name: "monorepo one level down",
			files: map[string]string{
				"frontend/package.json":    `{"dependencies":{"react":"19"}}`,
				"backend/requirements.txt": "flask\n",
			},
			langs: []string{"javascript", "python"}, fws: []string{"flask", "react"},
		},
		{
			name: "nested manifests are found while dependency and hidden dirs are ignored",
			files: map[string]string{
				"node_modules/express/package.json": `{"dependencies":{"express":"4"}}`,
				".venv/requirements.txt":            "django\n",
				"examples/flask/requirements.txt":   "flask\n",
			},
			langs: []string{"python"}, fws: []string{"flask"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range c.files {
				p := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got := Detect(root)
			if got.Root != root {
				t.Errorf("Root = %q, want %q", got.Root, root)
			}
			if !reflect.DeepEqual(got.Languages, c.langs) || !reflect.DeepEqual(got.Frameworks, c.fws) {
				t.Errorf("got langs %v fws %v, want %v %v", got.Languages, got.Frameworks, c.langs, c.fws)
			}
		})
	}
}
