package guard

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
)

// rules/ is the Guard Semgrep rule pack (dangerous capabilities and the credential → network
// exfiltration flow for JS/TS, Python, Go and npm install scripts). The rules' annotated test
// targets live in testdata/rules/ and run with `semgrep --test` (see kb/modules/scanners.md);
// Go tests never run semgrep.
//
//go:embed rules/*.yaml
var ruleFiles embed.FS

// Rules returns the rule pack as a file system of *.yaml files.
func Rules() fs.FS {
	sub, err := fs.Sub(ruleFiles, "rules")
	if err != nil {
		panic(err) // the embed pattern above guarantees the directory
	}
	return sub
}

// WriteRules writes the rule pack into a new directory under dir and returns its path, for
// semgrep's --config. Semgrep needs files on disk; the caller removes dir.
func WriteRules(dir string) (string, error) {
	out := filepath.Join(dir, "guard-rules")
	if err := os.Mkdir(out, 0o700); err != nil {
		return "", err
	}
	entries, err := fs.ReadDir(Rules(), ".")
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		data, err := fs.ReadFile(Rules(), e.Name())
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(out, e.Name()), data, 0o600); err != nil {
			return "", err
		}
	}
	return out, nil
}
