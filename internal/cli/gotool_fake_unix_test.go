//go:build unix && !slow

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeGoScript is the fake `go` of internal/fixproof/gotool_fake_unix_test.go (same rules): it
// answers `go build` and `go test -json` from the files of the temp module, so the fix tests
// check the keep/revert paths without compiling a module per case. Bodies: `a + b` / `b + a`
// pass; any other body of Add fails the test; `a + }` is a syntax error; no *_test.go means no
// tests. `go test -tags slow` runs the same tests with the real toolchain.
const fakeGoScript = `#!/bin/sh
case "$1" in
build)
  if grep -rqs --include='*.go' 'a + }' .; then echo "calc.go:3:40: syntax error: unexpected }" >&2; exit 1; fi
  exit 0 ;;
test)
  if [ -z "$(find . -name '*_test.go' -print -quit)" ]; then echo '{"Action":"skip","Package":"example.com/p"}'; exit 0; fi
  if grep -rqsE --include='calc.go' 'return (a \+ b|b \+ a)' .; then
    echo '{"Action":"run","Test":"TestAdd"}'
    echo '{"Action":"pass","Test":"TestAdd"}'
    echo '{"Action":"pass","Package":"example.com/p/calc"}'
    exit 0
  fi
  echo '{"Action":"run","Test":"TestAdd"}'
  echo '{"Action":"fail","Test":"TestAdd"}'
  echo '{"Action":"fail","Package":"example.com/p/calc"}'
  exit 1 ;;
esac
echo "fake go: unsupported command: $*" >&2
exit 2
`

// useGo puts the fake go first on PATH for this test (not for parallel tests: t.Setenv).
func useGo(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(fakeGoScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
