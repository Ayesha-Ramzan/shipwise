//go:build unix && !slow

package fixproof

import (
	"os"
	"path/filepath"
)

// fakeGo answers the two commands the Go suite runs (`go build`, `go test -json`) from the files
// of the temp module, so the Prove/Verify paths (keep, revert, restore failure, timeout) are tested
// in milliseconds instead of compiling a module per test. It recognises exactly the bodies the
// tests use: `a + b` / `b + a` pass; any other body of Add fails the test; `a + }` is a syntax
// error; `select {}` hangs (the timeout case); no *_test.go means no tests. `go test -tags slow`
// runs the same tests with the real toolchain (gotool_real_test.go).
const fakeGo = `#!/bin/sh
case "$1" in
build)
  if grep -rqs --include='*.go' 'a + }' .; then echo "calc.go:3:40: syntax error: unexpected }" >&2; exit 1; fi
  exit 0 ;;
test)
  if grep -rqs --include='*.go' 'select {}' .; then exec sleep 300; fi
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

// installTestGo puts the fake go first on PATH for the whole test binary (a process-wide setting,
// so parallel subtests can use it) and returns the cleanup.
func installTestGo() func() {
	dir, err := os.MkdirTemp("", "shipwise-fakego-*")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(fakeGo), 0o755); err != nil {
		panic(err)
	}
	os.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() { os.RemoveAll(dir) }
}
