//go:build slow || !unix

package cli

import "testing"

// useGo does nothing here: with `-tags slow` (and where the fake shell script cannot run) the fix
// tests use the real Go toolchain on temp modules.
func useGo(t *testing.T) { t.Helper() }
