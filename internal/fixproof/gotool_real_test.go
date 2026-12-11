//go:build slow || !unix

package fixproof

// installTestGo does nothing here: with `-tags slow` (and where the fake shell script cannot run)
// the tests use the real Go toolchain on temp modules.
func installTestGo() func() { return func() {} }
