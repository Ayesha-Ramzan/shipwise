package main

import "testing"

// The fix-proof e2e (e2e/fix_test.go) relies on this test: a patch that changes the greeting must
// fail it, so the fix is reverted.
func TestGreeting(t *testing.T) {
	tests := []struct{ name, want string }{
		{"", "hello, world"},
		{"maya", "hello, maya"},
	}
	for _, tt := range tests {
		if got := greeting(tt.name); got != tt.want {
			t.Errorf("greeting(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}
