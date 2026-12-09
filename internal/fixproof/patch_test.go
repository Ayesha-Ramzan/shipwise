package fixproof

import (
	"errors"
	"testing"
)

func TestParseAndApply(t *testing.T) {
	cases := []struct {
		name    string
		before  string
		patch   string
		want    string
		wantErr bool
	}{
		{
			name:   "git style modify",
			before: "a\nb\nc\n",
			patch:  "diff --git a/f.txt b/f.txt\nindex 1..2 100644\n--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n",
			want:   "a\nB\nc\n",
		},
		{
			name:   "plain diff -u with timestamps and count-less range",
			before: "x\n",
			patch:  "--- f.txt\t2026-12-09 10:00:00\n+++ f.txt\t2026-12-09 10:01:00\n@@ -1 +1 @@\n-x\n+y\n",
			want:   "y\n",
		},
		{
			name:   "offset: lines added above since the patch was made",
			before: "new1\nnew2\na\nb\nc\n",
			patch:  "--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n",
			want:   "new1\nnew2\na\nB\nc\n",
		},
		{
			name:   "two hunks",
			before: "1\n2\n3\n4\n5\n6\n7\n8\n",
			patch:  "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n-1\n+one\n 2\n@@ -7,2 +7,3 @@\n 7\n 8\n+9\n",
			want:   "one\n2\n3\n4\n5\n6\n7\n8\n9\n",
		},
		{
			name:   "no newline at end of file, both sides",
			before: "a\nb",
			patch:  "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n",
			want:   "a\nc",
		},
		{
			name:   "add final newline",
			before: "a",
			patch:  "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+a\n",
			want:   "a\n",
		},
		{
			name:   "CRLF kept byte-exact",
			before: "a\r\nb\r\n",
			patch:  "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n a\r\n-b\r\n+c\r\n",
			want:   "a\r\nc\r\n",
		},
		{
			name:    "context mismatch is refused, not guessed",
			before:  "a\nX\nc\n",
			patch:   "--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n",
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fds, err := ParsePatch([]byte(c.patch))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got, err := applyHunks(c.before, fds[0])
			if c.wantErr {
				if !errors.Is(err, ErrPatch) {
					t.Fatalf("want ErrPatch, got %v (%q)", err, got)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

func TestParsePatchFormatPatchEmail(t *testing.T) {
	// git format-patch: commit message prose before, signature after. Both are not changes.
	p := "From abc Mon Sep 17 00:00:00 2001\nSubject: [PATCH] fix\n\n- explain the fix\n---\n x | 2 +-\n\ndiff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n-- \n2.47.0\n"
	fds, err := ParsePatch([]byte(p))
	if err != nil || len(fds) != 1 || fds[0].Path != "x" {
		t.Fatalf("got %+v, %v", fds, err)
	}
}

func TestParsePatchCreateDelete(t *testing.T) {
	fds, err := ParsePatch([]byte("--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1,2 @@\n+x\n+y\n--- a/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(fds) != 2 || !fds[0].Create || fds[0].Path != "new.txt" || !fds[1].Delete || fds[1].Path != "old.txt" {
		t.Fatalf("got %+v", fds)
	}
	if got, _ := applyHunks("", fds[0]); got != "x\ny\n" {
		t.Fatalf("create content %q", got)
	}
}

func TestParsePatchRefuses(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"prose only":    "hello\n",
		"parent escape": "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
		"absolute":      "--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
		"rename":        "--- a/x\n+++ b/y\n@@ -1 +1 @@\n-a\n+b\n",
		"git rename":    "diff --git a/x b/y\nsimilarity index 90%\nrename from x\nrename to y\n",
		"mode change":   "diff --git a/x b/x\nold mode 100644\nnew mode 100755\n",
		"binary":        "diff --git a/x b/x\nBinary files a/x and b/x differ\n",
		"short hunk":    "--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@\n a\n",
		"duplicate":     "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-b\n+c\n",
		"backslash":     "--- a/x\\y\n+++ b/x\\y\n@@ -1 +1 @@\n-a\n+b\n",
		"no hunks":      "--- a/x\n+++ b/x\n",
		// Self-review #3: what is applied must be exactly what was shown.
		"more lines than the header": "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n+c\n",
		"empty file creation hidden": "diff --git a/e b/e\nnew file mode 100644\nindex 0000000..e69de29\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
		"empty file deletion at end": "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\ndiff --git a/e b/e\ndeleted file mode 100644\n",
	}
	for name, p := range cases {
		if _, err := ParsePatch([]byte(p)); !errors.Is(err, ErrPatch) {
			t.Errorf("%s: want ErrPatch, got %v", name, err)
		}
	}
}
