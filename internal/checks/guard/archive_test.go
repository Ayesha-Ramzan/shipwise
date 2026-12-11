package guard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveNPMArchive(t *testing.T) {
	data := []byte("registry archive")
	hash := sha512.Sum512(data)
	archive, err := resolveArchive("npm:@example/server@1.2.3", func(endpoint string, _ int64) ([]byte, error) {
		if endpoint != "https://registry.npmjs.org/@example%2Fserver/1.2.3" {
			t.Fatalf("unexpected registry endpoint: %s", endpoint)
		}
		return fmt.Appendf(nil, `{"dist":{"tarball":"https://registry.npmjs.org/server.tgz","integrity":"sha512-%s"}}`, base64.StdEncoding.EncodeToString(hash[:])), nil
	})
	if err != nil || !archive.verify(data) || archive.verify([]byte("corrupt archive")) {
		t.Fatalf("npm archive checksum validation failed: %v", err)
	}
}

func TestExtractArchive(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		kind       byte
		wantErr    bool
	}{
		{"source", "package/src/server.js", tar.TypeReg, false},
		{"escape", "package/../../outside.js", tar.TypeReg, true},
		{"absolute", "/package/source.js", tar.TypeReg, true},
		{"symlink", "package/src", tar.TypeSymlink, true},
		{"hardlink", "package/src", tar.TypeLink, true},
		{"windows path", "package/src/C:outside.js", tar.TypeReg, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			z := gzip.NewWriter(&data)
			tw := tar.NewWriter(z)
			const source = "const server = {}"
			h := &tar.Header{Name: tc.file, Mode: 0o777, Typeflag: tc.kind}
			if tc.kind == tar.TypeReg {
				h.Size = int64(len(source))
			} else {
				h.Linkname = "../outside"
			}
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if h.Size != 0 {
				if _, err := tw.Write([]byte(source)); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := z.Close(); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			err := extractArchive(t.Context(), dir, &data)
			if (err != nil) != tc.wantErr {
				t.Fatalf("extractArchive() = %v, want error %t", err, tc.wantErr)
			}
			if !tc.wantErr {
				path := filepath.Join(dir, "src/server.js")
				body, err := os.ReadFile(path)
				if err != nil || strings.TrimSpace(string(body)) != source {
					t.Fatalf("source file = %q, %v", body, err)
				}
				info, err := os.Stat(path)
				if err != nil || info.Mode().Perm()&0o111 != 0 {
					t.Fatalf("archive entry kept executable mode: %v, %v", info, err)
				}
			}
		})
	}
}
