package toolchain

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func crcHeader(b []byte) string {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli)))
	return "crc32c=" + base64.StdEncoding.EncodeToString(raw[:])
}

// dbServer serves body as <eco>/all.zip with a GCS-style X-Goog-Hash header and counts requests.
type dbServer struct {
	mu        sync.Mutex
	body      []byte
	hash      string // overrides the correct header when set
	status    int
	heads     int
	gets      int
	paths     []string
	srv       *httptest.Server
	omitCRC32 bool
}

func newDBServer(t *testing.T, body []byte) *dbServer {
	s := &dbServer{body: body, status: http.StatusOK}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.paths = append(s.paths, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodHead {
			s.heads++
		} else {
			s.gets++
		}
		if !s.omitCRC32 {
			h := s.hash
			if h == "" {
				h = crcHeader(s.body)
			}
			// GCS sends crc32c and md5 as two header values.
			w.Header().Add("X-Goog-Hash", h)
			w.Header().Add("X-Goog-Hash", "md5=AAAAAAAAAAAAAAAAAAAAAA==")
		}
		w.WriteHeader(s.status)
		if r.Method == http.MethodGet {
			w.Write(s.body)
		}
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *dbServer) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heads, s.gets
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestDB(t *testing.T, s *dbServer, c *clock) (*VulnDB, *bytes.Buffer) {
	var progress bytes.Buffer
	return &VulnDB{
		Dir:      t.TempDir(),
		BaseURL:  s.srv.URL,
		Client:   s.srv.Client(),
		Progress: &progress,
		Now:      c.now,
	}, &progress
}

func TestVulnDBFirstDownloadThenNoNetworkWhileFresh(t *testing.T) {
	body := []byte("PK fake npm zip")
	s := newDBServer(t, body)
	c := &clock{t: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	db, progress := newTestDB(t, s, c)

	if err := db.Ensure(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(db.Dir, "osv-scalibr", "npm", "all.zip"))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("db not in osv-scanner layout: %v", err)
	}
	if s.paths[0] != "GET /npm/all.zip" {
		t.Fatalf("requests = %v", s.paths)
	}
	out := progress.String()
	if !strings.Contains(out, "downloading npm vulnerability database") || !strings.Contains(out, "npm vulnerability database ready") {
		t.Fatalf("progress = %q", out)
	}

	// Within a day: not a single request.
	c.t = c.t.Add(23 * time.Hour)
	progress.Reset()
	if err := db.Ensure(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	if h, g := s.counts(); h != 0 || g != 1 {
		t.Fatalf("fresh db hit the network: %d HEAD, %d GET", h, g)
	}
	if progress.Len() != 0 {
		t.Fatalf("progress printed for a fresh db: %q", progress.String())
	}
}

func TestVulnDBDailyRefresh(t *testing.T) {
	body := []byte("PK v1")
	s := newDBServer(t, body)
	c := &clock{t: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	db, _ := newTestDB(t, s, c)
	if err := db.Ensure(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}

	// After a day, unchanged upstream: one HEAD, no download.
	c.t = c.t.Add(25 * time.Hour)
	if err := db.Ensure(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	if h, g := s.counts(); h != 1 || g != 1 {
		t.Fatalf("unchanged db: %d HEAD, %d GET; want 1, 1", h, g)
	}
	// The stamp was renewed, so the next run inside the day is offline again.
	c.t = c.t.Add(time.Hour)
	if err := db.Ensure(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.counts(); h != 1 {
		t.Fatalf("stamp not renewed: %d HEADs", h)
	}

	// After another day, upstream changed: download the new copy.
	s.mu.Lock()
	s.body = []byte("PK v2 with more advisories")
	s.mu.Unlock()
	c.t = c.t.Add(25 * time.Hour)
	if err := db.Ensure(context.Background(), "npm"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(db.ZipPath("npm")); string(got) != "PK v2 with more advisories" {
		t.Fatalf("db not updated: %q", got)
	}
}

func TestVulnDBFailures(t *testing.T) {
	cases := []struct {
		name     string
		preload  bool // an older copy is already on disk
		setup    func(s *dbServer)
		wantErr  error
		wantKeep bool
	}{
		{"bad crc, no copy", false, func(s *dbServer) { s.hash = crcHeader([]byte("other")) }, ErrVulnDBMissing, false},
		{"bad crc keeps old copy", true, func(s *dbServer) { s.hash = crcHeader([]byte("other")) }, ErrVulnDBStale, true},
		{"404, no copy", false, func(s *dbServer) { s.status = http.StatusNotFound }, ErrVulnDBMissing, false},
		{"404 keeps old copy", true, func(s *dbServer) { s.status = http.StatusNotFound }, ErrVulnDBStale, true},
		{"no crc header", false, func(s *dbServer) { s.omitCRC32 = true }, ErrVulnDBMissing, false},
		{"no network keeps old copy", true, func(s *dbServer) { s.srv.Close() }, ErrVulnDBStale, true},
		{"no network, no copy", false, func(s *dbServer) { s.srv.Close() }, ErrVulnDBMissing, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newDBServer(t, []byte("PK new"))
			c := &clock{t: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
			db, _ := newTestDB(t, s, c)
			old := []byte("PK old")
			if tc.preload {
				if err := os.MkdirAll(filepath.Dir(db.ZipPath("npm")), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(db.ZipPath("npm"), old, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			s.mu.Lock()
			tc.setup(s)
			s.mu.Unlock()

			err := db.Ensure(context.Background(), "npm")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			got, readErr := os.ReadFile(db.ZipPath("npm"))
			if tc.wantKeep && !bytes.Equal(got, old) {
				t.Fatalf("old copy not kept intact: %q %v", got, readErr)
			}
			if !tc.wantKeep && readErr == nil {
				t.Fatalf("a rejected download was left in place: %q", got)
			}
			entries, _ := os.ReadDir(filepath.Dir(db.ZipPath("npm")))
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".all.zip-") {
					t.Errorf("temp file left behind: %s", e.Name())
				}
			}
		})
	}
}

func TestVulnDBRejectsBadInput(t *testing.T) {
	s := newDBServer(t, []byte("x"))
	db, _ := newTestDB(t, s, &clock{t: time.Now()})
	for _, eco := range []string{"", "../etc", "npm/../../x", ".hidden"} {
		if err := db.Ensure(context.Background(), eco); !errors.Is(err, ErrVulnDBMissing) {
			t.Errorf("ecosystem %q accepted: %v", eco, err)
		}
	}
	db.BaseURL = "http://osv-vulnerabilities.storage.googleapis.com"
	if err := db.Ensure(context.Background(), "npm"); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Errorf("plain http accepted: %v", err)
	}
	if h, g := s.counts(); h+g != 0 {
		t.Errorf("bad input reached the network: %d HEAD, %d GET", h, g)
	}
}

func TestVulnDBTooLarge(t *testing.T) {
	s := newDBServer(t, bytes.Repeat([]byte("x"), 1024))
	db, _ := newTestDB(t, s, &clock{t: time.Now()})
	db.MaxBytes = 100
	if err := db.Ensure(context.Background(), "npm"); !errors.Is(err, ErrVulnDBMissing) || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("err = %v", err)
	}
}

func TestHeaderCRC32C(t *testing.T) {
	h := http.Header{}
	h.Add("X-Goog-Hash", "crc32c=I2AYmw==, md5=wXESizGXH69EmHEfhwJ2rw==")
	if v, err := headerCRC32C(h); err != nil || v != 0x2360189b {
		t.Fatalf("combined header: %08x %v", v, err)
	}
	bad := http.Header{}
	bad.Add("X-Goog-Hash", "crc32c=!!")
	if _, err := headerCRC32C(bad); err == nil {
		t.Fatal("malformed crc accepted")
	}
}

func TestDefaultVulnDB(t *testing.T) {
	db, err := DefaultVulnDB()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(db.Dir, filepath.Join(".cache", "shipwise", "osv-db")) || db.BaseURL != osvDBBaseURL || db.Progress != os.Stderr {
		t.Fatalf("defaults = %+v", db)
	}
}
