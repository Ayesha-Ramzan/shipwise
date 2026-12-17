package toolchain

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// The OSV vulnerability database is data, not an executable: it cannot be pinned (it changes many
// times a day), so it is checked against the crc32c the storage server publishes, over https.
//
// Why Shipwise downloads it instead of `osv-scanner --download-offline-databases`: that flag
// re-downloads an ecosystem's whole all.zip whenever it changed upstream, and npm's (~220 MB)
// changes several times a day, so almost every scan paid for a full download without progress.
// Here each ecosystem is refreshed at most once per MaxAge and osv-scanner runs fully --offline.

var (
	// ErrVulnDBStale wraps a refresh failure when an older copy is still on disk and usable.
	ErrVulnDBStale = errors.New("vulnerability database refresh failed; using the existing copy")
	// ErrVulnDBMissing wraps a refresh failure when there is no copy at all.
	ErrVulnDBMissing = errors.New("vulnerability database not available")
	errCRCMismatch   = errors.New("crc32c mismatch")
)

const (
	osvDBBaseURL           = "https://osv-vulnerabilities.storage.googleapis.com"
	defaultVulnDBMaxAge    = 24 * time.Hour
	defaultVulnDBMaxBytes  = 2 << 30 // npm is ~220 MB; leave room for growth, stop a runaway server
	vulnDBProgressInterval = 10 * time.Second
)

// ecosystemName limits what may become a path segment: OSV ecosystems look like npm, PyPI,
// crates.io, Packagist, Go. No separators, no "..".
var ecosystemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// VulnDB keeps osv-scanner's offline databases in Dir, in the layout osv-scanner reads when
// OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=Dir: Dir/osv-scalibr/<ecosystem>/all.zip.
type VulnDB struct {
	Dir      string
	BaseURL  string // OSV storage bucket; https only
	Client   *http.Client
	MaxAge   time.Duration // refresh at most this often; 0 = 24h
	MaxBytes int64         // 0 = 2 GiB
	Progress io.Writer     // human progress lines (stderr); nil = silent
	Now      func() time.Time
}

// DefaultVulnDB keeps the databases under ~/.cache/shipwise/osv-db and reports progress on stderr.
func DefaultVulnDB() (*VulnDB, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("toolchain: cannot locate home directory: %w", err)
	}
	return &VulnDB{
		Dir:      filepath.Join(home, ".cache", "shipwise", "osv-db"),
		BaseURL:  osvDBBaseURL,
		Client:   &http.Client{Timeout: 30 * time.Minute},
		Progress: os.Stderr,
	}, nil
}

// ZipPath is where osv-scanner looks for an ecosystem's database.
func (d *VulnDB) ZipPath(ecosystem string) string {
	return filepath.Join(d.Dir, "osv-scalibr", ecosystem, "all.zip")
}

// Ensure makes sure the ecosystem's database is present and at most MaxAge old.
//   - fresh stamp → no network at all;
//   - otherwise one HEAD; an unchanged remote (same crc32c) only renews the stamp;
//   - otherwise a streamed, crc32c-checked download replaces the file atomically.
//
// When the refresh fails, the error wraps ErrVulnDBStale if an older copy is still usable (the
// caller may scan with it and say so) or ErrVulnDBMissing if there is nothing to scan with.
func (d *VulnDB) Ensure(ctx context.Context, ecosystem string) error {
	if !ecosystemName.MatchString(ecosystem) {
		return fmt.Errorf("%w: invalid ecosystem name %q", ErrVulnDBMissing, ecosystem)
	}
	zipPath := d.ZipPath(ecosystem)
	stamp := zipPath + ".checked"
	_, statErr := os.Stat(zipPath)
	have := statErr == nil
	if have {
		if fi, err := os.Stat(stamp); err == nil && d.now().Sub(fi.ModTime()) < d.maxAge() {
			return nil
		}
	}
	if engine.ScanOptionsFrom(ctx).Offline {
		if have {
			return fmt.Errorf("%w (%s): offline mode", ErrVulnDBStale, ecosystem)
		}
		return fmt.Errorf("%w (%s): offline mode; use --online to download it", ErrVulnDBMissing, ecosystem)
	}
	err := d.refresh(ctx, ecosystem, zipPath, have)
	if err == nil {
		return touch(stamp, d.now())
	}
	if have {
		return fmt.Errorf("%w (%s): %v", ErrVulnDBStale, ecosystem, err)
	}
	return fmt.Errorf("%w (%s): %v", ErrVulnDBMissing, ecosystem, err)
}

func (d *VulnDB) refresh(ctx context.Context, ecosystem, zipPath string, have bool) error {
	rawURL := strings.TrimRight(d.BaseURL, "/") + "/" + url.PathEscape(ecosystem) + "/all.zip"
	if u, err := url.Parse(rawURL); err != nil || u.Scheme != "https" {
		return fmt.Errorf("refusing non-https URL %q", rawURL)
	}
	client := httpsOnly(d.Client)

	if have {
		remote, err := d.remoteCRC(ctx, client, rawURL)
		if err != nil {
			return err
		}
		if local, err := fileCRC32C(zipPath); err == nil && local == remote {
			return nil // unchanged upstream: nothing to download
		}
	}
	return d.download(ctx, client, rawURL, ecosystem, zipPath)
}

func (d *VulnDB) remoteCRC(ctx context.Context, client *http.Client, rawURL string) (uint32, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s returned %s", rawURL, resp.Status)
	}
	return headerCRC32C(resp.Header)
}

func (d *VulnDB) download(ctx context.Context, client *http.Client, rawURL, ecosystem, zipPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %s", rawURL, resp.Status)
	}
	want, err := headerCRC32C(resp.Header)
	if err != nil {
		return err
	}
	dir := filepath.Dir(zipPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".all.zip-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename

	limit := d.maxBytes()
	pw := d.progress(ecosystem, resp.ContentLength)
	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	n, err := io.Copy(io.MultiWriter(tmp, h, pw), io.LimitReader(resp.Body, limit+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	if got := h.Sum32(); got != want {
		return fmt.Errorf("%w: got %08x, want %08x", errCRCMismatch, got, want)
	}
	if err := os.Rename(tmp.Name(), zipPath); err != nil {
		return err
	}
	pw.finish(n)
	return nil
}

// headerCRC32C reads the crc32c the storage server publishes, e.g. "X-Goog-Hash: crc32c=I2AYmw==".
func headerCRC32C(h http.Header) (uint32, error) {
	for _, v := range h.Values("X-Goog-Hash") {
		for _, part := range strings.Split(v, ",") {
			b64, ok := strings.CutPrefix(strings.TrimSpace(part), "crc32c=")
			if !ok {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil || len(raw) != 4 {
				return 0, fmt.Errorf("malformed crc32c header %q", part)
			}
			return binary.BigEndian.Uint32(raw), nil
		}
	}
	return 0, errors.New("server sent no crc32c checksum")
}

func fileCRC32C(path string) (uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	if _, err := io.Copy(h, f); err != nil {
		return 0, err
	}
	return h.Sum32(), nil
}

func touch(path string, t time.Time) error {
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		return err
	}
	return os.Chtimes(path, t, t)
}

func (d *VulnDB) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *VulnDB) maxAge() time.Duration {
	if d.MaxAge > 0 {
		return d.MaxAge
	}
	return defaultVulnDBMaxAge
}

func (d *VulnDB) maxBytes() int64 {
	if d.MaxBytes > 0 {
		return d.MaxBytes
	}
	return defaultVulnDBMaxBytes
}

// progressWriter prints a start line, a line at most every 10 s, and a done line. Plain lines (no
// carriage returns) so the output stays readable when stderr is a log file or CI.
type progressWriter struct {
	w         io.Writer
	ecosystem string
	total     int64
	done      int64
	start     time.Time
	last      time.Time
	now       func() time.Time
}

func (d *VulnDB) progress(ecosystem string, total int64) *progressWriter {
	p := &progressWriter{w: d.Progress, ecosystem: ecosystem, total: total, now: d.now}
	p.start, p.last = p.now(), p.now()
	if p.w != nil {
		size := ""
		if total > 0 {
			size = fmt.Sprintf(" (%s)", mb(total))
		}
		fmt.Fprintf(p.w, "shipwise: downloading %s vulnerability database%s…\n", ecosystem, size)
	}
	return p
}

func (p *progressWriter) Write(b []byte) (int, error) {
	p.done += int64(len(b))
	if p.w != nil && p.now().Sub(p.last) >= vulnDBProgressInterval {
		p.last = p.now()
		if p.total > 0 {
			fmt.Fprintf(p.w, "shipwise: %s vulnerability database %s / %s\n", p.ecosystem, mb(p.done), mb(p.total))
		} else {
			fmt.Fprintf(p.w, "shipwise: %s vulnerability database %s\n", p.ecosystem, mb(p.done))
		}
	}
	return len(b), nil
}

func (p *progressWriter) finish(n int64) {
	if p.w != nil {
		fmt.Fprintf(p.w, "shipwise: %s vulnerability database ready (%s in %s)\n",
			p.ecosystem, mb(n), p.now().Sub(p.start).Round(time.Second))
	}
}

func mb(n int64) string { return fmt.Sprintf("%.0f MB", float64(n)/1e6) }
