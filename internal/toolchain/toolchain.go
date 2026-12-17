// Package toolchain obtains the external scanner binaries Shipwise runs. Every binary is pinned to
// one version and one sha256 per platform (pins.go), downloaded into the user's cache, and verified
// before it is extracted, made executable or run. A binary that fails verification is deleted.
package toolchain

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

var (
	ErrUnknownTool         = errors.New("tool is not pinned")
	ErrUnsupportedPlatform = errors.New("no pinned build for this platform")
	ErrNoVerifiedBuild     = errors.New("no verifiable build to download")
	ErrDownload            = errors.New("download failed")
	ErrTooLarge            = errors.New("download exceeds size limit")
	ErrChecksumMismatch    = errors.New("sha256 mismatch")
	ErrBinaryNotInArchive  = errors.New("binary not found in archive")
)

// EnvUsePathTools opts in to trusting a tool already on PATH. Off by default: a PATH binary has no
// pinned version or checksum, so Shipwise cannot vouch for what it runs.
const EnvUsePathTools = "SHIPWISE_USE_PATH_TOOLS"

// DefaultMaxBytes caps one download and one extracted binary. The pinned assets are far smaller; the
// cap stops a hostile or broken server from filling the disk.
const DefaultMaxBytes int64 = 256 << 20

// Manager resolves pinned tools to verified executables. The zero value is not usable; use Default.
type Manager struct {
	CacheDir string // e.g. ~/.cache/shipwise/tools
	Client   *http.Client
	Pins     map[string]Pin
	GOOS     string
	GOARCH   string
	UsePath  bool                              // trust a tool found on PATH (user opt-in)
	LookPath func(file string) (string, error) // exec.LookPath; replaceable in tests
	MaxBytes int64                             // 0 means DefaultMaxBytes
}

// Default returns a Manager for this machine: cache under ~/.cache/shipwise/tools, the real pins,
// and PATH tools trusted only when SHIPWISE_USE_PATH_TOOLS=1.
func Default() (*Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("toolchain: cannot locate home directory: %w", err)
	}
	return &Manager{
		CacheDir: filepath.Join(home, ".cache", "shipwise", "tools"),
		Client:   &http.Client{Timeout: 10 * time.Minute},
		Pins:     Pins,
		GOOS:     runtime.GOOS,
		GOARCH:   runtime.GOARCH,
		UsePath:  os.Getenv(EnvUsePathTools) == "1",
		LookPath: exec.LookPath,
	}, nil
}

// Ensure returns the path of a verified executable for tool, downloading it on first use.
func Ensure(ctx context.Context, tool string) (string, error) {
	m, err := Default()
	if err != nil {
		return "", err
	}
	return m.Ensure(ctx, tool)
}

// Ensure returns the path of a verified executable for tool. On any error no executable is left
// behind under the cache directory for this tool version.
func (m *Manager) Ensure(ctx context.Context, tool string) (string, error) {
	pin, ok := m.Pins[tool]
	if !ok {
		return "", fmt.Errorf("toolchain: %w: %q", ErrUnknownTool, tool)
	}
	if m.UsePath && m.LookPath != nil {
		if p, err := m.LookPath(pin.Binary); err == nil {
			return p, nil
		}
	}
	if len(pin.Assets) == 0 {
		return "", fmt.Errorf("toolchain: %s: %w: %s", tool, ErrNoVerifiedBuild, pin.InstallHint)
	}
	platform := m.GOOS + "/" + m.GOARCH
	asset, ok := pin.Assets[platform]
	if !ok {
		return "", fmt.Errorf("toolchain: %s %s: %w (%s)", tool, pin.Version, ErrUnsupportedPlatform, platform)
	}
	dir := filepath.Join(m.CacheDir, pin.Tool, pin.Version)
	final := filepath.Join(dir, pin.Binary)
	if cached(final, asset) {
		return final, nil
	}
	if engine.ScanOptionsFrom(ctx).Offline {
		return "", fmt.Errorf("offline mode: %s is not in the verified tool cache; use --online to download it", tool)
	}
	if err := m.install(ctx, pin, asset, dir, final); err != nil {
		return "", fmt.Errorf("toolchain: %s %s: %w", tool, pin.Version, err)
	}
	return final, nil
}

// cached reports whether final is a complete install of exactly this pinned asset. The sidecar holds
// "<asset sha256> <binary sha256>", written right after the asset passed the checksum gate:
//   - the asset hash must equal the current pin, so a changed pin is never satisfied by an old binary;
//   - the binary must hash to the recorded value (catches truncation, disk errors, half installs);
//   - a raw asset IS the binary, so its binary hash must equal the pin itself.
//
// For tar.gz, someone able to rewrite the user's cache could swap binary and sidecar together; that
// attacker can already edit the user's shell profile, so it is outside what the cache defends.
//
// cached never deletes: another shipwise process may be between writing the sidecar and renaming
// the binary into place. A failed check just reinstalls, and the atomic rename replaces the entry.
func cached(final string, asset Asset) bool {
	side, err := os.ReadFile(final + ".sha256")
	if err != nil {
		return false
	}
	fields := strings.Fields(string(side))
	if len(fields) != 2 || fields[0] != strings.ToLower(asset.SHA256) {
		return false
	}
	if asset.Kind == KindRaw && fields[1] != fields[0] {
		return false
	}
	got, err := fileSHA256(final)
	return err == nil && got == fields[1]
}

func (m *Manager) maxBytes() int64 {
	if m.MaxBytes > 0 {
		return m.MaxBytes
	}
	return DefaultMaxBytes
}

func (m *Manager) install(ctx context.Context, pin Pin, asset Asset, dir, final string) error {
	u, err := url.Parse(asset.URL)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("%w: refusing non-https URL %q", ErrDownload, asset.URL)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	// Every temp file lives in dir (same filesystem, so the final rename is atomic) and is created
	// 0600, i.e. not executable. The deferred removes run on every path, so a failed install never
	// leaves a partial or unverified file behind; after a successful rename they are no-ops.
	dl, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(dl.Name())
	sum, err := m.download(ctx, asset.URL, dl)
	if cerr := dl.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// The checksum gate: nothing below this line runs on bytes that do not match the pin.
	if sum != strings.ToLower(asset.SHA256) {
		return fmt.Errorf("%w: got %s, want %s", ErrChecksumMismatch, sum, asset.SHA256)
	}

	bin := dl.Name()
	switch asset.Kind {
	case KindRaw:
	case KindTarGz:
		bin, err = m.extract(dl.Name(), dir, pin.Binary)
		if err != nil {
			return err
		}
		defer os.Remove(bin)
	default:
		return fmt.Errorf("unknown asset kind %q", asset.Kind)
	}

	binSum, err := fileSHA256(bin)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(final+".sha256", []byte(sum+" "+binSum+"\n"), dir); err != nil {
		return err
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		return err
	}
	// If this rename fails the sidecar no longer matches whatever is at final, so cached() rejects
	// it and the next run reinstalls.
	return os.Rename(bin, final)
}

// download streams url into w and returns the sha256 of exactly the bytes written.
func (m *Manager) download(ctx context.Context, rawURL string, w io.Writer) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDownload, err)
	}
	client := httpsOnly(m.Client)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDownload, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: %s returned %s", ErrDownload, rawURL, resp.Status)
	}
	limit := m.maxBytes()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrDownload, err)
	}
	if n > limit {
		return "", fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// httpsOnly copies base (or the zero client) and refuses any redirect that leaves https. Release and
// database URLs redirect to CDNs; Go follows https→http by default, and even with a checksum check
// the transfer (and which tool or ecosystem is fetched) would then be in clear text.
func httpsOnly(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	}
	c.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to non-https URL %s", r.URL.Redacted())
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return &c
}

// extract copies the regular file whose base name is binary out of a verified .tar.gz into a new
// temp file in dir and returns its path. Entry names are only compared, never used as paths, so a
// crafted archive cannot write outside dir; links and other entry types are ignored.
func (m *Manager) extract(archive, dir, binary string) (string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBinaryNotInArchive, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return "", ErrBinaryNotInArchive
		}
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrBinaryNotInArchive, err)
		}
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != binary {
			continue
		}
		limit := m.maxBytes()
		if hdr.Size > limit {
			return "", fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
		}
		out, err := os.CreateTemp(dir, ".bin-*")
		if err != nil {
			return "", err
		}
		_, err = io.Copy(out, io.LimitReader(tr, limit))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(out.Name())
			return "", err
		}
		return out.Name(), nil
	}
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeFileAtomic(path string, data []byte, dir string) error {
	tmp, err := os.CreateTemp(dir, ".sidecar-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
