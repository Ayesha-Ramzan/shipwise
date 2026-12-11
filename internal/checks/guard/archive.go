package guard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxArchiveBytes   = 32 << 20
	maxExpandedBytes  = 128 << 20
	maxArchiveEntries = 10000
)

var (
	npmPackage   = regexp.MustCompile(`^(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	pyPackage    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
	versionOrTag = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._+!-]*$`)
	gitRef       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]*$`)
)

// InspectArchive downloads an explicitly requested package or public GitHub source archive.
// It extracts regular files into dest without executing package or repository code.
func InspectArchive(ctx context.Context, target, dest string) error {
	allowed := map[string]bool{
		"registry.npmjs.org": true, "pypi.org": true, "files.pythonhosted.org": true,
		"api.github.com": true, "codeload.github.com": true,
	}
	validate := func(u *url.URL) error {
		if u.Scheme != "https" || u.User != nil || !allowed[strings.ToLower(u.Host)] {
			return errors.New("archive URL is outside the supported HTTPS registries")
		}
		return nil
	}
	client := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return validate(r.URL)
	}}
	read := func(raw string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		if err := validate(req.URL); err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Shipwise")
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s returned HTTP %d", req.URL.Hostname(), res.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("download exceeds %d bytes", limit)
		}
		return data, err
	}

	location, err := resolveArchive(target, read)
	if err != nil {
		return err
	}
	data, err := read(location.url, maxArchiveBytes)
	if err != nil {
		return err
	}
	if location.verify != nil && !location.verify(data) {
		return errors.New("archive checksum does not match registry metadata")
	}
	return extractArchive(ctx, dest, bytes.NewReader(data))
}

type sourceArchive struct {
	url    string
	verify func([]byte) bool
}

func resolveArchive(target string, read func(string, int64) ([]byte, error)) (sourceArchive, error) {
	switch {
	case strings.HasPrefix(target, "npm:"):
		spec := strings.TrimPrefix(target, "npm:")
		name, version := splitPackageVersion(spec, "@")
		if version == "" {
			version = "latest"
		}
		if !npmPackage.MatchString(name) || !versionOrTag.MatchString(version) {
			return sourceArchive{}, errors.New("expected npm:<name> or npm:<name>@<version-or-tag>")
		}
		// The package endpoint accepts a percent-encoded separator for scoped package names.
		metadata, err := read("https://registry.npmjs.org/"+url.PathEscape(name)+"/"+url.PathEscape(version), 1<<20)
		if err != nil {
			return sourceArchive{}, err
		}
		var pkg struct {
			Dist struct{ Tarball, Integrity string }
		}
		if err := json.Unmarshal(metadata, &pkg); err != nil {
			return sourceArchive{}, errors.New("invalid npm package metadata")
		}
		for _, field := range strings.Fields(pkg.Dist.Integrity) {
			if digest, ok := strings.CutPrefix(field, "sha512-"); ok {
				sum, err := base64.StdEncoding.DecodeString(digest)
				if err == nil && len(sum) == sha512.Size {
					return sourceArchive{pkg.Dist.Tarball, func(data []byte) bool {
						hash := sha512.Sum512(data)
						return bytes.Equal(hash[:], sum)
					}}, nil
				}
			}
		}
		return sourceArchive{}, errors.New("npm package metadata has no SHA-512 archive checksum")
	case strings.HasPrefix(target, "pypi:"):
		name, version := splitPackageVersion(strings.TrimPrefix(target, "pypi:"), "@")
		if !pyPackage.MatchString(name) || (version != "" && !versionOrTag.MatchString(version)) {
			return sourceArchive{}, errors.New("expected pypi:<name> or pypi:<name>@<version>")
		}
		endpoint := "https://pypi.org/pypi/" + url.PathEscape(name)
		if version != "" {
			endpoint += "/" + url.PathEscape(version)
		}
		metadata, err := read(endpoint+"/json", 8<<20)
		if err != nil {
			return sourceArchive{}, err
		}
		var pkg struct {
			URLs []struct {
				URL      string
				Filename string
				Type     string `json:"packagetype"`
				Digests  struct{ SHA256 string }
			}
		}
		if err := json.Unmarshal(metadata, &pkg); err != nil {
			return sourceArchive{}, errors.New("invalid PyPI package metadata")
		}
		for _, asset := range pkg.URLs {
			sum, err := hex.DecodeString(asset.Digests.SHA256)
			if asset.Type == "sdist" && strings.HasSuffix(asset.Filename, ".tar.gz") && err == nil && len(sum) == sha256.Size {
				return sourceArchive{asset.URL, func(data []byte) bool {
					hash := sha256.Sum256(data)
					return bytes.Equal(hash[:], sum)
				}}, nil
			}
		}
		return sourceArchive{}, errors.New("PyPI package has no .tar.gz source archive with SHA-256")
	default:
		u, err := url.Parse(strings.TrimPrefix(target, "git+"))
		if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") || u.User != nil || u.RawQuery != "" {
			return sourceArchive{}, errors.New("Git targets must be public https://github.com/<owner>/<repository>[#<ref>] URLs")
		}
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) != 2 || !pyPackage.MatchString(parts[0]) || !pyPackage.MatchString(strings.TrimSuffix(parts[1], ".git")) {
			return sourceArchive{}, errors.New("expected a GitHub repository URL")
		}
		location := "https://api.github.com/repos/" + parts[0] + "/" + strings.TrimSuffix(parts[1], ".git") + "/tarball"
		if u.Fragment != "" {
			if !gitRef.MatchString(u.Fragment) || strings.Contains(u.Fragment, "..") {
				return sourceArchive{}, errors.New("invalid Git reference")
			}
			location += "/" + url.PathEscape(u.Fragment)
		}
		return sourceArchive{url: location}, nil
	}
}

func splitPackageVersion(spec, separator string) (string, string) {
	if i := strings.LastIndex(spec, separator); i > 0 {
		return spec[:i], spec[i+1:]
	}
	return spec, ""
}

func extractArchive(ctx context.Context, dest string, compressed io.Reader) error {
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return err
	}
	defer gz.Close()
	stream := &io.LimitedReader{R: gz, N: maxExpandedBytes + (16 << 20)}
	tr := tar.NewReader(stream)
	root := ""
	total, files := int64(0), 0
	for entries := 0; ; entries++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if entries >= maxArchiveEntries || h.Size < 0 || h.Size > maxExpandedBytes-total {
			return errors.New("archive exceeds the maximum extracted size or entry count")
		}
		// All three providers place their source tree beneath a single directory.
		name := strings.TrimSuffix(h.Name, "/")
		if path.Clean(name) != name || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\:") {
			return fmt.Errorf("unsafe archive path %q", h.Name)
		}
		top, rel, nested := strings.Cut(name, "/")
		if !pyPackage.MatchString(top) {
			return fmt.Errorf("invalid source archive root %q", top)
		}
		if root == "" {
			root = top
		}
		if top != root || (!nested && h.Typeflag != tar.TypeDir) {
			return errors.New("archive must contain a single source directory")
		}
		if !nested || h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("unsupported archive entry %q (links and special files are refused)", name)
		}
		total += h.Size
		// Localize rejects reserved Windows paths as well as non-local slash paths.
		local, err := filepath.Localize(rel)
		if err != nil {
			return err
		}
		file := filepath.Join(dest, local)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return err
		}
		out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, tr, h.Size)
		closeErr := out.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return err
		}
		files++
	}
	if stream.N == 0 {
		return errors.New("archive exceeds the maximum expanded size")
	}
	if files == 0 {
		return errors.New("source archive has no regular files")
	}
	return nil
}
