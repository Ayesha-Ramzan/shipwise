package toolchain

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
)

// Why an index: osv-scanner's offline matcher (osv-scalibr osvlocal) protojson-decodes EVERY
// advisory in an ecosystem's all.zip on every run and only then keeps those whose
// affected[].package.name equals one of the project's package names. For npm (~220 MB) that is
// ~45 s of CPU per scan. The index maps package name → zip entries once per database refresh, so a
// scan can hand osv-scanner a zip holding exactly the entries it would have kept anyway.

// vulnIndex is stored next to all.zip as all.zip.index.json.
type vulnIndex struct {
	CRC32C uint32              `json:"crc32c"` // of the all.zip it was built from
	Names  map[string][]string `json:"names"`  // affected package name → zip entry names
}

func (d *VulnDB) indexPath(ecosystem string) string { return d.ZipPath(ecosystem) + ".index.json" }

// index returns the name index for an ecosystem's database, (re)building it when it is missing or
// was built from a different all.zip.
func (d *VulnDB) index(ecosystem string) (*vulnIndex, error) {
	zipPath := d.ZipPath(ecosystem)
	crc, err := fileCRC32C(zipPath)
	if err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(d.indexPath(ecosystem)); err == nil {
		var idx vulnIndex
		if json.Unmarshal(b, &idx) == nil && idx.CRC32C == crc && idx.Names != nil {
			return &idx, nil
		}
	}
	idx, err := buildIndex(zipPath, crc)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(idx)
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(zipPath), ".index-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return idx, os.Rename(tmp.Name(), d.indexPath(ecosystem))
}

func buildIndex(zipPath string, crc uint32) (*vulnIndex, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	// Decoding ~200k advisories is CPU-bound; spread it over the cores. Each worker opens its own
	// entries (zip.File.Open is safe for concurrent use: reads go through ReadAt).
	names := make([][]string, len(zr.File))
	errs := make([]error, len(zr.File))
	next := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				names[i], errs[i] = affectedNames(zr.File[i])
			}
		}()
	}
	for i := range zr.File {
		next <- i
	}
	close(next)
	wg.Wait()

	idx := &vulnIndex{CRC32C: crc, Names: map[string][]string{}}
	for i, f := range zr.File {
		if errs[i] != nil {
			// osv-scanner skips an unreadable entry too, but say so rather than build a quietly
			// incomplete index: the caller then falls back to the full database.
			return nil, fmt.Errorf("index %s: %s: %w", filepath.Base(filepath.Dir(zipPath)), f.Name, errs[i])
		}
		for _, n := range names[i] {
			idx.Names[n] = append(idx.Names[n], f.Name)
		}
	}
	return idx, nil
}

// affectedNames decodes only affected[].package.name of one advisory.
func affectedNames(f *zip.File) ([]string, error) {
	if filepath.Ext(f.Name) != ".json" {
		return nil, nil
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var v struct {
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
		} `json:"affected"`
	}
	if err := json.NewDecoder(rc).Decode(&v); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, a := range v.Affected {
		if n := a.Package.Name; n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

// ErrNoIndex means a filtered database could not be produced; the caller should scan with the
// full database instead (slower, same result).
var ErrNoIndex = errors.New("cannot filter vulnerability database")

// WriteFiltered writes to dst a zip holding only the advisories of ecosystem whose affected
// package names include one of names: exactly the advisories osv-scanner's matcher would load for
// those packages. Entries are copied raw (no recompression).
func (d *VulnDB) WriteFiltered(ecosystem string, names []string, dst string) error {
	if !ecosystemName.MatchString(ecosystem) {
		return fmt.Errorf("%w: invalid ecosystem name %q", ErrNoIndex, ecosystem)
	}
	idx, err := d.index(ecosystem)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoIndex, err)
	}
	want := map[string]bool{}
	for _, n := range names {
		for _, e := range idx.Names[n] {
			want[e] = true
		}
	}
	zr, err := zip.OpenReader(d.ZipPath(ecosystem))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoIndex, err)
	}
	defer zr.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	files := append([]*zip.File(nil), zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	for _, f := range files {
		if !want[f.Name] {
			continue
		}
		if err := zw.Copy(f); err != nil {
			zw.Close()
			out.Close()
			return fmt.Errorf("%w: %v", ErrNoIndex, err)
		}
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// WriteEmpty writes a valid zip with no advisories: used to let osv-scanner list a project's
// packages (--all-packages) without paying for loading a real database.
func WriteEmpty(dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	if err := zip.NewWriter(f).Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
