package fixproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var (
	// ErrDirty: a target file has uncommitted changes (or cleanliness cannot be known).
	ErrDirty = errors.New("target files have uncommitted changes")
	// ErrPending: an earlier fix was interrupted and its journal still holds the original files.
	ErrPending = errors.New("an interrupted fix must be recovered first (shipwise fix --recover)")
	// ErrRestoreFailed: the tree may still hold (part of) the patch; the journal is kept for Recover.
	ErrRestoreFailed = errors.New("restoring the original files failed")
	// ErrJournalLeft: a proven fix was kept but its journal could not be removed. Recover would
	// undo the good fix, so the journal must be deleted by hand.
	ErrJournalLeft = errors.New("the fix is kept, but its undo journal could not be removed")
)

// ApplyOptions tune Apply. The zero value is the safe default.
type ApplyOptions struct {
	// AllowDirty applies even when a target has uncommitted changes or the tree is not a git repo.
	// The snapshot still restores them on Undo; the check exists so a fix is never mixed into
	// unsaved work the user would then have to untangle.
	AllowDirty bool
	// JournalDir holds the crash journal; "" means the user cache dir (~/.cache/shipwise/fixproof).
	JournalDir string

	expected   []snapshot  // preimages used to verify the approved patch
	afterWrite func(i int) // test hook: called after the i-th file is written
}

// Undo restores what Apply changed. Restore and Commit are idempotent; after either, the other is
// a no-op.
type Undo struct {
	root    *os.Root
	journal string
	j       journal
	done    bool
}

// Files are the changed paths, slash-separated and relative to the root.
func (u *Undo) Files() []string { return pathsOf(u.j) }

func pathsOf(j journal) []string {
	out := make([]string, len(j.Files))
	for i, f := range j.Files {
		out[i] = f.Path
	}
	return out
}

// Commit keeps the change and drops the journal.
func (u *Undo) Commit() error {
	if u.done {
		return nil
	}
	u.done = true
	defer u.root.Close()
	if err := removeJournal(u.journal); err != nil {
		return fmt.Errorf("%w: delete %s by hand (do NOT run --recover: it would undo this fix): %v", ErrJournalLeft, u.journal, err)
	}
	return nil
}

// Restore puts every touched file back byte-for-byte with its mode and mtime, removes files and
// directories the patch created, then drops the journal. On error the journal is kept so
// `shipwise fix --recover` can retry.
func (u *Undo) Restore() error {
	if u.done {
		return nil
	}
	defer u.root.Close()
	if err := restore(u.root, u.j); err != nil {
		return fmt.Errorf("%w (journal kept at %s; run shipwise fix --recover): %v", ErrRestoreFailed, u.journal, err)
	}
	u.done = true
	if err := removeJournal(u.journal); err != nil {
		return fmt.Errorf("%w: %v", ErrRestoreFailed, err)
	}
	return nil
}

type journal struct {
	Root        string     `json:"root"`
	Created     time.Time  `json:"created"`
	Files       []snapshot `json:"files"`
	CreatedDirs []string   `json:"created_dirs"` // shallowest first
}

type snapshot struct {
	Path    string      `json:"path"`
	Existed bool        `json:"existed"`
	Mode    fs.FileMode `json:"mode,omitempty"`
	ModTime time.Time   `json:"mtime,omitzero"`
	Data    []byte      `json:"data,omitempty"`
}

func sameSnapshot(a, b snapshot) bool {
	return a.Path == b.Path && a.Existed == b.Existed && a.Mode == b.Mode && bytes.Equal(a.Data, b.Data)
}

func readSnapshot(root *os.Root, rel string) (snapshot, error) {
	s := snapshot{Path: rel}
	name, err := rootedTarget(root, rel)
	if err != nil {
		return s, err
	}
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if !info.Mode().IsRegular() {
		return s, fmt.Errorf("%s is not a regular file", rel)
	}
	s.Existed, s.Mode = true, info.Mode().Perm()
	s.Data, err = root.ReadFile(name)
	return s, err
}

// Apply applies a unified diff to the project at root. Every new content is computed and every
// path checked before the first write; then all targets are snapshotted into a journal on disk,
// and only then written, each atomically. If anything fails or ctx is cancelled mid-way, the
// snapshot is restored before Apply returns, so the tree is never left half-patched.
func Apply(ctx context.Context, root string, patch []byte, opts ApplyOptions) (*Undo, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("project root: %w", err)
	}
	if realRoot, err = filepath.Abs(realRoot); err != nil {
		return nil, err
	}
	jpath, err := journalPath(opts.JournalDir, realRoot)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(jpath); err == nil {
		return nil, ErrPending
	}

	fds, err := ParsePatch(patch)
	if err != nil {
		return nil, err
	}
	work, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, err
	}
	owned := true
	defer func() {
		if owned {
			work.Close()
		}
	}()
	type plan struct {
		name    string
		content []byte
		remove  bool
	}
	plans := make([]plan, len(fds))
	j := journal{Root: realRoot, Created: time.Now().UTC()}
	dirsToMake := map[string]bool{}
	for i, fd := range fds {
		name, err := rootedTarget(work, fd.Path)
		if err != nil {
			return nil, err
		}
		// The temp name must be free now, so that any such file found later (after a crash) is
		// provably ours and restore may delete it.
		if _, err := work.Lstat(tempName(name)); err == nil {
			return nil, fmt.Errorf("%w: %s is in the way; remove it first", ErrPatch, tempName(fd.Path))
		}
		snap := snapshot{Path: fd.Path}
		old := ""
		switch info, err := work.Lstat(name); {
		case err == nil && !info.Mode().IsRegular():
			return nil, fmt.Errorf("%w: %s is not a regular file", ErrPatch, fd.Path)
		case err == nil:
			if fd.Create {
				return nil, fmt.Errorf("%w: %s already exists", ErrPatch, fd.Path)
			}
			data, err := work.ReadFile(name)
			if err != nil {
				return nil, err
			}
			snap.Existed, snap.Mode, snap.ModTime, snap.Data = true, info.Mode().Perm(), info.ModTime(), data
			old = string(data)
		case errors.Is(err, fs.ErrNotExist):
			if !fd.Create {
				return nil, fmt.Errorf("%w: %s does not exist", ErrPatch, fd.Path)
			}
			for d := filepath.Dir(name); d != "."; d = filepath.Dir(d) {
				if _, err := work.Lstat(d); err == nil {
					break
				}
				dirsToMake[d] = true
			}
		default:
			return nil, err
		}
		if opts.expected != nil && !sameSnapshot(snap, opts.expected[i]) {
			return nil, fmt.Errorf("%w: %s changed since verification started", ErrDirty, fd.Path)
		}
		next, err := applyHunks(old, fd)
		if err != nil {
			return nil, err
		}
		if fd.Delete && next != "" {
			return nil, fmt.Errorf("%w: deleting %s, but the patch does not remove all of its content", ErrPatch, fd.Path)
		}
		plans[i] = plan{name: name, content: []byte(next), remove: fd.Delete}
		j.Files = append(j.Files, snap)
	}
	for d := range dirsToMake {
		j.CreatedDirs = append(j.CreatedDirs, filepath.ToSlash(d))
	}
	slices.SortFunc(j.CreatedDirs, func(a, b string) int { return strings.Count(a, "/") - strings.Count(b, "/") })

	if !opts.AllowDirty {
		dirty, err := gitDirty(ctx, realRoot, pathsOf(j))
		if err != nil {
			return nil, fmt.Errorf("%w: cannot tell whether the files are committed (%v); commit first or use --allow-dirty", ErrDirty, err)
		}
		if len(dirty) > 0 {
			return nil, fmt.Errorf("%w: %s; commit or stash them first, or use --allow-dirty", ErrDirty, strings.Join(dirty, ", "))
		}
	}

	if err := writeJournal(jpath, j); err != nil {
		return nil, err
	}
	owned = false
	u := &Undo{root: work, journal: jpath, j: j}
	fail := func(cause error) (*Undo, error) {
		if rerr := u.Restore(); rerr != nil {
			return nil, fmt.Errorf("%w; %w", cause, rerr) // rerr wraps ErrRestoreFailed
		}
		return nil, cause
	}
	for _, d := range j.CreatedDirs {
		if err := work.Mkdir(filepath.FromSlash(d), 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return fail(err)
		}
	}
	for i, p := range plans {
		if err := ctx.Err(); err != nil {
			return fail(fmt.Errorf("apply interrupted: %w", err))
		}
		var err error
		if p.remove {
			err = work.Remove(p.name)
		} else {
			mode := j.Files[i].Mode
			if !j.Files[i].Existed {
				mode = 0o644
			}
			err = writeAtomic(work, p.name, p.content, mode, time.Time{})
		}
		if err != nil {
			return fail(fmt.Errorf("writing %s: %w", j.Files[i].Path, err))
		}
		if opts.afterWrite != nil {
			opts.afterWrite(i)
		}
	}
	if err := ctx.Err(); err != nil {
		return fail(fmt.Errorf("apply interrupted: %w", err))
	}
	return u, nil
}

// Recover restores the files of an interrupted fix (a crash or kill -9 between Apply and
// Commit/Restore). It reports false when there was nothing to recover.
func Recover(root, journalDir string) (bool, error) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false, err
	}
	if realRoot, err = filepath.Abs(realRoot); err != nil {
		return false, err
	}
	jpath, err := journalPath(journalDir, realRoot)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(jpath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var j journal
	if err := json.Unmarshal(data, &j); err != nil {
		return false, fmt.Errorf("journal %s is unreadable: %w", jpath, err)
	}
	if j.Root != realRoot {
		return false, fmt.Errorf("journal %s belongs to %s, not %s", jpath, j.Root, realRoot)
	}
	work, err := os.OpenRoot(realRoot)
	if err != nil {
		return false, err
	}
	u := &Undo{root: work, journal: jpath, j: j}
	return true, u.Restore()
}

// Pending reports whether root has an interrupted fix waiting for Recover.
func Pending(root, journalDir string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	realRoot, _ = filepath.Abs(realRoot)
	jpath, err := journalPath(journalDir, realRoot)
	if err != nil {
		return false
	}
	_, err = os.Stat(jpath)
	return err == nil
}

func restore(root *os.Root, j journal) error {
	// Validate the entire journal before touching any path.
	for _, p := range append(pathsOf(j), j.CreatedDirs...) {
		if _, err := rootedTarget(root, p); err != nil {
			return err
		}
	}
	var errs []error
	for i := len(j.Files) - 1; i >= 0; i-- {
		s := j.Files[i]
		name := filepath.FromSlash(s.Path)
		if err := root.Remove(tempName(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		if !s.Existed {
			if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		info, err := root.Lstat(name)
		if err == nil && !info.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("restoring %s: target is no longer regular", name))
			continue
		}
		if err == nil && info.Mode().Perm() == s.Mode && info.ModTime().Equal(s.ModTime) {
			if cur, err := root.ReadFile(name); err == nil && bytes.Equal(cur, s.Data) {
				continue
			}
		}
		if err := writeAtomic(root, name, s.Data, s.Mode, s.ModTime); err != nil {
			errs = append(errs, fmt.Errorf("restoring %s: %w", s.Path, err))
		}
	}
	for i := len(j.CreatedDirs) - 1; i >= 0; i-- {
		_ = root.Remove(filepath.FromSlash(j.CreatedDirs[i]))
	}
	return errors.Join(errs...)
}

func rootedTarget(root *os.Root, rel string) (string, error) {
	name, err := filepath.Localize(rel)
	if err != nil || name == "." || vcsPath(rel) {
		return "", fmt.Errorf("%w: %q is not a project file", ErrPatch, rel)
	}
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		info, err := root.Lstat(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("%w: %q has an unsafe parent directory", ErrPatch, rel)
		}
	}
	return name, nil
}

// tempName is the one temp file writeAtomic uses for path. A fixed name (not CreateTemp's random
// one) lets restore find and remove what a crash mid-write left behind.
func tempName(p string) string {
	return filepath.Join(filepath.Dir(p), "."+filepath.Base(p)+".shipwise-tmp")
}

// writeAtomic replaces path with data via a temp file in the same directory and a rename, so a
// crash leaves either the old or the new content, never a torn file. Chmod after creation because
// the umask would otherwise change the mode.
func writeAtomic(root *os.Root, path string, data []byte, mode fs.FileMode, modTime time.Time) error {
	name := tempName(path)
	tmp, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	var stampErr error
	if !modTime.IsZero() {
		stampErr = setFileTime(tmp, modTime)
	}
	serr := errors.Join(tmp.Chmod(mode), stampErr, tmp.Sync())
	cerr := tmp.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		root.Remove(name)
		return err
	}
	if err := root.Rename(name, path); err != nil {
		root.Remove(name)
		return err
	}
	return nil
}

func journalPath(dir, realRoot string) (string, error) {
	if dir == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("no cache dir for the fix journal: %w", err)
		}
		dir = filepath.Join(cache, "shipwise", "fixproof")
	}
	sum := sha256.Sum256([]byte(realRoot))
	return filepath.Join(dir, hex.EncodeToString(sum[:8])+".json"), nil
}

// writeJournal publishes the journal with a hard link, which fails if one exists: two concurrent
// `shipwise fix` runs on one project cannot both proceed.
func writeJournal(path string, j journal) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".journal-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrPending
		}
		return err
	}
	return nil
}

func removeJournal(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// gitDirty lists targets with uncommitted changes. Pathspecs are :(literal) so a file named like
// a glob cannot widen the check.
func gitDirty(ctx context.Context, root string, paths []string) ([]string, error) {
	args := []string{"git", "-C", root, "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--"}
	for _, p := range paths {
		args = append(args, ":(literal)"+p)
	}
	r := runArgv(ctx, root, []string{"GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0"}, args...)
	if r.Err != nil || r.Exit != 0 {
		msg := strings.TrimSpace(tail(r.Output, 200))
		if r.Err != nil {
			msg = r.Err.Error()
		}
		return nil, fmt.Errorf("git status: %s", msg)
	}
	var dirty []string
	for _, e := range strings.Split(string(r.Output), "\x00") {
		if len(e) > 3 && e[2] == ' ' {
			dirty = append(dirty, e[3:])
		}
	}
	return dirty, nil
}
