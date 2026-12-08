package initcmd

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// Change is one planned file write. Nothing is written until the user approves the whole plan.
type Change struct {
	Agent  string
	Path   string // absolute
	What   string // e.g. "MCP server", "skill shipwise-audit", "rules block"
	Old    []byte // nil when the file does not exist
	New    []byte
	Exists bool
	Mode   fs.FileMode
}

// apply writes one change: back up the existing file, then replace it atomically. It refuses when
// the file changed since the plan was shown, so the user never approves one diff and gets another.
func apply(c Change) (backup string, err error) {
	cur, err := os.ReadFile(c.Path)
	switch {
	case err == nil && !c.Exists, err == nil && !bytes.Equal(cur, c.Old):
		return "", errors.New("the file changed after the plan was shown; run shipwise init again")
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return "", err
	case err != nil && c.Exists:
		return "", errors.New("the file was removed after the plan was shown; run shipwise init again")
	}
	dir := filepath.Dir(c.Path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	mode := c.Mode
	if mode == 0 {
		mode = 0o644
	}
	if c.Exists {
		if backup, err = writeBackup(c.Path, cur, mode); err != nil {
			return "", fmt.Errorf("backup failed, file not changed: %w", err)
		}
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(c.Path)+".shipwise-*")
	if err != nil {
		return backup, err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(c.New); err != nil {
		tmp.Close()
		return backup, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return backup, err
	}
	if err := tmp.Close(); err != nil {
		return backup, err
	}
	return backup, os.Rename(tmp.Name(), c.Path)
}

// writeBackup copies the original to <file>.shipwise.bak, or .shipwise.bak.1, .2, ... when a backup
// already exists: an older backup may be the only copy of the user's original file.
func writeBackup(path string, data []byte, mode fs.FileMode) (string, error) {
	for i := 0; i < 1000; i++ {
		name := path + ".shipwise.bak"
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode.Perm())
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return "", err
		}
		return name, f.Close()
	}
	return "", errors.New("too many existing backups")
}
