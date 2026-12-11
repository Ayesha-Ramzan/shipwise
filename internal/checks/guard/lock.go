package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

const (
	ToolManifest  = "tools.json"
	ToolLock      = "shipwise-guard.lock"
	lockTool      = "guard-lock"
	lockFileLimit = 8 << 20
)

type toolLock struct {
	Version int               `json:"schema_version"`
	Tools   map[string]string `json:"tools"`
}

func readLockJSON(path string, out any) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, lockFileLimit+1))
	if err != nil {
		return err
	}
	if len(body) > lockFileLimit {
		return fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), lockFileLimit)
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("invalid %s: %w", filepath.Base(path), err)
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("%s contains trailing JSON", filepath.Base(path))
	}
	return nil
}

func fingerprintTools(manifest string) (toolLock, error) {
	type definition struct {
		Name         string         `json:"name"`
		Description  string         `json:"description"`
		InputSchema  map[string]any `json:"inputSchema"`
		OutputSchema map[string]any `json:"outputSchema,omitempty"`
	}
	var snapshot struct {
		Tools []definition `json:"tools"`
	}
	if err := readLockJSON(manifest, &snapshot); err != nil {
		return toolLock{}, err
	}
	if snapshot.Tools == nil {
		return toolLock{}, errors.New("expected a tools/list result with a tools array")
	}
	lock := toolLock{Version: 1, Tools: make(map[string]string, len(snapshot.Tools))}
	for _, tool := range snapshot.Tools {
		if strings.TrimSpace(tool.Name) == "" || tool.InputSchema == nil {
			return toolLock{}, errors.New("each tool needs a name and inputSchema object")
		}
		if _, exists := lock.Tools[tool.Name]; exists {
			return toolLock{}, fmt.Errorf("tool %q appears more than once", tool.Name)
		}
		body, err := json.Marshal(tool)
		if err != nil {
			return toolLock{}, err
		}
		sum := sha256.Sum256(body)
		lock.Tools[tool.Name] = hex.EncodeToString(sum[:])
	}
	return lock, nil
}

// WriteToolLock stores fingerprints of the reviewed tool manifest beside it.
func WriteToolLock(manifest string) (string, error) {
	lock, err := fingerprintTools(manifest)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(manifest)
	temp, err := os.CreateTemp(dir, ".shipwise-guard-lock-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(temp.Name())
	enc := json.NewEncoder(temp)
	enc.SetIndent("", "  ")
	encodeErr := enc.Encode(lock)
	if err := errors.Join(encodeErr, temp.Close()); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, ToolLock)
	if err := os.Rename(temp.Name(), dest); err != nil {
		return "", err
	}
	return dest, nil
}

// CheckToolLock compares a project's tools.json with its reviewed lock.
func CheckToolLock(dir string) (engine.Result, bool) {
	manifest, lockfile := filepath.Join(dir, ToolManifest), filepath.Join(dir, ToolLock)
	var before toolLock
	lockErr := readLockJSON(lockfile, &before)
	after, manifestErr := fingerprintTools(manifest)
	if errors.Is(lockErr, os.ErrNotExist) && errors.Is(manifestErr, os.ErrNotExist) {
		return engine.Result{}, false
	}
	res := engine.Result{Tool: lockTool, Status: engine.StatusNotChecked, Categories: []engine.Category{engine.CategorySecurity}}
	switch {
	case errors.Is(lockErr, os.ErrNotExist):
		res.Reason = "tool manifest has no reviewed lock; use shipwise guard lock after reviewing tools.json"
		return res, true
	case lockErr != nil:
		res.Reason = lockErr.Error()
		return res, true
	case before.Version != 1 || before.Tools == nil:
		res.Reason = "unrecognized tool lock format"
		return res, true
	case errors.Is(manifestErr, os.ErrNotExist):
		res.Reason = "tool lock exists but tools.json is missing"
		return res, true
	case manifestErr != nil:
		res.Reason = manifestErr.Error()
		return res, true
	}
	changes := map[string]string{}
	for name, digest := range before.Tools {
		if decoded, err := hex.DecodeString(digest); err != nil || len(decoded) != sha256.Size {
			res.Reason = "tool lock contains an invalid fingerprint"
			return res, true
		}
		current, exists := after.Tools[name]
		switch {
		case !exists:
			changes[name] = "removed"
		case current != digest:
			changes[name] = "changed"
		}
	}
	for name := range after.Tools {
		if _, exists := before.Tools[name]; !exists {
			changes[name] = "added"
		}
	}
	names := make([]string, 0, len(changes))
	for name := range changes {
		names = append(names, name)
	}
	slices.Sort(names)
	res.Status = engine.StatusPass
	for _, name := range names {
		rule := "guard/tool-" + changes[name]
		res.Findings = append(res.Findings, engine.Finding{
			ID: lockTool + "|" + rule + "|" + name, Tool: lockTool, RuleID: rule,
			Subject: name, Category: engine.CategorySecurity, Severity: engine.SeverityHigh,
			Title:    fmt.Sprintf("Tool %q was %s after review", name, changes[name]),
			Risk:     "The tool list or its behavior may differ from what you reviewed.",
			Solution: "Review the new manifest before refreshing the lock.",
			Location: engine.Location{File: ToolManifest},
		})
		res.Status = engine.StatusFail
	}
	return res, true
}
