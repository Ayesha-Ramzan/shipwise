package guard

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// maxSkillBytes bounds one SKILL.md. Skills are prose for an agent; a larger file is reported as
// not checked rather than read into memory.
const maxSkillBytes = 1 << 20

// SkillResult is the outcome of checking the skills under a root.
type SkillResult struct {
	Files      int              // SKILL.md files checked
	Findings   []engine.Finding // locations relative to the root, slash-separated
	NotChecked []string         // "<path>: <reason>" for SKILL.md files that could not be checked
}

// CheckSkills runs CheckText over every SKILL.md below root (frontmatter and body separately).
// Dependency and VCS directories are skipped. Symlinks are not followed: a package could point
// one at a file outside itself, whose contents would then end up in the report.
func CheckSkills(root string) (SkillResult, error) {
	var res SkillResult
	info, err := os.Stat(root)
	if err != nil {
		return res, err
	}
	if !info.IsDir() {
		return res, fmt.Errorf("%s is not a directory", root)
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		rel := relSlash(root, path)
		if err != nil {
			if path != root {
				res.NotChecked = append(res.NotChecked, fmt.Sprintf("%s: %v", rel, err))
				return nil
			}
			return err
		}
		if d.IsDir() {
			if path != root && (d.Name() == "node_modules" || d.Name() == ".git") {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.EqualFold(d.Name(), "SKILL.md") {
			return nil
		}
		if !d.Type().IsRegular() {
			res.NotChecked = append(res.NotChecked, rel+": not a regular file (symlinks are not followed)")
			return nil
		}
		found, err := CheckSkillFile(path, rel)
		if err != nil {
			res.NotChecked = append(res.NotChecked, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		res.Files++
		res.Findings = append(res.Findings, found...)
		return nil
	})
	return res, err
}

// CheckSkillFile checks one SKILL.md; display is the path used in findings.
func CheckSkillFile(path, display string) ([]engine.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSkillBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSkillBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxSkillBytes)
	}
	front, body, bodyLine := splitFrontmatter(string(data))
	var out []engine.Finding
	if front != "" {
		out = append(out, CheckText(engine.Location{File: display, Line: 1}, "SKILL.md frontmatter", front)...)
	}
	out = append(out, CheckText(engine.Location{File: display, Line: bodyLine}, "SKILL.md body", body)...)
	return out, nil
}

// splitFrontmatter separates a leading "---" YAML block (name, description: the text an agent
// reads to decide when to load the skill) from the body. front includes its delimiter lines so
// line numbers count from line 1; bodyLine is the body's first line.
func splitFrontmatter(s string) (front, body string, bodyLine int) {
	first, rest, ok := strings.Cut(s, "\n")
	if !ok || strings.TrimSpace(strings.TrimPrefix(first, "\ufeff")) != "---" {
		return "", s, 1
	}
	line := 2
	for off := len(first) + 1; ; {
		l, next, more := strings.Cut(rest, "\n")
		if strings.TrimSpace(l) == "---" {
			end := off + len(l)
			if more {
				end++
			}
			return s[:end], s[end:], line + 1
		}
		if !more {
			return "", s, 1 // unterminated: treat it all as body
		}
		off += len(l) + 1
		rest = next
		line++
	}
}

func relSlash(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}
