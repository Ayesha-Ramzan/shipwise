// Package skillpack embeds the playbooks Shipwise installs into a user's coding agent: one SKILL.md
// per skill, and the short rules block for AGENTS.md / CLAUDE.md / editor rule files.
package skillpack

import (
	"embed"
	"io/fs"
	"strings"
)

//go:embed skills rules.md
var files embed.FS

// Skill is one SKILL.md file.
type Skill struct {
	Name    string // directory name, e.g. "shipwise-audit"
	Content []byte
}

// Skills returns every skill, sorted by name.
func Skills() []Skill {
	entries, err := fs.ReadDir(files, "skills")
	if err != nil {
		panic(err) // embedded at build time: cannot fail unless the build is broken
	}
	var out []Skill
	for _, e := range entries {
		b, err := files.ReadFile("skills/" + e.Name() + "/SKILL.md")
		if err != nil {
			panic(err)
		}
		out = append(out, Skill{Name: e.Name(), Content: b})
	}
	return out
}

// Rules is the rules block, without markers, ending in exactly one newline.
func Rules() string {
	b, err := files.ReadFile("rules.md")
	if err != nil {
		panic(err)
	}
	return strings.TrimRight(string(b), "\n") + "\n"
}
