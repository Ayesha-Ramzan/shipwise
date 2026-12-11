package deploy

import (
	"path"
	"regexp"
	"strings"
)

// ignoreRule is one .gitignore line.
type ignoreRule struct {
	re      *regexp.Regexp
	negate  bool
	dirOnly bool
}

// gitIgnore evaluates the .gitignore files of a project. It answers "would git ignore this path?"
// from the files alone: no `git` subprocess (a repository's own config can make git run commands),
// and no global or .git/info/exclude rules, which belong to the user's machine, not the project.
type gitIgnore struct {
	byDir map[string][]ignoreRule // directory ("" = root) → its rules, in file order
}

// newGitIgnore takes the .gitignore files by their directory ("" for the root).
func newGitIgnore(files map[string]string) *gitIgnore {
	g := &gitIgnore{byDir: map[string][]ignoreRule{}}
	for dir, src := range files {
		for _, line := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
			if r, ok := parseIgnoreLine(line); ok {
				g.byDir[dir] = append(g.byDir[dir], r)
			}
		}
	}
	return g
}

func parseIgnoreLine(line string) (ignoreRule, bool) {
	for strings.HasSuffix(line, " ") && !strings.HasSuffix(line, `\ `) {
		line = strings.TrimSuffix(line, " ")
	}
	if line == "" || strings.HasPrefix(line, "#") {
		return ignoreRule{}, false
	}
	var r ignoreRule
	if strings.HasPrefix(line, "!") {
		r.negate, line = true, line[1:]
	}
	line = strings.TrimPrefix(line, `\`) // \# and \! escape the first character
	if strings.HasSuffix(line, "/") {
		r.dirOnly, line = true, strings.TrimSuffix(line, "/")
	}
	if line == "" {
		return ignoreRule{}, false
	}
	// A pattern with a slash (other than a trailing one) is anchored to the .gitignore's folder;
	// without one it matches at any depth.
	anchored := strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	re, err := regexp.Compile("^" + globToRegexp(line, anchored) + "$")
	if err != nil {
		return ignoreRule{}, false
	}
	r.re = re
	return r, true
}

// globToRegexp converts a gitignore glob: * and ? stay inside one path component, ** crosses them.
func globToRegexp(glob string, anchored bool) string {
	var b strings.Builder
	if !anchored {
		b.WriteString(`(?:.*/)?`)
	}
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; c {
		case '*':
			if i+1 < len(glob) && glob[i+1] == '*' {
				i++
				if i+1 < len(glob) && glob[i+1] == '/' { // "**/"
					i++
					b.WriteString(`(?:.*/)?`)
				} else {
					b.WriteString(`.*`)
				}
			} else {
				b.WriteString(`[^/]*`)
			}
		case '?':
			b.WriteString(`[^/]`)
		case '[':
			j := strings.IndexByte(glob[i:], ']')
			if j < 0 {
				b.WriteString(`\[`)
			} else {
				class := glob[i : i+j+1]
				class = strings.Replace(class, "[!", "[^", 1)
				b.WriteString(class)
				i += j
			}
		case '\\':
			if i+1 < len(glob) {
				i++
				b.WriteString(regexp.QuoteMeta(string(glob[i])))
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// ignored reports whether rel (slash-separated, relative to the project root) is ignored. As in
// git, a file inside an ignored folder is ignored whatever its own rules say.
func (g *gitIgnore) ignored(rel string) bool {
	parts := strings.Split(path.Clean(rel), "/")
	for i := range parts {
		isDir := i < len(parts)-1
		if g.matches(strings.Join(parts[:i+1], "/"), isDir) {
			return true
		}
	}
	return false
}

// matches walks the rules of every .gitignore from the root down to the path's folder; the last
// matching rule wins.
func (g *gitIgnore) matches(rel string, isDir bool) bool {
	result := false
	dirs := []string{""}
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		dirs = append(dirs, strings.Join(parts[:i], "/"))
	}
	for _, dir := range dirs {
		sub := rel
		if dir != "" {
			sub = strings.TrimPrefix(rel, dir+"/")
		}
		for _, r := range g.byDir[dir] {
			if r.dirOnly && !isDir {
				continue
			}
			if r.re.MatchString(sub) {
				result = !r.negate
			}
		}
	}
	return result
}
