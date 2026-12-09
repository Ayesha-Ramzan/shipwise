package scanners

import (
	"sort"
	"strconv"
	"strings"
)

// compareVersions orders version strings the way npm (semver), PyPI (PEP 440), Go and crates.io
// mostly agree on: numeric segments compare as numbers; a pre-release marker (alpha, beta, rc,
// dev, "-anything") sorts before the release it precedes; post-releases sort after. It is a
// pragmatic comparator, not a full implementation of every ecosystem's rules: exotic schemes
// (Maven qualifiers, Debian epochs) may order wrongly, which only affects the upgrade advice.
func compareVersions(a, b string) int {
	ta, tb := versionTokens(a), versionTokens(b)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			return -tailSign(tb[i])
		case i >= len(tb):
			return tailSign(ta[i])
		}
		if c := compareToken(ta[i], tb[i]); c != 0 {
			return c
		}
	}
	return 0
}

type vtoken struct {
	num   int64
	isNum bool
	word  string
}

// versionTokens splits "v4.17.15-beta.2+build" into 4 17 15 beta 2 (build metadata dropped).
func versionTokens(v string) []vtoken {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	var out []vtoken
	i := 0
	for i < len(v) {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n, err := strconv.ParseInt(v[i:j], 10, 64)
			if err != nil {
				n = 1<<62 - 1 // absurdly long number: treat as very large rather than fail
			}
			out = append(out, vtoken{num: n, isNum: true})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(v) && v[j] >= 'a' && v[j] <= 'z' {
				j++
			}
			out = append(out, vtoken{word: v[i:j]})
			i = j
		default: // separators: . - _ etc.
			i++
		}
	}
	return out
}

// wordRank places known qualifiers relative to a release (rank 0).
func wordRank(w string) int {
	switch w {
	case "dev", "snapshot":
		return -4
	case "a", "alpha":
		return -3
	case "b", "beta":
		return -2
	case "c", "rc", "pre", "preview":
		return -1
	case "post", "p", "pl", "patch", "r", "rev", "final", "ga", "release":
		return 1
	}
	return -1 // unknown words behave like a pre-release tag (semver "-anything")
}

// tailSign reports how a version with an extra token compares with one that ended: an extra
// number (1.0 vs 1.0.1) or post-release is newer; an extra pre-release word is older.
func tailSign(t vtoken) int {
	if t.isNum {
		if t.num == 0 {
			return 0 // 1.0 == 1.0.0
		}
		return 1
	}
	if wordRank(t.word) > 0 {
		return 1
	}
	return -1
}

func compareToken(a, b vtoken) int {
	switch {
	case a.isNum && b.isNum:
		return cmpInt(a.num, b.num)
	case a.isNum: // 1.0.1 vs 1.0rc1: the number is a release segment, the word a qualifier
		if wordRank(b.word) > 0 {
			return -1
		}
		return 1
	case b.isNum:
		if wordRank(a.word) > 0 {
			return 1
		}
		return -1
	}
	if c := cmpInt(int64(wordRank(a.word)), int64(wordRank(b.word))); c != 0 {
		return c
	}
	return strings.Compare(a.word, b.word)
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// osvRange is one ECOSYSTEM/SEMVER range of an advisory for one package.
type osvRange []map[string]string

// affectedBy applies the OSV range algorithm: walk events in version order; "introduced" turns
// the affected state on, "fixed" turns it off at that version, "last_affected" turns it off just
// after that version.
func affectedBy(version string, r osvRange) bool {
	type ev struct {
		kind, v string
	}
	var evs []ev
	for _, e := range r {
		for _, kind := range []string{"introduced", "fixed", "last_affected"} {
			if v, ok := e[kind]; ok && v != "" {
				evs = append(evs, ev{kind, v})
			}
		}
	}
	sort.SliceStable(evs, func(i, j int) bool { return eventLess(evs[i].v, evs[j].v) })
	affected := false
	for _, e := range evs {
		c := cmpEvent(version, e.v)
		switch e.kind {
		case "introduced":
			if c >= 0 {
				affected = true
			}
		case "fixed":
			if c >= 0 {
				affected = false
			}
		case "last_affected":
			if c > 0 {
				affected = false
			}
		}
	}
	return affected
}

// "0" in an OSV range means "since the very first version".
func cmpEvent(version, eventVersion string) int {
	if eventVersion == "0" {
		return 1
	}
	return compareVersions(version, eventVersion)
}

func eventLess(a, b string) bool {
	if a == "0" || b == "0" {
		return a == "0" && b != "0"
	}
	return compareVersions(a, b) < 0
}

// exactVersions turns an advisory's explicit "versions" list into ranges that affect exactly
// those versions, so one range check covers both forms.
func exactVersions(vs []string) []osvRange {
	out := make([]osvRange, 0, len(vs))
	for _, v := range vs {
		if v != "" {
			out = append(out, osvRange{{"introduced": v}, {"last_affected": v}})
		}
	}
	return out
}

// affectingIDs lists the advisories that affect version v.
func affectingIDs(v string, advisories []advisoryRanges) []string {
	var ids []string
	for _, a := range advisories {
		for _, r := range a.ranges {
			if affectedBy(v, r) {
				ids = append(ids, a.id)
				break
			}
		}
	}
	return ids
}

// lowestClean returns the lowest version newer than current that no advisory in all affects,
// or "" when there is none. all must be every advisory for the package, not only those that
// affect current: a fix release can carry a newer hole (lodash 4.18.0 fixes GHSA-r5fr but is hit
// by GHSA-f23m, fixed in 4.18.1). Candidates are the "fixed" versions the advisories name, which
// are published releases; a later clean release that no advisory names is not found.
func lowestClean(current string, all []advisoryRanges) string {
	var candidates []string
	seen := map[string]bool{}
	for _, a := range all {
		for _, r := range a.ranges {
			for _, e := range r {
				if f := e["fixed"]; f != "" && !seen[f] && compareVersions(f, current) > 0 {
					seen[f] = true
					candidates = append(candidates, f)
				}
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return compareVersions(candidates[i], candidates[j]) < 0 })
	for _, c := range candidates {
		if len(affectingIDs(c, all)) == 0 {
			return c
		}
	}
	return ""
}

// advisoryRanges is every relevant range of one advisory group for the scanned package.
type advisoryRanges struct {
	id     string
	ranges []osvRange
}

// lowestFix returns the lowest published fixed version, newer than current, that is outside every
// fixable advisory's ranges, plus the ids that no published version fixes. Candidates are the
// "fixed" versions the advisories name; a candidate that another advisory still affects is
// skipped, so the advice never points at a version with a known hole.
func lowestFix(current string, advisories []advisoryRanges) (string, []string) {
	var candidates []string
	seen := map[string]bool{}
	for _, a := range advisories {
		for _, r := range a.ranges {
			for _, e := range r {
				if f := e["fixed"]; f != "" && !seen[f] && compareVersions(f, current) > 0 {
					seen[f] = true
					candidates = append(candidates, f)
				}
			}
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return compareVersions(candidates[i], candidates[j]) < 0 })

	clean := func(v string, a advisoryRanges) bool {
		for _, r := range a.ranges {
			if affectedBy(v, r) {
				return false
			}
		}
		return true
	}
	var fixable []advisoryRanges
	var unfixed []string
	for _, a := range advisories {
		ok := false
		if len(a.ranges) > 0 {
			for _, c := range candidates {
				if clean(c, a) {
					ok = true
					break
				}
			}
		}
		if ok {
			fixable = append(fixable, a)
		} else {
			unfixed = append(unfixed, a.id)
		}
	}
	if len(fixable) == 0 {
		return "", unfixed
	}
	for _, c := range candidates {
		all := true
		for _, a := range fixable {
			if !clean(c, a) {
				all = false
				break
			}
		}
		if all {
			return c, unfixed
		}
	}
	// Each advisory has a fix, but no single published fix clears them all (e.g. a new hole in
	// the latest fixed line). Report them all as needing manual attention rather than guess.
	for _, a := range fixable {
		unfixed = append(unfixed, a.id)
	}
	return "", unfixed
}
