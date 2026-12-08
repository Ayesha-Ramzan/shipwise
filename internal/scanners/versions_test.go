package scanners

import (
	"reflect"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"4.17.15", "4.17.21", -1},
		{"4.17.21", "4.18.0", -1},
		{"4.9.0", "4.17.0", -1}, // numeric, not lexical
		{"1.0", "1.0.0", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3+build.5", "1.2.3", 0},
		{"1.0.0-beta.2", "1.0.0", -1},
		{"1.0.0-alpha", "1.0.0-beta", -1},
		{"1.0.0-rc.1", "1.0.0-beta.9", 1},
		{"2.0rc1", "2.0", -1}, // PEP 440 pre-release
		{"2.0.dev1", "2.0a1", -1},
		{"2.0.post1", "2.0", 1},
		{"2.0.1", "2.0rc1", 1},
		{"1.0.0.rc.1", "1.0.0", -1}, // RubyGems style
		{"0.12.3", "0.12.2", 1},
	}
	for _, tc := range cases {
		if got := compareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := compareVersions(tc.b, tc.a); got != -tc.want {
			t.Errorf("not antisymmetric: compareVersions(%q, %q) = %d", tc.b, tc.a, got)
		}
	}
}

func TestAffectedBy(t *testing.T) {
	r := func(evs ...[2]string) osvRange {
		var out osvRange
		for _, e := range evs {
			out = append(out, map[string]string{e[0]: e[1]})
		}
		return out
	}
	cases := []struct {
		v    string
		r    osvRange
		want bool
	}{
		{"4.17.15", r([2]string{"introduced", "0"}, [2]string{"fixed", "4.17.21"}), true},
		{"4.17.21", r([2]string{"introduced", "0"}, [2]string{"fixed", "4.17.21"}), false},
		{"3.6.0", r([2]string{"introduced", "3.7.0"}, [2]string{"fixed", "4.17.19"}), false},
		{"4.5.1", r([2]string{"introduced", "4.0.0"}, [2]string{"last_affected", "4.5.1"}), true},
		{"4.5.2", r([2]string{"introduced", "4.0.0"}, [2]string{"last_affected", "4.5.1"}), false},
		{"9.9.9", r([2]string{"introduced", "1.0.0"}), true}, // no fix at all
		// two affected windows in one range: 1.x fixed at 1.5, reintroduced in 2.0, fixed 2.3
		{"1.6.0", r([2]string{"introduced", "1.0"}, [2]string{"fixed", "1.5"}, [2]string{"introduced", "2.0"}, [2]string{"fixed", "2.3"}), false},
		{"2.1.0", r([2]string{"introduced", "1.0"}, [2]string{"fixed", "1.5"}, [2]string{"introduced", "2.0"}, [2]string{"fixed", "2.3"}), true},
	}
	for _, tc := range cases {
		if got := affectedBy(tc.v, tc.r); got != tc.want {
			t.Errorf("affectedBy(%q, %v) = %v, want %v", tc.v, tc.r, got, tc.want)
		}
	}
}

func TestLowestFix(t *testing.T) {
	rng := func(intro, fixed string) osvRange {
		return osvRange{{"introduced": intro}, {"fixed": fixed}}
	}
	cases := []struct {
		name        string
		current     string
		advisories  []advisoryRanges
		wantVersion string
		wantUnfixed []string
	}{
		{"lodash: the highest minimal fix wins", "4.17.15", []advisoryRanges{
			{"A", []osvRange{rng("4.0.0", "4.17.21")}},
			{"B", []osvRange{rng("0", "4.17.21")}},
			{"C", []osvRange{rng("3.7.0", "4.17.19")}},
			{"D", []osvRange{rng("4.0.0", "4.18.0")}},
			{"E", []osvRange{rng("4.0.0", "4.17.23")}},
		}, "4.18.0", nil},
		{"a candidate that another advisory still hits is skipped", "1.0.0", []advisoryRanges{
			{"A", []osvRange{rng("0", "1.2.0")}},
			{"B", []osvRange{rng("1.2.0", "1.2.5")}}, // 1.2.0 itself introduced B
		}, "1.2.5", nil},
		{"advisory without a fix is named", "2.10", []advisoryRanges{
			{"A", []osvRange{rng("0", "2.10.1")}},
			{"NOFIX", []osvRange{{{"introduced": "0"}}}},
		}, "2.10.1", []string{"NOFIX"}},
		{"nothing fixable", "1.0", []advisoryRanges{
			{"X", nil},
		}, "", []string{"X"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, unfixed := lowestFix(tc.current, tc.advisories)
			if v != tc.wantVersion || !reflect.DeepEqual(unfixed, tc.wantUnfixed) {
				t.Fatalf("lowestFix = %q, %v; want %q, %v", v, unfixed, tc.wantVersion, tc.wantUnfixed)
			}
		})
	}
}
