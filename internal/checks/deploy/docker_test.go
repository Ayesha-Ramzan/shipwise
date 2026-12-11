package deploy

import (
	"slices"
	"strings"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func rulesAndLines(fs []engine.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.RuleID+"@"+itoa(f.Location.Line))
	}
	slices.Sort(out)
	return out
}

func itoa(n int) string {
	s := ""
	for n > 0 || s == "" {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestParseDockerfile(t *testing.T) {
	src := "# syntax=docker/dockerfile:1\nFROM node:22 AS build\r\nENV A=1 \\\n  B=2\n# comment\n\nRUN echo hi \\\n# inner comment\n && echo there\nUSER app"
	got := parseDockerfile(src)
	want := []instruction{
		{"FROM", "node:22 AS build", 2},
		{"ENV", "A=1   B=2", 3},
		{"RUN", "echo hi  && echo there", 7},
		{"USER", "app", 10},
	}
	if len(got) != len(want) {
		t.Fatalf("instructions = %+v", got)
	}
	for i := range want {
		if got[i].Cmd != want[i].Cmd || strings.Join(strings.Fields(got[i].Args), " ") != strings.Join(strings.Fields(want[i].Args), " ") || got[i].Line != want[i].Line {
			t.Errorf("instruction %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	// A custom escape character.
	win := parseDockerfile("# escape=`\nFROM x\nRUN a `\n b\nCOPY c:\\x d")
	if len(win) != 3 || win[1].Cmd != "RUN" || !strings.Contains(win[1].Args, "b") {
		t.Errorf("escape directive: %+v", win)
	}
}

func TestDockerfileRules(t *testing.T) {
	const ok = "FROM node:22.11-slim\nUSER app\nHEALTHCHECK CMD curl -f http://localhost/health\n"
	cases := []struct {
		name, src   string
		dockerignor bool
		want        []string // rule@line, sorted; nil: clean
	}{
		{"clean", ok, true, nil},
		{"runs as root without USER", "FROM node:22\nHEALTHCHECK CMD x\n", true, []string{RuleDockerRoot + "@1"}},
		{"explicit root", "FROM node:22\nUSER root\nHEALTHCHECK CMD x\n", true, []string{RuleDockerRoot + "@2"}},
		{"numeric root with group", "FROM node:22\nUSER 0:0\nHEALTHCHECK CMD x\n", true, []string{RuleDockerRoot + "@2"}},
		{"root again after the app user", "FROM node:22\nUSER app\nUSER root\nHEALTHCHECK CMD x\n", true, []string{RuleDockerRoot + "@3"}},
		{"USER from an ARG is not judged", "FROM node:22\nARG U=app\nUSER $U\nHEALTHCHECK CMD x\n", true, nil},
		{"distroless nonroot", "FROM gcr.io/distroless/static:nonroot\nHEALTHCHECK CMD x\n", true, nil},
		{"only the final stage counts for root", "FROM golang:1.23 AS build\nRUN go build\nFROM alpine:3.20\nUSER app\nHEALTHCHECK CMD x\n", true, nil},
		{"latest tag", "FROM node:latest\nUSER app\nHEALTHCHECK CMD x\n", true, []string{RuleDockerLatest + "@1"}},
		{"no tag", "FROM node\nUSER app\nHEALTHCHECK CMD x\n", true, []string{RuleDockerLatest + "@1"}},
		{"registry with port and no tag", "FROM registry.local:5000/team/app\nUSER app\nHEALTHCHECK CMD x\n", true, []string{RuleDockerLatest + "@1"}},
		{"registry with port and tag", "FROM registry.local:5000/team/app:1.4\nUSER app\nHEALTHCHECK CMD x\n", true, nil},
		{"digest", "FROM node@sha256:" + strings.Repeat("a", 64) + "\nUSER app\nHEALTHCHECK CMD x\n", true, nil},
		{"scratch, stage alias and ARG image", "ARG BASE=node:22\nFROM scratch AS empty\nFROM $BASE AS app\nFROM app\nUSER app\nHEALTHCHECK CMD x\n", true, nil},
		{"platform flag", "FROM --platform=linux/amd64 node:latest\nUSER app\nHEALTHCHECK CMD x\n", true, []string{RuleDockerLatest + "@1"}},
		{"no healthcheck", "FROM node:22\nUSER app\n", true, []string{RuleDockerHealthcheck + "@1"}},
		{"healthcheck none", "FROM node:22\nUSER app\nHEALTHCHECK NONE\n", true, []string{RuleDockerHealthcheck + "@1"}},
		{"healthcheck only in an earlier stage", "FROM node:22 AS a\nHEALTHCHECK CMD x\nFROM node:22\nUSER app\n", true, []string{RuleDockerHealthcheck + "@3"}},
		{"no dockerignore", ok, false, []string{RuleDockerIgnore + "@1"}},
		{"ENV secret literal", ok + "ENV DB_PASSWORD=hunter2\n", true, []string{RuleDockerSecret + "@4"}},
		{"ENV legacy form", ok + "ENV API_TOKEN abc123\n", true, []string{RuleDockerSecret + "@4"}},
		{"ENV quoted value with spaces", ok + "ENV SECRET_KEY=\"a b c\"\n", true, []string{RuleDockerSecret + "@4"}},
		{"two secrets on one line are one finding", ok + "ENV A_TOKEN=x B_SECRET=y OTHER=z\n", true, []string{RuleDockerSecret + "@4"}},
		{"ARG secret default", ok + "ARG NPM_TOKEN=abc\n", true, []string{RuleDockerSecret + "@4"}},
		{"ARG secret without default", ok + "ARG NPM_TOKEN\n", true, []string{RuleDockerSecret + "@4"}},
		{"secret by reference", ok + "ARG TOKEN\nENV TOKEN=$TOKEN\nENV PASS=${PASSWORD}\n", true, []string{RuleDockerSecret + "@4"}}, // only the bare ARG
		{"placeholders, files and non-secrets", ok + "ENV PASSWORD=changeme\nENV TOKEN_FILE=/run/secrets/t\nENV SECRET_PATH=/s\nENV APP_NAME=x\nENV AUTHOR=me\nENV PASSWORD_ENABLED=true\n", true, nil},
		{"empty file", "", true, nil},
		{"no FROM", "RUN echo\n", true, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rulesAndLines(checkDockerfile("Dockerfile", tc.src, tc.dockerignor))
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("findings = %v, want %v", got, want)
			}
		})
	}
}

// The finding repeats the variable name, never the value.
func TestDockerSecretIsNotRepeated(t *testing.T) {
	const secret = "s3cr3t-value-that-must-not-leak"
	fs := checkDockerfile("Dockerfile", "FROM node:22\nUSER app\nHEALTHCHECK CMD x\nENV API_TOKEN="+secret+"\n", true)
	if len(fs) != 1 {
		t.Fatalf("findings = %v", rulesAndLines(fs))
	}
	f := fs[0]
	if strings.Contains(f.Title+f.Risk+f.Solution+f.ID, secret) || !strings.Contains(f.Title, "API_TOKEN") || f.Severity != engine.SeverityHigh {
		t.Fatalf("finding = %+v", f)
	}
}
