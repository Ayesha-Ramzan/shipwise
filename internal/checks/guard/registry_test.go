package guard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func TestCheckPackageAge(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		switch r.URL.EscapedPath() {
		case "/@scope%2Fnew-mcp":
			w.Write([]byte(`{"time":{"created":"2026-12-01T10:00:00.000Z","1.0.0":"2026-12-01T10:00:00.000Z"}}`))
		case "/old-mcp":
			w.Write([]byte(`{"time":{"created":"2024-03-01T10:00:00.000Z"}}`))
		case "/pypi/young-mcp/json":
			w.Write([]byte(`{"releases":{"0.2.0":[{"upload_time_iso_8601":"2026-12-05T00:00:00.000000Z"}],"0.1.0":[{"upload_time_iso_8601":"2026-11-30T00:00:00.000000Z"}]}}`))
		case "/broken":
			w.Write([]byte(`<html>`))
		case "/down":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	opt := RegistryOptions{Online: true, Client: srv.Client(), NPMBase: srv.URL, PyPIBase: srv.URL, Now: func() time.Time { return now }}

	cases := []struct {
		s          ServerEntry
		applicable bool
		status     engine.CheckStatus
		rule       string
		reason     string
	}{
		{server("npx", "-y", "@scope/new-mcp@1.0.0"), true, engine.StatusFail, RuleNewPackage, ""},
		{server("npx", "-y", "old-mcp@1.0.0"), true, engine.StatusPass, "", ""},
		{server("uvx", "young-mcp==0.2.0"), true, engine.StatusFail, RuleNewPackage, ""},
		{server("npx", "-y", "gone-mcp@1.0.0"), true, engine.StatusFail, RulePackageNotFound, ""},
		{server("npx", "-y", "broken@1.0.0"), true, engine.StatusNotChecked, "", "unreadable"},
		{server("npx", "-y", "down@1.0.0"), true, engine.StatusNotChecked, "", "HTTP 503"},
		{server("node", "./server.js"), false, "", "", ""},
		{server("docker", "run", "img:1"), false, "", "", ""},
		{server("npx", "github:user/repo"), false, "", "", ""},
	}
	for _, tc := range cases {
		res := CheckPackageAge(context.Background(), tc.s, opt)
		if res.Applicable != tc.applicable || res.Status != tc.status || !strings.Contains(res.Reason, tc.reason) {
			t.Errorf("%v: %+v", tc.s.Args, res)
			continue
		}
		if tc.rule == "" && len(res.Findings) != 0 || tc.rule != "" && (len(res.Findings) != 1 || res.Findings[0].RuleID != tc.rule) {
			t.Errorf("%v: findings %+v", tc.s.Args, res.Findings)
		}
	}
	if !strings.Contains(strings.Join(paths, " "), "/@scope%2Fnew-mcp") {
		t.Errorf("scoped name not escaped: %v", paths)
	}
}

// Offline (the default) never touches the network and never passes.
func TestCheckPackageAgeOffline(t *testing.T) {
	res := CheckPackageAge(context.Background(), server("npx", "-y", "pkg@1.0.0"), RegistryOptions{
		NPMBase: "https://unreachable.invalid", Client: &http.Client{Transport: failTransport{t}},
	})
	if !res.Applicable || res.Status != engine.StatusNotChecked || !strings.Contains(res.Reason, "online option") {
		t.Fatalf("offline: %+v", res)
	}
	if res := CheckPackageAge(context.Background(), server("npx", "-y", "pkg@1.0.0"), RegistryOptions{Online: true, NPMBase: "http://registry.test"}); res.Status != engine.StatusNotChecked {
		t.Fatalf("plain http registry: %+v", res)
	}
}

type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Fatal("network used while offline")
	return nil, nil
}
