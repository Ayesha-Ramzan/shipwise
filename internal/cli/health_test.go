package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

func TestHealthReportsLocalStatus(t *testing.T) {
	var calls atomic.Int32
	for _, status := range []int{http.StatusNoContent, http.StatusServiceUnavailable, http.StatusFound} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.Method != http.MethodGet || r.URL.Path != "/health" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
			}
			w.Header().Set("Location", "/other")
			w.WriteHeader(status)
		}))
		var out, stderr bytes.Buffer
		code := health(t.Context(), []string{"--format", "json", srv.URL + "/health"}, &out, &stderr)
		srv.Close()
		var result healthResult
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.HTTPStatus != status {
			t.Fatalf("HTTP %d: code=%d output=%s stderr=%s", status, code, out.String(), stderr.String())
		}
		if status == http.StatusNoContent {
			if code != ExitOK || result.Status != engine.StatusPass {
				t.Fatalf("healthy endpoint: %+v, exit %d", result, code)
			}
		} else if code != ExitFindings || result.Status != engine.StatusFail {
			t.Fatalf("unhealthy endpoint: %+v, exit %d", result, code)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("got %d requests, want exactly one request per check", got)
	}
}

func TestHealthValidatesEndpointBeforeConnecting(t *testing.T) {
	for _, endpoint := range []string{
		"https://example.com:443/health",
		"http://127.0.0.1/health",
		"http://127.0.0.1:8080/api",
		"http://name@127.0.0.1:8080/health",
		"http://127.0.0.1:8080/health?arg=1",
	} {
		var out, stderr bytes.Buffer
		if code := health(t.Context(), []string{endpoint}, &out, &stderr); code != ExitUsage || out.Len() != 0 {
			t.Fatalf("%s: exit %d, stdout %s, stderr %s", endpoint, code, out.String(), stderr.String())
		}
	}
}
