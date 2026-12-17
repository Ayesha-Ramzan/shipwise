package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

type healthResult struct {
	Status     engine.CheckStatus `json:"status"`
	HTTPStatus int                `json:"http_status,omitempty"`
	Reason     string             `json:"reason,omitempty"`
}

func health(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "terminal", "report format: terminal or json")
	timeout := fs.Duration("timeout", 5*time.Second, "time limit for the health request")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: shipwise health [flags] http://127.0.0.1:PORT/health")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() != 1 || *timeout <= 0 || (*format != "terminal" && *format != "json") {
		fs.Usage()
		return ExitUsage
	}
	endpoint, err := url.Parse(fs.Arg(0))
	if err != nil || !localHealthEndpoint(endpoint) {
		fmt.Fprintln(stderr, "shipwise health: specify an HTTP(S) loopback IP, port and health path without URL credentials or parameters")
		return ExitUsage
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		fmt.Fprintln(stderr, "shipwise health: invalid endpoint")
		return ExitUsage
	}
	client := http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	result := healthResult{Status: engine.StatusFail}
	res, err := client.Do(req)
	if err != nil {
		result.Reason = "health endpoint did not return a response: " + err.Error()
	} else {
		res.Body.Close()
		result.HTTPStatus = res.StatusCode
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			result.Status = engine.StatusPass
		} else {
			result.Reason = "expected a 2xx response"
		}
	}
	if *format == "json" {
		err = json.NewEncoder(stdout).Encode(result)
	} else {
		line := "Health: " + string(result.Status)
		if result.HTTPStatus != 0 {
			line += fmt.Sprintf(" (HTTP %d)", result.HTTPStatus)
		}
		if result.Reason != "" {
			line += " — " + result.Reason
		}
		_, err = fmt.Fprintln(stdout, line)
	}
	if err != nil {
		fmt.Fprintf(stderr, "shipwise health: writing report: %v\n", err)
		return ExitUsage
	}
	if result.Status == engine.StatusPass {
		return ExitOK
	}
	return ExitFindings
}

func localHealthEndpoint(u *url.URL) bool {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Port() == "" ||
		!net.ParseIP(u.Hostname()).IsLoopback() || u.RawPath != "" {
		return false
	}
	switch u.Path {
	case "/health", "/healthz", "/ready", "/readyz", "/api/health":
		return true
	}
	return false
}
