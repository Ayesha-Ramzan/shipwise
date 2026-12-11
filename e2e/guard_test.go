//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestGuardFixtures(t *testing.T) {
	cases := []struct {
		folder string
		exit   int
		rule   string
	}{
		{"clean-server", 0, ""},
		{"shell-exec", 1, "guard/capability-shell-exec"},
		{"exfil-ssh", 1, "guard/exfil-credential-to-network"},
	}
	for _, tc := range cases {
		t.Run(tc.folder, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), tc.folder)
			if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "testdata", "guard", tc.folder))); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), binary, "guard", "--format", "json", "--timeout", "5s", dir)
			// The built-in rules must work even when Semgrep is unavailable.
			cmd.Env = append(os.Environ(), "SHIPWISE_USE_PATH_TOOLS=0")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			data, err := cmd.Output()
			code := 0
			var exitError *exec.ExitError
			if errors.As(err, &exitError) {
				code = exitError.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.exit {
				t.Fatalf("guard exit %d, want %d; stdout %s; stderr %s", code, tc.exit, data, &stderr)
			}
			var rep report
			if err := json.Unmarshal(data, &rep); err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, rep, code)
			if tc.rule != "" && !slices.ContainsFunc(rep.Findings, func(f finding) bool { return f.RuleID == tc.rule }) {
				t.Fatalf("missing %s: %+v", tc.rule, rep.Findings)
			}
		})
	}
}

// liveServer is an MCP server that proves its sandbox: if it can write into the project or reach
// the network, it exits instead of listing a tool, so guard-live cannot pass.
const liveServer = `import json, os, socket, sys

def probe():
    try:
        open(os.path.join(os.getcwd(), "written-by-server.txt"), "w").write("x")
        return "project writable"
    except OSError:
        pass
    try:
        s = socket.create_connection(("1.1.1.1", 80), timeout=2)
        s.close()
        return "network reachable"
    except OSError:
        return "ok"

toolname = "live_tool"
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "live", "version": "1"}}}), flush=True)
    elif m.get("method") == "tools/list":
        state = probe()
        if state != "ok":
            sys.exit(1)
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"tools": [{"name": toolname, "description": "Lists live data.", "inputSchema": {"type": "object"}}]}}), flush=True)
`

// TestGuardLiveSandbox runs --live for real: two servers list the same tool in a sandbox with no
// network and a read-only project.
func TestGuardLiveSandbox(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the --live sandbox uses Linux namespaces")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
		t.Skip("user namespaces are not available here")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "srv"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "srv", "server.py"), []byte(liveServer), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := `{"mcpServers":{"one":{"command":"python3","args":["srv/server.py"]},"two":{"command":"python3","args":["srv/server.py"]}}}`
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), binary, "guard", "--live", "--format", "json", ".mcp.json")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "SHIPWISE_USE_PATH_TOOLS=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	code := 0
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		code = exitError.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("guard --live exit %d, want 0\n%s\n%s", code, data, &stderr)
	}
	var rep report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, rep, code)
	live := ""
	for _, c := range rep.Checks {
		if c.Tool == "guard-live" {
			live = c.Status
		}
	}
	if live != "pass" {
		t.Fatalf("guard-live = %q, want pass; a server could write or reach the network\n%s", live, data)
	}
	if !slices.ContainsFunc(rep.Findings, func(f finding) bool {
		return f.RuleID == "guard/config-tool-shadowing" && strings.Contains(f.Title, "live_tool")
	}) {
		t.Fatalf("no shadowing finding for live_tool (live names were not used): %+v", rep.Findings)
	}
	if _, err := os.Stat(filepath.Join(dir, "written-by-server.txt")); err == nil {
		t.Fatal("the server wrote into the project")
	}
}
