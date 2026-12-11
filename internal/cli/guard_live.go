package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Ayesha-Ramzan/shipwise/internal/checks/guard"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
)

// liveTool is one entry of a tools/list result.
type liveTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// liveLaunch is one server to start in the sandbox.
type liveLaunch struct {
	Project  string // mounted read-only and used as the working directory
	Home     string // temporary HOME and TMPDIR
	RealHome string // hidden from the server when it does not contain Project
	Command  string
	Args     []string
}

// sandboxCommand is the hidden subcommand that sets up the sandbox and execs the server. It is
// not in the usage text: users never run it, `guard --live` does.
const sandboxCommand = "__guard-sandbox-exec"

// sandboxEnv carries the launch as JSON to the helper.
const sandboxEnv = "SHIPWISE_GUARD_SANDBOX"

// liveList starts one server in the sandbox and returns its tool names and full tool list.
// It is replaced in tests; the real one is listToolsSandboxed.
type liveListFunc func(ctx context.Context, spec liveLaunch) ([]liveTool, string, error)

// liveTimeout bounds one server's startup and tools/list.
const liveTimeout = 20 * time.Second

// checkLive runs every stdio server once (tools/list only) when --live is set: it reports the
// tools' own text through the poisoning checks and keeps the names for tool shadowing. It never
// calls a tool, and a server that cannot start is reported not checked, never as clean.
func (g *guardRun) checkLive() {
	if !g.live || len(g.servers) == 0 {
		return
	}
	g.liveTools = map[string][]string{}
	for i := range g.servers {
		s := &g.servers[i]
		r, names := g.liveServer(s)
		s.checks = append(s.checks, r)
		g.results = append(g.results, r)
		if len(names) > 0 {
			g.liveTools[s.entry.Name] = append(g.liveTools[s.entry.Name], names...)
		}
	}
}

// liveServer starts one server and checks what it lists.
func (g *guardRun) liveServer(s *guardServer) (engine.Result, []string) {
	const tool = "guard-live"
	if s.entry.Command == "" {
		return result(tool, nil, []string{s.entry.Label() + ": remote server; --live starts only stdio servers"}, engine.CategorySecurity), nil
	}
	project := s.base
	if project == "" {
		project = s.dir
	}
	realHome, _ := g.deps.Home()
	if project == "" {
		project = realHome
	}
	project, err := filepath.Abs(project)
	if err != nil {
		return result(tool, nil, []string{s.entry.Label() + ": " + err.Error()}, engine.CategorySecurity), nil
	}
	home, err := os.MkdirTemp("", "shipwise-guard-live-")
	if err != nil {
		return result(tool, nil, []string{s.entry.Label() + ": " + err.Error()}, engine.CategorySecurity), nil
	}
	defer os.RemoveAll(home)
	spec := liveLaunch{
		Project: project, Home: home, RealHome: realHome,
		Command: s.entry.Command, Args: s.entry.Args,
	}
	ctx, cancel := context.WithTimeout(g.ctx, min(g.timeout, liveTimeout))
	defer cancel()
	list := g.deps.LiveList
	if list == nil {
		list = listToolsSandboxed
	}
	tools, note, err := list(ctx, spec)
	if err != nil {
		reason := s.entry.Label() + ": " + err.Error()
		if note != "" {
			reason += " (" + note + ")"
		}
		return result(tool, nil, []string{reason}, engine.CategorySecurity), nil
	}
	var findings []engine.Finding
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
		findings = append(findings, guard.CheckText(engine.Location{File: "tools/list", Line: 1},
			"tool description of "+t.Name, t.Name+"\n"+t.Description)...)
	}
	sort.Strings(names)
	var notes []string
	if note != "" {
		notes = append(notes, note)
	}
	return result(tool, findings, notes, engine.CategorySecurity), names
}

// listToolsSandboxed runs the helper and speaks MCP to the server it execs.
func listToolsSandboxed(ctx context.Context, spec liveLaunch) ([]liveTool, string, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return nil, "", err
	}
	cmd := exec.Command(self, sandboxCommand)
	cmd.Env = append(os.Environ(), sandboxEnv+"="+string(payload))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	configureSandbox(cmd)
	if err := cmd.Start(); err != nil {
		return nil, "", err
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			killProcess(cmd)
		case <-done:
		}
	}()
	tools, note, chatErr := mcpToolsList(ctx, stdin, stdout)
	close(done)
	stdin.Close()
	waitErr := cmd.Wait()
	if chatErr != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, note, fmt.Errorf("%v: %s", chatErr, firstLine(msg))
		}
		if waitErr != nil {
			return nil, note, fmt.Errorf("%v: %v", chatErr, waitErr)
		}
		return nil, note, chatErr
	}
	return tools, note, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

// maxLiveLine and maxLiveBytes bound what a server can make guard read.
const (
	maxLiveLine  = 1 << 20
	maxLiveBytes = 8 << 20
	maxLiveTools = 1000
)

type rpcMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// mcpToolsList does the MCP handshake (initialize, initialized, tools/list) over stdio. It stops
// after tools/list: no tool is ever called. note collects what was skipped in the output.
func mcpToolsList(ctx context.Context, in io.Writer, out io.Reader) ([]liveTool, string, error) {
	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = in.Write(append(b, '\n'))
		return err
	}
	lines := make(chan string)
	scanErr := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 4096), maxLiveLine)
		read := 0
		for sc.Scan() {
			read += len(sc.Bytes())
			if read > maxLiveBytes {
				scanErr <- errors.New("the server printed too much output")
				close(lines)
				return
			}
			lines <- sc.Text()
		}
		scanErr <- sc.Err()
		close(lines)
	}()
	var note []string
	wait := func(id int) (rpcMessage, error) {
		want := fmt.Sprintf("%d", id)
		for {
			select {
			case <-ctx.Done():
				return rpcMessage{}, fmt.Errorf("no reply to request %d in time: %w", id, ctx.Err())
			case line, ok := <-lines:
				if !ok {
					err := <-scanErr
					if err == nil {
						err = errors.New("the server closed its output")
					}
					return rpcMessage{}, err
				}
				trimmed := strings.TrimSpace(line)
				if trimmed == "" {
					continue
				}
				var m rpcMessage
				if json.Unmarshal([]byte(trimmed), &m) != nil {
					note = append(note, "skipped a line that is not JSON")
					continue
				}
				if string(m.ID) != want {
					continue // a log message or a notification
				}
				if m.Error != nil {
					return m, fmt.Errorf("server error %d: %s", m.Error.Code, m.Error.Message)
				}
				return m, nil
			}
		}
	}
	if err := send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]string{"name": "shipwise-guard", "version": "1"},
		},
	}); err != nil {
		return nil, "", err
	}
	if _, err := wait(1); err != nil {
		return nil, "", err
	}
	if err := send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return nil, "", err
	}
	if err := send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}}); err != nil {
		return nil, "", err
	}
	msg, err := wait(2)
	if err != nil {
		return nil, "", err
	}
	var listed struct {
		Tools []liveTool `json:"tools"`
	}
	if err := json.Unmarshal(msg.Result, &listed); err != nil {
		return nil, "", fmt.Errorf("tools/list result: %w", err)
	}
	if len(listed.Tools) > maxLiveTools {
		listed.Tools = listed.Tools[:maxLiveTools]
		note = append(note, fmt.Sprintf("only the first %d tools are checked", maxLiveTools))
	}
	for i := range listed.Tools {
		if strings.TrimSpace(listed.Tools[i].Name) == "" {
			listed.Tools[i].Name = fmt.Sprintf("unnamed tool %d", i+1)
		}
	}
	return listed.Tools, strings.Join(note, "; "), nil
}
