package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// GuardRunner uses the same scan and JSON renderer as the Guard CLI.
type GuardRunner func(ctx context.Context, roots Roots, dir, target string, timeout time.Duration, stdout, stderr io.Writer) int

func (s *server) addGuard(srv *sdk.Server) {
	sdk.AddTool(srv, &sdk.Tool{
		Name: "guard_config", Description: "Check one agent config file or discover project configs inside the configured roots. A result of not_checked is not a pass.",
		Annotations: readOnly("Check agent configuration"),
	}, s.guardConfig)
	sdk.AddTool(srv, &sdk.Tool{
		Name: "guard_server", Description: "Statically check a local MCP server or skill directory inside the configured roots. A result of not_checked is not a pass.",
		Annotations: readOnly("Check local MCP server or skill"),
	}, s.guardServer)
	sdk.AddTool(srv, &sdk.Tool{
		Name: "guard_package", Description: "Package downloads require the CLI's online flag. A result of not_checked is not a pass.",
		Annotations: readOnly("Check package"),
	}, func(_ context.Context, _ *sdk.CallToolRequest, _ struct {
		Target string `json:"target" jsonschema:"npm package, PyPI package or Git repository"`
	}) (*sdk.CallToolResult, report.Report, error) {
		return nil, report.Report{}, errors.New("use shipwise guard --online to download and check a package or Git archive, or pass a local folder to guard_server")
	})
}

func (s *server) guardConfig(ctx context.Context, _ *sdk.CallToolRequest, in PathArgs) (*sdk.CallToolResult, report.Report, error) {
	path, err := s.cfg.Roots.ResolveEntry(in.Path)
	if err != nil {
		return nil, report.Report{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, report.Report{}, err
	}
	if info.IsDir() {
		return s.runGuard(ctx, path, "")
	}
	return s.runGuard(ctx, s.cfg.Roots[0], path)
}

func (s *server) guardServer(ctx context.Context, _ *sdk.CallToolRequest, in struct {
	Path string `json:"path" jsonschema:"local server or skill directory inside a configured root"`
}) (*sdk.CallToolResult, report.Report, error) {
	if in.Path == "" {
		return nil, report.Report{}, errors.New("path is required")
	}
	root, err := s.cfg.Roots.Resolve(in.Path)
	if err != nil {
		return nil, report.Report{}, err
	}
	return s.runGuard(ctx, root, root)
}

func (s *server) runGuard(ctx context.Context, dir, target string) (*sdk.CallToolResult, report.Report, error) {
	var rep report.Report
	if s.cfg.Guard == nil {
		return nil, rep, errors.New("Guard runner is unavailable")
	}
	var out, diagnostics bytes.Buffer
	code := s.cfg.Guard(ctx, s.cfg.Roots, dir, target, s.cfg.Timeout, &out, &diagnostics)
	if ctx.Err() != nil {
		return nil, rep, ctx.Err()
	}
	if code > 1 {
		return nil, rep, fmt.Errorf("Guard scan failed: %s", diagnostics.String())
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		return nil, rep, fmt.Errorf("invalid Guard report: %w", err)
	}
	return nil, rep, nil
}
