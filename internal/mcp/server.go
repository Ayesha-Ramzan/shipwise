// Package mcp is the MCP server behind `shipwise mcp`: it lets a user's coding agent (Claude Code,
// Cursor, Codex, ...) scan the user's project. The tools are thin: scanning is internal/engine,
// the result document is internal/report. Changes require user approval.
package mcp

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Ayesha-Ramzan/shipwise/internal/detect"
	"github.com/Ayesha-Ramzan/shipwise/internal/engine"
	"github.com/Ayesha-Ramzan/shipwise/internal/report"
)

// Config is what a server needs. Scanners are passed in so tests do not use the global registry.
type Config struct {
	Roots    Roots
	Scanners []engine.Scanner
	Timeout  time.Duration // per scanner; zero means engine.DefaultTimeout
	Version  string
	Online   bool
	History  bool
	Jobs     int
	Guard    GuardRunner
	// JournalDir is fixproof's crash journal directory for verify_fix; "" means the user cache dir,
	// the same one `shipwise fix --recover` reads.
	JournalDir string
}

type server struct {
	cfg Config

	mu    sync.Mutex
	cache map[string]report.Report // last full scan per resolved project root
	// verifying marks roots where verify_fix has (or may have) a patch applied. gen counts the
	// starts and ends of those runs, so a scan that overlapped one is detected and not cached.
	approvals map[string]fixApproval
	verifying map[string]bool
	gen       map[string]int
}

// Categories a scan can be limited to, in the order shown to agents.
var categories = []engine.Category{
	engine.CategorySecurity, engine.CategorySecret, engine.CategoryDependency, engine.CategoryBug,
	engine.CategoryComplexity, engine.CategoryConfig, engine.CategoryTest, engine.CategoryDeploy,
}

// PathArgs is the input of detect_stack and security_checklist.
type PathArgs struct {
	Path string `json:"path,omitempty" jsonschema:"project directory; relative paths resolve against the server's working directory; must lie inside it or a --root"`
}

// ScanArgs is the input of scan.
type ScanArgs struct {
	Path       string   `json:"path,omitempty" jsonschema:"project directory; relative paths resolve against the server's working directory; must lie inside it or a --root"`
	Categories []string `json:"categories,omitempty" jsonschema:"limit the scan to these areas: security, secret, dependency, bug, complexity, config, test, deploy; empty means all"`
}

// ExplainArgs is the input of explain_finding.
type ExplainArgs struct {
	Path      string `json:"path,omitempty" jsonschema:"project directory; relative paths resolve against the server's working directory; must lie inside it or a --root"`
	FindingID string `json:"finding_id" jsonschema:"the id of a finding from scan or security_checklist"`
}

// New builds the MCP server with all Shipwise tools.
func New(cfg Config) *sdk.Server {
	if cfg.Timeout <= 0 {
		cfg.Timeout = engine.DefaultTimeout
	}
	s := &server{cfg: cfg, cache: map[string]report.Report{}, verifying: map[string]bool{}, gen: map[string]int{}}
	srv := sdk.NewServer(&sdk.Implementation{Name: "shipwise", Title: "Shipwise", Version: cfg.Version}, &sdk.ServerOptions{
		Instructions: "Shipwise scans the user's project for security problems and bugs using local tools and data by default. " +
			"Every result separates pass, fail and not_checked: not_checked means a check did not run and is never a pass. " +
			"Show findings with severity, file and line, risk and suggested fix. Present them with the proposed diff before creating an approval request.",
	})

	sdk.AddTool(srv, &sdk.Tool{
		Name:  "detect_stack",
		Title: "Detect project stack",
		Description: "Detect the languages and frameworks of a project directory. Returns {root, languages[], frameworks[]}. " +
			"It runs no checks: use scan for findings, where not_checked is not a pass. Read-only.",
		Annotations: readOnly("Detect project stack"),
	}, s.detectStack)

	sdk.AddTool(srv, &sdk.Tool{
		Name:  "scan",
		Title: "Scan project",
		Description: "Run every applicable Shipwise check (secrets, vulnerable dependencies, security rules, lint) on a project and return a compact summary " +
			"capped at 8 KiB: score (share of known checks passing, not a security level), counts (ran, pass, fail, not_checked, findings), " +
			"the top 5 root causes one line each (tool, rule, severity, count, title, a representative finding_id), all finding_ids, " +
			"and not_checked with reasons. Call explain_finding with a finding_id for full detail (risk, solution, location, code context). " +
			"not_checked is NOT a pass: a check that did not run (tool missing, timeout) proves nothing; tell the user which checks did not run. " +
			"Optional categories limit the summary to those areas. Read-only; can take a few minutes on large projects.",
		Annotations: readOnly("Scan project"),
	}, s.scan)

	sdk.AddTool(srv, &sdk.Tool{
		Name:  "security_checklist",
		Title: "OWASP Top 10 checklist",
		Description: "Map a scan of the project onto the OWASP Top 10 (2021). Each item is fail (a finding is tagged with it; finding ids listed), " +
			"pass (a check that covers the item ran and found nothing; coverage is partial), or not_checked (no check covered it). " +
			"not_checked is NOT a pass: report those items to the user as unverified. Reuses the last scan of this project in this session, or runs one. Read-only.",
		Annotations: readOnly("OWASP Top 10 checklist"),
	}, s.checklist)

	sdk.AddTool(srv, &sdk.Tool{
		Name:  "explain_finding",
		Title: "Explain a finding",
		Description: "Explain one finding by id: problem, risk, solution, location and the code around it (5 lines either side). " +
			"Uses the last scan of this project in this session, or runs one. Findings come only from checks that ran; checks listed as not_checked by scan are not a pass. " +
			"Read-only: it does not change any file.",
		Annotations: readOnly("Explain a finding"),
	}, s.explain)

	s.addVerifyFix(srv)
	s.addGuard(srv)
	return srv
}

func readOnly(title string) *sdk.ToolAnnotations {
	no := false
	return &sdk.ToolAnnotations{Title: title, ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: &no, OpenWorldHint: &no}
}

func (s *server) scanContext(ctx context.Context) context.Context {
	return engine.WithScanOptions(ctx, engine.ScanOptions{Offline: !s.cfg.Online, Jobs: s.cfg.Jobs, History: s.cfg.History})
}

func (s *server) detectStack(ctx context.Context, _ *sdk.CallToolRequest, in PathArgs) (*sdk.CallToolResult, engine.Project, error) {
	root, err := s.cfg.Roots.Resolve(in.Path)
	if err != nil {
		return nil, engine.Project{}, err
	}
	return nil, detect.DetectContext(ctx, root), nil
}

func (s *server) scan(ctx context.Context, _ *sdk.CallToolRequest, in ScanArgs) (*sdk.CallToolResult, ScanSummary, error) {
	root, err := s.cfg.Roots.Resolve(in.Path)
	if err != nil {
		return nil, ScanSummary{}, err
	}
	want, err := parseCategories(in.Categories)
	if err != nil {
		return nil, ScanSummary{}, err
	}
	rep, err := s.scanReport(ctx, root, want)
	if err != nil {
		return nil, ScanSummary{}, err
	}
	return nil, compactScan(rep), nil
}

// scanReport runs a full scan and returns the report (filtered to want when non-empty). The
// unfiltered full report is what gets cached, so explain_finding can look up any finding id.
func (s *server) scanReport(ctx context.Context, root string, want []engine.Category) (report.Report, error) {
	gen, err := s.scanStart(root)
	if err != nil {
		return report.Report{}, err
	}
	project := detect.DetectContext(ctx, root)
	results := engine.RunWithTimeout(s.scanContext(ctx), project, s.cfg.Scanners, s.cfg.Timeout)
	if err := ctx.Err(); err != nil {
		// The client cancelled: the partial results are all not_checked and worth nothing.
		return report.Report{}, fmt.Errorf("scan cancelled: %w", err)
	}
	full := report.Build(project, results, engine.Score(results), report.Options{})
	s.mu.Lock()
	overlapped := s.gen[root] != gen
	if !overlapped {
		s.cache[root] = full
	}
	s.mu.Unlock()
	if overlapped {
		// verify_fix patched files while this scan read them: the results may describe a tree
		// that never existed for the user.
		return report.Report{}, errors.New("verify_fix overlapped with this scan; scan again")
	}
	if len(want) == 0 {
		return full, nil
	}
	results = filterResults(results, want)
	return report.Build(project, results, engine.Score(results), report.Options{}), nil
}

func (s *server) checklist(ctx context.Context, req *sdk.CallToolRequest, in PathArgs) (*sdk.CallToolResult, Checklist, error) {
	rep, err := s.lastScan(ctx, req, in.Path)
	if err != nil {
		return nil, Checklist{}, err
	}
	return nil, buildChecklist(rep), nil
}

func (s *server) explain(ctx context.Context, req *sdk.CallToolRequest, in ExplainArgs) (*sdk.CallToolResult, Explanation, error) {
	if strings.TrimSpace(in.FindingID) == "" {
		return nil, Explanation{}, errors.New("finding_id is required: take it from a scan result")
	}
	rep, err := s.lastScan(ctx, req, in.Path)
	if err != nil {
		return nil, Explanation{}, err
	}
	findings := MatchingFindings(rep, in.FindingID, false)
	if len(findings) == 0 {
		return nil, Explanation{}, fmt.Errorf("no finding with id %q in the last scan of %s; run scan again and use an id from it", in.FindingID, rep.Project.Root)
	}
	return nil, explainFinding(rep.Project.Root, findings[0], rep.Findings), nil
}

// scanStart refuses while verify_fix has files patched, and returns the generation to compare
// with when the scan ends.
func (s *server) scanStart(root string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.verifying[root] {
		return 0, errors.New("verify_fix is running for this project; scan again when it finishes")
	}
	return s.gen[root], nil
}

// lastScan returns the cached full scan of a project, running one first if there is none.
func (s *server) lastScan(ctx context.Context, _ *sdk.CallToolRequest, path string) (report.Report, error) {
	root, err := s.cfg.Roots.Resolve(path)
	if err != nil {
		return report.Report{}, err
	}
	if _, err := s.scanStart(root); err != nil {
		return report.Report{}, err // the cached scan is fine, but excerpts would show the patched files
	}
	s.mu.Lock()
	rep, ok := s.cache[root]
	s.mu.Unlock()
	if ok {
		return rep, nil
	}
	return s.scanReport(ctx, root, nil)
}

func parseCategories(in []string) ([]engine.Category, error) {
	var out []engine.Category
	for _, c := range in {
		cat := engine.Category(strings.ToLower(strings.TrimSpace(c)))
		if !slices.Contains(categories, cat) {
			names := make([]string, len(categories))
			for i, c := range categories {
				names[i] = string(c)
			}
			return nil, fmt.Errorf("unknown category %q; use one of: %s", c, strings.Join(names, ", "))
		}
		out = append(out, cat)
	}
	return out, nil
}

// filterResults keeps the checks that cover a wanted area, with only their findings and areas in
// those areas. A failed check left with no findings in the wanted areas passed there — but a
// not_checked one stays not_checked: filtering must never turn a check that did not run into a pass.
func filterResults(results []engine.Result, want []engine.Category) []engine.Result {
	var out []engine.Result
	for _, r := range results {
		covers := slices.ContainsFunc(r.Categories, func(c engine.Category) bool { return slices.Contains(want, c) }) ||
			slices.ContainsFunc(r.Findings, func(f engine.Finding) bool { return slices.Contains(want, f.Category) })
		if !covers {
			continue
		}
		r.Categories = slices.DeleteFunc(slices.Clone(r.Categories), func(c engine.Category) bool { return !slices.Contains(want, c) })
		r.Findings = slices.DeleteFunc(slices.Clone(r.Findings), func(f engine.Finding) bool { return !slices.Contains(want, f.Category) })
		if r.Status == engine.StatusFail && len(r.Findings) == 0 {
			r.Status = engine.StatusPass
		}
		out = append(out, r)
	}
	return out
}

// Main runs `shipwise mcp [--root dir]... [--timeout d]` over stdin/stdout until the client
// disconnects or ctx is cancelled. Logs go to stderr: stdout belongs to the protocol.
func Main(ctx context.Context, version string, args []string, scanners []engine.Scanner, guard GuardRunner, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var dirs stringList
	fs.Var(&dirs, "root", "directory the server may read (repeatable); default: the working directory")
	timeout := fs.Duration("timeout", engine.DefaultTimeout, "per-scanner time limit; a scanner that runs longer is reported as not checked")
	history := fs.Bool("history", false, "scan Git history for secrets")
	offline := fs.Bool("offline", false, "use only local scan tools and data (the default)")
	online := fs.Bool("online", false, "allow scanner and advisory downloads")
	jobs := fs.Int("jobs", engine.DefaultJobs, "maximum concurrent scanners")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *online && *offline {
		fmt.Fprintln(stderr, "shipwise mcp: --online and --offline cannot be combined")
		return 2
	}
	if fs.NArg() > 0 || *timeout <= 0 || *jobs <= 0 {
		fmt.Fprintln(stderr, "shipwise mcp: expected a positive --timeout and --jobs, with no positional arguments")
		return 2
	}
	if len(dirs) == 0 {
		dirs = stringList{"."}
	}
	roots, err := NewRoots(dirs)
	if err != nil {
		fmt.Fprintf(stderr, "shipwise mcp: %v\n", err)
		return 2
	}
	srv := New(Config{Roots: roots, Scanners: scanners, Timeout: *timeout, Version: version, Guard: guard, Online: *online, Jobs: *jobs, History: *history})
	if err := srv.Run(ctx, &sdk.StdioTransport{}); err != nil && ctx.Err() == nil {
		fmt.Fprintf(stderr, "shipwise mcp: %v\n", err)
		return 1
	}
	return 0
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }
