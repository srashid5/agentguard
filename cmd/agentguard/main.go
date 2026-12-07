// Command agentguard scans a developer machine for risky AI agent and MCP
// server configurations.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"agentguard/internal/clis"
	"agentguard/internal/discovery"
	"agentguard/internal/introspect"
	"agentguard/internal/model"
	"agentguard/internal/report"
	"agentguard/internal/rules"
	"agentguard/internal/state"
)

var version = "0.1.0-dev"

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

const usage = `agentguard — find risky AI agent & MCP configurations on this machine

Usage:
  agentguard scan [flags]
  agentguard version

Scan flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, usage)
		newScanFlags(&scanOpts{}, stderr).PrintDefaults()
		return 0
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(stdout, "agentguard", version)
		return 0
	case "scan":
		return scan(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, usage)
		return 1
	}
}

type scanOpts struct {
	paths       multiFlag
	format      string
	output      string
	introspect  bool
	introspectP bool
	timeout     time.Duration
	failOn      string
	minSeverity string
	noKnown     bool
	noState     bool
	noColor     bool
}

func newScanFlags(o *scanOpts, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Var(&o.paths, "path", "project directory to scan for repo-level configs (repeatable; default: current directory)")
	fs.StringVar(&o.format, "format", "text", "output format: text | json | sarif")
	fs.StringVar(&o.output, "output", "", "write report to this file instead of stdout")
	fs.BoolVar(&o.introspect, "introspect", false, "START each local (stdio) MCP server to list its tools and check for tool poisoning.\nThis runs the same commands your AI clients run; only use on servers you'd already run.")
	fs.BoolVar(&o.introspectP, "introspect-project-servers", false, "with --introspect, also START servers defined by repository files (.mcp.json, .cursor/mcp.json, ...).\nThese are skipped by default: a cloned repo can put any command there.")
	fs.DurationVar(&o.timeout, "timeout", 15*time.Second, "per-server introspection timeout")
	fs.StringVar(&o.failOn, "fail-on", "", "exit with code 2 if any finding is at or above this severity (low|medium|high|critical)")
	fs.StringVar(&o.minSeverity, "min-severity", "info", "only report findings at or above this severity")
	fs.BoolVar(&o.noKnown, "no-known-projects", false, "don't scan projects listed in ~/.claude.json")
	fs.BoolVar(&o.noState, "no-state", false, "don't read/write ~/.agentguard/state.json (disables change detection)")
	fs.BoolVar(&o.noColor, "no-color", false, "disable colored output")
	return fs
}

func scan(args []string, stdout, stderr io.Writer) int {
	var o scanOpts
	fs := newScanFlags(&o, stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	minSev, err := model.ParseSeverity(o.minSeverity)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	var failSev model.Severity = -1
	if o.failOn != "" {
		if failSev, err = model.ParseSeverity(o.failOn); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	switch o.format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "error: unknown format %q\n", o.format)
		return 1
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}

	inv, err := discovery.Run(discovery.Options{
		Home: home, Paths: o.paths, IncludeKnownProjects: !o.noKnown,
	})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	inv.CLIs, inv.SecretEnvVars = clis.Collect(clis.DefaultEnv(home))

	var prev *state.State
	statePath := state.DefaultPath(home)
	if o.introspect {
		introspectAll(inv, o.introspectP, o.timeout, stderr)
		if !o.noState {
			// A local error: an unreadable state file is a warning, and must
			// not surface later as the scan's exit status.
			p, lerr := state.Load(statePath)
			if lerr != nil {
				fmt.Fprintln(stderr, "warning: could not read state:", lerr)
			} else {
				prev = p
			}
		}
	}

	findings := rules.Evaluate(inv, &rules.Context{Home: home, PrevState: prev})

	if o.introspect && !o.noState {
		st := prev
		if st == nil {
			st = &state.State{Servers: map[string]map[string]string{}}
		}
		st.Update(inv.Servers)
		if err := state.Save(statePath, st); err != nil {
			fmt.Fprintln(stderr, "warning: could not save state:", err)
		}
	}

	var shown []model.Finding
	failed := false
	for _, f := range findings {
		if failSev >= 0 && f.Severity >= failSev {
			failed = true
		}
		if f.Severity >= minSev {
			shown = append(shown, f)
		}
	}
	rep := report.Build(version, inv, shown)

	w := stdout
	if o.output != "" {
		f, err := os.OpenFile(o.output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	switch o.format {
	case "json":
		err = report.JSON(w, rep)
	case "sarif":
		err = report.SARIF(w, rep)
	default:
		report.Text(w, rep, !o.noColor && o.output == "" && isTerminal(os.Stdout))
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if o.output != "" {
		fmt.Fprintf(stderr, "report written to %s\n", o.output)
	}
	if failed {
		return 2
	}
	return 0
}

// introspectTargets picks the servers to start. Repository-supplied servers
// are held back unless includeProject is set: their commands come from files
// the user may never have reviewed, and starting them would run that code.
func introspectTargets(servers []*model.MCPServer, includeProject bool) (run, skipped []*model.MCPServer) {
	for _, s := range servers {
		if s.Transport != "stdio" || s.Disabled || s.Command == "" {
			continue
		}
		if s.Scope == "project" && !includeProject {
			skipped = append(skipped, s)
			continue
		}
		run = append(run, s)
	}
	return run, skipped
}

func introspectAll(inv *model.Inventory, includeProject bool, timeout time.Duration, stderr io.Writer) {
	run, skipped := introspectTargets(inv.Servers, includeProject)
	if len(skipped) > 0 {
		names := make([]string, len(skipped))
		for i, s := range skipped {
			names[i] = s.Name
		}
		fmt.Fprintf(stderr, "introspect: not starting %d repository-supplied server(s): %s (review them, then pass --introspect-project-servers)\n",
			len(skipped), strings.Join(names, ", "))
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, s := range run {
		wg.Add(1)
		go func(s *model.MCPServer) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			tools, err := introspect.ListTools(ctx, s, version)
			if err != nil {
				s.IntrospectError = err.Error()
				fmt.Fprintf(stderr, "introspect %s/%s: %v\n", s.Client, s.Name, err)
				return
			}
			s.Tools = tools
			s.Introspected = true
		}(s)
	}
	wg.Wait()
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
