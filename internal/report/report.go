// Package report renders scan results as text, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"agentguard/internal/model"
)

// Build assembles a report and its severity summary.
func Build(version string, inv *model.Inventory, findings []model.Finding) *model.Report {
	sum := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	for _, f := range findings {
		sum[strings.ToLower(f.Severity.String())]++
	}
	if findings == nil {
		findings = []model.Finding{}
	}
	return &model.Report{Tool: "agentguard", Version: version, Inventory: inv, Findings: findings, Summary: sum}
}

// JSON writes the full report.
func JSON(w io.Writer, r *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// ---------------------------------------------------------------- text

type palette struct{ reset, bold, dim, red, magenta, yellow, blue, cyan, green string }

func colors(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{"\033[0m", "\033[1m", "\033[2m", "\033[31m", "\033[35m", "\033[33m", "\033[34m", "\033[36m", "\033[32m"}
}

func (p palette) sev(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return p.bold + p.magenta
	case model.SevHigh:
		return p.bold + p.red
	case model.SevMedium:
		return p.yellow
	case model.SevLow:
		return p.blue
	}
	return p.dim
}

// Text writes a human-readable report.
func Text(w io.Writer, r *model.Report, color bool) {
	p := colors(color)
	inv := r.Inventory
	fmt.Fprintf(w, "%sagentguard %s%s · %s · %s\n\n", p.bold, r.Version, p.reset, inv.Host, inv.ScannedAt.Format("2006-01-02 15:04 UTC"))

	fmt.Fprintf(w, "%sInventory%s\n", p.bold, p.reset)
	var installed []string
	for _, c := range inv.Clients {
		if c.Installed {
			n := 0
			for _, s := range inv.Servers {
				if s.Client == c.ID {
					n++
				}
			}
			installed = append(installed, fmt.Sprintf("%s (%d MCP)", c.Name, n))
		}
	}
	if len(installed) == 0 {
		installed = []string{"none detected"}
	}
	fmt.Fprintf(w, "  AI clients          %s\n", strings.Join(installed, ", "))

	stdio, remote, intro := 0, 0, 0
	tools := 0
	for _, s := range inv.Servers {
		if s.Transport == "stdio" {
			stdio++
		} else {
			remote++
		}
		if s.Introspected {
			intro++
			tools += len(s.Tools)
		}
	}
	fmt.Fprintf(w, "  MCP servers         %d (%d local, %d remote)", len(inv.Servers), stdio, remote)
	if intro > 0 {
		fmt.Fprintf(w, " · %d introspected, %d tools", intro, tools)
	}
	fmt.Fprintln(w)

	var authed []string
	for _, c := range inv.CLIs {
		if c.Authenticated {
			authed = append(authed, c.Name)
		}
	}
	if len(authed) == 0 {
		authed = []string{"none"}
	}
	fmt.Fprintf(w, "  Authenticated CLIs  %s\n", strings.Join(authed, ", "))
	policy := "none"
	if inv.ManagedPolicyPath != "" {
		policy = inv.ManagedPolicyPath
	}
	fmt.Fprintf(w, "  Managed policy      %s\n", policy)
	fmt.Fprintf(w, "  Projects scanned    %d\n\n", len(inv.Projects))

	if len(inv.Servers) > 0 {
		fmt.Fprintf(w, "%sMCP servers%s\n", p.bold, p.reset)
		servers := append([]*model.MCPServer{}, inv.Servers...)
		sort.SliceStable(servers, func(i, j int) bool { return servers[i].Client < servers[j].Client })
		for _, s := range servers {
			src := s.Package
			if src == "" {
				src = s.Command
			}
			if s.Transport != "stdio" {
				src = s.URLRedacted
			}
			if s.PackageVersion != "" {
				src += "@" + s.PackageVersion
			}
			extra := ""
			if s.Introspected {
				extra = fmt.Sprintf(" · %d tools", len(s.Tools))
			} else if s.IntrospectError != "" {
				extra = " · introspection failed"
			}
			if s.Disabled {
				extra += " · disabled"
			}
			scope := s.Scope
			if s.Project != "" {
				scope += ":" + shortPath(s.Project)
			}
			fmt.Fprintf(w, "  %s%-14s%s %-24s %-28s %s%s%s\n", p.dim, s.Client, p.reset, trunc(s.Name, 24), trunc(scope, 28), trunc(src, 60), p.dim+extra, p.reset)
		}
		fmt.Fprintln(w)
	}

	s := r.Summary
	fmt.Fprintf(w, "%sFindings%s  %s%d critical%s · %s%d high%s · %s%d medium%s · %s%d low%s · %d info\n\n",
		p.bold, p.reset,
		p.sev(model.SevCritical), s["critical"], p.reset,
		p.sev(model.SevHigh), s["high"], p.reset,
		p.sev(model.SevMedium), s["medium"], p.reset,
		p.sev(model.SevLow), s["low"], p.reset,
		s["info"])

	if len(r.Findings) == 0 {
		fmt.Fprintf(w, "  %sNo findings at or above the selected severity.%s\n", p.green, p.reset)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "%s%-8s%s  %s%-10s%s %s%s%s\n", p.sev(f.Severity), f.Severity, p.reset, p.dim, f.RuleID, p.reset, p.bold, f.Title, p.reset)
		fmt.Fprintf(w, "          %sasset%s     %s\n", p.dim, p.reset, f.Asset)
		if f.Location != "" {
			fmt.Fprintf(w, "          %swhere%s     %s\n", p.dim, p.reset, f.Location)
		}
		for i, e := range f.Evidence {
			label := "evidence"
			if i > 0 {
				label = ""
			}
			fmt.Fprintf(w, "          %s%-9s%s %s\n", p.dim, label, p.reset, e)
		}
		fmt.Fprintf(w, "          %sfix%s       %s\n\n", p.cyan, p.reset, wrap(f.Remediation, 90, "                    "))
	}

	if len(inv.Warnings) > 0 {
		fmt.Fprintf(w, "%sWarnings%s\n", p.dim, p.reset)
		for _, x := range inv.Warnings {
			fmt.Fprintf(w, "  %s%s%s\n", p.dim, x, p.reset)
		}
	}
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func shortPath(p string) string {
	parts := strings.Split(strings.TrimRight(p, "/"), "/")
	if len(parts) > 2 {
		return "…/" + strings.Join(parts[len(parts)-2:], "/")
	}
	return p
}

func wrap(s string, width int, indent string) string {
	words := strings.Fields(s)
	var b strings.Builder
	line := 0
	for i, w := range words {
		if i > 0 {
			if line+1+len(w) > width {
				b.WriteString("\n" + indent)
				line = 0
			} else {
				b.WriteByte(' ')
				line++
			}
		}
		b.WriteString(w)
		line += len(w)
	}
	return b.String()
}

// ---------------------------------------------------------------- SARIF

// SARIF writes a SARIF 2.1.0 log (for GitHub code scanning and similar).
func SARIF(w io.Writer, r *model.Report) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string `json:"id"`
		ShortDescription msg    `json:"shortDescription"`
		Help             msg    `json:"help"`
	}
	type location struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
		} `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []location        `json:"locations,omitempty"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties"`
	}

	rulesSeen := map[string]bool{}
	var rules []rule
	var results []result
	for _, f := range r.Findings {
		if !rulesSeen[f.RuleID] {
			rulesSeen[f.RuleID] = true
			rules = append(rules, rule{ID: f.RuleID, ShortDescription: msg{f.Title}, Help: msg{f.Remediation}})
		}
		res := result{
			RuleID:              f.RuleID,
			Level:               sarifLevel(f.Severity),
			Message:             msg{f.Title + " — " + f.Asset + ". " + strings.Join(f.Evidence, "; ")},
			PartialFingerprints: map[string]string{"agentguard/v1": f.Fingerprint},
			Properties:          map[string]any{"severity": strings.ToLower(f.Severity.String()), "category": f.Category},
		}
		if strings.HasPrefix(f.Location, "/") {
			var l location
			l.PhysicalLocation.ArtifactLocation.URI = (&url.URL{Scheme: "file", Path: f.Location}).String()
			res.Locations = []location{l}
		}
		results = append(results, res)
	}
	if results == nil {
		results = []result{}
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "agentguard", "version": r.Version, "rules": rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func sarifLevel(s model.Severity) string {
	switch s {
	case model.SevCritical, model.SevHigh:
		return "error"
	case model.SevMedium:
		return "warning"
	}
	return "note"
}
