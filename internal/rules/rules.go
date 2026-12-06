// Package rules evaluates an inventory and produces severity-ranked findings.
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"agentguard/internal/model"
	"agentguard/internal/state"
)

// Context carries data rules need beyond the inventory.
type Context struct {
	Home      string
	PrevState *state.State // nil disables drift detection
}

type ruleFunc func(inv *model.Inventory, ctx *Context) []model.Finding

var all = []ruleFunc{
	serverRules,
	toolRules,
	driftRules,
	claudeRules,
	cliRules,
	flowRules,
}

// Evaluate runs every rule and returns findings sorted by severity (desc).
func Evaluate(inv *model.Inventory, ctx *Context) []model.Finding {
	if ctx == nil {
		ctx = &Context{}
	}
	var out []model.Finding
	seen := map[string]bool{}
	for _, r := range all {
		for _, f := range r(inv, ctx) {
			if seen[f.Fingerprint] {
				continue
			}
			seen[f.Fingerprint] = true
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Asset < out[j].Asset
	})
	return out
}

func finding(rule string, sev model.Severity, cat, title, asset, loc string, evidence []string, fix string) model.Finding {
	h := sha256.Sum256([]byte(rule + "\x00" + asset + "\x00" + loc))
	return model.Finding{
		RuleID: rule, Severity: sev, Category: cat, Title: title,
		Asset: asset, Location: loc, Evidence: evidence, Remediation: fix,
		Fingerprint: hex.EncodeToString(h[:])[:16],
	}
}

func clientName(inv *model.Inventory, id string) string {
	if c := inv.Client(id); c != nil {
		return c.Name
	}
	return id
}

func serverAsset(inv *model.Inventory, s *model.MCPServer) string {
	a := clientName(inv, s.Client) + " › MCP server \"" + s.Name + "\""
	if s.Project != "" {
		a += " (project " + s.Project + ")"
	}
	return a
}

func lower(xs ...string) string { return strings.ToLower(strings.Join(xs, " ")) }

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
