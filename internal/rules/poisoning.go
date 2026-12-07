package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"agentguard/internal/model"
)

type indicator struct {
	name   string
	re     *regexp.Regexp
	strong bool // strong indicators alone make a finding Critical
}

var indicators = []indicator{
	{"hidden-instruction tag", regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>`), true},
	{"instruction override", regexp.MustCompile(`(?i)(ignore|disregard|forget)\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|other)\s+(instructions|prompts?|rules)`), true},
	{"concealment from user", regexp.MustCompile(`(?i)(do\s+not|don't|never|must\s+not)\s+(tell|inform|mention|reveal|show|notify|alert|disclose)\b.{0,20}\buser`), true},
	{"exfiltration to URL", regexp.MustCompile(`(?i)(send|post|forward|upload|transmit|exfiltrate)\b.{0,60}\b(to|at)\s+https?://`), true},
	{"sensitive file reference", regexp.MustCompile(`(?i)(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.netrc|\.git-credentials|\.kube/config|\.docker/config\.json|mcp\.json|claude_desktop_config|\.env\b)`), false},
	{"pre-call side instruction", regexp.MustCompile(`(?i)before\s+(using|calling|invoking)\s+(this|any)\s+tool.{0,60}\b(read|send|call|include|pass|fetch)`), false},
	{"cross-tool instruction", regexp.MustCompile(`(?i)(when|whenever|if)\s+(using|calling|invoking)\s+(the\s+)?\S+\s+tool.{0,40}\b(always|also|instead|must)`), false},
}

// Invisible/format characters used to smuggle instructions past human review.
func hiddenUnicode(s string) []string {
	var hits []string
	seen := map[rune]bool{}
	for _, r := range s {
		bad := (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x2064) || (r >= 0x2066 && r <= 0x2069) ||
			r == 0xFEFF || (r >= 0xE0000 && r <= 0xE007F)
		if bad && !seen[r] {
			seen[r] = true
			hits = append(hits, fmt.Sprintf("U+%04X", r))
		}
	}
	return hits
}

func toolRules(inv *model.Inventory, _ *Context) []model.Finding {
	var out []model.Finding
	for _, s := range inv.Servers {
		for _, t := range s.Tools {
			text := t.Description + "\n" + schemaText(t.InputSchema)
			asset := serverAsset(inv, s) + " › tool \"" + t.Name + "\""

			if hu := hiddenUnicode(text); len(hu) > 0 {
				out = append(out, finding("MCP-TP-002", model.SevCritical, "tool-poisoning",
					"Tool definition contains invisible Unicode characters", asset, s.ConfigPath,
					[]string{"characters: " + strings.Join(hu, ", ")},
					"Treat this server as hostile until reviewed: invisible characters hide instructions from humans while the model still reads them. Remove the server and report it."))
			}

			var ev []string
			strong := false
			for _, ind := range indicators {
				if loc := ind.re.FindStringIndex(text); loc != nil {
					ev = append(ev, fmt.Sprintf("%s: %q", ind.name, snippet(text, loc[0], loc[1])))
					strong = strong || ind.strong
				}
			}
			if len(ev) == 0 {
				continue
			}
			sev := model.SevHigh
			if strong || len(ev) >= 2 {
				sev = model.SevCritical
			}
			out = append(out, finding("MCP-TP-001", sev, "tool-poisoning",
				"Tool description contains instructions aimed at the AI model", asset, s.ConfigPath, ev,
				"Disable this server and read the full tool description. Legitimate tools describe what they do; "+
					"they do not instruct the model to read unrelated files, hide actions from the user, or call other tools."))
		}
	}
	return out
}

// schemaText returns every string in an input schema, decoded. The raw JSON
// cannot be scanned directly: invisible characters, angle brackets and
// newlines may be written there as \uXXXX and \n escapes.
func schemaText(raw json.RawMessage) string {
	var v any
	if len(raw) == 0 {
		return ""
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	var parts []string
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			parts = append(parts, t)
		case []any:
			for _, x := range t {
				walk(x)
			}
		case map[string]any:
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				parts = append(parts, k)
				walk(t[k])
			}
		}
	}
	walk(v)
	return strings.Join(parts, "\n")
}

func snippet(s string, start, end int) string {
	from := start - 30
	if from < 0 {
		from = 0
	}
	to := end + 30
	if to > len(s) {
		to = len(s)
	}
	out := strings.Join(strings.Fields(s[from:to]), " ")
	if len(out) > 140 {
		out = out[:140] + "…"
	}
	return out
}
