package rules

import (
	"fmt"
	"sort"
	"strings"

	"agentguard/internal/model"
)

// Caps is what a server/tool lets an agent do, in toxic-flow terms.
type Caps struct {
	Private   bool // reads private/sensitive data
	Untrusted bool // ingests content that third parties can write
	Exfil     bool // can send data somewhere outside
}

type capRule struct {
	keywords []string
	caps     Caps
}

// Heuristic classification by server name / package. Introspected tool
// names refine this (see toolCaps).
var serverCapRules = []capRule{
	{[]string{"github", "gitlab", "bitbucket", "gitea"}, Caps{Private: true, Untrusted: true, Exfil: true}},
	{[]string{"linear", "jira", "atlassian", "confluence", "asana", "notion", "clickup", "trello", "monday", "zendesk", "intercom", "hubspot", "salesforce"}, Caps{Private: true, Untrusted: true}},
	{[]string{"slack", "discord", "teams", "gmail", "email", "outlook", "imap", "smtp", "sendgrid", "twilio", "telegram", "whatsapp"}, Caps{Private: true, Untrusted: true, Exfil: true}},
	{[]string{"fetch", "browser", "puppeteer", "playwright", "brave", "search", "tavily", "exa-", "exa.ai", "firecrawl", "scrape", "crawl", "web-", "webfetch", "web_"}, Caps{Untrusted: true, Exfil: true}},
	{[]string{"postgres", "mysql", "sqlite", "mongo", "redis", "supabase", "snowflake", "bigquery", "database", "dynamodb", "clickhouse", "neon", "planetscale"}, Caps{Private: true}},
	{[]string{"filesystem", "gdrive", "google-drive", "dropbox", "onedrive", "box-", "s3"}, Caps{Private: true}},
	{[]string{"aws", "gcp", "gcloud", "azure", "cloudflare", "kubernetes", "k8s", "terraform", "vercel", "netlify", "heroku", "fly.io"}, Caps{Private: true, Exfil: true}},
	{[]string{"sentry", "datadog", "grafana", "newrelic", "honeycomb", "logs"}, Caps{Private: true, Untrusted: true}},
	{[]string{"stripe", "paypal", "shopify"}, Caps{Private: true}},
	{[]string{"shell", "terminal", "desktop-commander", "exec", "command"}, Caps{Private: true, Untrusted: true, Exfil: true}},
}

func serverCaps(s *model.MCPServer) Caps {
	var c Caps
	l := lower(s.Name, s.Package, s.URLRedacted)
	for _, r := range serverCapRules {
		for _, k := range r.keywords {
			if strings.Contains(l, k) {
				c.Private = c.Private || r.caps.Private
				c.Untrusted = c.Untrusted || r.caps.Untrusted
				c.Exfil = c.Exfil || r.caps.Exfil
				break
			}
		}
	}
	for _, t := range s.Tools {
		tc := toolCaps(t.Name)
		c.Private = c.Private || tc.Private
		c.Untrusted = c.Untrusted || tc.Untrusted
		c.Exfil = c.Exfil || tc.Exfil
	}
	return c
}

func toolCaps(name string) Caps {
	n := strings.ToLower(name)
	var c Caps
	if containsAny(n, "fetch", "browse", "navigate", "scrape", "crawl", "search_web", "web_search", "read_url", "get_url") {
		c.Untrusted, c.Exfil = true, true
	}
	if containsAny(n, "send", "post_message", "publish", "upload", "webhook", "http_request", "create_comment", "create_issue", "email") {
		c.Exfil = true
	}
	if containsAny(n, "read_email", "list_messages", "get_issue", "list_issues", "get_comments", "read_channel", "search_messages") {
		c.Untrusted, c.Private = true, true
	}
	if containsAny(n, "query", "select", "read_file", "get_secret", "list_files", "download") {
		c.Private = true
	}
	return c
}

type leg struct {
	label string
	mcp   bool // provided by an MCP server (no built-in permission prompt)
}

// flowRules finds agent contexts where private data, untrusted input and an
// outbound channel are all reachable: one injected instruction is enough to
// exfiltrate data.
func flowRules(inv *model.Inventory, _ *Context) []model.Finding {
	var out []model.Finding

	// Credentials reachable through an agent's shell tool.
	var cliPrivate []string
	for _, c := range inv.CLIs {
		if c.Authenticated && c.Name != "linear" {
			cliPrivate = append(cliPrivate, c.Name+" CLI credentials")
		}
	}

	for _, client := range inv.Clients {
		if !client.Installed {
			continue
		}
		// Group servers: global (user/managed) plus one context per project.
		global := []*model.MCPServer{}
		projects := map[string][]*model.MCPServer{}
		for _, s := range inv.Servers {
			if s.Client != client.ID || s.Disabled {
				continue
			}
			if s.Project == "" {
				global = append(global, s)
			} else {
				projects[s.Project] = append(projects[s.Project], s)
			}
		}
		type ctxDef struct {
			name    string
			servers []*model.MCPServer
		}
		ctxs := []ctxDef{{"all sessions", global}}
		var pnames []string
		for p := range projects {
			pnames = append(pnames, p)
		}
		sort.Strings(pnames)
		for _, p := range pnames {
			ctxs = append(ctxs, ctxDef{"project " + p, append(append([]*model.MCPServer{}, global...), projects[p]...)})
		}

		for i, cx := range ctxs {
			var priv, untr, exf []leg
			for _, s := range cx.servers {
				c := serverCaps(s)
				label := fmt.Sprintf("MCP %q", s.Name)
				if c.Private {
					priv = append(priv, leg{label, true})
				}
				if c.Untrusted {
					untr = append(untr, leg{label, true})
				}
				if c.Exfil {
					exf = append(exf, leg{label, true})
				}
			}
			if client.Agentic {
				for _, p := range cliPrivate {
					priv = append(priv, leg{p + " (via shell)", false})
				}
				untr = append(untr, leg{"built-in web fetch / repo files / tickets", false})
				exf = append(exf, leg{"built-in web fetch / shell network access", false})
			}
			if len(priv) == 0 || len(untr) == 0 || len(exf) == 0 {
				continue
			}
			// Project contexts only matter if the project adds something.
			if i > 0 && len(projects[strings.TrimPrefix(cx.name, "project ")]) == 0 {
				continue
			}
			// Without any MCP server, a terminal agent always "has" the
			// trifecta via its built-ins; report that once, as Medium.
			sev := model.SevHigh
			if hasMCP(priv) && hasMCP(untr) && hasMCP(exf) {
				// Every leg is served by MCP tools: no built-in prompt in the path.
				sev = model.SevCritical
			} else if !hasMCP(priv) && !hasMCP(untr) && !hasMCP(exf) {
				sev = model.SevMedium
			}
			asset := client.Name + " (" + cx.name + ")"
			out = append(out, finding("FLOW-001", sev, "toxic-flow",
				"Private data + untrusted input + outbound channel reachable by one agent", asset, "",
				[]string{
					"private data:    " + labels(priv),
					"untrusted input: " + labels(untr),
					"outbound:        " + labels(exf),
				},
				"A single prompt injection (in an issue, ticket, web page or file) can make the agent read private data and send it out. "+
					"Break at least one leg: split read-private and send-external tools across separate sessions, require approval for "+
					"outbound tools, and scope credentials to read-only where possible."))
		}
	}
	return out
}

func hasMCP(ls []leg) bool {
	for _, l := range ls {
		if l.mcp {
			return true
		}
	}
	return false
}

func labels(ls []leg) string {
	var xs []string
	for _, l := range ls {
		xs = append(xs, l.label)
	}
	return strings.Join(xs, ", ")
}
