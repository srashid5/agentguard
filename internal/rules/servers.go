package rules

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"agentguard/internal/model"
	"agentguard/internal/secrets"
	"agentguard/internal/state"
)

func serverRules(inv *model.Inventory, ctx *Context) []model.Finding {
	var out []model.Finding
	for _, s := range inv.Servers {
		asset := serverAsset(inv, s)

		// CRED-001: plaintext secrets in env / headers / args / url.
		var ev []string
		keys := make([]string, 0, len(s.Env))
		for k := range s.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m, ok := secrets.ScanNamed(k, s.Env[k]); ok {
				ev = append(ev, fmt.Sprintf("env %s = %s", k, m))
			}
		}
		hkeys := make([]string, 0, len(s.Headers))
		for k := range s.Headers {
			hkeys = append(hkeys, k)
		}
		sort.Strings(hkeys)
		for _, k := range hkeys {
			v := s.Headers[k]
			if m, ok := secrets.ScanNamed(k, v); ok {
				ev = append(ev, fmt.Sprintf("header %s = %s", k, m))
			} else if strings.EqualFold(k, "authorization") && !secrets.IsPlaceholder(strings.TrimPrefix(v, "Bearer ")) && len(v) > 12 {
				ev = append(ev, fmt.Sprintf("header %s = literal credential (%d chars)", k, len(v)))
			}
		}
		for i, a := range s.Args {
			if m, ok := secrets.Scan(a); ok {
				ev = append(ev, fmt.Sprintf("arg[%d] = %s", i, m))
				continue
			}
			if k, v, ok := strings.Cut(strings.TrimLeft(a, "-"), "="); ok && strings.HasPrefix(a, "-") {
				if m, ok := secrets.ScanNamed(k, v); ok {
					ev = append(ev, fmt.Sprintf("arg --%s = %s", k, m))
				}
			} else if strings.HasPrefix(a, "-") && secrets.SensitiveName(a) && i+1 < len(s.Args) {
				if m, ok := secrets.ScanNamed(a, s.Args[i+1]); ok {
					ev = append(ev, fmt.Sprintf("arg %s = %s", a, m))
				}
			}
		}
		if s.URL != "" {
			if m, ok := secrets.Scan(s.URL); ok {
				ev = append(ev, "url contains "+m.String())
			} else if u, err := url.Parse(s.URL); err == nil {
				for k, vs := range u.Query() {
					for _, v := range vs {
						if m, ok := secrets.ScanNamed(k, v); ok {
							ev = append(ev, fmt.Sprintf("url query %s = %s", k, m))
						}
					}
				}
			}
		}
		if len(ev) > 0 {
			out = append(out, finding("CRED-001", model.SevHigh, "credentials",
				"Plaintext credential in MCP server config", asset, s.ConfigPath, ev,
				"Rotate the credential (it has been stored in plaintext), then reference it instead of embedding it: "+
					"load it from a secret manager/keychain at launch (e.g. `op run`, `${env:VAR}` / `${VAR}` expansion) "+
					"and scope the new token to the minimum permissions the server needs."))
		}

		// AUTH-001: remote server over plain HTTP.
		if s.Transport != "stdio" && s.URL != "" {
			if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" && !isLoopback(u.Hostname()) {
				out = append(out, finding("AUTH-001", model.SevHigh, "transport",
					"Remote MCP server reached over unencrypted HTTP", asset, s.ConfigPath,
					[]string{"url: " + s.URLRedacted},
					"Use HTTPS for remote MCP servers. Prompts, tool results and any auth headers are sent in cleartext."))
			}
		}

		// PIN-001: package fetched from a registry at every launch, unpinned.
		if s.Launcher != "" && s.Launcher != "local" && !s.Pinned {
			ver := s.PackageVersion
			if ver == "" {
				ver = "(none → latest)"
			}
			auto := ""
			for _, a := range s.Args {
				if a == "-y" || a == "--yes" {
					auto = "; `-y` auto-installs without prompting"
				}
			}
			out = append(out, finding("PIN-001", model.SevLow, "supply-chain",
				"MCP server package is not pinned to an exact version", asset, s.ConfigPath,
				[]string{fmt.Sprintf("%s %s, version %s%s", s.Launcher, s.Package, ver, auto)},
				"Pin an exact, reviewed version (e.g. `pkg@1.4.2`, `pkg==1.4.2`, or a docker image digest). "+
					"Unpinned servers silently pick up whatever is published next, including a compromised release."))
		}

		// PERM-001: filesystem server with broad roots.
		if isFilesystemServer(s) {
			var broad []string
			for _, a := range positionalAfterPackage(s) {
				if isBroadPath(a, ctx.Home) {
					broad = append(broad, a)
				}
			}
			if len(broad) > 0 {
				out = append(out, finding("PERM-001", model.SevHigh, "over-permission",
					"Filesystem MCP server can access your whole home directory or disk", asset, s.ConfigPath,
					[]string{"allowed roots: " + strings.Join(broad, ", ") + " (includes ~/.ssh, ~/.aws, browser profiles, .env files)"},
					"Restrict the server to the specific project directories it needs."))
			}
		}

		// PERM-002: server that can execute arbitrary commands.
		if isExecServer(s) {
			out = append(out, finding("PERM-002", model.SevMedium, "over-permission",
				"MCP server can execute arbitrary shell commands", asset, s.ConfigPath,
				[]string{fmt.Sprintf("server %q (%s) exposes command execution", s.Name, firstNonEmpty(s.Package, s.Command))},
				"Remove it if the client already has a permission-gated shell tool, or restrict it with an allowlist of commands. "+
					"Command execution through MCP often bypasses the client's own permission prompts."))
		}
	}

	// REPO-001: servers defined by a repository (any clone can add them).
	byFile := map[string][]string{}
	projectOf := map[string]string{}
	var files []string
	for _, s := range inv.Servers {
		if s.Scope != "project" {
			continue
		}
		if _, ok := byFile[s.ConfigPath]; !ok {
			files = append(files, s.ConfigPath)
		}
		byFile[s.ConfigPath] = append(byFile[s.ConfigPath], s.Name)
		projectOf[s.ConfigPath] = s.Project
	}
	sort.Strings(files)
	for _, f := range files {
		out = append(out, finding("REPO-001", model.SevLow, "supply-chain",
			"Repository-supplied MCP servers", "project "+projectOf[f], f,
			[]string{"servers: " + strings.Join(byFile[f], ", ")},
			"Review repo-defined MCP servers like code: they run on every developer machine that opens the repo and approves them. "+
				"Require code-owner review for changes to this file."))
	}
	return out
}

func driftRules(inv *model.Inventory, ctx *Context) []model.Finding {
	if ctx.PrevState == nil {
		return nil
	}
	var out []model.Finding
	for _, s := range inv.Servers {
		if !s.Introspected {
			continue
		}
		prev, ok := ctx.PrevState.Servers[state.Key(s)]
		if !ok {
			continue
		}
		var ev []string
		cur := map[string]bool{}
		for _, t := range s.Tools {
			cur[t.Name] = true
			old, had := prev[t.Name]
			switch {
			case !had:
				ev = append(ev, "new tool: "+t.Name)
			case old != t.Hash:
				ev = append(ev, "definition changed: "+t.Name)
			}
		}
		for name := range prev {
			if !cur[name] {
				ev = append(ev, "removed tool: "+name)
			}
		}
		sort.Strings(ev)
		if len(ev) > 0 {
			out = append(out, finding("DRIFT-001", model.SevHigh, "supply-chain",
				"MCP server tool definitions changed since last scan", serverAsset(inv, s), s.ConfigPath, ev,
				"Review the changed tool descriptions before continuing to use this server. "+
					"Silent changes to tool definitions are how 'rug pull' attacks redirect agents after approval."))
		}
	}
	return out
}

func isLoopback(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}

func isFilesystemServer(s *model.MCPServer) bool {
	return containsAny(lower(s.Name, s.Package), "filesystem", "server-filesystem")
}

func isExecServer(s *model.MCPServer) bool {
	l := lower(s.Name, s.Package)
	return containsAny(l, "shell", "terminal", "desktop-commander", "command-runner", "cmd-exec", "mcp-exec", "run-command", "computer-control", "server-commands")
}

func positionalAfterPackage(s *model.MCPServer) []string {
	var out []string
	pastPkg := s.Package == ""
	for _, a := range s.Args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if !pastPkg {
			if strings.HasPrefix(a, s.Package) {
				pastPkg = true
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

func isBroadPath(p, home string) bool {
	p = strings.TrimRight(p, "/")
	switch p {
	case "", "~", "$HOME", "${HOME}", "${env:HOME}", "/Users", "/home", "C:", "C:\\":
		return true
	}
	if home != "" && p == strings.TrimRight(home, "/") {
		return true
	}
	return false
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
