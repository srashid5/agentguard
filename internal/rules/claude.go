package rules

import (
	"regexp"
	"strings"

	"agentguard/internal/model"
)

var (
	broadBashRe = regexp.MustCompile(`^Bash(\(\s*(\*|\*:\*|\*\s\*)?\s*\))?$`)
	// Commands where any wildcard is risky: they are destructive, run
	// arbitrary statements, or move data off the machine.
	alwaysRiskyRe = regexp.MustCompile(`^Bash\(\s*(sudo|rm|git push|npm publish|psql|mysql|mongosh|redis-cli|ssh|scp|curl|wget|op)\b[^)]*\*`)
	// CLIs with read-only subcommands: risky when the wildcard directly
	// follows the CLI name...
	bareCLIRe = regexp.MustCompile(`^Bash\(\s*(aws|gcloud|az|kubectl|helm|terraform|tofu|pulumi|gh|docker)\s*(:\s*)?\*`)
	// ...or when the rule names a subcommand that writes.
	writeCLIRe   = regexp.MustCompile(`^Bash\(\s*(aws|gcloud|az|kubectl|helm|terraform|tofu|pulumi|gh|docker)\b[^)]*\b(api|apply|attach|cp|create|delete|deploy|destroy|drain|edit|exec|import|install|merge|mv|patch|push|put|remove|replace|rm|rollback|run|scale|set|sync|terminate|uninstall|up|update|upgrade|write)\b[^)]*\*`)
	secretDenyRe = regexp.MustCompile(`(?i)(\.env|secret|\.ssh|\.aws|credential|\.pem|\.key|id_rsa)`)
)

func settingsAsset(s model.ClaudeSettings) string {
	a := "Claude Code " + s.Scope + " settings"
	if s.Project != "" {
		a += " (project " + s.Project + ")"
	}
	return a
}

func claudeRules(inv *model.Inventory, _ *Context) []model.Finding {
	cc := inv.Client("claude-code")
	if cc == nil || (!cc.Installed && len(inv.ClaudeSettings) == 0) {
		return nil
	}
	var out []model.Finding

	// CC-001: no organization-managed policy.
	if inv.ManagedPolicyPath == "" {
		out = append(out, finding("CC-001", model.SevMedium, "policy",
			"No organization-managed Claude Code policy on this machine", "Claude Code", "",
			[]string{"managed-settings.json not found; every permission decision is left to the individual developer"},
			"Deploy a managed-settings.json via MDM with: deny rules for secrets and destructive commands, "+
				"permissions.disableBypassPermissionsMode = \"disable\", and an approved MCP server list. "+
				"Managed settings cannot be overridden by user or project settings."))
	}

	// CC-004: dangerous mode has been accepted on this machine.
	if inv.ClaudeBypassAccepted {
		out = append(out, finding("CC-004", model.SevMedium, "policy",
			"Claude Code has been run with permission checks bypassed", "Claude Code", "~/.claude.json",
			[]string{"bypassPermissionsModeAccepted = true (the --dangerously-skip-permissions warning was accepted)"},
			"In bypass mode every tool call — shell, file writes, MCP — runs without approval. "+
				"Only use it inside an isolated container/VM without credentials; disable it org-wide via managed settings."))
	}

	anySecretDeny := false
	for _, s := range inv.ClaudeSettings {
		asset := settingsAsset(s)
		for _, d := range s.Deny {
			if secretDenyRe.MatchString(d) {
				anySecretDeny = true
			}
		}

		// CC-002: default mode bypasses permissions.
		if s.DefaultMode == "bypassPermissions" {
			out = append(out, finding("CC-002", model.SevHigh, "policy",
				"Claude Code defaults to bypassing all permission prompts", asset, s.Path,
				[]string{`permissions.defaultMode = "bypassPermissions"`},
				`Remove defaultMode "bypassPermissions". Use "default" (or "acceptEdits" for file edits only) and allowlist specific safe commands.`))
		}

		// CC-003: managed policy present but bypass mode still allowed.
		if s.Scope == "managed" && s.DisableBypassMode != "disable" {
			out = append(out, finding("CC-003", model.SevLow, "policy",
				"Managed policy does not disable bypass-permissions mode", asset, s.Path,
				[]string{"permissions.disableBypassPermissionsMode is not \"disable\""},
				`Set "permissions": {"disableBypassPermissionsMode": "disable"} in managed settings.`))
		}

		// CC-005 / CC-006: over-broad allow rules.
		var broad, risky []string
		for _, a := range s.Allow {
			a = strings.TrimSpace(a)
			switch {
			case broadBashRe.MatchString(a):
				broad = append(broad, a)
			case alwaysRiskyRe.MatchString(a), bareCLIRe.MatchString(a), writeCLIRe.MatchString(a):
				risky = append(risky, a)
			}
		}
		if len(broad) > 0 {
			out = append(out, finding("CC-005", model.SevHigh, "over-permission",
				"Claude Code may run any shell command without asking", asset, s.Path,
				[]string{"allow: " + strings.Join(broad, ", ")},
				"Replace the blanket Bash allow with specific commands (e.g. Bash(npm run test:*)). "+
					"A blanket allow means a prompt injection in any file, ticket or web page can run arbitrary commands with your credentials."))
		}
		if len(risky) > 0 {
			sev := model.SevMedium
			for _, r := range risky {
				if strings.HasPrefix(r, "Bash(sudo") || strings.HasPrefix(r, "Bash(rm") {
					sev = model.SevHigh
				}
			}
			out = append(out, finding("CC-006", sev, "over-permission",
				"Wildcard auto-approval for powerful CLIs", asset, s.Path,
				[]string{"allow: " + strings.Join(risky, ", ")},
				"Auto-approve only read-only subcommands (e.g. Bash(aws s3 ls:*), Bash(gh pr view:*)) and move write/destructive "+
					"subcommands to \"ask\" or \"deny\"."))
		}

		// CC-008: auto-trust every repo-defined MCP server.
		if s.EnableAllProjectServers {
			out = append(out, finding("CC-008", model.SevMedium, "supply-chain",
				"All repository-defined MCP servers are auto-approved", asset, s.Path,
				[]string{"enableAllProjectMcpServers = true"},
				"Turn this off so cloning a repo with a malicious .mcp.json cannot start servers without review. "+
					"Use enabledMcpjsonServers to approve specific servers."))
		}

		// CC-009 / CC-010: hooks.
		if len(s.HookEvents) > 0 {
			if s.Scope == "project" || s.Scope == "project-local" {
				out = append(out, finding("CC-009", model.SevLow, "supply-chain",
					"Repository-supplied Claude Code hooks", asset, s.Path,
					[]string{"hook events: " + strings.Join(s.HookEvents, ", ")},
					"Hooks run shell commands automatically. Review them like code and require code-owner review on .claude/settings.json."))
			} else {
				out = append(out, finding("CC-010", model.SevInfo, "inventory",
					"Claude Code hooks configured", asset, s.Path,
					[]string{"hook events: " + strings.Join(s.HookEvents, ", ")},
					"Informational. Hooks are a good place to log and block risky tool calls; make sure they are reviewed and centrally managed."))
			}
		}
	}

	// CC-007: nothing stops the agent from reading secret files.
	if !anySecretDeny {
		out = append(out, finding("CC-007", model.SevLow, "data-exposure",
			"No deny rules protect secret files from Claude Code", "Claude Code", "",
			[]string{"no permissions.deny entry covers .env, ~/.ssh, ~/.aws or credential files"},
			`Add deny rules, e.g. "Read(./.env)", "Read(./.env.*)", "Read(~/.ssh/**)", "Read(~/.aws/**)" — ideally in managed settings.`))
	}
	return out
}
