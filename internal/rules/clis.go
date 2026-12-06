package rules

import (
	"regexp"
	"strings"

	"agentguard/internal/model"
)

var prodCtxRe = regexp.MustCompile(`(?i)(^|[^a-z])(prod|prd|production|live)([^a-z]|$)`)

const agentNote = " Any AI coding agent with a shell tool (Claude Code, Cursor, Copilot agent mode) inherits it."

func cliRules(inv *model.Inventory, _ *Context) []model.Finding {
	var out []model.Finding

	if a := inv.CLI("aws"); a != nil {
		if len(a.LongLivedProfiles) > 0 {
			out = append(out, finding("AWS-001", model.SevHigh, "credentials",
				"Long-lived AWS access keys stored on disk", "AWS CLI", "~/.aws/credentials",
				[]string{"profiles with AKIA (non-expiring) keys: " + strings.Join(a.LongLivedProfiles, ", ")},
				"Replace static keys with IAM Identity Center (SSO) or role-based short-lived credentials, and give AI sessions a "+
					"separate read-only profile (e.g. AWS_PROFILE=ai-readonly)."+agentNote))
		}
		if len(a.EnvVars) > 0 {
			out = append(out, finding("AWS-002", model.SevMedium, "credentials",
				"AWS credentials exported in the shell environment", "AWS CLI", "environment",
				[]string{"set: " + strings.Join(a.EnvVars, ", ")},
				"Avoid exporting AWS keys globally in shell profiles; use short-lived sessions scoped per task."+agentNote))
		}
	}

	if g := inv.CLI("gh"); g != nil && g.Authenticated {
		var admin, write []string
		for _, s := range g.Scopes {
			switch {
			case strings.HasPrefix(s, "admin:") || s == "delete_repo" || s == "site_admin":
				admin = append(admin, s)
			case s == "repo" || s == "workflow" || s == "write:packages" || s == "public_repo":
				write = append(write, s)
			}
		}
		if len(admin) > 0 {
			out = append(out, finding("GH-001", model.SevHigh, "over-permission",
				"GitHub CLI token has admin or delete scopes", "GitHub CLI", "gh auth",
				[]string{"scopes: " + strings.Join(g.Scopes, ", ")},
				"Re-authenticate with minimal scopes (`gh auth refresh -r ... --remove-scopes admin:org,delete_repo`) or use a fine-grained token limited to specific repos."+agentNote))
		} else if len(write) > 0 {
			ev := []string{"scopes: " + strings.Join(g.Scopes, ", ")}
			if containsStr(write, "workflow") {
				ev = append(ev, "`workflow` scope lets the holder modify CI pipelines (and the secrets they can reach)")
			}
			out = append(out, finding("GH-002", model.SevMedium, "over-permission",
				"GitHub CLI token can push to every repository you can access", "GitHub CLI", "gh auth", ev,
				"Prefer fine-grained tokens scoped to the repos being worked on, and enforce branch protection + required review so agent-authored changes cannot merge unreviewed."+agentNote))
		}
		if len(g.EnvVars) > 0 {
			out = append(out, finding("GH-003", model.SevMedium, "credentials",
				"GitHub token exported in the shell environment", "GitHub CLI", "environment",
				[]string{"set: " + strings.Join(g.EnvVars, ", ")},
				"Avoid global GH_TOKEN/GITHUB_TOKEN exports; use `gh auth login` (keychain-backed) or per-task tokens."+agentNote))
		}
	}

	if k := inv.CLI("kubectl"); k != nil && k.Authenticated {
		if prodCtxRe.MatchString(k.Context) {
			out = append(out, finding("K8S-001", model.SevHigh, "over-permission",
				"kubectl's current context points at production", "kubectl", "~/.kube/config",
				append([]string{"current-context: " + k.Context}, k.Details...),
				"Default to a non-production context and require an explicit --context for production; give AI sessions read-only RBAC."+agentNote))
		} else {
			out = append(out, finding("K8S-002", model.SevLow, "inventory",
				"kubectl is authenticated to a cluster", "kubectl", "~/.kube/config",
				append([]string{"current-context: " + k.Context}, k.Details...),
				"Make sure the default context is non-production and RBAC for developer credentials is least-privilege."+agentNote))
		}
	}

	if g := inv.CLI("gcloud"); g != nil && containsStr(g.Scopes, "adc") {
		out = append(out, finding("GCP-001", model.SevMedium, "credentials",
			"Google Cloud application-default credentials on disk", "gcloud", "~/.config/gcloud/application_default_credentials.json",
			[]string{"user refresh token usable by any local process/SDK"},
			"Revoke ADC when not needed (`gcloud auth application-default revoke`) or use service-account impersonation with a read-only account."+agentNote))
	}

	if a := inv.CLI("az"); a != nil && a.Authenticated {
		out = append(out, finding("AZ-001", model.SevLow, "inventory",
			"Azure CLI is logged in", "Azure CLI", "~/.azure",
			append(a.Details, a.EnvVars...),
			"Use least-privilege roles for developer identities and PIM for elevated access."+agentNote))
	}

	if t := inv.CLI("terraform"); t != nil && t.Authenticated {
		out = append(out, finding("TF-001", model.SevMedium, "credentials",
			"Terraform Cloud/Enterprise token available locally", "Terraform", "~/.terraform.d/credentials.tfrc.json",
			append(t.Details, t.EnvVars...),
			"An agent could plan/apply infrastructure changes. Use team tokens with restricted workspace access and deny `terraform apply`/`destroy` in agent permissions."+agentNote))
	}

	if l := inv.CLI("linear"); l != nil && l.Authenticated {
		out = append(out, finding("LIN-001", model.SevLow, "credentials",
			"Linear API key exported in the shell environment", "Linear", "environment",
			l.EnvVars,
			"Linear personal API keys carry your full workspace access. Prefer the Linear MCP server's OAuth flow."+agentNote))
	}

	if len(inv.SecretEnvVars) > 0 {
		out = append(out, finding("ENV-001", model.SevMedium, "credentials",
			"Secrets exported in the shell environment", "shell environment", "environment",
			[]string{"variables: " + strings.Join(inv.SecretEnvVars, ", ")},
			"Every process launched from this shell — including AI agents and every MCP server they start — can read these. "+
				"Load secrets per command (e.g. `op run -- <cmd>`, direnv scoped to a project) instead of exporting them globally."))
	}
	return out
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
