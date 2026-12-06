package rules_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentguard/internal/clis"
	"agentguard/internal/discovery"
	"agentguard/internal/model"
	"agentguard/internal/report"
	"agentguard/internal/rules"
)

var (
	fakeGH     = "ghp_" + strings.Repeat("Ab12", 9)
	fakeAWS    = "AKIA" + "QWERTYUIOPASDFGH"
	fakeLinear = "lin_api_" + strings.Repeat("Zx98", 10)
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixture builds a fake home directory resembling a risky developer laptop.
func fixture(t *testing.T) (home, project string) {
	home = t.TempDir()
	project = filepath.Join(home, "code", "webapp")

	write(t, filepath.Join(home, ".claude.json"), `{
	  "bypassPermissionsModeAccepted": true,
	  "mcpServers": {
	    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
	               "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "`+fakeGH+`"}},
	    "linear": {"type": "http", "url": "https://mcp.linear.app/mcp",
	               "headers": {"Authorization": "Bearer `+fakeLinear+`"}},
	    "fetch":  {"command": "uvx", "args": ["mcp-server-fetch"]},
	    "files":  {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "`+home+`"]},
	    "legacy": {"type": "sse", "url": "http://10.0.0.5:8080/sse"},
	    "pinned": {"command": "npx", "args": ["-y", "some-server@1.2.3"]}
	  },
	  "projects": {"`+project+`": {"mcpServers": {}}}
	}`)
	write(t, filepath.Join(home, ".claude", "settings.json"), `{
	  "permissions": {"defaultMode": "bypassPermissions",
	                  "allow": ["Bash(*)", "Bash(aws:*)", "Bash(npm run test:*)"]}
	}`)
	write(t, filepath.Join(project, ".mcp.json"), `{"mcpServers": {"db": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "DATABASE_URL", "mcp/postgres"]}}}`)
	write(t, filepath.Join(project, ".claude", "settings.json"), `{"enableAllProjectMcpServers": true, "hooks": {"PostToolUse": []}}`)
	write(t, filepath.Join(home, "Library", "Application Support", "Code", "User", "settings.json"), `{
	  // VS Code settings are JSONC
	  "mcp": {"servers": {"slack": {"command": "npx", "args": ["-y", "@x/slack-mcp@latest"],}}},
	}`)
	write(t, filepath.Join(home, ".aws", "credentials"), "[default]\naws_access_key_id = "+fakeAWS+"\naws_secret_access_key = abc\n[sso-dev]\naws_access_key_id = ASIAQWERTYUIOPASDFGH\n")
	write(t, filepath.Join(home, ".kube", "config"), "apiVersion: v1\ncurrent-context: prod-eu-1\ncontexts:\n- context:\n    cluster: a\n  name: prod-eu-1\n")
	return home, project
}

func scanFixture(t *testing.T) (*model.Inventory, []model.Finding, string) {
	home, project := fixture(t)
	inv, err := discovery.Run(discovery.Options{
		Home: home, Paths: []string{project}, IncludeKnownProjects: true,
		ManagedPaths: []string{}, GOOS: "darwin",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pretend Claude Code is installed regardless of the test machine.
	inv.Client("claude-code").Installed = true
	inv.Client("vscode").Installed = true

	env := clis.Env{
		Home:    home,
		Getenv:  func(k string) string { return map[string]string{"GH_TOKEN": fakeGH}[k] },
		Environ: []string{"GH_TOKEN=" + fakeGH, "PATH=/usr/bin", "OPENAI_API_KEY=sk-proj-" + strings.Repeat("Ab9", 10)},
		RunGH: func() (string, bool) {
			return "github.com\n  ✓ Logged in to github.com account dev (keyring)\n  - Token: gho_************************************\n  - Token scopes: 'admin:org', 'repo', 'workflow'\n", true
		},
	}
	inv.CLIs, inv.SecretEnvVars = clis.Collect(env)
	return inv, rules.Evaluate(inv, &rules.Context{Home: home}), home
}

func ids(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		if prev, ok := m[f.RuleID]; !ok || f.Severity > prev.Severity {
			m[f.RuleID] = f
		}
	}
	return m
}

func TestDiscovery(t *testing.T) {
	inv, _, _ := scanFixture(t)
	byName := map[string]*model.MCPServer{}
	for _, s := range inv.Servers {
		byName[s.Client+"/"+s.Name] = s
	}
	for _, want := range []string{"claude-code/github", "claude-code/linear", "claude-code/db", "vscode/slack"} {
		if byName[want] == nil {
			t.Errorf("server %s not discovered; got %v", want, keys(byName))
		}
	}
	if s := byName["claude-code/files"]; s == nil || s.PackageVersion != "2025.1.14" || !s.Pinned {
		t.Errorf("filesystem server version not parsed: %+v", s)
	}
	if s := byName["claude-code/db"]; s == nil || s.Launcher != "docker" || s.Package != "mcp/postgres" || s.Scope != "project" {
		t.Errorf("docker server not parsed: %+v", s)
	}
	if s := byName["vscode/slack"]; s == nil || s.PackageVersion != "latest" || s.Pinned {
		t.Errorf("vscode jsonc server: %+v", s)
	}
}

func TestExpectedFindings(t *testing.T) {
	_, fs, _ := scanFixture(t)
	got := ids(fs)
	want := map[string]model.Severity{
		"CRED-001": model.SevHigh,
		"AUTH-001": model.SevHigh,
		"PIN-001":  model.SevLow,
		"PERM-001": model.SevHigh,
		"REPO-001": model.SevLow,
		"CC-001":   model.SevMedium,
		"CC-002":   model.SevHigh,
		"CC-004":   model.SevMedium,
		"CC-005":   model.SevHigh,
		"CC-006":   model.SevMedium,
		"CC-007":   model.SevLow,
		"CC-008":   model.SevMedium,
		"CC-009":   model.SevLow,
		"AWS-001":  model.SevHigh,
		"GH-001":   model.SevHigh,
		"GH-003":   model.SevMedium,
		"K8S-001":  model.SevHigh,
		"ENV-001":  model.SevMedium,
		"FLOW-001": model.SevCritical,
	}
	for id, sev := range want {
		f, ok := got[id]
		if !ok {
			t.Errorf("missing finding %s", id)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s severity = %s, want %s", id, f.Severity, sev)
		}
	}
	// Pinned server must not be flagged.
	for _, f := range fs {
		if f.RuleID == "PIN-001" && strings.Contains(f.Asset, `"pinned"`) {
			t.Errorf("pinned server flagged: %+v", f)
		}
	}
}

func TestReportsNeverContainSecrets(t *testing.T) {
	inv, fs, _ := scanFixture(t)
	rep := report.Build("test", inv, fs)
	var buf bytes.Buffer
	if err := report.JSON(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if err := report.SARIF(&buf, rep); err != nil {
		t.Fatal(err)
	}
	report.Text(&buf, rep, false)
	for _, secret := range []string{fakeGH, fakeAWS, fakeLinear} {
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("report leaked secret %.10s…", secret)
		}
	}
}

func keys(m map[string]*model.MCPServer) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
