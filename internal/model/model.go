// Package model holds the inventory and finding types shared across agentguard.
package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Severity ranks a finding.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

var sevNames = []string{"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

func (s Severity) String() string {
	if s >= 0 && int(s) < len(sevNames) {
		return sevNames[s]
	}
	return "UNKNOWN"
}

func (s Severity) MarshalJSON() ([]byte, error) {
	return json.Marshal(strings.ToLower(s.String()))
}

// ParseSeverity accepts info|low|medium|high|critical (case-insensitive).
func ParseSeverity(v string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(n, v) {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (want info|low|medium|high|critical)", v)
}

// Client is an AI tool that can drive tools/MCP servers on this machine.
type Client struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Installed   bool     `json:"installed"`
	ConfigFiles []string `json:"config_files,omitempty"`
	// Agentic clients can run shell commands and fetch the web on their own.
	Agentic bool `json:"agentic"`
}

// MCPServer is one configured MCP server. Secret values (Env, Headers) are
// never serialized; only their key names are.
type MCPServer struct {
	Name       string `json:"name"`
	Client     string `json:"client"`
	Scope      string `json:"scope"` // user | local | project | managed
	Project    string `json:"project,omitempty"`
	ConfigPath string `json:"config_path"`
	Disabled   bool   `json:"disabled,omitempty"`

	Transport string   `json:"transport"` // stdio | http | sse
	Command   string   `json:"command,omitempty"`
	Args      []string `json:"-"` // may contain secrets; see ArgsRedacted
	URL       string   `json:"-"` // may contain secrets; see URLRedacted

	ArgsRedacted []string `json:"args,omitempty"`
	URLRedacted  string   `json:"url,omitempty"`

	Env        map[string]string `json:"-"`
	Headers    map[string]string `json:"-"`
	EnvKeys    []string          `json:"env_keys,omitempty"`
	HeaderKeys []string          `json:"header_keys,omitempty"`

	Launcher       string `json:"launcher,omitempty"` // npx, uvx, docker, local...
	Package        string `json:"package,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	Pinned         bool   `json:"pinned"`

	Tools           []Tool `json:"tools,omitempty"`
	Introspected    bool   `json:"introspected"`
	IntrospectError string `json:"introspect_error,omitempty"`
}

// Tool is an MCP tool definition obtained by introspection.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"-"`
	Hash        string          `json:"hash"`
}

// ClaudeSettings is a parsed Claude Code settings file.
type ClaudeSettings struct {
	Path                    string   `json:"path"`
	Scope                   string   `json:"scope"` // managed | user | project | project-local
	Project                 string   `json:"project,omitempty"`
	DefaultMode             string   `json:"default_mode,omitempty"`
	Allow                   []string `json:"allow,omitempty"`
	Deny                    []string `json:"deny,omitempty"`
	Ask                     []string `json:"ask,omitempty"`
	DisableBypassMode       string   `json:"disable_bypass_permissions_mode,omitempty"`
	EnableAllProjectServers bool     `json:"enable_all_project_mcp_servers,omitempty"`
	HookEvents              []string `json:"hook_events,omitempty"`
}

// CLIAuth describes a locally authenticated CLI an agent could drive via shell.
type CLIAuth struct {
	Name              string   `json:"name"`
	Authenticated     bool     `json:"authenticated"`
	Details           []string `json:"details,omitempty"`
	LongLivedProfiles []string `json:"long_lived_profiles,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
	Context           string   `json:"context,omitempty"`
	EnvVars           []string `json:"env_vars,omitempty"`
}

// Inventory is everything discovered on the host.
type Inventory struct {
	Host                 string           `json:"host"`
	OS                   string           `json:"os"`
	ScannedAt            time.Time        `json:"scanned_at"`
	Clients              []Client         `json:"clients"`
	Servers              []*MCPServer     `json:"mcp_servers"`
	ClaudeSettings       []ClaudeSettings `json:"claude_settings,omitempty"`
	ManagedPolicyPath    string           `json:"managed_policy_path,omitempty"`
	ClaudeBypassAccepted bool             `json:"claude_bypass_mode_accepted"`
	CLIs                 []CLIAuth        `json:"clis"`
	SecretEnvVars        []string         `json:"secret_env_vars,omitempty"`
	Projects             []string         `json:"projects_scanned"`
	Warnings             []string         `json:"warnings,omitempty"`
}

// Client returns the client with the given id, or nil.
func (inv *Inventory) Client(id string) *Client {
	for i := range inv.Clients {
		if inv.Clients[i].ID == id {
			return &inv.Clients[i]
		}
	}
	return nil
}

// CLI returns the CLI auth entry with the given name, or nil.
func (inv *Inventory) CLI(name string) *CLIAuth {
	for i := range inv.CLIs {
		if inv.CLIs[i].Name == name {
			return &inv.CLIs[i]
		}
	}
	return nil
}

// Finding is one security issue.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Title       string   `json:"title"`
	Asset       string   `json:"asset"`
	Location    string   `json:"location,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
	Remediation string   `json:"remediation"`
	Fingerprint string   `json:"fingerprint"`
}

// Report is the full scan output.
type Report struct {
	Tool      string         `json:"tool"`
	Version   string         `json:"version"`
	Inventory *Inventory     `json:"inventory"`
	Findings  []Finding      `json:"findings"`
	Summary   map[string]int `json:"summary"`
}
