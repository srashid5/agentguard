// Package discovery finds AI clients, MCP server configs and Claude Code
// settings on the local machine. It only reads files; it never executes
// anything.
package discovery

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"agentguard/internal/jsonc"
	"agentguard/internal/model"
	"agentguard/internal/secrets"
)

// Options controls discovery.
type Options struct {
	Home                 string   // defaults to the user's home directory
	Paths                []string // project directories to scan; defaults to cwd
	IncludeKnownProjects bool     // also scan projects listed in ~/.claude.json
	ManagedPaths         []string // override Claude Code managed-settings locations (tests)
	GOOS                 string   // override runtime.GOOS (tests)
}

type discoverer struct {
	opts      Options
	home      string
	goos      string
	inv       *model.Inventory
	clients   map[string]*model.Client
	order     []string
	seen      map[string]bool
	known     []string
	parseErrs []string
}

// Run performs discovery and returns the inventory (without CLI data).
func Run(opts Options) (*model.Inventory, error) {
	home := opts.Home
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home directory: %w", err)
		}
		home = h
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	host, _ := os.Hostname()
	d := &discoverer{
		opts:    opts,
		home:    home,
		goos:    goos,
		clients: map[string]*model.Client{},
		seen:    map[string]bool{},
		inv: &model.Inventory{
			Host:      host,
			OS:        goos,
			ScannedAt: time.Now().UTC(),
		},
	}

	d.claudeCode()
	d.claudeDesktop()
	d.cursor()
	d.vscode()
	d.windsurf()
	d.gemini()
	d.zed()

	for _, p := range d.projectDirs() {
		d.project(p)
	}

	for _, id := range d.order {
		d.inv.Clients = append(d.inv.Clients, *d.clients[id])
	}
	d.inv.Warnings = append(d.inv.Warnings, d.parseErrs...)
	return d.inv, nil
}

func (d *discoverer) client(id, name string, agentic bool) *model.Client {
	if c, ok := d.clients[id]; ok {
		return c
	}
	c := &model.Client{ID: id, Name: name, Agentic: agentic}
	d.clients[id] = c
	d.order = append(d.order, id)
	return c
}

func (d *discoverer) p(parts ...string) string {
	return filepath.Join(append([]string{d.home}, parts...)...)
}

// appSupport is ~/Library/Application Support on macOS, ~/.config elsewhere.
func (d *discoverer) appSupport(parts ...string) string {
	if d.goos == "darwin" {
		return d.p(append([]string{"Library", "Application Support"}, parts...)...)
	}
	return d.p(append([]string{".config"}, parts...)...)
}

// read loads a JSON/JSONC file. Missing files return ok=false silently.
func (d *discoverer) read(path string, c *model.Client) (map[string]any, bool) {
	if d.seen[path] {
		return nil, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.parseErrs = append(d.parseErrs, fmt.Sprintf("read %s: %v", path, err))
		}
		return nil, false
	}
	d.seen[path] = true
	if c != nil {
		c.ConfigFiles = append(c.ConfigFiles, path)
	}
	var m map[string]any
	if len(strings.TrimSpace(string(b))) == 0 {
		return map[string]any{}, true
	}
	if err := jsonc.Unmarshal(b, &m); err != nil {
		d.parseErrs = append(d.parseErrs, fmt.Sprintf("parse %s: %v", path, err))
		return nil, false
	}
	return m, true
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func onPath(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

// ---------------------------------------------------------------- clients

func (d *discoverer) claudeCode() {
	c := d.client("claude-code", "Claude Code", true)
	c.Installed = onPath("claude") || exists(d.p(".claude")) || exists(d.p(".claude.json"))

	cfg := d.p(".claude.json")
	if m, ok := d.read(cfg, c); ok {
		d.addServers(m["mcpServers"], "claude-code", "user", cfg, "")
		if v, _ := m["bypassPermissionsModeAccepted"].(bool); v {
			d.inv.ClaudeBypassAccepted = true
		}
		if projs, ok := m["projects"].(map[string]any); ok {
			for p, pv := range projs {
				d.known = append(d.known, p)
				if pm, ok := pv.(map[string]any); ok {
					d.addServers(pm["mcpServers"], "claude-code", "local", cfg, p)
				}
			}
		}
	}

	d.claudeSettings(d.p(".claude", "settings.json"), "user", "", c)

	managed := d.opts.ManagedPaths
	if managed == nil {
		if d.goos == "darwin" {
			managed = []string{"/Library/Application Support/ClaudeCode"}
		} else {
			managed = []string{"/etc/claude-code"}
		}
	}
	for _, dir := range managed {
		ms := filepath.Join(dir, "managed-settings.json")
		if exists(ms) {
			d.inv.ManagedPolicyPath = ms
			d.claudeSettings(ms, "managed", "", c)
		}
		mm := filepath.Join(dir, "managed-mcp.json")
		if m, ok := d.read(mm, c); ok {
			d.addServers(m["mcpServers"], "claude-code", "managed", mm, "")
		}
	}
}

func (d *discoverer) claudeSettings(path, scope, project string, c *model.Client) {
	m, ok := d.read(path, c)
	if !ok {
		return
	}
	s := model.ClaudeSettings{Path: path, Scope: scope, Project: project}
	if perms, ok := m["permissions"].(map[string]any); ok {
		s.Allow = strs(perms["allow"])
		s.Deny = strs(perms["deny"])
		s.Ask = strs(perms["ask"])
		s.DefaultMode = str(perms["defaultMode"])
		s.DisableBypassMode = str(perms["disableBypassPermissionsMode"])
	}
	if v, _ := m["enableAllProjectMcpServers"].(bool); v {
		s.EnableAllProjectServers = true
	}
	if hooks, ok := m["hooks"].(map[string]any); ok {
		for ev := range hooks {
			s.HookEvents = append(s.HookEvents, ev)
		}
		sort.Strings(s.HookEvents)
	}
	d.inv.ClaudeSettings = append(d.inv.ClaudeSettings, s)
}

func (d *discoverer) claudeDesktop() {
	c := d.client("claude-desktop", "Claude Desktop", false)
	path := d.appSupport("Claude", "claude_desktop_config.json")
	c.Installed = exists("/Applications/Claude.app") || exists(filepath.Dir(path))
	if m, ok := d.read(path, c); ok {
		d.addServers(m["mcpServers"], "claude-desktop", "user", path, "")
	}
}

func (d *discoverer) cursor() {
	c := d.client("cursor", "Cursor", true)
	c.Installed = exists("/Applications/Cursor.app") || exists(d.p(".cursor")) || onPath("cursor")
	path := d.p(".cursor", "mcp.json")
	if m, ok := d.read(path, c); ok {
		d.addServers(m["mcpServers"], "cursor", "user", path, "")
	}
}

func (d *discoverer) vscode() {
	c := d.client("vscode", "VS Code", true)
	userDir := d.appSupport("Code", "User")
	c.Installed = exists("/Applications/Visual Studio Code.app") || onPath("code") || exists(userDir)
	settings := filepath.Join(userDir, "settings.json")
	if m, ok := d.read(settings, c); ok {
		if mcp, ok := m["mcp"].(map[string]any); ok {
			d.addServers(mcp["servers"], "vscode", "user", settings, "")
		}
	}
	mcpFile := filepath.Join(userDir, "mcp.json")
	if m, ok := d.read(mcpFile, c); ok {
		d.addServers(m["servers"], "vscode", "user", mcpFile, "")
	}
}

func (d *discoverer) windsurf() {
	c := d.client("windsurf", "Windsurf", true)
	path := d.p(".codeium", "windsurf", "mcp_config.json")
	c.Installed = exists("/Applications/Windsurf.app") || exists(filepath.Dir(path))
	if m, ok := d.read(path, c); ok {
		d.addServers(m["mcpServers"], "windsurf", "user", path, "")
	}
}

func (d *discoverer) gemini() {
	c := d.client("gemini-cli", "Gemini CLI", true)
	c.Installed = onPath("gemini") || exists(d.p(".gemini"))
	path := d.p(".gemini", "settings.json")
	if m, ok := d.read(path, c); ok {
		d.addServers(m["mcpServers"], "gemini-cli", "user", path, "")
	}
}

func (d *discoverer) zed() {
	c := d.client("zed", "Zed", true)
	path := d.p(".config", "zed", "settings.json")
	c.Installed = exists("/Applications/Zed.app") || exists(filepath.Dir(path))
	if m, ok := d.read(path, c); ok {
		d.addServers(m["context_servers"], "zed", "user", path, "")
	}
}

// ---------------------------------------------------------------- projects

func (d *discoverer) projectDirs() []string {
	var dirs []string
	paths := d.opts.Paths
	if len(paths) == 0 {
		if wd, err := os.Getwd(); err == nil {
			paths = []string{wd}
		}
	}
	dirs = append(dirs, paths...)
	if d.opts.IncludeKnownProjects {
		dirs = append(dirs, d.known...)
	}
	uniq := map[string]bool{}
	var out []string
	for _, p := range dirs {
		abs, err := filepath.Abs(p)
		if err != nil || uniq[abs] {
			continue
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			continue
		}
		uniq[abs] = true
		out = append(out, abs)
	}
	sort.Strings(out)
	d.inv.Projects = out
	return out
}

func (d *discoverer) project(dir string) {
	cc := d.clients["claude-code"]
	if path := filepath.Join(dir, ".mcp.json"); exists(path) {
		if m, ok := d.read(path, cc); ok {
			d.addServers(m["mcpServers"], "claude-code", "project", path, dir)
		}
	}
	d.claudeSettings(filepath.Join(dir, ".claude", "settings.json"), "project", dir, cc)
	d.claudeSettings(filepath.Join(dir, ".claude", "settings.local.json"), "project-local", dir, cc)

	if path := filepath.Join(dir, ".cursor", "mcp.json"); exists(path) {
		if m, ok := d.read(path, d.clients["cursor"]); ok {
			d.addServers(m["mcpServers"], "cursor", "project", path, dir)
		}
	}
	if path := filepath.Join(dir, ".vscode", "mcp.json"); exists(path) {
		if m, ok := d.read(path, d.clients["vscode"]); ok {
			d.addServers(m["servers"], "vscode", "project", path, dir)
		}
	}
	if path := filepath.Join(dir, ".gemini", "settings.json"); exists(path) {
		if m, ok := d.read(path, d.clients["gemini-cli"]); ok {
			d.addServers(m["mcpServers"], "gemini-cli", "project", path, dir)
		}
	}
}

// ---------------------------------------------------------------- servers

func (d *discoverer) addServers(v any, client, scope, path, project string) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		raw, ok := m[name].(map[string]any)
		if !ok {
			continue
		}
		s := ParseServer(name, raw)
		s.Client, s.Scope, s.ConfigPath, s.Project = client, scope, path, project
		d.inv.Servers = append(d.inv.Servers, s)
	}
}

// ParseServer converts a raw config entry into an MCPServer.
func ParseServer(name string, raw map[string]any) *model.MCPServer {
	s := &model.MCPServer{Name: name, Env: map[string]string{}, Headers: map[string]string{}}
	switch cmd := raw["command"].(type) {
	case string:
		s.Command = cmd
	case map[string]any: // Zed: {"command": {"path": ..., "args": [...], "env": {...}}}
		s.Command = str(cmd["path"])
		s.Args = strs(cmd["args"])
		mergeMap(s.Env, cmd["env"])
	}
	if a := strs(raw["args"]); len(a) > 0 {
		s.Args = a
	}
	mergeMap(s.Env, raw["env"])
	mergeMap(s.Headers, raw["headers"])
	for _, k := range []string{"url", "serverUrl", "httpUrl"} {
		if u := str(raw[k]); u != "" {
			s.URL = u
		}
	}
	if v, _ := raw["disabled"].(bool); v {
		s.Disabled = true
	}
	t := strings.ToLower(str(raw["type"]))
	switch {
	case t == "streamable-http" || t == "streamablehttp":
		t = "http"
	case t == "" && s.URL != "":
		t = "http"
	case t == "":
		t = "stdio"
	}
	s.Transport = t

	for k := range s.Env {
		s.EnvKeys = append(s.EnvKeys, k)
	}
	sort.Strings(s.EnvKeys)
	for k := range s.Headers {
		s.HeaderKeys = append(s.HeaderKeys, k)
	}
	sort.Strings(s.HeaderKeys)
	for _, a := range s.Args {
		s.ArgsRedacted = append(s.ArgsRedacted, secrets.RedactString(a))
	}
	s.URLRedacted = secrets.RedactString(s.URL)
	parsePackage(s)
	return s
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func strs(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		default:
			out = append(out, fmt.Sprint(t))
		}
	}
	return out
}

func mergeMap(dst map[string]string, v any) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for k, x := range m {
		dst[k] = fmt.Sprint(x)
	}
}
