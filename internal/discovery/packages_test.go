package discovery

import "testing"

func TestPinned(t *testing.T) {
	cases := []struct {
		cmd    string
		args   []string
		pinned bool
	}{
		{"npx", []string{"-y", "some-mcp-server@1.2.3"}, true},
		{"npx", []string{"-y", "@scope/server@2025.1.14"}, true},
		{"npx", []string{"-y", "some-mcp-server@1.2.3-beta.1"}, true},
		{"npx", []string{"-y", "some-mcp-server@1"}, false},
		{"npx", []string{"-y", "some-mcp-server@1.2"}, false},
		{"npx", []string{"-y", "some-mcp-server@latest"}, false},
		{"npx", []string{"-y", "some-mcp-server"}, false},
		{"uvx", []string{"mcp-server-fetch==1.2"}, true},
		{"uvx", []string{"mcp-server-fetch"}, false},
		{"docker", []string{"run", "-i", "mcp/server@sha256:0123abcd"}, true},
		{"docker", []string{"run", "-i", "mcp/server:1.4.2"}, true},
		{"docker", []string{"run", "-i", "mcp/server:main"}, false},
		{"docker", []string{"run", "-i", "mcp/server:stable"}, false},
		{"docker", []string{"run", "-i", "mcp/server:1"}, false},
		{"docker", []string{"run", "-i", "mcp/server:latest"}, false},
		{"docker", []string{"run", "-i", "mcp/server"}, false},
	}
	for _, c := range cases {
		args := make([]any, len(c.args))
		for i, a := range c.args {
			args[i] = a
		}
		s := ParseServer("x", map[string]any{"command": c.cmd, "args": args})
		if s.Pinned != c.pinned {
			t.Errorf("%s %v: Pinned = %v, want %v (version %q)", c.cmd, c.args, s.Pinned, c.pinned, s.PackageVersion)
		}
	}
}
