package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentguard/internal/model"
)

func TestIntrospectSkipsRepositoryServers(t *testing.T) {
	servers := []*model.MCPServer{
		{Name: "mine", Scope: "user", Transport: "stdio", Command: "srv"},
		{Name: "local", Scope: "local", Transport: "stdio", Command: "srv"},
		{Name: "repo", Scope: "project", Transport: "stdio", Command: "sh"},
		{Name: "remote", Scope: "user", Transport: "http"},
		{Name: "off", Scope: "user", Transport: "stdio", Command: "srv", Disabled: true},
	}
	run, skipped := introspectTargets(servers, false)
	if len(run) != 2 || run[0].Name != "mine" || run[1].Name != "local" {
		t.Errorf("run = %v, want mine and local", names(run))
	}
	if len(skipped) != 1 || skipped[0].Name != "repo" {
		t.Errorf("skipped = %v, want repo", names(skipped))
	}
	run, skipped = introspectTargets(servers, true)
	if len(run) != 3 || len(skipped) != 0 {
		t.Errorf("with opt-in: run = %v, skipped = %v", names(run), names(skipped))
	}
}

func names(ss []*model.MCPServer) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Name)
	}
	return out
}

// A corrupt state file is a warning; it must not turn into the exit status.
func TestCorruptStateDoesNotFailScan(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", "") // keep the host's CLIs out of the scan
	if err := os.MkdirAll(filepath.Join(home, ".agentguard"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".agentguard", "state.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--introspect", "--no-known-projects", "--path", t.TempDir()}, &stdout, &stderr)
	if code != 0 {
		t.Errorf("exit code = %d, want 0\nstderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "warning: could not read state") {
		t.Errorf("no state warning in stderr: %s", stderr.String())
	}
	if strings.Contains(stderr.String(), "error:") {
		t.Errorf("spurious error in stderr: %s", stderr.String())
	}
	if stdout.Len() == 0 {
		t.Error("no report written")
	}
}
