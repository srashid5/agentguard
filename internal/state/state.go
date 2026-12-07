// Package state persists tool-definition hashes between scans so changed
// ("rug-pulled") MCP tools can be detected.
package state

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"agentguard/internal/model"
)

// State maps server key -> tool name -> definition hash.
type State struct {
	Servers map[string]map[string]string `json:"servers"`
}

// Key identifies a server across scans. It includes the config file, since
// the same name may be defined in several files (user and managed scope, or
// VS Code settings.json and mcp.json) for different servers.
func Key(s *model.MCPServer) string {
	return s.Client + "|" + s.ConfigPath + "|" + s.Project + "|" + s.Name
}

// DefaultPath is ~/.agentguard/state.json.
func DefaultPath(home string) string {
	return filepath.Join(home, ".agentguard", "state.json")
}

// Load reads state; a missing file yields empty state.
func Load(path string) (*State, error) {
	st := &State{Servers: map[string]map[string]string{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	if st.Servers == nil {
		st.Servers = map[string]map[string]string{}
	}
	return st, nil
}

// Update records tool hashes for every successfully introspected server.
func (st *State) Update(servers []*model.MCPServer) {
	for _, s := range servers {
		if !s.Introspected {
			continue
		}
		m := map[string]string{}
		for _, t := range s.Tools {
			m[t.Name] = t.Hash
		}
		st.Servers[Key(s)] = m
	}
}

// Save writes state with user-only permissions.
func Save(path string, st *State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
