// Package introspect connects to stdio MCP servers and lists their tools.
//
// This EXECUTES the configured server command (the same command the user's AI
// client would run), so it is opt-in.
package introspect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"agentguard/internal/model"
)

// ErrUnsupported is returned for transports not yet supported.
var ErrUnsupported = errors.New("only stdio servers can be introspected in this version")

const protocolVersion = "2025-06-18"

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcMsg struct {
	ID     *json.RawMessage `json:"id,omitempty"`
	Method string           `json:"method,omitempty"`
	Result json.RawMessage  `json:"result,omitempty"`
	Error  *rpcError        `json:"error,omitempty"`
}

// ListTools starts the server, performs the MCP handshake and returns its tools.
func ListTools(ctx context.Context, s *model.MCPServer, clientVersion string) ([]model.Tool, error) {
	if s.Transport != "stdio" || s.Command == "" {
		return nil, ErrUnsupported
	}
	cmd := exec.Command(s.Command, s.Args...)
	cmd.Env = os.Environ()
	for k, v := range s.Env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	if s.Project != "" {
		cmd.Dir = s.Project
	}
	setProcGroup(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &tailBuffer{max: 2048}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", s.Command, err)
	}

	done := make(chan struct{})
	defer func() {
		close(done)
		_ = stdin.Close()
		killGroup(cmd)
		waited := make(chan struct{})
		go func() { _ = cmd.Wait(); close(waited) }()
		select {
		case <-waited:
		case <-time.After(3 * time.Second):
		}
	}()

	lines := make(chan []byte)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 16<<20)
		for sc.Scan() {
			b := append([]byte(nil), sc.Bytes()...)
			select {
			case lines <- b:
			case <-done:
				return
			}
		}
	}()

	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = stdin.Write(append(b, '\n'))
		return err
	}
	await := func(id int) (json.RawMessage, error) {
		for {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("%w%s", ctx.Err(), stderr.suffix())
			case line, ok := <-lines:
				if !ok {
					return nil, fmt.Errorf("server exited before responding%s", stderr.suffix())
				}
				var m rpcMsg
				if json.Unmarshal(bytes.TrimSpace(line), &m) != nil || m.ID == nil || m.Method != "" {
					continue // log line, notification, or server->client request
				}
				var got int
				if json.Unmarshal(*m.ID, &got) != nil || got != id {
					continue
				}
				if m.Error != nil {
					return nil, fmt.Errorf("rpc error %d: %s", m.Error.Code, m.Error.Message)
				}
				return m.Result, nil
			}
		}
	}

	if err := send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "agentguard", "version": clientVersion},
		},
	}); err != nil {
		return nil, fmt.Errorf("send initialize: %w", err)
	}
	if _, err := await(1); err != nil {
		return nil, fmt.Errorf("initialize: %w", err)
	}
	_ = send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	var tools []model.Tool
	cursor := ""
	for page := 0; page < 50; page++ {
		id := 2 + page
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		if err := send(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params}); err != nil {
			return nil, fmt.Errorf("send tools/list: %w", err)
		}
		res, err := await(id)
		if err != nil {
			return nil, fmt.Errorf("tools/list: %w", err)
		}
		var r struct {
			Tools []struct {
				Name        string          `json:"name"`
				Description string          `json:"description"`
				InputSchema json.RawMessage `json:"inputSchema"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(res, &r); err != nil {
			return nil, fmt.Errorf("decode tools/list: %w", err)
		}
		for _, t := range r.Tools {
			tools = append(tools, model.Tool{
				Name: t.Name, Description: t.Description, InputSchema: t.InputSchema,
				Hash: HashTool(t.Name, t.Description, t.InputSchema),
			})
		}
		if r.NextCursor == "" {
			break
		}
		cursor = r.NextCursor
	}
	return tools, nil
}

// HashTool fingerprints a tool definition so changes can be detected.
func HashTool(name, desc string, schema json.RawMessage) string {
	var compact bytes.Buffer
	if len(schema) > 0 && json.Compact(&compact, schema) != nil {
		compact.Reset()
		compact.Write(schema)
	}
	h := sha256.New()
	io.WriteString(h, name)
	h.Write([]byte{0})
	io.WriteString(h, desc)
	h.Write([]byte{0})
	h.Write(compact.Bytes())
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// tailBuffer keeps the last max bytes written (for error context).
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) suffix() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := string(bytes.TrimSpace(t.buf))
	if s == "" {
		return ""
	}
	if len(s) > 300 {
		s = s[len(s)-300:]
	}
	return " (stderr: " + s + ")"
}
