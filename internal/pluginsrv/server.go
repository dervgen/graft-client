// Package pluginsrv implements zero-dependency bundled MCP stdio plugin servers
// invoked via `graft-agent plugin-serve <gdrive|gcp|colab>`.
package pluginsrv

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

const (
	// ProtocolVersion is the MCP stdio protocol version advertised by bundled plugins.
	ProtocolVersion       = "2025-03-26"
	maxRPCBytes           = 4 * 1024 * 1024
	maxCommandOutputBytes = 4 * 1024 * 1024
)

// ToolAnnotations mirrors MCP tool annotations consumed by PluginHost for risk-tier mapping.
type ToolAnnotations struct {
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
	Title           string `json:"title,omitempty"`
}

// ToolHandler executes a single tool invocation and returns a JSON-serializable payload.
type ToolHandler func(ctx context.Context, args map[string]any) (any, error)

// ToolDef declares one MCP tool exposed by a bundled stdio plugin server.
type ToolDef struct {
	Annotations ToolAnnotations `json:"annotations"`
	InputSchema map[string]any  `json:"inputSchema"`
	Handler     ToolHandler     `json:"-"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
}

// CommandRunner abstracts external CLI execution (rclone, gcloud) for testing.
type CommandRunner interface {
	LookPath(file string) (string, error)
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

type osCommandRunner struct{}

func (osCommandRunner) LookPath(file string) (string, error) {
	return exec.LookPath(file)
}

type boundedBuffer struct {
	buf []byte
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 || len(b.buf) >= b.max {
		return len(p), nil
	}
	rem := b.max - len(b.buf)
	if len(p) > rem {
		b.buf = append(b.buf, p[:rem]...)
	} else {
		b.buf = append(b.buf, p...)
	}
	return len(p), nil
}

type tailBuffer struct {
	buf []byte
	max int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 {
		return len(p), nil
	}
	if len(p) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-b.max:]...)
		return len(p), nil
	}
	if len(b.buf)+len(p) > b.max {
		drop := len(b.buf) + len(p) - b.max
		copy(b.buf, b.buf[drop:])
		b.buf = b.buf[:len(b.buf)-drop]
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *tailBuffer) String() string {
	return string(b.buf)
}

func (osCommandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	outBuf := &boundedBuffer{max: maxCommandOutputBytes}
	errBuf := &boundedBuffer{max: 256 * 1024}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	return outBuf.buf, errBuf.buf, err
}

// Server serves one bundled plugin's MCP tools over line-delimited JSON-RPC stdio.
type Server struct {
	byName  map[string]ToolDef
	name    string
	version string
	tools   []ToolDef
}

// NewServer constructs a bundled MCP stdio server for the provided tool set.
func NewServer(name, version string, tools []ToolDef) *Server {
	if strings.TrimSpace(version) == "" {
		version = "1.0.0"
	}
	byName := make(map[string]ToolDef, len(tools))
	copied := make([]ToolDef, 0, len(tools))
	for _, t := range tools {
		byName[t.Name] = t
		copied = append(copied, t)
	}
	return &Server{
		name:    name,
		version: version,
		tools:   copied,
		byName:  byName,
	}
}

// Tools returns a shallow copy of the registered tool definitions.
func (s *Server) Tools() []ToolDef {
	out := make([]ToolDef, len(s.tools))
	copy(out, s.tools)
	return out
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
}

type rpcError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

// Serve processes newline-delimited JSON-RPC 2.0 requests from in until EOF or ctx cancellation.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRPCBytes)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			continue
		}
		// JSON-RPC notification (no id): handle silently without writing a response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    s.name,
					"version": s.version,
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.tools},
		}
	case "tools/call":
		var params struct {
			Arguments map[string]any `json:"arguments"`
			Name      string         `json:"name"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
			}
		}
		tool, ok := s.byName[strings.TrimSpace(params.Name)]
		if !ok {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("unknown tool %q", params.Name)},
			}
		}
		args := params.Arguments
		if args == nil {
			args = map[string]any{}
		}
		payload, err := tool.Handler(ctx, args)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{
						{"type": "text", "text": err.Error()},
					},
				},
			}
		}
		raw, mErr := json.MarshalIndent(payload, "", "  ")
		if mErr != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]any{
						{"type": "text", "text": fmt.Sprintf("encode tool output: %v", mErr)},
					},
				},
			}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": false,
				"content": []map[string]any{
					{"type": "text", "text": string(raw)},
				},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func boolPtr(v bool) *bool { return &v }

func stringArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func boolArg(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	b, ok := v.(bool)
	if !ok {
		return def
	}
	return b
}

func intArg(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return def
	}
}

func stringSliceArg(args map[string]any, key string) []string {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func truncateOutput(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "\n...[truncated]"
}
