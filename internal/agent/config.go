// Package agent implements the cross-platform outbound graft-agent runtime:
// device pairing, SSE + POST tunnel to graft-console, local config/token storage,
// cancellation handling, and an adapter over internal/tools.Executor.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dervgen/graft-client/internal/atomicfile"
	"github.com/dervgen/graft-client/protocol"
)

// ProjectConfig registers a local repository exposed to graft-console strictly by alias.
type ProjectConfig struct {
	Alias            string `json:"alias"`
	Path             string `json:"path"`
	DefaultMode      string `json:"default_mode"`
	CheckoutStrategy string `json:"checkout_strategy,omitempty"` // "clone" (default) | "direct"
}

// Config stores local graft-agent settings and sandbox ceilings.
// graft-console can never escalate beyond values configured here.
type Config struct {
	ConsoleURL         string                     `json:"console_url"`
	AgentID            string                     `json:"agent_id,omitempty"`
	AgentName          string                     `json:"agent_name"`
	DataDir            string                     `json:"data_dir,omitempty"`
	MaxMode            string                     `json:"max_mode"`
	AllowUnsandboxed   bool                       `json:"allow_unsandboxed_exec,omitempty"`
	MaxExecConcurrency int                        `json:"max_exec_concurrency,omitempty"`
	Capabilities       protocol.AgentCapabilities `json:"capabilities"`
	AllowedCommands    []string                   `json:"allowed_commands,omitempty"`
	Projects           []ProjectConfig            `json:"projects,omitempty"`
	Labels             []string                   `json:"labels,omitempty"`
	TokenFile          string                     `json:"token_file,omitempty"`
}

// DefaultConfigDir returns the OS-appropriate config directory for graft-agent.
func DefaultConfigDir() string {
	if runtime.GOOS == "windows" {
		if base := strings.TrimSpace(os.Getenv("APPDATA")); base != "" {
			return filepath.Join(base, "graft-agent")
		}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "graft-agent")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".graft-agent"
	}
	return filepath.Join(home, ".graft-agent")
}

// DefaultConfigPath returns the default path to agent.json.
func DefaultConfigPath() string {
	return filepath.Join(DefaultConfigDir(), "agent.json")
}

// DefaultDataDir returns the default workspace/state directory for graft-agent.
func DefaultDataDir() string {
	if runtime.GOOS == "windows" {
		if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
			return filepath.Join(base, "graft-agent")
		}
	}
	return filepath.Join(DefaultConfigDir(), "data")
}

// DefaultConfig builds conservative defaults for a new local graft-agent.
func DefaultConfig() Config {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = runtime.GOOS + "-agent"
	}
	return Config{
		AgentName:          host,
		DataDir:            DefaultDataDir(),
		MaxMode:            "exec",
		MaxExecConcurrency: 2,
		Capabilities: protocol.AgentCapabilities{
			AllowFork:        true,
			AllowGitHub:      true,
			AllowGitHubRead:  true,
			AllowGitHubWrite: true,
			AllowInitEnv:     false,
			AllowSSH:         false,
			AllowColab:       false,
			AllowFleet:       true,
		},
		TokenFile: filepath.Join(DefaultConfigDir(), "agent.token"),
	}
}

// LoadConfig reads agent.json from path, returning DefaultConfig if absent.
func LoadConfig(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	}
	raw, err := atomicfile.ReadFileNoFollow(path, 2<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return Config{}, fmt.Errorf("agent: read config %q: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("agent: parse config %q: %w", path, err)
	}
	if cfg.DataDir == "" {
		cfg.DataDir = DefaultDataDir()
	}
	if cfg.TokenFile == "" {
		cfg.TokenFile = filepath.Join(filepath.Dir(path), "agent.token")
	}
	if cfg.MaxMode == "" {
		cfg.MaxMode = "exec"
	}
	return cfg, nil
}

// SaveConfig atomically writes agent.json with 0600 permissions.
func SaveConfig(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		path = DefaultConfigPath()
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(path, raw)
}

// SaveToken persists the gagt1_* device credential with 0600 permissions.
func SaveToken(path, token string) error {
	tok := strings.TrimSpace(token)
	if !strings.HasPrefix(tok, protocol.AgentTokenPrefix) {
		return errors.New("agent: refusing to save malformed agent token")
	}
	return atomicfile.WriteFile0600(path, []byte(tok+"\n"))
}

// LoadToken reads the gagt1_* device credential from disk.
func LoadToken(path string) (string, error) {
	raw, err := atomicfile.ReadFileNoFollow(path, 4096)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(tok, protocol.AgentTokenPrefix) {
		return "", errors.New("agent: stored token is invalid")
	}
	return tok, nil
}

// DeleteToken removes the stored agent credential file.
func DeleteToken(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
