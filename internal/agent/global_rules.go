package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

// MaxGlobalRulesBytes bounds the user-level ~/.graft-agent/AGENTS.md excerpt
// attached to connector bootstrap context so it never crowds out repo rules.
const MaxGlobalRulesBytes = 2 * 1024

// DefaultGlobalRulesPath returns the user-level AGENTS.md path under ConfigDir.
func DefaultGlobalRulesPath(cfg Config) string {
	if p := strings.TrimSpace(cfg.GlobalRulesPath); p != "" {
		return p
	}
	return filepath.Join(DefaultConfigDir(), "AGENTS.md")
}

// GlobalRulesSummary carries a bounded, non-symlink-followed excerpt of user-level rules.
type GlobalRulesSummary struct {
	Path      string `json:"path"`
	Bytes     int    `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty"`
	Content   string `json:"content"`
}

// LoadGlobalRulesSummary loads ~/.graft-agent/AGENTS.md safely via ReadFileNoFollow.
// Returns (nil, nil) when no user-level AGENTS.md file exists.
func LoadGlobalRulesSummary(cfg Config) (*GlobalRulesSummary, error) {
	p := DefaultGlobalRulesPath(cfg)
	raw, err := atomicfile.ReadFileNoFollow(p, 64*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	content := strings.TrimSpace(string(raw))
	if content == "" {
		return nil, nil
	}
	totalBytes := len(content)
	truncated := false
	if len(content) > MaxGlobalRulesBytes {
		cut := MaxGlobalRulesBytes
		for cut > 0 && !utf8.RuneStart(content[cut]) {
			cut--
		}
		content = content[:cut]
		truncated = true
	}
	return &GlobalRulesSummary{
		Path:      p,
		Bytes:     totalBytes,
		Truncated: truncated,
		Content:   content,
	}, nil
}
