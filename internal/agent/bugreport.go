package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/dervgen/graft-common/atomicfile"
	"github.com/dervgen/graft-common/telemetry"
)

const bugreportMaxLogLines = 200

var (
	bugTokenPattern = regexp.MustCompile(`(?i)\b(gagt1_|gplg1_|gkey1_|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|sk-|bearer\s+)[a-zA-Z0-9._-]{6,}`)
)

// BugreportInput supplies local state used to build a redacted diagnostic report.
type BugreportInput struct {
	Config        Config
	ClientVersion string
	SandboxTier   string
	Netcheck      *NetcheckReport
	Warnings      []string
	RecentCalls   []OperationRecord
	LogPath       string
	IncidentsPath string
	Dependencies  map[string]any
	ExtraSecrets  []string
	OutPath       string
}

// BugreportResult contains the generated report identifier and sanitized report body.
type BugreportResult struct {
	ReportID string
	Content  string
	OutPath  string
}

func scrubBugText(raw string, homeDir string, red *telemetry.Redactor) string {
	s := raw
	if red != nil {
		s = red.RedactString(s)
	}
	if homeDir != "" {
		s = strings.ReplaceAll(s, homeDir, "~")
		slashed := filepath.ToSlash(homeDir)
		if slashed != homeDir {
			s = strings.ReplaceAll(s, slashed, "~")
		}
	}
	return bugTokenPattern.ReplaceAllString(s, "[REDACTED_TOKEN]")
}

func redactConfigForBugreport(cfg Config) map[string]any {
	pluginSummary := make(map[string]map[string]any, len(cfg.Plugins))
	for name, pc := range cfg.Plugins {
		pluginSummary[name] = map[string]any{
			"enabled":    pc.Enabled,
			"transport":  pc.Transport,
			"env_keys":   len(pc.Env),
			"secret_ref": len(pc.SecretEnv) + len(pc.SecretHeaderEnv),
		}
	}
	return map[string]any{
		"agent_id":           cfg.AgentID,
		"agent_name":         cfg.AgentName,
		"console_url":        cfg.ConsoleURL,
		"max_mode":           cfg.MaxMode,
		"allow_unsandboxed":  cfg.AllowUnsandboxed,
		"command_profiles":   cfg.CommandProfiles,
		"capabilities":       cfg.Capabilities,
		"labels":             cfg.Labels,
		"projects_count":     len(cfg.Projects),
		"allowed_roots_cnt":  len(cfg.AllowedRoots),
		"permissions_count":  len(cfg.Permissions),
		"plugins":            pluginSummary,
		"log_level":          cfg.Logging.Level,
		"log_retention_days": cfg.Logging.RetentionDays,
	}
}

func tailLogLines(path string, maxLines int) []string {
	if strings.TrimSpace(path) == "" || maxLines <= 0 {
		return nil
	}
	data, err := atomicfile.ReadFileNoFollow(path, 2<<20)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}

// GenerateBugreport builds a double-redacted diagnostic bundle and optionally writes it with 0600 mode.
func GenerateBugreport(in BugreportInput) (BugreportResult, error) {
	var randBuf [4]byte
	if _, err := rand.Read(randBuf[:]); err != nil {
		return BugreportResult{}, err
	}
	now := time.Now().UTC()
	id := fmt.Sprintf("BUG-%s-%s", now.Format("20060102"), hex.EncodeToString(randBuf[:]))

	red := telemetry.NewRedactor()
	for _, s := range in.ExtraSecrets {
		if strings.TrimSpace(s) != "" {
			red.RegisterSecret(s)
		}
	}
	homeDir, _ := os.UserHomeDir()

	var b strings.Builder
	fmt.Fprintf(&b, "report_id=%s\n", id)
	fmt.Fprintf(&b, "generated_at=%s\n", now.Format(time.RFC3339))
	fmt.Fprintf(&b, "os=%s/%s version=%s sandbox_tier=%s\n", runtime.GOOS, runtime.GOARCH, in.ClientVersion, in.SandboxTier)
	if len(in.Warnings) > 0 {
		fmt.Fprintf(&b, "health_warnings=%s\n", strings.Join(in.Warnings, ","))
	} else {
		b.WriteString("health_warnings=none\n")
	}

	b.WriteString("\n[config_redacted]\n")
	cfgRaw, _ := json.MarshalIndent(redactConfigForBugreport(in.Config), "", "  ")
	b.WriteString(scrubBugText(string(cfgRaw), homeDir, red))
	b.WriteByte('\n')

	if in.Netcheck != nil {
		b.WriteString("\n[netcheck]\n")
		b.WriteString(scrubBugText(FormatNetcheck(*in.Netcheck), homeDir, red))
	}

	b.WriteString("\n[recent_calls_metadata]\n")
	if len(in.RecentCalls) == 0 {
		b.WriteString("(none)\n")
	} else {
		limit := min(len(in.RecentCalls), 20)
		for _, rec := range in.RecentCalls[:limit] {
			fmt.Fprintf(&b, "ts=%s event=%s call_id=%s tool=%s status=%s error_code=%s\n",
				rec.Timestamp.UTC().Format(time.RFC3339), rec.Event, rec.CallID, rec.Tool, rec.Status, rec.ErrorCode)
		}
	}

	if len(in.Dependencies) > 0 {
		b.WriteString("\n[dependencies_summary]\n")
		depRaw, _ := json.MarshalIndent(in.Dependencies, "", "  ")
		b.WriteString(scrubBugText(string(depRaw), homeDir, red))
		b.WriteByte('\n')
	}

	if in.IncidentsPath != "" {
		b.WriteString("\n[incidents_tail_redacted]\n")
		incLines := tailLogLines(in.IncidentsPath, 50)
		if len(incLines) == 0 {
			b.WriteString("(none)\n")
		} else {
			for _, line := range incLines {
				b.WriteString(scrubBugText(line, homeDir, red))
				b.WriteByte('\n')
			}
		}
	}

	b.WriteString("\n[agent_log_tail_redacted]\n")
	lines := tailLogLines(in.LogPath, bugreportMaxLogLines)
	if len(lines) == 0 {
		b.WriteString("(no readable log lines)\n")
	} else {
		for _, line := range lines {
			b.WriteString(scrubBugText(line, homeDir, red))
			b.WriteByte('\n')
		}
	}

	content := b.String()
	outPath := strings.TrimSpace(in.OutPath)
	if outPath != "" {
		if err := atomicfile.WriteFile0600(outPath, []byte(content)); err != nil {
			return BugreportResult{}, fmt.Errorf("write bugreport %q: %w", outPath, err)
		}
	}
	return BugreportResult{ReportID: id, Content: content, OutPath: outPath}, nil
}
