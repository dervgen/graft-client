package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

func cmdHistory(args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	limit := fs.Int("limit", 50, "Max operation records to return")
	view := fs.String("view", "ops", "Audit view (ops|sessions|commands|files|prs)")
	tool := fs.String("tool", "", "Filter by tool or event name")
	status := fs.String("status", "", "Filter by status (ok|completed|error|killed|submitted|updated|merged)")
	sessionID := fs.String("session", "", "Filter by session_id")
	workspaceID := fs.String("workspace", "", "Filter by workspace_id")
	repo := fs.String("repo", "", "Filter by repo")
	pathFilter := fs.String("path", "", "Filter file accesses by path substring")
	accessKind := fs.String("kind", "", "Filter file accesses by kind (read|write|edit|move|delete|search|git)")
	query := fs.String("q", "", "Substring search query")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	clear := fs.Bool("clear", false, "Clear local operation history")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	existingTok, _ := agent.LoadToken(cfg.TokenFile)
	act, _, err := openActivity(cfg, existingTok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
	if *clear {
		if err := act.ClearOperations(); err != nil {
			return err
		}
		fmt.Printf("Cleared local operation history in %s\n", act.DBPath())
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(*view)) {
	case "sessions":
		items, total, err := act.QuerySessions(agent.SessionFilter{
			Limit: *limit, WorkspaceID: *workspaceID, Repo: *repo, Status: *status,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"sessions": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No session records found (%s).\n", act.DBPath())
			return nil
		}
		for _, s := range items {
			fmt.Printf("%s  %-16s  %-16s  ops=%-3d cmd=%-3d files=%-3d prs=%-2d  %s\n",
				s.LastActiveAt.UTC().Format(time.RFC3339), s.SessionID, s.Repo, s.OpCount, s.CmdCount, s.FileCount, s.PRCount, s.Branch)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "commands":
		items, total, err := act.QueryCommands(agent.CommandFilter{
			Limit: *limit, SessionID: *sessionID, WorkspaceID: *workspaceID, Status: *status, Query: *query,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"commands": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No command records found (%s).\n", act.DBPath())
			return nil
		}
		for _, c := range items {
			fmt.Printf("%s  %-8s  exit=%-3d  %4dms  %-10s  %s\n",
				c.FinishedAt.UTC().Format(time.RFC3339), c.Status, c.ExitCode, c.DurationMS, c.Runner, c.ArgvPreview)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "files":
		items, total, err := act.QueryFileAccesses(agent.FileAccessFilter{
			Limit: *limit, SessionID: *sessionID, WorkspaceID: *workspaceID, Path: *pathFilter, AccessKind: *accessKind,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"files": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No file access records found (%s).\n", act.DBPath())
			return nil
		}
		for _, f := range items {
			fmt.Printf("%s  %-6s  %-16s  %s\n",
				f.CreatedAt.UTC().Format(time.RFC3339), f.AccessKind, f.SessionID, f.Path)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "prs":
		items, total, err := act.QueryPullRequests(agent.PRFilter{
			Limit: *limit, SessionID: *sessionID, WorkspaceID: *workspaceID, Repo: *repo, Status: *status,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"pull_requests": items, "total": total, "db_path": act.DBPath()})
		}
		if len(items) == 0 {
			fmt.Printf("No pull request records found (%s).\n", act.DBPath())
			return nil
		}
		for _, pr := range items {
			fmt.Printf("%s  %-9s  #%-4d  %-20s  %s  %s\n",
				pr.UpdatedAt.UTC().Format(time.RFC3339), pr.Status, pr.PRNumber, pr.Repo, pr.Branch, pr.PRURL)
		}
		fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
		return nil
	case "ops", "":
	default:
		return fmt.Errorf("unknown --view %q (expected ops|sessions|commands|files|prs)", *view)
	}
	items, total, err := act.QueryOperations(agent.OperationFilter{
		Limit:     *limit,
		Tool:      *tool,
		Status:    *status,
		SessionID: *sessionID,
		Query:     *query,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"operations": items,
			"total":      total,
			"path":       act.OperationsPath(),
			"db_path":    act.DBPath(),
		})
	}
	if len(items) == 0 {
		fmt.Printf("No operation records found (%s).\n", act.DBPath())
		return nil
	}
	for _, op := range items {
		label := op.Event
		if op.Tool != "" {
			label = op.Event + ":" + op.Tool
		}
		detail := op.ArgvPreview
		if detail == "" {
			detail = op.Action
		}
		if op.ErrorCode != "" {
			detail = op.ErrorCode + " " + detail
		}
		fmt.Printf("%s  %-10s  %-26s  %4dms  %s\n",
			op.Timestamp.UTC().Format(time.RFC3339),
			op.Status,
			label,
			op.DurationMS,
			strings.TrimSpace(detail),
		)
	}
	fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.DBPath())
	return nil
}

func formatLogEntryText(e agent.LogEntry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %-5s  %s", e.Time.UTC().Format(time.RFC3339), e.Level, e.Msg)
	if len(e.Attrs) > 0 {
		if raw, err := json.Marshal(e.Attrs); err == nil {
			b.WriteString("  ")
			b.Write(raw)
		}
	}
	return b.String()
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	lines := fs.Int("lines", 100, "Number of recent log entries to show")
	level := fs.String("level", "", "Minimum log level (debug|info|warn|error)")
	query := fs.String("q", "", "Substring search query")
	follow := fs.Bool("follow", false, "Stream newly appended log entries")
	asJSON := fs.Bool("json", false, "Emit JSON output")
	clear := fs.Bool("clear", false, "Clear local structured log files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	existingTok, _ := agent.LoadToken(cfg.TokenFile)
	act, _, err := openActivity(cfg, existingTok)
	if err != nil {
		return err
	}
	defer func() { _ = act.Close() }()
	if *clear {
		if err := act.ClearLogs(); err != nil {
			return err
		}
		fmt.Printf("Cleared local agent logs in %s\n", act.LogPath())
		return nil
	}
	items, total, err := act.QueryLogs(agent.LogFilter{
		Limit: *lines,
		Level: *level,
		Query: *query,
	})
	if err != nil {
		return err
	}
	if *asJSON && !*follow {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"logs":  items,
			"total": total,
			"path":  act.LogPath(),
		})
	}
	// Print chronological order for log reading.
	for i := len(items) - 1; i >= 0; i-- {
		if *asJSON {
			if err := json.NewEncoder(os.Stdout).Encode(items[i]); err != nil {
				return err
			}
		} else {
			fmt.Println(formatLogEntryText(items[i]))
		}
	}
	if !*follow {
		if len(items) == 0 {
			fmt.Printf("No log entries found (%s).\n", act.LogPath())
		} else {
			fmt.Printf("(%d shown / %d total — %s)\n", len(items), total, act.LogPath())
		}
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var encodeErr error
	err = act.FollowLogs(ctx, *level, *query, func(e agent.LogEntry) {
		if encodeErr != nil {
			return
		}
		if *asJSON {
			if encErr := json.NewEncoder(os.Stdout).Encode(e); encErr != nil {
				encodeErr = encErr
				stop()
			}
		} else {
			fmt.Println(formatLogEntryText(e))
		}
	})
	if encodeErr != nil {
		return encodeErr
	}
	return err
}
