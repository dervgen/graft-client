package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
)

type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }
func (f *stringListFlag) Set(v string) error {
	*f = append(*f, v)
	return nil
}

func cmdAction(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: graft-agent action <list|inspect|trust|revoke|validate> [flags]")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list":
		return cmdActionList(rest)
	case "inspect":
		return cmdActionInspect(rest)
	case "trust":
		return cmdActionTrust(rest)
	case "revoke":
		return cmdActionRevoke(rest)
	case "validate":
		return cmdActionValidate(rest)
	default:
		return fmt.Errorf("unknown action subcommand %q (expected list, inspect, trust, revoke, or validate)", sub)
	}
}

func openActionRegistryAndTrust(cfgPath string) (agent.Config, *workspace.Registry, *agent.ActionTrustStore, error) {
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return agent.Config{}, nil, nil, err
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	reg, err := workspace.NewPersistentRegistry(filepath.Join(stateDir, "workspaces.json"))
	if err != nil {
		return cfg, nil, nil, err
	}
	ts, err := agent.NewActionTrustStore(cfg.DataDir)
	if err != nil {
		return cfg, reg, nil, err
	}
	return cfg, reg, ts, nil
}

func cmdActionList(args []string) error {
	fs := flag.NewFlagSet("action list", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	wsID := fs.String("workspace", "", "Optional workspace_id to include repository playbooks")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, reg, ts, err := openActionRegistryAndTrust(*cfgPath)
	if err != nil {
		return err
	}
	exts, extErrs := agent.LoadHostExtensions(cfg.DataDir)
	pins := ts.ListPins()

	type actionListEntry struct {
		ActionID    string `json:"action_id"`
		Source      string `json:"source"`
		Category    string `json:"category"`
		RiskTier    string `json:"risk_tier"`
		TrustStatus string `json:"trust_status"`
		Detail      string `json:"detail,omitempty"`
	}
	var entries []actionListEntry
	for _, ext := range exts {
		entries = append(entries, actionListEntry{
			ActionID:    "host:" + ext.ID,
			Source:      "host_extension",
			Category:    ext.Category,
			RiskTier:    ext.RiskTier,
			TrustStatus: "trusted",
			Detail:      ext.Description,
		})
	}
	if strings.TrimSpace(*wsID) != "" {
		ws, wsErr := reg.Get(strings.TrimSpace(*wsID))
		if wsErr != nil {
			return wsErr
		}
		pbs, _ := tools.LoadRepoPlaybooks(ws.Root)
		for _, pb := range pbs {
			status := "orchestrated"
			tier := "A"
			if pb.Execution.Kind == "repo_script" {
				status = "untrusted"
				tier = "B"
				if pin, ok := ts.GetPin(ws.Root, ws.Repo, pb.ID); ok {
					tier = pin.RiskTier
					schemaOK := pin.ArgsSchemaSHA256 == "" || strings.EqualFold(tools.CanonicalArgsSchemaSHA256(pb.Execution.ArgsSchema), pin.ArgsSchemaSHA256)
					if liveSHA, _, sErr := tools.ComputeWorkspaceScriptSHA256(ws.Root, pin.ScriptRelPath); sErr == nil && strings.EqualFold(liveSHA, pin.SHA256) && schemaOK {
						status = "trusted"
					} else {
						status = "hash_mismatch"
					}
				}
			}
			entries = append(entries, actionListEntry{
				ActionID:    "repo:" + pb.ID,
				Source:      "repo_playbook",
				Category:    pb.Category,
				RiskTier:    tier,
				TrustStatus: status,
				Detail:      pb.Summary,
			})
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"actions":          entries,
			"pins":             pins,
			"extension_errors": extErrs,
		})
	}
	for _, e := range entries {
		fmt.Printf("%-24s source=%-14s tier=%s status=%-13s %s\n", e.ActionID, e.Source, e.RiskTier, e.TrustStatus, e.Detail)
	}
	for _, ee := range extErrs {
		fmt.Fprintf(os.Stderr, "warning: skipped invalid extension %s: %s\n", ee.Path, ee.Error)
	}
	return nil
}

func cmdActionInspect(args []string) error {
	fs := flag.NewFlagSet("action inspect", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	wsID := fs.String("workspace", "", "Workspace ID (for repo playbooks)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: graft-agent action inspect <action_id> [--workspace <id>] [--config <path>]")
	}
	rawID := strings.TrimSpace(fs.Arg(0))
	cfg, reg, ts, err := openActionRegistryAndTrust(*cfgPath)
	if err != nil {
		return err
	}
	cleanID := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(rawID), "host:"), "repo:")

	if !strings.HasPrefix(strings.ToLower(rawID), "repo:") {
		exts, _ := agent.LoadHostExtensions(cfg.DataDir)
		for _, ext := range exts {
			if ext.ID == cleanID {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(ext)
			}
		}
	}
	if strings.TrimSpace(*wsID) == "" {
		return fmt.Errorf("action %q not found in host extensions; pass --workspace <id> to inspect a repo playbook", rawID)
	}
	ws, err := reg.Get(strings.TrimSpace(*wsID))
	if err != nil {
		return err
	}
	pbs, _ := tools.LoadRepoPlaybooks(ws.Root)
	for _, pb := range pbs {
		if pb.ID != cleanID {
			continue
		}
		out := map[string]any{
			"workspace_id": ws.ID,
			"playbook":     pb,
		}
		if pb.Execution.Kind == "repo_script" {
			shaHex, scriptRaw, sErr := tools.ComputeWorkspaceScriptSHA256(ws.Root, pb.Execution.Script)
			if sErr != nil {
				out["script_error"] = sErr.Error()
			} else {
				out["live_sha256"] = shaHex
				out["script_source"] = string(scriptRaw)
			}
			if pin, ok := ts.GetPin(ws.Root, ws.Repo, pb.ID); ok {
				out["trust_pin"] = pin
			}
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	return fmt.Errorf("action %q not found in workspace %q", rawID, ws.ID)
}

func cmdActionTrust(args []string) error {
	fs := flag.NewFlagSet("action trust", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	tier := fs.String("tier", "B", "Risk tier (A, B, or C)")
	network := fs.String("network", "offline", "Network mode (offline or host)")
	defaultDryRun := fs.Bool("default-dry-run", true, "Default dry_run=true when omitted")
	var secretEnvFlags stringListFlag
	fs.Var(&secretEnvFlags, "secret-env", "Secret env mapping CHILD_VAR=HOST_VAR (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("usage: graft-agent action trust <workspace_id> <action_id> [--tier B|C] [--network offline|host] [--secret-env K=HOST_VAR]")
	}
	wsID := strings.TrimSpace(fs.Arg(0))
	actionID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fs.Arg(1))), "repo:")

	_, reg, ts, err := openActionRegistryAndTrust(*cfgPath)
	if err != nil {
		return err
	}
	ws, err := reg.Get(wsID)
	if err != nil {
		return err
	}
	pbs, _ := tools.LoadRepoPlaybooks(ws.Root)
	var target *tools.RepoPlaybook
	for i := range pbs {
		if pbs[i].ID == actionID {
			target = &pbs[i]
			break
		}
	}
	if target == nil {
		return fmt.Errorf("repo playbook %q not found in workspace %q (.agents/graft.json)", actionID, wsID)
	}
	if target.Execution.Kind != "repo_script" {
		return fmt.Errorf("playbook %q has kind %q and does not require script trust pinning", actionID, target.Execution.Kind)
	}
	secretEnv := make(map[string]string, len(secretEnvFlags))
	for _, kv := range secretEnvFlags {
		ck, hk, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(ck) == "" || strings.TrimSpace(hk) == "" {
			return fmt.Errorf("invalid --secret-env %q (expected CHILD_VAR=HOST_VAR)", kv)
		}
		secretEnv[strings.TrimSpace(ck)] = strings.TrimSpace(hk)
	}

	pin, err := ts.TrustAction(agent.TrustActionInput{
		ArgsSchema:    target.Execution.ArgsSchema,
		RepoKey:       ws.Repo,
		WorkspaceRoot: ws.Root,
		ActionID:      actionID,
		Category:      target.Category,
		ScriptRelPath: target.Execution.Script,
		Interpreter:   target.Execution.Interpreter,
		RiskTier:      *tier,
		DefaultDryRun: *defaultDryRun,
		Network:       *network,
		SecretEnv:     secretEnv,
		PinnedBy:      "cli:local",
	})
	if err != nil {
		return err
	}
	fmt.Printf("Trusted repo:%s (workspace=%s script=%s sha256=%s tier=%s network=%s)\n",
		pin.ActionID, wsID, pin.ScriptRelPath, pin.SHA256[:12], pin.RiskTier, pin.Network)
	return nil
}

func cmdActionRevoke(args []string) error {
	fs := flag.NewFlagSet("action revoke", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("usage: graft-agent action revoke <workspace_id> <action_id> [--config <path>]")
	}
	wsID := strings.TrimSpace(fs.Arg(0))
	actionID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fs.Arg(1))), "repo:")

	_, reg, ts, err := openActionRegistryAndTrust(*cfgPath)
	if err != nil {
		return err
	}
	ws, err := reg.Get(wsID)
	if err != nil {
		return err
	}
	removed, err := ts.RevokeAction(ws.Root, ws.Repo, actionID)
	if err != nil {
		return err
	}
	if !removed {
		fmt.Printf("No active trust pin found for repo:%s in workspace %s\n", actionID, wsID)
		return nil
	}
	fmt.Printf("Revoked trust pin for repo:%s in workspace %s\n", actionID, wsID)
	return nil
}

func cmdActionValidate(args []string) error {
	fs := flag.NewFlagSet("action validate", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, reg, ts, err := openActionRegistryAndTrust(*cfgPath)
	if err != nil {
		return err
	}
	exts, extErrs := agent.LoadHostExtensions(cfg.DataDir)
	var problems []string
	for _, ee := range extErrs {
		problems = append(problems, fmt.Sprintf("extension %s: %s", ee.Path, ee.Error))
	}
	for _, pin := range ts.ListPins() {
		liveSHA, _, sErr := tools.ComputeWorkspaceScriptSHA256(pin.WorkspaceRoot, pin.ScriptRelPath)
		if sErr != nil {
			problems = append(problems, fmt.Sprintf("pin %s (%s): %v", pin.ActionID, pin.ScriptRelPath, sErr))
		} else if !strings.EqualFold(liveSHA, pin.SHA256) {
			problems = append(problems, fmt.Sprintf("pin %s (%s): SHA-256 mismatch (live=%s pinned=%s)", pin.ActionID, pin.ScriptRelPath, liveSHA[:12], pin.SHA256[:12]))
		}
	}
	for _, ws := range reg.List() {
		_, _ = tools.LoadRepoPlaybooks(ws.Root)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "INVALID:", p)
		}
		return fmt.Errorf("action validation found %d issue(s)", len(problems))
	}
	fmt.Printf("actions OK: extensions=%d pins=%d\n", len(exts), len(ts.ListPins()))
	return nil
}
