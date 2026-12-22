package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

func cmdProposals(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	switch sub {
	case "list":
		return cmdProposalsList(rest)
	case "approve":
		return cmdProposalsDecide(true, rest)
	case "reject":
		return cmdProposalsDecide(false, rest)
	default:
		return fmt.Errorf("usage: graft-agent proposals <list|approve|reject> [flags] [proposal_id]")
	}
}

func cmdProposalsList(args []string) error {
	fs := flag.NewFlagSet("proposals list", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	showAll := fs.Bool("all", false, "Show approved/rejected/expired proposals as well as pending")
	asJSON := fs.Bool("json", false, "Print raw JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	tok, err := agent.LoadToken(cfg.TokenFile)
	if err != nil {
		return fmt.Errorf("load agent token: %w (run `graft-agent login` first)", err)
	}
	statusFilter := "pending"
	if *showAll {
		statusFilter = ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	items, err := agent.FetchAgentProposals(ctx, cfg.ConsoleURL, tok, statusFilter)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"proposals": items})
	}
	if len(items) == 0 {
		fmt.Println("No config proposals found.")
		return nil
	}
	for _, p := range items {
		fmt.Printf("%s  [%s] tier=%d base_rev=%d expires=%s\n", p.ID, p.Status, p.RiskTier, p.BaseRevision, p.ExpiresAt.UTC().Format(time.RFC3339))
		if p.Reason != "" {
			fmt.Printf("  reason: %s\n", p.Reason)
		}
		for _, d := range p.Diff {
			rr := ""
			if d.RestartRequired {
				rr = " [restart_required]"
			}
			fmt.Printf("  - %s (%s): %v -> %v%s\n", d.Path, d.Classification, d.Before, d.After, rr)
		}
		fmt.Printf("  approve_url: %s\n", p.ApproveURL)
	}
	return nil
}

func cmdProposalsDecide(approve bool, args []string) error {
	verb := "reject"
	if approve {
		verb = "approve"
	}
	fs := flag.NewFlagSet("proposals "+verb, flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	tokFile := fs.String("token-file", "", "Path to file containing operator bearer token (or set GRAFT_OPERATOR_TOKEN)")
	openBrowser := fs.Bool("open", false, "Open the browser out-of-band approval URL if no operator token is supplied")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: graft-agent proposals %s [--config path] [--token-file path | --open] <proposal_id>", verb)
	}
	pid := strings.TrimSpace(fs.Arg(0))
	if err := agent.ValidateProposalID(pid); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	opTok := strings.TrimSpace(os.Getenv("GRAFT_OPERATOR_TOKEN"))
	if opTok == "" && strings.TrimSpace(*tokFile) != "" {
		raw, rErr := os.ReadFile(strings.TrimSpace(*tokFile))
		if rErr != nil {
			return fmt.Errorf("read operator token file: %w", rErr)
		}
		opTok = strings.TrimSpace(string(raw))
	}
	if opTok == "" {
		approveURL := agent.ProposalApproveURL(cfg.ConsoleURL, pid)
		fmt.Printf("No operator token supplied; complete out-of-band %s in your browser:\n%s\n", verb, approveURL)
		if *openBrowser {
			if oErr := agent.OpenBrowser(approveURL); oErr != nil {
				fmt.Fprintf(os.Stderr, "warning: could not launch browser: %v\n", oErr)
			}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := agent.DecideProposalWithOperatorToken(ctx, cfg.ConsoleURL, opTok, pid, approve)
	if err != nil {
		return err
	}
	fmt.Printf("Proposal %s -> %s\n", res.ID, res.Status)
	return nil
}
