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

func openCLISandboxManagers(cfgPath string) (*agent.SandboxLayout, *agent.WorkdirManager, agent.StorageCapabilities, error) {
	cfg, err := agent.LoadConfig(cfgPath)
	if err != nil {
		return nil, nil, agent.StorageCapabilities{}, fmt.Errorf("load config: %w", err)
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return nil, nil, agent.StorageCapabilities{}, fmt.Errorf("data_dir is empty in config %q", cfgPath)
	}
	layout, err := agent.EnsureSandboxLayout(cfg.DataDir)
	if err != nil {
		return nil, nil, agent.StorageCapabilities{}, err
	}
	snaps, err := agent.NewHeadSnapshotStore(layout)
	if err != nil {
		return nil, nil, agent.StorageCapabilities{}, err
	}
	caps := agent.ProbeStorageCapabilities(layout.Root)
	mgr, err := agent.NewWorkdirManager(layout, snaps, caps)
	if err != nil {
		return nil, nil, agent.StorageCapabilities{}, err
	}
	return layout, mgr, caps, nil
}

func cmdWorkdir(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: graft-agent workdir <list|rm|prune> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list", "ls":
		fs := flag.NewFlagSet("workdir list", flag.ContinueOnError)
		cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
		asJSON := fs.Bool("json", false, "output JSON")
		includeStatus := fs.Bool("status", true, "include live git dirty/unpushed status")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		_, mgr, _, err := openCLISandboxManagers(*cfgPath)
		if err != nil {
			return err
		}
		summaries := mgr.ListWorkdirs(context.Background(), *includeStatus)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(summaries)
		}
		if len(summaries) == 0 {
			fmt.Println("No active workdirs.")
			return nil
		}
		for _, wd := range summaries {
			fmt.Printf("%s  mode=%s  worktrees=%d  ro_mounts=%d  disk=%dB  pinned=%v  purpose=%q\n",
				wd.ID, wd.Mode, len(wd.Worktrees), len(wd.RoMounts), wd.DiskBytes, wd.Pinned, wd.Purpose)
			for _, wt := range wd.Worktrees {
				dirtyStr := "clean"
				if wt.Status != nil && (wt.Status.Dirty || wt.Status.UnpushedCommits > 0) {
					dirtyStr = fmt.Sprintf("dirty=%d unpushed=%d", wt.Status.DirtyFiles, wt.Status.UnpushedCommits)
				}
				fmt.Printf("  - %s (%s) backend=%s branch=%s [%s]\n", wt.Alias, wt.Repo, wt.Backend, wt.Branch, dirtyStr)
			}
		}
		return nil

	case "rm", "delete":
		fs := flag.NewFlagSet("workdir rm", flag.ContinueOnError)
		cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
		force := fs.Bool("force", false, "force delete even if worktrees have uncommitted or unpushed changes")
		keepBranches := fs.Bool("keep-branches", false, "preserve local git branches when deleting worktrees")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: graft-agent workdir rm [--force] [--keep-branches] <workdir_id>")
		}
		wdID := strings.TrimSpace(fs.Arg(0))
		_, mgr, _, err := openCLISandboxManagers(*cfgPath)
		if err != nil {
			return err
		}
		deleted, err := mgr.DeleteWorkdir(context.Background(), wdID, *force, !*keepBranches, nil)
		if err != nil {
			return err
		}
		fmt.Printf("Deleted workdir %s (%d worktrees removed)\n", deleted.ID, len(deleted.Worktrees))
		return nil

	case "prune":
		fs := flag.NewFlagSet("workdir prune", flag.ContinueOnError)
		cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
		scope := fs.String("scope", "expired", "prune scope: expired, merged, clean, or all")
		dryRun := fs.Bool("dry-run", false, "preview reclaimable workdirs and snapshots without deleting")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		_, mgr, _, err := openCLISandboxManagers(*cfgPath)
		if err != nil {
			return err
		}
		normScope := strings.ToLower(strings.TrimSpace(*scope))
		switch normScope {
		case "expired", "merged":
			res, pErr := mgr.PruneWorkdirs(context.Background(), time.Now().UTC(), agent.PruneWorkdirsOptions{
				ExpiredOnly: normScope == "expired",
				MergedOnly:  normScope == "merged",
				DryRun:      *dryRun,
			}, nil)
			if pErr != nil {
				return pErr
			}
			if *asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			fmt.Printf("Pruned %d workdirs, %d old snapshots (reclaimed %d bytes, dry_run=%v)\n",
				len(res.RemovedWorkdirs), len(res.PrunedSnapshots), res.ReclaimedBytes, res.DryRun)
			return nil
		case "clean", "all":
			res, gcErr := mgr.RunTieredGC(context.Background(), time.Now().UTC(), agent.TieredGCOptions{
				DryRun: *dryRun,
			}, nil)
			if gcErr != nil {
				return gcErr
			}
			if *asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			fmt.Printf("Tiered GC: removed=%d workdirs (lru=%d), snapshots=%d, patches_archived=%d, trash_purged=%d, reclaimed=%d bytes, disk_free=%d bytes (dry_run=%v)\n",
				len(res.RemovedWorkdirs), len(res.LRUEvicted), len(res.PrunedSnapshots),
				len(res.ArchivedPatches), len(res.PurgedTrashFiles), res.ReclaimedBytes, res.DiskFreeBytes, res.DryRun)
			return nil
		default:
			return fmt.Errorf("unsupported prune scope %q (expected expired, merged, clean, or all)", *scope)
		}

	default:
		return fmt.Errorf("unknown workdir subcommand %q (expected list, rm, or prune)", sub)
	}
}

func cmdStorage(args []string) error {
	if len(args) == 0 || args[0] != "probe" {
		return fmt.Errorf("usage: graft-agent storage probe [--config=...] [--json]")
	}
	fs := flag.NewFlagSet("storage probe", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "config file path")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	layout, _, caps, err := openCLISandboxManagers(*cfgPath)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"sandbox_root": layout.Root,
			"capabilities": caps,
		})
	}
	fmt.Printf("Sandbox root:   %s\n", layout.Root)
	fmt.Printf("Default backend: %s\n", caps.DefaultBackend)
	fmt.Printf("Reflink CoW:    %v", caps.ReflinkSupported)
	if caps.ReflinkError != "" {
		fmt.Printf(" (%s)", caps.ReflinkError)
	}
	fmt.Println()
	fmt.Printf("bwrap Overlay:  %v", caps.BwrapOverlaySupported)
	if caps.BwrapOverlayError != "" {
		fmt.Printf(" (%s)", caps.BwrapOverlayError)
	}
	fmt.Println()
	fmt.Printf("Probe duration: %dms\n", caps.ProbeDurationMS)
	return nil
}
