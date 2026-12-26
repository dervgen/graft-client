package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-client/internal/pluginsrv"
	"github.com/dervgen/graft-client/internal/remoterun"
)

func cmdPluginServe(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: graft-agent plugin-serve <gdrive|gcp|colab> [--config path]")
	}
	kind := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("plugin-serve", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json (used for data_dir, cloud templates, and cloud_leases ledger)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	resolveDataDir := func() string {
		if cfg, err := agent.LoadConfig(*cfgPath); err == nil && strings.TrimSpace(cfg.DataDir) != "" {
			return cfg.DataDir
		}
		return agent.DefaultDataDir()
	}

	var (
		srv         *pluginsrv.Server
		leaseLedger *remoterun.SQLiteCloudLeaseStore
	)
	if kind == "gcp" || kind == "colab" {
		if dataDir := resolveDataDir(); dataDir != "" {
			if ls, lErr := remoterun.OpenSQLiteCloudLeaseStore(filepath.Join(dataDir, "logs", "agent.db")); lErr == nil {
				leaseLedger = ls
				defer func() { _ = ls.Close() }()
			}
		}
	}

	switch kind {
	case "gdrive":
		srv = pluginsrv.NewGDriveServer(pluginsrv.GDriveOptions{})
	case "gcp":
		srv = pluginsrv.NewGCPServer(pluginsrv.GCPOptions{
			DataDir:     resolveDataDir(),
			LeaseLedger: leaseLedger,
		})
	case "colab":
		var backend pluginsrv.ColabBackend
		if dataDir := resolveDataDir(); dataDir != "" {
			if st, sErr := remoterun.NewStore(remoterun.StoreConfig{
				DataDir:          dataDir,
				AllowAutoKeyFile: true,
			}); sErr == nil {
				backend = st
			}
		}
		srv = pluginsrv.NewColabServer(pluginsrv.ColabOptions{
			Backend:     backend,
			LeaseLedger: leaseLedger,
		})
	default:
		return fmt.Errorf("unknown bundled plugin %q (expected gdrive, gcp, or colab)", kind)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx, os.Stdin, os.Stdout)
}
