package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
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
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json (used by colab plugin for vault data_dir)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	var srv *pluginsrv.Server
	switch kind {
	case "gdrive":
		srv = pluginsrv.NewGDriveServer(pluginsrv.GDriveOptions{})
	case "gcp":
		srv = pluginsrv.NewGCPServer(pluginsrv.GCPOptions{})
	case "colab":
		var backend pluginsrv.ColabBackend
		dataDir := ""
		if cfg, err := agent.LoadConfig(*cfgPath); err == nil && strings.TrimSpace(cfg.DataDir) != "" {
			dataDir = cfg.DataDir
		} else {
			dataDir = agent.DefaultDataDir()
		}
		if dataDir != "" {
			if st, sErr := remoterun.NewStore(remoterun.StoreConfig{
				DataDir:          dataDir,
				AllowAutoKeyFile: true,
			}); sErr == nil {
				backend = st
			}
		}
		srv = pluginsrv.NewColabServer(pluginsrv.ColabOptions{Backend: backend})
	default:
		return fmt.Errorf("unknown bundled plugin %q (expected gdrive, gcp, or colab)", kind)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx, os.Stdin, os.Stdout)
}
