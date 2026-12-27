package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
)

func requestDaemonUpdateAction(cfg agent.Config, apply bool) error {
	info, err := agent.ReadDaemonRuntimeInfo(filepath.Join(cfg.DataDir, "state"))
	if err != nil {
		return fmt.Errorf("daemon not running (%w); omit --now to update directly", err)
	}
	path := "/local/v1/update/check"
	if apply {
		path = "/local/v1/update/apply"
	}
	var (
		client   *http.Client
		endpoint string
		authHdr  string
	)
	if info.Addr != "" && info.Token != "" {
		client = &http.Client{Timeout: 5 * time.Second}
		endpoint = "http://" + info.Addr + path
		authHdr = "Bearer " + info.Token
	} else if info.Socket != "" {
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		client = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", info.Socket)
				},
			},
		}
		endpoint = "http://localhost" + path
	} else {
		return fmt.Errorf("daemon pid=%d has no reachable LocalAPI endpoint", info.PID)
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("daemon rejected update request (HTTP %d)", resp.StatusCode)
	}
	fmt.Printf("Requested update %s on daemon pid=%d\n", map[bool]string{true: "apply", false: "check"}[apply], info.PID)
	return nil
}

func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	track := fs.String("track", "", "Release track (stable|canary; defaults to config)")
	checkOnly := fs.Bool("check", false, "Check for updates without replacing the binary")
	showStatus := fs.Bool("status", false, "Show persisted auto-update state without network calls")
	triggerNow := fs.Bool("now", false, "Ask running graft-agent daemon to check/apply immediately")
	doRollback := fs.Bool("rollback", false, "Restore previous backup binary (.old) and blacklist current version")
	autoUpdate := fs.String("auto-update", "", "Update policy (apply|notify|off; defaults to config/env, default apply)")
	manifestURL := fs.String("manifest-url", strings.TrimSpace(os.Getenv("GRAFT_UPDATE_MANIFEST_URL")), "HTTPS URL to signed update manifest.json")
	pubKeysRaw := fs.String("pubkey-hex", agent.DefaultUpdatePubKeys, "Comma-separated hex-encoded Ed25519 release public keys")
	asJSON := fs.Bool("json", false, "Emit JSON result")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	stateDir := filepath.Join(cfg.DataDir, "state")
	effAuto := cfg.EffectiveAutoUpdate()
	effTrack := strings.ToLower(strings.TrimSpace(*track))
	if effTrack == "" {
		effTrack = effAuto.Track
	}
	effMode := strings.ToLower(strings.TrimSpace(*autoUpdate))
	if effMode == "" {
		effMode = agent.ResolveAutoUpdateMode(cfg, effAuto.Mode)
	}
	effAuto.Track = effTrack
	effAuto.Mode = effMode

	if *showStatus {
		st, lErr := agent.LoadUpdateState(stateDir)
		if lErr != nil {
			return lErr
		}
		snap := st.Snapshot(effAuto, version)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(snap)
		}
		fmt.Printf("mode=%s track=%s state=%s current=%s latest=%s pending=%s last_good=%s interval=%dh\n",
			snap.Mode, snap.Track, snap.State, snap.CurrentVersion, snap.LatestVersion, snap.PendingVersion, snap.LastGoodVersion, snap.CheckIntervalHours)
		if snap.LastError != "" {
			fmt.Printf("last_error=%s\n", snap.LastError)
		}
		if len(snap.FailedVersions) > 0 {
			fmt.Printf("failed_versions=%s\n", strings.Join(snap.FailedVersions, ","))
		}
		return nil
	}

	if *doRollback {
		exe, eErr := agent.ResolveUpdateTargetPath("")
		if eErr != nil {
			return eErr
		}
		st, loadErr := agent.LoadUpdateState(stateDir)
		if loadErr != nil {
			fmt.Fprintf(os.Stderr, "warning: could not read update_state.json (%v); attempting rollback from %s.old\n", loadErr, exe)
		}
		if rbErr := agent.RollbackFromBackup(st.BackupPath, exe); rbErr != nil {
			return rbErr
		}
		if loadErr == nil {
			st.Phase = "rolled_back"
			st.LastStatus = "rolled_back"
			st.RecordFailedVersion(version)
			st.BackupPath = ""
			st.LastError = "manual rollback via CLI"
			if sErr := agent.SaveUpdateState(stateDir, st); sErr != nil {
				return fmt.Errorf("binary restored, but failed to persist rollback state: %w", sErr)
			}
		} else {
			fmt.Fprintf(os.Stderr, "warning: update_state.json was unreadable so version %s was not recorded in failed_versions\n", version)
			fmt.Printf("Rolled back %s from backup. Restart the daemon to run the restored binary.\n", exe)
			return nil
		}
		fmt.Printf("Rolled back %s from backup and blacklisted %s. Restart the daemon to run the restored binary.\n", exe, version)
		return nil
	}

	if *triggerNow {
		return requestDaemonUpdateAction(cfg, !*checkOnly && effMode == "apply")
	}

	if strings.TrimSpace(*pubKeysRaw) == "" {
		*pubKeysRaw = strings.TrimSpace(os.Getenv("GRAFT_UPDATE_PUBKEYS"))
	}
	pubKeys, err := agent.ParseEd25519PubKeys(*pubKeysRaw)
	if err != nil {
		return err
	}
	resolvedManifest := *manifestURL
	if strings.TrimSpace(resolvedManifest) == "" {
		resolvedManifest = agent.ResolveDefaultManifestURL(effAuto.ManifestURL, effTrack)
	}
	if strings.TrimSpace(resolvedManifest) == "" {
		return errors.New("manifest URL required (--manifest-url, GRAFT_UPDATE_MANIFEST_URL, or release build default)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, _ := agent.LoadUpdateState(stateDir)
	installID, genID := agent.EnsureInstallID(&st, cfg.AgentID)
	if genID {
		_ = agent.SaveUpdateState(stateDir, st)
	}
	res, err := agent.RunSelfUpdate(ctx, agent.UpdateOptions{
		Track:           effTrack,
		CurrentVersion:  version,
		Commit:          commit,
		ManifestURL:     resolvedManifest,
		TrustedPubKeys:  pubKeys,
		ConfigPath:      *cfgPath,
		StateDir:        stateDir,
		InstallID:       installID,
		AutoUpdateMode:  effMode,
		CheckOnly:       *checkOnly,
		AllowPrerelease: effAuto.AllowPrerelease,
		FailedVersions:  st.FailedVersions,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("track=%s current=%s latest=%s update_available=%v applied=%v mode=%s\n",
		res.Track, res.CurrentVersion, res.LatestVersion, res.UpdateAvailable, res.Applied, res.Mode)
	if res.Message != "" {
		fmt.Println(res.Message)
	}
	return nil
}
