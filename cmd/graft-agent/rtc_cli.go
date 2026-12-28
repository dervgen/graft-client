package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/agent"
	"github.com/dervgen/graft-common/protocol"
)

type rtcStatusCLIResponse struct {
	Sessions         []agent.RTCViewerSessionInfo `json:"sessions"`
	ActiveRTCViewers int                          `json:"active_rtc_viewers"`
	AllowRemoteView  bool                         `json:"allow_remote_view"`
	RuntimeAttached  bool                         `json:"runtime_attached"`
}

type rtcRejectCLIResponse struct {
	ClosedSessionIDs []string `json:"closed_session_ids"`
	Disconnected     int      `json:"disconnected"`
	AllowRemoteView  bool     `json:"allow_remote_view"`
	OK               bool     `json:"ok"`
}

func cmdRTC(args []string) error {
	action := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = strings.ToLower(strings.TrimSpace(args[0]))
		args = args[1:]
	}
	switch action {
	case "status", "list", "ls":
		return cmdRTCStatus(args)
	case "reject", "disconnect", "kick":
		return cmdRTCReject(args)
	default:
		return fmt.Errorf("usage: graft-agent rtc <status|reject> [--config <path>] [--session <rtc_id>] [--disable] [--json]")
	}
}

func cmdRTCStatus(args []string) error {
	fs := flag.NewFlagSet("rtc status", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodGet, "/local/v1/rtc/status", nil)
	if err != nil {
		return err
	}
	var status rtcStatusCLIResponse
	if ok {
		if uErr := json.Unmarshal(raw, &status); uErr != nil {
			return uErr
		}
	} else {
		cfg, lErr := agent.LoadConfig(*cfgPath)
		if lErr != nil {
			return lErr
		}
		status = rtcStatusCLIResponse{
			AllowRemoteView:  cfg.RemoteViewEnabled(),
			ActiveRTCViewers: 0,
			Sessions:         []agent.RTCViewerSessionInfo{},
			RuntimeAttached:  false,
		}
	}

	if *asJSON {
		return printSandboxJSON(status)
	}
	fmt.Printf("allow_remote_view=%t active_rtc_viewers=%d daemon_running=%t\n",
		status.AllowRemoteView, status.ActiveRTCViewers, status.RuntimeAttached)
	for _, sess := range status.Sessions {
		age := time.Since(sess.StartedAt).Truncate(time.Second)
		fmt.Printf("  - %s (age=%s datachannel_open=%t live=%t)\n",
			sess.SessionID, age, sess.DataChannelOpen, sess.LiveSubscribed)
	}
	return nil
}

func cmdRTCReject(args []string) error {
	fs := flag.NewFlagSet("rtc reject", flag.ContinueOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent.json")
	sessionID := fs.String("session", "", "Optional specific rtc_<16hex> session ID to disconnect (default: all active sessions)")
	disablePerm := fs.Bool("disable", false, "Also persist allow_remote_view=false in agent.json to block future WebRTC viewers")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	sid := strings.TrimSpace(*sessionID)
	if sid != "" {
		if err := protocol.ValidateRTCSessionID(sid); err != nil {
			return err
		}
	}

	reqPayload := map[string]any{
		"session_id":          sid,
		"reason":              protocol.RTCCloseRejectedByUser,
		"disable_remote_view": *disablePerm,
	}
	raw, ok, err := tryCallDaemonSandboxAPI(*cfgPath, http.MethodPost, "/local/v1/rtc/reject", reqPayload)
	if err != nil {
		return err
	}
	var res rtcRejectCLIResponse
	if ok {
		if uErr := json.Unmarshal(raw, &res); uErr != nil {
			return uErr
		}
	} else {
		cfg, lErr := agent.LoadConfig(*cfgPath)
		if lErr != nil {
			return lErr
		}
		if *disablePerm {
			v := false
			cfg.AllowRemoteView = &v
			if vErr := agent.ValidateConfig(cfg); vErr != nil {
				return vErr
			}
			if sErr := agent.SaveConfig(*cfgPath, cfg); sErr != nil {
				return sErr
			}
			if act, _, aErr := openActivity(cfg); aErr == nil {
				_ = act.RecordOperation(agent.OperationRecord{
					Event:   "config_update",
					AgentID: cfg.AgentID,
					Action:  "cli_rtc_reject",
					Status:  "ok",
				})
				_ = act.Close()
			}
		}
		res = rtcRejectCLIResponse{
			OK:               true,
			Disconnected:     0,
			ClosedSessionIDs: []string{},
			AllowRemoteView:  cfg.RemoteViewEnabled(),
		}
	}

	if *asJSON {
		return printSandboxJSON(res)
	}
	if !ok {
		fmt.Fprintf(os.Stderr, "note: daemon is not running; 0 active WebRTC viewer sessions disconnected\n")
	}
	fmt.Printf("disconnected=%d allow_remote_view=%t\n", res.Disconnected, res.AllowRemoteView)
	return nil
}
