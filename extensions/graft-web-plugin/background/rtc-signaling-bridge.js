(function initGraftRTCSignalingBridge(root) {
  "use strict";

  // Port-scoped blind WebRTC signaling bridge for the extension Workbench page.
  // Never invokes fetch directly; all HTTP/SSE calls go through console-client.js.
  // When a Workbench Port disconnects (tab closed/reloaded) or Console disconnects,
  // all active signaling SSE streams abort immediately and DELETE /api/v1/plugin/rtc/sessions/{id}
  // is sent best-effort so zero orphaned signaling sessions remain on graft-console.
  const WORKBENCH_RTC_PORT_NAME = "graft-workbench-rtc";

  function createRTCSignalingBridge(deps) {
    if (!deps || typeof deps.getConsoleClient !== "function" || typeof deps.loadConsoleAuth !== "function") {
      throw new Error("createRTCSignalingBridge requires getConsoleClient and loadConsoleAuth");
    }
    const portSessions = new Map(); // port -> Map<sessionId, { abortController, baseURL, token, closedOnServer }>

    function safePost(port, msg) {
      try {
        port.postMessage(msg);
      } catch (_err) {
        // Port may already be disconnected.
      }
    }

    async function teardownSession(entry, sendDelete) {
      if (!entry) return;
      if (entry.abortController) {
        try {
          entry.abortController.abort();
        } catch (_err) {
          // Ignore abort errors.
        }
        entry.abortController = null;
      }
      if (sendDelete && !entry.closedOnServer) {
        entry.closedOnServer = true;
        try {
          const client = deps.getConsoleClient();
          await client.closeRTCSession(entry.baseURL, entry.token, entry.sessionId);
        } catch (_err) {
          // Session may already be closed or expired on graft-console.
        }
      }
    }

    async function cleanupPort(port, sendDelete) {
      const sessions = portSessions.get(port);
      portSessions.delete(port);
      if (!sessions || sessions.size === 0) return;
      const tasks = [];
      for (const entry of sessions.values()) {
        tasks.push(teardownSession(entry, sendDelete));
      }
      await Promise.all(tasks);
    }

    async function closeAllSessions() {
      const ports = [...portSessions.keys()];
      const tasks = [];
      for (const port of ports) {
        tasks.push(cleanupPort(port, true));
      }
      await Promise.all(tasks);
    }

    async function handleOpenSession(port, msg) {
      const reqId = typeof msg.reqId === "string" ? msg.reqId : "";
      const agentId = typeof msg.agentId === "string" ? msg.agentId.trim() : "";
      const sdp = typeof msg.sdp === "string" ? msg.sdp : "";
      if (!agentId || !sdp) {
        safePost(port, {
          type: "RTC_OPEN_ERROR",
          reqId,
          agentId,
          status: 400,
          code: "invalid_rtc_offer",
          message: "agentId and sdp are required",
        });
        return;
      }
      const auth = await deps.loadConsoleAuth();
      if (!auth) {
        safePost(port, {
          type: "RTC_OPEN_ERROR",
          reqId,
          agentId,
          status: 401,
          code: "not_paired",
          message: "Console Bridge is not paired",
        });
        return;
      }
      const client = deps.getConsoleClient();
      try {
        const created = await client.createRTCSession(auth.baseURL, auth.token, agentId, sdp);
        const sessionId = created && typeof created.session_id === "string" ? created.session_id : "";
        if (!sessionId) {
          throw new Error("missing session_id from control plane");
        }
        const sessions = portSessions.get(port);
        if (!sessions) {
          // Port disconnected while createRTCSession was in flight; clean up immediately.
          try {
            await client.closeRTCSession(auth.baseURL, auth.token, sessionId);
          } catch (_err) {
            // Ignore cleanup failure.
          }
          return;
        }
        const controller = typeof AbortController === "function" ? new AbortController() : null;
        const entry = {
          sessionId,
          agentId,
          baseURL: auth.baseURL,
          token: auth.token,
          abortController: controller,
          closedOnServer: false,
        };
        sessions.set(sessionId, entry);

        safePost(port, {
          type: "RTC_SESSION_CREATED",
          reqId,
          agentId,
          sessionId,
          iceServers: Array.isArray(created.ice_servers) ? created.ice_servers : [],
          channelLabel: created.channel_label || "graft-tasks-v1",
          expiresAt: created.expires_at || "",
        });

        void (async () => {
          try {
            await client.connectRTCSessionEvents(auth.baseURL, auth.token, sessionId, {
              signal: controller ? controller.signal : undefined,
              onEvent: (ev) => {
                if (!ev) return;
                if (ev.event === "rtc_signal" && ev.data && typeof ev.data === "object") {
                  safePost(port, {
                    type: "RTC_SIGNAL_EVENT",
                    sessionId,
                    agentId,
                    signal: ev.data,
                  });
                }
              },
            });
          } catch (streamErr) {
            if (!controller || !controller.signal.aborted) {
              safePost(port, {
                type: "RTC_STREAM_CLOSED",
                sessionId,
                agentId,
                error: String((streamErr && streamErr.message) || streamErr),
              });
            }
          }
        })();
      } catch (err) {
        safePost(port, {
          type: "RTC_OPEN_ERROR",
          reqId,
          agentId,
          status: (err && err.status) || 0,
          code: (err && err.code) || "",
          message: (err && err.message) || String(err),
        });
      }
    }

    async function handleSendSignal(port, msg) {
      const reqId = typeof msg.reqId === "string" ? msg.reqId : "";
      const sessionId = typeof msg.sessionId === "string" ? msg.sessionId.trim() : "";
      const sessions = portSessions.get(port);
      const entry = sessions && sessions.get(sessionId);
      if (!entry || !msg.signal || typeof msg.signal !== "object") {
        if (reqId) {
          safePost(port, { type: "RTC_SIGNAL_ACK", reqId, ok: false, error: "unknown_session" });
        }
        return;
      }
      try {
        const client = deps.getConsoleClient();
        await client.postRTCSessionSignal(entry.baseURL, entry.token, sessionId, msg.signal);
        if (reqId) {
          safePost(port, { type: "RTC_SIGNAL_ACK", reqId, ok: true });
        }
      } catch (err) {
        if (reqId) {
          safePost(port, {
            type: "RTC_SIGNAL_ACK",
            reqId,
            ok: false,
            code: (err && err.code) || "",
            error: (err && err.message) || String(err),
          });
        }
      }
    }

    async function handleCloseSession(port, msg) {
      const sessionId = typeof msg.sessionId === "string" ? msg.sessionId.trim() : "";
      const sessions = portSessions.get(port);
      const entry = sessions && sessions.get(sessionId);
      if (!entry) return;
      if (msg.stopEventsOnly === true) {
        // DataChannel is open P2P; release SSE stream without tearing down session until port closes or explicit close.
        await teardownSession(entry, false);
        return;
      }
      sessions.delete(sessionId);
      await teardownSession(entry, true);
    }

    async function handleGetConfig(port, msg) {
      const reqId = typeof msg.reqId === "string" ? msg.reqId : "";
      const auth = await deps.loadConsoleAuth();
      if (!auth) {
        safePost(port, { type: "RTC_CONFIG_RESULT", reqId, ok: false, code: "not_paired" });
        return;
      }
      try {
        const client = deps.getConsoleClient();
        const cfg = await client.getRTCConfig(auth.baseURL, auth.token);
        safePost(port, { type: "RTC_CONFIG_RESULT", reqId, ok: true, config: cfg });
      } catch (err) {
        safePost(port, {
          type: "RTC_CONFIG_RESULT",
          reqId,
          ok: false,
          code: (err && err.code) || "",
          error: (err && err.message) || String(err),
        });
      }
    }

    function attachPort(port) {
      if (!port || port.name !== WORKBENCH_RTC_PORT_NAME) return false;
      portSessions.set(port, new Map());
      if (port.onMessage && typeof port.onMessage.addListener === "function") {
        port.onMessage.addListener((msg) => {
          if (!msg || typeof msg !== "object") return;
          if (msg.type === "RTC_GET_CONFIG") {
            void handleGetConfig(port, msg);
          } else if (msg.type === "RTC_OPEN_SESSION") {
            void handleOpenSession(port, msg);
          } else if (msg.type === "RTC_SEND_SIGNAL") {
            void handleSendSignal(port, msg);
          } else if (msg.type === "RTC_CLOSE_SESSION") {
            void handleCloseSession(port, msg);
          }
        });
      }
      if (port.onDisconnect && typeof port.onDisconnect.addListener === "function") {
        port.onDisconnect.addListener(() => {
          void cleanupPort(port, true);
        });
      }
      return true;
    }

    return {
      attachPort,
      closeAllSessions,
      activePortCount: () => portSessions.size,
    };
  }

  const exported = Object.freeze({
    WORKBENCH_RTC_PORT_NAME,
    createRTCSignalingBridge,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftRTCSignalingBridge = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
