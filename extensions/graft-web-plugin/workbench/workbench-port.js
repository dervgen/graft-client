(function initGraftWorkbenchPort(root) {
  "use strict";

  // Port-scoped WebRTC signaling adapter and inspector view helpers for Antigravity Workbench.
  // 100% network-free with respect to HTTP/XHR/WebSocket/EventSource; all signaling flows
  // exclusively over chrome.runtime.connect({ name: "graft-workbench-rtc" }).
  function createPortBridge() {
    if (!root.chrome || !root.chrome.runtime || typeof root.chrome.runtime.connect !== "function") {
      return {
        getConfig: async () => ({ ice_servers: [] }),
        openSession: async () => {
          throw new Error("runtime_port_unavailable");
        },
        sendSignal: async () => {},
        closeSession: async () => {},
      };
    }

    let rtcPort = null;
    let rtcReqSeq = 0;
    const pendingPortOpens = new Map();
    const pendingPortConfigs = new Map();
    const signalCallbacks = new Map();

    function ensurePort() {
      if (rtcPort) return rtcPort;
      rtcPort = root.chrome.runtime.connect({ name: "graft-workbench-rtc" });
      if (rtcPort && rtcPort.onMessage && typeof rtcPort.onMessage.addListener === "function") {
        rtcPort.onMessage.addListener((msg) => {
          if (!msg || typeof msg !== "object") return;
          if (msg.type === "RTC_CONFIG_RESULT" && pendingPortConfigs.has(msg.reqId)) {
            const waiter = pendingPortConfigs.get(msg.reqId);
            pendingPortConfigs.delete(msg.reqId);
            if (msg.ok) waiter.resolve(msg.config || {});
            else waiter.resolve({ ice_servers: [] });
          } else if (msg.type === "RTC_SESSION_CREATED" && pendingPortOpens.has(msg.reqId)) {
            const waiter = pendingPortOpens.get(msg.reqId);
            pendingPortOpens.delete(msg.reqId);
            if (waiter.onSignal) {
              signalCallbacks.set(msg.sessionId, waiter.onSignal);
            }
            waiter.resolve({
              sessionId: msg.sessionId,
              iceServers: msg.iceServers || [],
              channelLabel: msg.channelLabel || "graft-tasks-v1",
            });
          } else if (msg.type === "RTC_OPEN_ERROR" && pendingPortOpens.has(msg.reqId)) {
            const waiter = pendingPortOpens.get(msg.reqId);
            pendingPortOpens.delete(msg.reqId);
            const err = new Error(msg.message || "rtc_open_failed");
            err.status = msg.status || 0;
            err.code = msg.code || "";
            waiter.reject(err);
          } else if (msg.type === "RTC_SIGNAL_EVENT" && msg.sessionId) {
            const cb = signalCallbacks.get(msg.sessionId);
            if (cb) cb(msg.signal, msg.sessionId);
          }
        });
      }
      if (rtcPort && rtcPort.onDisconnect && typeof rtcPort.onDisconnect.addListener === "function") {
        rtcPort.onDisconnect.addListener(() => {
          rtcPort = null;
          signalCallbacks.clear();
        });
      }
      return rtcPort;
    }

    return {
      getConfig: () =>
        new Promise((resolve) => {
          const port = ensurePort();
          const reqId = `cfg_${++rtcReqSeq}`;
          pendingPortConfigs.set(reqId, { resolve });
          port.postMessage({ type: "RTC_GET_CONFIG", reqId });
        }),
      openSession: (agentId, sdp, onSignal) =>
        new Promise((resolve, reject) => {
          const port = ensurePort();
          const reqId = `open_${++rtcReqSeq}`;
          pendingPortOpens.set(reqId, { resolve, reject, onSignal });
          port.postMessage({ type: "RTC_OPEN_SESSION", reqId, agentId, sdp });
        }),
      sendSignal: async (sessionId, signal) => {
        if (rtcPort) {
          rtcPort.postMessage({ type: "RTC_SEND_SIGNAL", sessionId, signal });
        }
      },
      closeSession: async (sessionId, stopEventsOnly) => {
        if (!stopEventsOnly) {
          signalCallbacks.delete(sessionId);
        }
        if (rtcPort) {
          rtcPort.postMessage({
            type: "RTC_CLOSE_SESSION",
            sessionId,
            stopEventsOnly: Boolean(stopEventsOnly),
          });
        }
      },
    };
  }

  function buildResourcePairs(res) {
    if (!res || typeof res !== "object") return [];
    const cpu = typeof res.cpu_count === "number" && res.cpu_count > 0 ? res.cpu_count : res.cpu_cores || "-";
    const activeCalls = typeof res.active_calls === "number" ? res.active_calls : 0;
    return [
      ["OS / Arch", `${res.os || "-"} / ${res.arch || "-"}`],
      ["CPU / Active", `${cpu} cores · ${activeCalls} calls`],
      ["Max Mode", String(res.max_mode || "exec")],
      ["Sandbox", String(res.sandbox_tier || "-")],
    ];
  }

  function buildRecordRows(subtab, rtcData) {
    const data = rtcData || {};
    if (subtab === "sessions") {
      return (data.sessions || []).map((s) => ({
        title: s.repo || s.workspace_id || s.session_id || "-",
        badge: s.status || "active",
        sub: `${s.branch || "main"} · ops=${s.op_count || 0} cmds=${s.cmd_count || 0} files=${s.file_count || 0}`,
      }));
    }
    if (subtab === "operations") {
      return (data.operations || []).map((o) => ({
        title: o.tool || o.event || o.action || "op",
        badge: o.status || "ok",
        sub: `${o.workspace_id || o.action || "-"} · ${o.duration_ms ? `${o.duration_ms}ms` : ""}`,
      }));
    }
    if (subtab === "commands") {
      return (data.commands || []).map((c) => ({
        title: c.argv_preview || c.runner || "cmd",
        badge: typeof c.exit_code === "number" ? `exit ${c.exit_code}` : c.status || "run",
        sub: `${c.workspace_id || "-"} · ${c.duration_ms ? `${c.duration_ms}ms` : ""}`,
      }));
    }
    if (subtab === "files") {
      return (data.files || []).map((f) => ({
        title: f.path || "-",
        badge: f.access_kind || "read",
        sub: f.workspace_id || f.repo || "-",
      }));
    }
    if (subtab === "prs") {
      return (data.pullRequests || []).map((p) => ({
        title: `${p.repo || ""} #${p.pr_number || ""}`.trim() || p.title || "PR",
        badge: p.status || "open",
        sub: p.title || p.branch || "-",
      }));
    }
    if (subtab === "logs") {
      return (data.logs || []).map((l) => ({
        title: l.msg || l.message || "-",
        badge: l.level || "info",
        sub: l.time || l.timestamp || "",
      }));
    }
    return [];
  }

  function runGuardedAction(buttons, actionFn, onError) {
    if (buttons.some((b) => b && b.disabled)) return;
    let res;
    try {
      res = actionFn();
    } catch (err) {
      if (typeof onError === "function") {
        onError(String(err && err.message ? err.message : err));
      }
      return;
    }
    if (!res || (typeof res !== "object" && typeof res !== "function") || !("then" in res)) {
      if (res && typeof res === "object" && res.ok === false && typeof onError === "function") {
        onError(res.error || "action_failed");
      }
      return;
    }
    for (const b of buttons) {
      if (!b) continue;
      b.disabled = true;
      b.setAttribute("aria-busy", "true");
    }
    void (async () => {
      try {
        const outcome = await res;
        if (outcome && outcome.ok === false) {
          for (const b of buttons) {
            if (!b) continue;
            b.disabled = false;
            b.removeAttribute("aria-busy");
          }
          if (typeof onError === "function") {
            onError(outcome.error || "action_failed");
          }
        } else {
          for (const b of buttons) {
            if (b) b.removeAttribute("aria-busy");
          }
        }
      } catch (err) {
        for (const b of buttons) {
          if (!b) continue;
          b.disabled = false;
          b.removeAttribute("aria-busy");
        }
        if (typeof onError === "function") {
          onError(String(err && err.message ? err.message : err));
        }
      }
    })();
  }

  function buildPriorityActionNodes(doc, snapshot, tr, handlers) {
    const nodes = [];
    if (!snapshot || typeof snapshot !== "object") return nodes;
    const onError = handlers && typeof handlers.onActionError === "function" ? handlers.onActionError : null;

    const approvals = Array.isArray(snapshot.pending_approvals) ? snapshot.pending_approvals : [];
    for (const apr of approvals.slice(0, 12)) {
      const approvalId = apr && (apr.approval_id || apr.id);
      if (!approvalId) continue;
      const toolLabel = apr.tool || approvalId;
      const item = doc.createElement("div");
      item.className = "wb-item";
      const top = doc.createElement("div");
      top.className = "wb-item-row";
      const title = doc.createElement("span");
      title.className = "wb-item-title wb-mono";
      title.textContent = toolLabel;
      const badge = doc.createElement("span");
      badge.className = "wb-badge wb-badge-warn";
      badge.textContent = apr.risk_tier ? `Tier ${apr.risk_tier}` : "approval";
      top.append(title, badge);

      const actRow = doc.createElement("div");
      actRow.className = "wb-item-row";
      const sub = doc.createElement("span");
      sub.className = "wb-item-sub wb-mono";
      const agentText = apr.agent_name || apr.agent_id || approvalId;
      sub.textContent = apr.summary ? `${agentText} · ${apr.summary}` : agentText;
      const btns = doc.createElement("div");
      btns.className = "wb-rtc-btns";

      const allowBtn = doc.createElement("button");
      allowBtn.type = "button";
      allowBtn.className = "wb-btn-xs wb-btn-primary";
      allowBtn.textContent = tr("wbApproveBtn");
      allowBtn.setAttribute("aria-label", `${tr("wbApproveBtn")} ${toolLabel} (${approvalId})`);

      const denyBtn = doc.createElement("button");
      denyBtn.type = "button";
      denyBtn.className = "wb-btn-xs wb-btn-danger";
      denyBtn.textContent = tr("wbDenyBtn");
      denyBtn.setAttribute("aria-label", `${tr("wbDenyBtn")} ${toolLabel} (${approvalId})`);

      const rowBtns = [allowBtn, denyBtn];
      allowBtn.addEventListener("click", () => {
        runGuardedAction(rowBtns, () => handlers.onDecideApproval(approvalId, "allow"), onError);
      });
      denyBtn.addEventListener("click", () => {
        runGuardedAction(rowBtns, () => handlers.onDecideApproval(approvalId, "deny"), onError);
      });

      btns.append(allowBtn, denyBtn);
      actRow.append(sub, btns);
      item.append(top, actRow);
      nodes.push(item);
    }

    const activeCalls = Array.isArray(snapshot.active_calls) ? snapshot.active_calls : [];
    for (const call of activeCalls.slice(0, 12)) {
      if (!call || !call.call_id) continue;
      const callTool = call.tool || call.call_id;
      const item = doc.createElement("div");
      item.className = "wb-item";
      const top = doc.createElement("div");
      top.className = "wb-item-row";
      const title = doc.createElement("span");
      title.className = "wb-item-title wb-mono";
      title.textContent = callTool;
      const killBtn = doc.createElement("button");
      killBtn.type = "button";
      killBtn.className = "wb-btn-xs wb-btn-danger";
      killBtn.textContent = tr("wbKillBtn");
      killBtn.setAttribute("aria-label", `${tr("wbKillBtn")} ${callTool} (${call.call_id})`);
      killBtn.addEventListener("click", () => {
        runGuardedAction([killBtn], () => handlers.onKillCall(call.call_id), onError);
      });
      top.append(title, killBtn);

      const sub = doc.createElement("div");
      sub.className = "wb-item-sub wb-mono";
      sub.textContent = `${call.agent_name || call.agent_id || "-"} · ${call.workspace_id || "running"}`;
      item.append(top, sub);
      nodes.push(item);
    }

    return nodes;
  }

  function buildSnapshotFallbackNodes(doc, snapshot, tr, handlers, opts = {}) {
    const nodes = [];
    if (!snapshot || typeof snapshot !== "object") return nodes;

    if (opts.includePriority !== false) {
      nodes.push(...buildPriorityActionNodes(doc, snapshot, tr, handlers));
    }

    const recentCalls = Array.isArray(snapshot.recent_calls) ? snapshot.recent_calls : [];
    for (const rec of recentCalls.slice(0, 15)) {
      if (!rec) continue;
      const item = doc.createElement("div");
      item.className = "wb-item";
      const top = doc.createElement("div");
      top.className = "wb-item-row";
      const title = doc.createElement("span");
      title.className = "wb-item-title wb-mono";
      title.textContent = rec.tool || rec.call_id || "call";
      const badge = doc.createElement("span");
      badge.className = rec.status === "ok" ? "wb-badge wb-badge-ok" : "wb-badge";
      badge.textContent = rec.status || "done";
      top.append(title, badge);
      const sub = doc.createElement("div");
      sub.className = "wb-item-sub wb-mono";
      sub.textContent = `${rec.agent_name || rec.agent_id || "-"} · ${rec.duration_ms ? `${rec.duration_ms}ms` : ""}`;
      item.append(top, sub);
      nodes.push(item);
    }

    return nodes;
  }

  const exported = Object.freeze({
    createPortBridge,
    buildResourcePairs,
    buildRecordRows,
    buildPriorityActionNodes,
    buildSnapshotFallbackNodes,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftWorkbenchPort = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
