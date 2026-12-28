(function initGraftRTCTaskClient(root) {
  "use strict";

  // Direct P2P WebRTC DataChannel (graft-tasks-v1) task/resource inspector client.
  // 100% network-free with respect to HTTP/WebSocket: blind signaling flows exclusively
  // over an injected extension runtime Port bridge to background/rtc-signaling-bridge.js,
  // while task records flow E2E-encrypted over RTCPeerConnection DataChannel directly from graft-agent.
  const CHANNEL_LABEL = "graft-tasks-v1";
  const MAX_WIRE_BYTES = 64 * 1024;
  const MAX_REASSEMBLED_BYTES = 2 * 1024 * 1024;
  const REQUEST_TIMEOUT_MS = 12000;
  const CODE_REMOTE_VIEW_DISABLED = "remote_view_disabled";
  const REASON_REJECTED_BY_USER = "rejected_by_user";

  function createRTCTaskClient(options = {}) {
    const PeerConn =
      options.RTCPeerConnectionImpl ||
      (typeof root.RTCPeerConnection === "function" ? root.RTCPeerConnection : null);
    const bridge = options.bridge;
    if (!bridge || typeof bridge.openSession !== "function") {
      throw new Error("createRTCTaskClient requires a signaling bridge");
    }

    const onStateChange = typeof options.onStateChange === "function" ? options.onStateChange : () => {};
    const onNotice = typeof options.onNotice === "function" ? options.onNotice : () => {};
    const onDataUpdate = typeof options.onDataUpdate === "function" ? options.onDataUpdate : () => {};

    const rejectedLatch = new Map(); // agentId -> { code, reason, at }
    let active = null; // { agentId, sessionId, pc, dc, state, reqSeq, pendingReqs, chunkBuffers, cache }

    function emptyCache() {
      return {
        hello: null,
        summary: null,
        resources: null,
        sessions: [],
        operations: [],
        commands: [],
        files: [],
        pullRequests: [],
        logs: [],
      };
    }

    function isLatched(agentId) {
      return rejectedLatch.has(String(agentId || "").trim());
    }

    function getLatch(agentId) {
      return rejectedLatch.get(String(agentId || "").trim()) || null;
    }

    function clearLatch(agentId) {
      rejectedLatch.delete(String(agentId || "").trim());
    }

    function latchAgent(agentId, code, reason) {
      const id = String(agentId || "").trim();
      if (!id) return;
      const entry = {
        code: code || CODE_REMOTE_VIEW_DISABLED,
        reason: reason || REASON_REJECTED_BY_USER,
        at: Date.now(),
      };
      rejectedLatch.set(id, entry);
      onNotice({
        kind: code === CODE_REMOTE_VIEW_DISABLED ? CODE_REMOTE_VIEW_DISABLED : REASON_REJECTED_BY_USER,
        agentId: id,
        code: entry.code,
        reason: entry.reason,
      });
    }

    function rejectPendingRequests(cur, errMsg) {
      if (!cur || !cur.pendingReqs) return;
      for (const waiter of cur.pendingReqs.values()) {
        if (waiter.timer !== null) clearTimeout(waiter.timer);
        waiter.reject(new Error(errMsg));
      }
      cur.pendingReqs.clear();
      cur.chunkBuffers.clear();
    }

    async function disconnect(reason = "viewer_closed", opts = {}) {
      const cur = active;
      active = null;
      if (!cur) return;
      cur.state = "closed";
      rejectPendingRequests(cur, reason);
      cur.cache = emptyCache();
      if (cur.dc) {
        try {
          cur.dc.close();
        } catch (_err) {
          // Ignore close errors.
        }
      }
      if (cur.pc) {
        try {
          cur.pc.close();
        } catch (_err) {
          // Ignore close errors.
        }
      }
      if (cur.sessionId && typeof bridge.closeSession === "function") {
        try {
          await bridge.closeSession(cur.sessionId, false);
        } catch (_err) {
          // Ignore bridge close errors.
        }
      }
      if (opts && opts.preserveLatched && isLatched(cur.agentId)) {
        onStateChange({ state: "latched", agentId: cur.agentId, reason, latch: getLatch(cur.agentId) });
      } else {
        onStateChange({ state: "disconnected", agentId: cur.agentId, reason });
      }
      onDataUpdate(emptyCache());
    }

    function handleAssembledJSON(cur, rawText) {
      if (active !== cur) return;
      let msg;
      try {
        msg = JSON.parse(rawText);
      } catch (_err) {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "res" && typeof msg.id === "string") {
        const waiter = cur.pendingReqs.get(msg.id);
        if (!waiter) return;
        cur.pendingReqs.delete(msg.id);
        if (waiter.timer !== null) clearTimeout(waiter.timer);
        if (msg.ok) {
          waiter.resolve(msg.data);
        } else {
          const errObj = msg.error && typeof msg.error === "object" ? msg.error : null;
          const errMsg =
            (errObj && typeof errObj.message === "string" && errObj.message) ||
            (typeof msg.error === "string" && msg.error) ||
            "rtc_request_failed";
          const err = new Error(errMsg);
          err.code =
            (errObj && typeof errObj.code === "string" && errObj.code) ||
            (typeof msg.code === "string" && msg.code) ||
            "";
          waiter.reject(err);
        }
        return;
      }

      if (msg.type === "event") {
        const evName = msg.event;
        const data = msg.data || {};
        if (evName === "hello") {
          cur.cache.hello = data;
          onDataUpdate({ ...cur.cache });
        } else if ((evName === "operation_recorded" || evName === "operation") && data && typeof data === "object") {
          cur.cache.operations = [data, ...cur.cache.operations].slice(0, 200);
          onDataUpdate({ ...cur.cache });
        } else if ((evName === "log_entry" || evName === "log") && data && typeof data === "object") {
          cur.cache.logs = [data, ...cur.cache.logs].slice(0, 200);
          onDataUpdate({ ...cur.cache });
        } else if (evName === "records_cleared") {
          const scope = data && data.scope;
          if (scope === "logs") {
            cur.cache.logs = [];
          } else {
            cur.cache.operations = [];
            cur.cache.sessions = [];
            cur.cache.commands = [];
            cur.cache.files = [];
            cur.cache.pullRequests = [];
          }
          onDataUpdate({ ...cur.cache });
        } else if (evName === "agent_closing") {
          const closeReason = (data && data.reason) || "agent_closing";
          const shouldLatch = closeReason === REASON_REJECTED_BY_USER || closeReason === CODE_REMOTE_VIEW_DISABLED;
          if (shouldLatch) {
            latchAgent(
              cur.agentId,
              closeReason === CODE_REMOTE_VIEW_DISABLED ? CODE_REMOTE_VIEW_DISABLED : REASON_REJECTED_BY_USER,
              closeReason,
            );
          }
          void disconnect(closeReason, { preserveLatched: shouldLatch });
        }
      }
    }

    function handleDataChannelMessage(cur, rawData) {
      if (active !== cur) return;
      const str = typeof rawData === "string" ? rawData : new TextDecoder("utf-8").decode(rawData);
      if (str.length > MAX_WIRE_BYTES * 2) {
        return;
      }
      let frame;
      try {
        frame = JSON.parse(str);
      } catch (_err) {
        return;
      }
      if (!frame || typeof frame !== "object") return;

      if (frame.type === "chunk") {
        const id = typeof frame.id === "string" ? frame.id : "";
        const seq = frame.seq;
        const total = frame.total;
        const part = typeof frame.data === "string" ? frame.data : "";
        if (!id || !Number.isInteger(seq) || !Number.isInteger(total) || seq < 0 || total < 1 || seq >= total) {
          return;
        }
        let buf = cur.chunkBuffers.get(id);
        if (!buf) {
          if (seq !== 0) return;
          buf = { total, nextSeq: 0, bytes: 0, parts: [] };
          cur.chunkBuffers.set(id, buf);
        }
        if (seq !== buf.nextSeq || total !== buf.total) {
          cur.chunkBuffers.delete(id);
          return;
        }
        buf.bytes += part.length;
        if (buf.bytes > MAX_REASSEMBLED_BYTES) {
          cur.chunkBuffers.delete(id);
          return;
        }
        buf.parts.push(part);
        buf.nextSeq += 1;
        if (buf.nextSeq === buf.total) {
          cur.chunkBuffers.delete(id);
          handleAssembledJSON(cur, buf.parts.join(""));
        }
        return;
      }

      handleAssembledJSON(cur, str);
    }

    function request(method, params) {
      const cur = active;
      if (!cur || !cur.dc || cur.dc.readyState !== "open") {
        return Promise.reject(new Error("WebRTC DataChannel is not open"));
      }
      const id = `r_${++cur.reqSeq}`;
      const payload = JSON.stringify({ type: "req", id, method, params: params || {} });
      if (payload.length > MAX_WIRE_BYTES) {
        return Promise.reject(new Error("RTC request exceeds 64 KiB frame limit"));
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          cur.pendingReqs.delete(id);
          reject(new Error(`RTC request timeout: ${method}`));
        }, REQUEST_TIMEOUT_MS);
        cur.pendingReqs.set(id, { resolve, reject, timer });
        try {
          cur.dc.send(payload);
        } catch (err) {
          clearTimeout(timer);
          cur.pendingReqs.delete(id);
          reject(err);
        }
      });
    }

    function normalizeResourcesFromSummary(summary) {
      if (!summary || typeof summary !== "object") return null;
      const nested = summary.resources && typeof summary.resources === "object" ? summary.resources : {};
      return {
        agent_id: summary.agent_id || "",
        agent_name: summary.agent_name || "",
        hostname: summary.hostname || "",
        os: summary.os || nested.os || "",
        arch: summary.arch || nested.arch || "",
        version: summary.version || "",
        cpu_count: typeof nested.cpu_count === "number" ? nested.cpu_count : summary.cpu_cores || 0,
        active_calls: typeof nested.active_calls === "number" ? nested.active_calls : summary.active_calls || 0,
        running_tasks: typeof nested.running_tasks === "number" ? nested.running_tasks : 0,
        max_mode: nested.max_mode || summary.max_mode || "",
        sandbox_tier: nested.sandbox_tier || summary.sandbox_tier || "",
        heap_alloc_bytes: typeof nested.heap_alloc_bytes === "number" ? nested.heap_alloc_bytes : 0,
        free_disk_bytes: typeof nested.free_disk_bytes === "number" ? nested.free_disk_bytes : 0,
        uptime_seconds: typeof nested.uptime_seconds === "number" ? nested.uptime_seconds : 0,
      };
    }

    async function refreshAll() {
      const cur = active;
      if (!cur || !cur.dc || cur.dc.readyState !== "open") return null;
      const settled = await Promise.allSettled([
        request("summary", {}),
        request("list_sessions", { limit: 50 }),
        request("list_operations", { limit: 80 }),
        request("list_commands", { limit: 60 }),
        request("list_files", { limit: 80 }),
        request("list_prs", { limit: 40 }),
        request("list_logs", { limit: 80 }),
      ]);
      if (active !== cur) return null;
      const val = (idx) => (settled[idx] && settled[idx].status === "fulfilled" ? settled[idx].value : null);
      const summaryRes = val(0);
      const sessRes = val(1);
      const opsRes = val(2);
      const cmdsRes = val(3);
      const filesRes = val(4);
      const prsRes = val(5);
      const logsRes = val(6);
      if (summaryRes) {
        cur.cache.summary = summaryRes;
        cur.cache.resources = normalizeResourcesFromSummary(summaryRes);
      }
      if (sessRes && Array.isArray(sessRes.sessions)) cur.cache.sessions = sessRes.sessions;
      if (opsRes && Array.isArray(opsRes.operations)) cur.cache.operations = opsRes.operations;
      if (cmdsRes && Array.isArray(cmdsRes.commands)) cur.cache.commands = cmdsRes.commands;
      if (filesRes && Array.isArray(filesRes.files)) cur.cache.files = filesRes.files;
      if (prsRes && Array.isArray(prsRes.pull_requests)) cur.cache.pullRequests = prsRes.pull_requests;
      if (logsRes && Array.isArray(logsRes.logs)) cur.cache.logs = logsRes.logs;
      onDataUpdate({ ...cur.cache });
      return { ...cur.cache };
    }

    async function handleSignalFromServer(cur, sessionId, sig) {
      if (active !== cur || !sig || typeof sig !== "object") return;
      if (cur.sessionId && sessionId && cur.sessionId !== sessionId) return;
      if (!cur.sessionId && sessionId) {
        cur.sessionId = sessionId;
      }

      if (sig.kind === "answer" && typeof sig.sdp === "string") {
        await cur.pc.setRemoteDescription({ type: "answer", sdp: sig.sdp });
        cur.remoteDescSet = true;
        for (const cand of cur.queuedRemoteICE.splice(0)) {
          try {
            await cur.pc.addIceCandidate(cand);
          } catch (_err) {
            // Ignore stale trickle ICE candidates.
          }
        }
        return;
      }

      if (sig.kind === "candidate" && typeof sig.candidate === "string" && sig.candidate) {
        const init = {
          candidate: sig.candidate,
          sdpMid: sig.sdp_mid || "0",
          sdpMLineIndex: typeof sig.sdp_mline_index === "number" ? sig.sdp_mline_index : 0,
        };
        if (!cur.remoteDescSet) {
          cur.queuedRemoteICE.push(init);
        } else {
          try {
            await cur.pc.addIceCandidate(init);
          } catch (_err) {
            // Ignore late trickle ICE errors.
          }
        }
        return;
      }

      if (sig.kind === "error") {
        const shouldLatch =
          sig.code === CODE_REMOTE_VIEW_DISABLED || sig.code === REASON_REJECTED_BY_USER;
        if (shouldLatch) {
          latchAgent(
            cur.agentId,
            sig.code === CODE_REMOTE_VIEW_DISABLED ? CODE_REMOTE_VIEW_DISABLED : REASON_REJECTED_BY_USER,
            sig.reason || sig.code,
          );
        } else {
          onNotice({
            kind: "error",
            agentId: cur.agentId,
            code: sig.code || "rtc_error",
            reason: sig.reason || "WebRTC signaling error",
          });
        }
        await disconnect(sig.code || "rtc_error", { preserveLatched: shouldLatch });
        return;
      }

      if (sig.kind === "close") {
        const reason = sig.reason || "remote_closed";
        const shouldLatch = reason === REASON_REJECTED_BY_USER || reason === CODE_REMOTE_VIEW_DISABLED;
        if (shouldLatch) {
          latchAgent(
            cur.agentId,
            reason === CODE_REMOTE_VIEW_DISABLED ? CODE_REMOTE_VIEW_DISABLED : REASON_REJECTED_BY_USER,
            reason,
          );
        }
        await disconnect(reason, { preserveLatched: shouldLatch });
      }
    }

    async function connect(agentId, connectOpts = {}) {
      const targetId = String(agentId || "").trim();
      if (!targetId) {
        throw new Error("agentId is required");
      }
      if (connectOpts.manual === true) {
        clearLatch(targetId);
      } else if (isLatched(targetId)) {
        const latch = getLatch(targetId);
        onStateChange({ state: "latched", agentId: targetId, latch });
        return { connected: false, latched: true, latch };
      }

      if (!PeerConn) {
        throw new Error("RTCPeerConnection is unavailable in this environment");
      }

      await disconnect("switch_agent");

      let iceServers = [];
      if (typeof bridge.getConfig === "function") {
        try {
          const cfg = await bridge.getConfig();
          if (cfg && Array.isArray(cfg.ice_servers)) {
            iceServers = cfg.ice_servers;
          }
        } catch (_err) {
          // Proceed with host/default ICE servers if config prefetch fails.
        }
      }

      const pc = new PeerConn({ iceServers });
      const dc = pc.createDataChannel(CHANNEL_LABEL, { ordered: true });
      const cur = {
        agentId: targetId,
        sessionId: "",
        pc,
        dc,
        state: "connecting",
        reqSeq: 0,
        remoteDescSet: false,
        queuedLocalICE: [],
        queuedRemoteICE: [],
        pendingReqs: new Map(),
        chunkBuffers: new Map(),
        cache: emptyCache(),
      };
      active = cur;
      onStateChange({ state: "connecting", agentId: targetId });

      pc.onicecandidate = (ev) => {
        if (active !== cur || !ev || !ev.candidate || !ev.candidate.candidate) return;
        const sigPayload = {
          kind: "candidate",
          candidate: ev.candidate.candidate,
          sdp_mid: ev.candidate.sdpMid || "",
          sdp_mline_index: typeof ev.candidate.sdpMLineIndex === "number" ? ev.candidate.sdpMLineIndex : 0,
        };
        if (!cur.sessionId) {
          cur.queuedLocalICE.push(sigPayload);
        } else {
          void bridge.sendSignal(cur.sessionId, { session_id: cur.sessionId, ...sigPayload });
        }
      };

      const openPromise = new Promise((resolve) => {
        dc.onopen = async () => {
          if (active !== cur) {
            resolve(false);
            return;
          }
          cur.state = "connected";
          onStateChange({ state: "connected", agentId: targetId, sessionId: cur.sessionId });
          if (cur.sessionId && typeof bridge.closeSession === "function") {
            // Release control-plane SSE once direct P2P DataChannel is established.
            try {
              await bridge.closeSession(cur.sessionId, true);
            } catch (_err) {
              // Ignore SSE detach errors.
            }
          }
          try {
            await request("subscribe_live", {});
            await refreshAll();
          } catch (_err) {
            // Initial bootstrap queries are best-effort.
          }
          resolve(true);
        };
      });

      dc.onmessage = (ev) => {
        handleDataChannelMessage(cur, ev && ev.data !== undefined ? ev.data : "");
      };

      dc.onclose = () => {
        if (active === cur) {
          void disconnect("datachannel_closed");
        }
      };

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      const localSDP = (pc.localDescription && pc.localDescription.sdp) || offer.sdp;

      let created;
      try {
        created = await bridge.openSession(targetId, localSDP, (sig, evSessionId) => {
          void handleSignalFromServer(cur, evSessionId || cur.sessionId, sig);
        });
      } catch (err) {
        if (active === cur) {
          active = null;
        }
        try {
          dc.close();
          pc.close();
        } catch (_closeErr) {
          // Ignore close errors.
        }
        if ((err && err.code === CODE_REMOTE_VIEW_DISABLED) || (err && err.status === 403 && err.code === CODE_REMOTE_VIEW_DISABLED)) {
          latchAgent(targetId, CODE_REMOTE_VIEW_DISABLED, err.message || CODE_REMOTE_VIEW_DISABLED);
          onStateChange({ state: "latched", agentId: targetId, latch: getLatch(targetId) });
          return { connected: false, latched: true, latch: getLatch(targetId) };
        }
        onNotice({
          kind: "error",
          agentId: targetId,
          code: (err && err.code) || "rtc_connect_failed",
          reason: (err && err.message) || String(err),
        });
        onStateChange({ state: "error", agentId: targetId, error: (err && err.message) || String(err) });
        return { connected: false, latched: false, error: (err && err.message) || String(err) };
      }

      if (active !== cur) {
        if (created && created.sessionId && typeof bridge.closeSession === "function") {
          await bridge.closeSession(created.sessionId, false);
        }
        return { connected: false, latched: false };
      }

      cur.sessionId = created.sessionId;
      for (const cand of cur.queuedLocalICE.splice(0)) {
        void bridge.sendSignal(cur.sessionId, { session_id: cur.sessionId, ...cand });
      }

      return {
        connected: true,
        latched: false,
        sessionId: cur.sessionId,
        openPromise,
      };
    }

    return {
      connect,
      disconnect,
      request,
      refreshAll,
      isLatched,
      getLatch,
      clearLatch,
      getState: () => (active ? { state: active.state, agentId: active.agentId, sessionId: active.sessionId } : { state: "disconnected", agentId: "", sessionId: "" }),
      getCache: () => (active ? { ...active.cache } : emptyCache()),
    };
  }

  const exported = Object.freeze({
    CHANNEL_LABEL,
    CODE_REMOTE_VIEW_DISABLED,
    REASON_REJECTED_BY_USER,
    createRTCTaskClient,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftRTCTaskClient = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
