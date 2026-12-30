import assert from "node:assert/strict";
import test from "node:test";
import { createRequire } from "node:module";
import { makeElement } from "./helpers/mock-dom.mjs";

const require = createRequire(import.meta.url);
const safeMd = require("../shared/safe-markdown.js");
const domAdapter = require("../shared/gemini-dom-adapter.js");
const { createRTCSignalingBridge, WORKBENCH_RTC_PORT_NAME } = require("../background/rtc-signaling-bridge.js");
const {
  createRTCTaskClient,
  CODE_REMOTE_VIEW_DISABLED,
  REASON_REJECTED_BY_USER,
} = require("../shared/rtc-task-client.js");

function makeMiniDoc() {
  return {
    createElement: (tag) => {
      const el = makeElement(tag);
      const clickListeners = [];
      Object.defineProperty(el, "textContent", {
        configurable: true,
        get() {
          return el.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
        },
        set(val) {
          el.replaceChildren(String(val));
        },
      });
      el.addEventListener = (type, fn) => {
        if (type === "click") clickListeners.push(fn);
      };
      el._onClick = () => {
        for (const fn of clickListeners) fn();
      };
      return el;
    },
    createTextNode: (txt) => ({ nodeType: 3, nodeValue: String(txt), textContent: String(txt) }),
  };
}

test("safe-markdown renders headings, GFM tables, code blocks, extracts artifacts, and blocks unsafe URLs", () => {
  assert.equal(safeMd.isSafeHref("https://github.com/dervgen/graft-client"), true);
  assert.equal(safeMd.isSafeHref("http://127.0.0.1:8790/console"), true);
  assert.equal(safeMd.isSafeHref("http://evil.example.com/phish"), false);
  assert.equal(safeMd.isSafeHref("javascript:alert(1)"), false);
  assert.equal(safeMd.isSafeHref("data:text/html,<script>alert(1)</script>"), false);

  const doc = makeMiniDoc();
  const openedArtifacts = [];
  const md = [
    "# Architecture Plan",
    "",
    "| Wave | Status |",
    "|---|---|",
    "| Wave 1 | Done |",
    "",
    "Check [safe](https://github.com/dervgen) and [bad](javascript:alert(1)).",
    "",
    "```markdown",
    "# Sub-Doc",
    "Line 2",
    "```",
  ].join("\n");

  const frag = safeMd.renderMarkdownToFragment(doc, md, {
    onOpenArtifact: (art) => openedArtifacts.push(art),
  });
  assert.ok(frag.querySelector("h2"), "expected rendered heading");
  assert.ok(frag.querySelector("table"), "expected rendered GFM table");
  const links = frag.querySelectorAll("a");
  assert.equal(links.length, 1, "unsafe javascript: link must not render as <a>");
  assert.equal(links[0].getAttribute("href"), "https://github.com/dervgen");

  const openBtn = frag.querySelector("button");
  assert.ok(openBtn, "markdown fence should render Open in Reader button");
  openBtn.click();
  assert.equal(openedArtifacts.length, 1);
  assert.equal(openedArtifacts[0].isMarkdown, true);

  const arts = safeMd.extractArtifactsFromTurns([
    { role: "model", text: "Updated `docs/plans/PLAN-0045.md`:\n```go\npackage main\n```" },
  ]);
  assert.equal(arts.length, 2);
  assert.ok(arts.some((a) => a.path === "docs/plans/PLAN-0045.md" && a.isMarkdown));
});

test("gemini-dom-adapter extracts primary/fallback turns and degrades cleanly on unrecognized DOM (NEG-WB-06)", () => {
  const root = makeElement("div");
  const uq = makeElement("user-query");
  uq.append("Review PLAN-0045");
  const mr = makeElement("model-response");
  const pre = makeElement("pre");
  const code = makeElement("code");
  code.className = "language-go";
  code.append("func main() {}");
  pre.append(code);
  mr.append("Here is the code:", pre);
  root.append(uq, mr);

  const snap = domAdapter.extractConversationSnapshot(root, { cid: "chat_1", title: "PLAN-0045" });
  assert.equal(snap.degraded, false);
  assert.equal(snap.turns.length, 2);
  assert.equal(snap.turns[0].role, "user");
  assert.equal(snap.turns[1].role, "model");
  assert.match(snap.turns[1].text, /```go\nfunc main\(\) \{\}\n```/);

  // Unrecognized DOM layout degrades cleanly without throwing (NEG-WB-06).
  const alienRoot = makeElement("div");
  alienRoot.append(makeElement("custom-unknown-shell"));
  const degraded = domAdapter.extractConversationSnapshot(alienRoot, { cid: "chat_2" });
  assert.equal(degraded.degraded, true);
  assert.equal(degraded.reason, "layout_unrecognized");
  assert.deepEqual(degraded.turns, []);
});

test("rtc-signaling-bridge forwards signals and cascades DELETE on port disconnect (NEG-WB-05)", async () => {
  const closedSessions = [];
  let streamAborted = false;
  const fakeClient = {
    getRTCConfig: async () => ({ enabled: true, ice_servers: [] }),
    createRTCSession: async (_base, _tok, agentId) => {
      if (agentId === "agt_disabled") {
        const err = new Error("disabled locally");
        err.status = 403;
        err.code = "remote_view_disabled";
        throw err;
      }
      return { session_id: "rtc_test_01", ice_servers: [], channel_label: "graft-tasks-v1" };
    },
    connectRTCSessionEvents: async (_base, _tok, _sid, opts) => {
      opts.onEvent({ event: "rtc_signal", data: { session_id: "rtc_test_01", kind: "answer", sdp: "v=0\r\n" } });
      await new Promise((resolve) => {
        opts.signal.addEventListener("abort", () => {
          streamAborted = true;
          resolve();
        });
      });
    },
    postRTCSessionSignal: async () => ({ ok: true }),
    closeRTCSession: async (_base, _tok, sid) => {
      closedSessions.push(sid);
      return { ok: true };
    },
  };

  const bridge = createRTCSignalingBridge({
    getConsoleClient: () => fakeClient,
    loadConsoleAuth: async () => ({ baseURL: "https://graft.example.com", token: "gplg1_tok" }),
  });

  const msgListeners = [];
  const discListeners = [];
  const outbox = [];
  const port = {
    name: WORKBENCH_RTC_PORT_NAME,
    postMessage: (m) => outbox.push(m),
    onMessage: { addListener: (fn) => msgListeners.push(fn) },
    onDisconnect: { addListener: (fn) => discListeners.push(fn) },
  };
  assert.equal(bridge.attachPort(port), true);

  // 1. 403 remote_view_disabled surfaces RTC_OPEN_ERROR cleanly.
  msgListeners[0]({ type: "RTC_OPEN_SESSION", reqId: "r_dis", agentId: "agt_disabled", sdp: "v=0\r\n" });
  await new Promise((r) => setTimeout(r, 20));
  const errMsg = outbox.find((m) => m.type === "RTC_OPEN_ERROR");
  assert.ok(errMsg && errMsg.code === "remote_view_disabled");

  // 2. Successful open relays answer and cascades DELETE when Workbench tab closes (port disconnect).
  msgListeners[0]({ type: "RTC_OPEN_SESSION", reqId: "r_ok", agentId: "agt_ok", sdp: "v=0\r\n" });
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(outbox.some((m) => m.type === "RTC_SESSION_CREATED" && m.sessionId === "rtc_test_01"));
  assert.ok(outbox.some((m) => m.type === "RTC_SIGNAL_EVENT" && m.signal.kind === "answer"));

  discListeners[0]();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(streamAborted, true, "SSE stream must abort immediately on port disconnect");
  assert.deepEqual(closedSessions, ["rtc_test_01"], "DELETE /api/v1/plugin/rtc/sessions/{id} must fire on port disconnect");
});

test("rtc-task-client latches rejectedLatch on 403 remote_view_disabled (NEG-WB-03), reassembles chunks, and handles mid-stream rejected_by_user (NEG-WB-04)", async () => {
  const sentRequests = [];
  let lastDC = null;

  class FakePeerConnection {
    createDataChannel(label) {
      const dc = {
        label,
        readyState: "connecting",
        onopen: null,
        onmessage: null,
        onclose: null,
        send: (raw) => {
          const req = JSON.parse(raw);
          sentRequests.push(req);
          if (req.method === "subscribe_live") {
            dc.onmessage({ data: JSON.stringify({ type: "res", id: req.id, ok: true, data: { subscribed: true } }) });
          } else if (req.method === "summary") {
            dc.onmessage({
              data: JSON.stringify({
                type: "res",
                id: req.id,
                ok: true,
                data: {
                  agent_id: "agt_live",
                  agent_name: "live-box",
                  os: "linux",
                  arch: "amd64",
                  version: "1.16.0",
                  resources: {
                    cpu_count: 8,
                    active_calls: 1,
                    max_mode: "exec",
                    sandbox_tier: "linux_bwrap",
                  },
                },
              }),
            });
          } else if (req.method === "list_files") {
            // Exercise multi-chunk reassembly for list_files!
            const full = JSON.stringify({
              type: "res",
              id: req.id,
              ok: true,
              data: { files: [{ id: 1, path: "docs/RFC-0037.md", access_kind: "edit", workspace_id: "ws_1" }] },
            });
            const half = Math.floor(full.length / 2);
            dc.onmessage({ data: JSON.stringify({ type: "chunk", id: req.id, seq: 0, total: 2, data: full.slice(0, half) }) });
            dc.onmessage({ data: JSON.stringify({ type: "chunk", id: req.id, seq: 1, total: 2, data: full.slice(half) }) });
          } else if (req.method === "list_sessions" || req.method === "list_operations" || req.method === "list_commands" || req.method === "list_prs" || req.method === "list_logs") {
            dc.onmessage({ data: JSON.stringify({ type: "res", id: req.id, ok: true, data: {} }) });
          } else {
            dc.onmessage({
              data: JSON.stringify({
                type: "res",
                id: req.id,
                ok: false,
                error: { code: "method_not_allowed", message: `unsupported method "${req.method}"` },
              }),
            });
          }
        },
        close: () => {
          dc.readyState = "closed";
        },
      };
      lastDC = dc;
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: "v=0\r\no=fake\r\n" };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription() {}
    async addIceCandidate() {}
    close() {}
  }

  let openCalls = 0;
  let signalHook = null;
  const notices = [];
  const stateChanges = [];
  const client = createRTCTaskClient({
    RTCPeerConnectionImpl: FakePeerConnection,
    onNotice: (n) => notices.push(n),
    onStateChange: (s) => stateChanges.push(s),
    bridge: {
      getConfig: async () => ({ ice_servers: [] }),
      openSession: async (agentId, _sdp, onSig) => {
        openCalls += 1;
        signalHook = onSig;
        if (agentId === "agt_optout") {
          const err = new Error("disabled");
          err.status = 403;
          err.code = CODE_REMOTE_VIEW_DISABLED;
          throw err;
        }
        return { sessionId: "rtc_live_1" };
      },
      sendSignal: async () => {},
      closeSession: async () => {},
    },
  });

  // 1. NEG-WB-03: 403 remote_view_disabled latches agent and suppresses automatic reconnects.
  const r1 = await client.connect("agt_optout");
  assert.equal(r1.connected, false);
  assert.equal(r1.latched, true);
  assert.equal(client.isLatched("agt_optout"), true);
  assert.equal(notices.at(-1).kind, CODE_REMOTE_VIEW_DISABLED);
  assert.equal(openCalls, 1);

  // Automatic retry (manual: false) MUST NOT invoke signaling bridge!
  const rAuto = await client.connect("agt_optout", { manual: false });
  assert.equal(rAuto.latched, true);
  assert.equal(openCalls, 1, "latched agent must never auto-reconnect without manual: true");

  // 2. Live P2P connection + chunked list_files + mid-stream agent_closing(rejected_by_user) (NEG-WB-04).
  const rLive = await client.connect("agt_live", { manual: true });
  assert.equal(rLive.connected, true);
  signalHook({ kind: "answer", sdp: "v=0\r\n" });
  lastDC.readyState = "open";
  await lastDC.onopen();

  const cachedBefore = client.getCache();
  assert.equal(cachedBefore.files.length, 1);
  assert.equal(cachedBefore.files[0].path, "docs/RFC-0037.md");
  assert.equal(cachedBefore.resources.os, "linux");
  assert.equal(cachedBefore.resources.cpu_count, 8);
  assert.equal(cachedBefore.resources.sandbox_tier, "linux_bwrap");
  assert.ok(!sentRequests.some((r) => r.method === "get_resources"), "must call real rtc_rpc summary method, not get_resources");

  // Verify real rtc_rpc.go live event names (operation_recorded / log_entry) update cache in real time.
  lastDC.onmessage({
    data: JSON.stringify({ type: "event", event: "operation_recorded", data: { id: "op_1", tool: "read_file", status: "ok" } }),
  });
  lastDC.onmessage({
    data: JSON.stringify({ type: "event", event: "log_entry", data: { level: "INFO", msg: "live log line" } }),
  });
  assert.equal(client.getCache().operations.length, 1);
  assert.equal(client.getCache().operations[0].tool, "read_file");
  assert.equal(client.getCache().logs.length, 1);
  assert.equal(client.getCache().logs[0].msg, "live log line");

  // Verify structured rtc_rpc.go error envelope ({error: {code, message}}) rejects with err.code.
  await assert.rejects(
    () => client.request("read_raw_file", {}),
    (err) => err && err.code === "method_not_allowed" && /unsupported method/.test(err.message),
  );

  // Verify > 2 MiB chunk overflow is dropped cleanly without corrupting state.
  const bigChunk = "a".repeat(1024 * 1024 + 64);
  lastDC.onmessage({ data: JSON.stringify({ type: "chunk", id: "ovf", seq: 0, total: 3, data: bigChunk }) });
  lastDC.onmessage({ data: JSON.stringify({ type: "chunk", id: "ovf", seq: 1, total: 3, data: bigChunk }) });
  lastDC.onmessage({ data: JSON.stringify({ type: "chunk", id: "ovf", seq: 2, total: 3, data: bigChunk }) });

  // Agent user executes `graft-agent rtc reject` -> emits agent_closing(rejected_by_user).
  lastDC.onmessage({
    data: JSON.stringify({ type: "event", event: "agent_closing", data: { reason: REASON_REJECTED_BY_USER } }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(client.isLatched("agt_live"), true);
  assert.equal(notices.at(-1).kind, REASON_REJECTED_BY_USER);
  assert.equal(stateChanges.at(-1).state, "latched", "rejected session must keep UI state as latched, not overwrite with disconnected");
  assert.equal(client.getCache().files.length, 0, "disconnect must wipe in-memory task cache immediately");
});

test("gemini-mirror attaches zero MutationObserver while idle and disconnects when watch stops (NEG-WB-02)", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const vm = await import("node:vm");
  const { fileURLToPath } = await import("node:url");
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const mirrorSrc = fs.readFileSync(path.resolve(dir, "../content/gemini-mirror.js"), "utf8");

  let observeCalls = 0;
  let disconnectCalls = 0;
  let messageListener = null;

  class FakeMutationObserver {
    observe() { observeCalls += 1; }
    disconnect() { disconnectCalls += 1; }
  }

  const fakeRoot = makeElement("html");
  const sandbox = {
    globalThis: null,
    MutationObserver: FakeMutationObserver,
    location: { origin: "https://gemini.google.com", pathname: "/app/chat123" },
    document: {
      title: "Test Chat - Google Gemini",
      documentElement: fakeRoot,
      querySelectorAll: () => [],
      querySelector: () => null,
    },
    chrome: {
      runtime: {
        id: "ext_test_id",
        sendMessage: async () => ({ ok: true }),
        onMessage: {
          addListener: (fn) => { messageListener = fn; },
        },
      },
    },
    setTimeout,
    clearTimeout,
    GraftGeminiDomAdapter: domAdapter,
    WebAntigravityModes: require("../shared/modes.js"),
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(mirrorSrc, sandbox, { filename: "gemini-mirror.js" });

  assert.equal(observeCalls, 0, "idle Gemini tab must not attach MutationObserver before Workbench subscribes");
  assert.equal(typeof messageListener, "function");

  const replies = [];
  messageListener({ type: "WORKBENCH_GET_SNAPSHOT", watch: true }, { id: "ext_test_id" }, (r) => replies.push(r));
  assert.equal(observeCalls, 1, "subscribing watch:true must lazily attach MutationObserver");
  assert.equal(replies[0].ok, true);

  messageListener({ type: "WORKBENCH_SET_WATCH", watch: false }, { id: "ext_test_id" }, (r) => replies.push(r));
  assert.equal(disconnectCalls, 1, "watch:false must immediately disconnect MutationObserver");
});

test("workbench-port buildPriorityActionNodes accepts approval_id and avoids duplication in fallback mode", () => {
  const wbPort = require("../workbench/workbench-port.js");
  const i18n = require("../shared/i18n.js");
  const doc = makeMiniDoc();
  const tr = (k, p) => i18n.t("en", k, p);
  const decided = [];
  const killed = [];
  const snapshot = {
    pending_approvals: [
      { approval_id: "apr_live_1", agent_id: "agt_1", agent_name: "gcp-build-01", tool: "github_merge_pr", risk_tier: "C" },
    ],
    active_calls: [
      { call_id: "call_live_1", agent_id: "agt_1", agent_name: "gcp-build-01", workspace_id: "ws_1", tool: "run_tests" },
    ],
    recent_calls: [
      { call_id: "call_old_1", agent_id: "agt_1", agent_name: "gcp-build-01", tool: "read_file", status: "ok", duration_ms: 15 },
    ],
  };

  const priorityNodes = wbPort.buildPriorityActionNodes(doc, snapshot, tr, {
    onDecideApproval: (id, dec) => decided.push([id, dec]),
    onKillCall: (id) => killed.push(id),
  });
  assert.equal(priorityNodes.length, 2, "must render approval_id ticket and active_call");
  const aprButtons = priorityNodes[0].querySelectorAll("button");
  assert.equal(aprButtons.length, 2);
  aprButtons[0].click();
  aprButtons[1].click();
  assert.deepEqual(decided, [
    ["apr_live_1", "allow"],
    ["apr_live_1", "deny"],
  ]);
  const killBtn = priorityNodes[1].querySelector("button");
  killBtn.click();
  assert.deepEqual(killed, ["call_live_1"]);

  const recentOnly = wbPort.buildSnapshotFallbackNodes(
    doc,
    snapshot,
    tr,
    { onDecideApproval: () => {}, onKillCall: () => {} },
    { includePriority: false },
  );
  assert.equal(recentOnly.length, 1, "includePriority:false must render recent_calls without duplicating priority actions");
  assert.match(recentOnly[0].textContent, /read_file/);
});

test("workbench controller renders 4 valid mode chips, keeps priority approvals visible while P2P connected, flags webrtc_view_disabled, and handles subtab keyboard navigation", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const vm = await import("node:vm");
  const { fileURLToPath } = await import("node:url");
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const wbSrc = fs.readFileSync(path.resolve(dir, "../workbench/workbench.js"), "utf8");

  const byId = new Map();
  const subtabBtns = [];
  const createTracked = (tag, id = "", extra = {}) => {
    const el = makeElement(tag);
    el.id = id;
    el.hidden = Boolean(extra.hidden);
    el.dataset = extra.dataset || {};
    const listeners = new Map();
    Object.defineProperty(el, "textContent", {
      configurable: true,
      get() {
        return el.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
      },
      set(val) {
        el.replaceChildren(String(val));
      },
    });
    el.addEventListener = (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    };
    el.dispatch = (type, ev = {}) => {
      for (const fn of listeners.get(type) || []) fn(ev);
    };
    el.focus = () => {
      el._focused = true;
    };
    el.classList = {
      toggle: (cls, force) => {
        const set = new Set(String(el.className || "").split(/\s+/).filter(Boolean));
        const shouldHave = force === undefined ? !set.has(cls) : Boolean(force);
        if (shouldHave) set.add(cls);
        else set.delete(cls);
        el.className = [...set].join(" ");
        return shouldHave;
      },
      add: (cls) => el.classList.toggle(cls, true),
      remove: (cls) => el.classList.toggle(cls, false),
      contains: (cls) => String(el.className || "").split(/\s+/).includes(cls),
    };
    if (id) byId.set(id, el);
    return el;
  };

  for (const id of [
    "wb-mode-bar",
    "wb-btn-sync",
    "wb-btn-focus-tab",
    "wb-btn-lang",
    "wb-toast-region",
    "wb-convs-count",
    "wb-conv-list",
    "wb-agents-count",
    "wb-agent-list",
    "wb-dom-degraded-banner",
    "wb-chat-stream",
    "wb-reader-drawer",
    "wb-reader-title",
    "wb-reader-lang",
    "wb-reader-mode-rendered",
    "wb-reader-mode-source",
    "wb-reader-mode-split",
    "wb-reader-close",
    "wb-reader-rendered",
    "wb-reader-source",
    "wb-prompt-form",
    "wb-prompt-input",
    "wb-btn-draft",
    "wb-btn-send",
    "wb-feedback",
    "wb-priority-section",
    "wb-priority-count",
    "wb-priority-list",
    "wb-artifacts-count",
    "wb-artifacts-list",
    "wb-rtc-badge",
    "wb-rtc-agent-label",
    "wb-btn-rtc-retry",
    "wb-btn-rtc-disconnect",
    "wb-rtc-resources",
    "wb-rtc-records",
  ]) {
    createTracked("div", id);
  }
  for (const sub of ["sessions", "operations", "commands", "files", "prs", "logs"]) {
    const btn = createTracked("button", `wb-subtab-${sub}`, { dataset: { subtab: sub } });
    btn.className = sub === "sessions" ? "wb-subtab active" : "wb-subtab";
    subtabBtns.push(btn);
  }

  let capturedRtcHooks = null;
  const runtimeMessages = [];
  const storageSnapshot = {
    agents: [
      { id: "agt_live", name: "gcp-build-01", status: "online", os: "linux", sandbox_tier: "linux_bwrap", capabilities_ext: ["webrtc_view_v1"] },
      { id: "agt_off", name: "win-dev", status: "online", os: "windows", sandbox_tier: "unsandboxed_trusted", capabilities_ext: ["webrtc_view_disabled"] },
    ],
    pending_approvals: [{ approval_id: "apr_p0_1", agent_id: "agt_live", tool: "github_merge_pr", risk_tier: "C" }],
    active_calls: [{ call_id: "call_p0_1", agent_id: "agt_live", tool: "run_tests", workspace_id: "ws_1" }],
    recent_calls: [],
  };

  const sandbox = {
    globalThis: null,
    location: { search: "" },
    URLSearchParams,
    setTimeout,
    clearTimeout,
    document: {
      documentElement: { lang: "en" },
      getElementById: (id) => byId.get(id) || null,
      querySelectorAll: (sel) => (sel === ".wb-subtab" ? subtabBtns : []),
      createElement: (tag) => createTracked(tag),
      createTextNode: (txt) => ({ nodeType: 3, nodeValue: String(txt), textContent: String(txt) }),
    },
    chrome: {
      runtime: {
        sendMessage: async (msg) => {
          runtimeMessages.push(msg);
          if (msg.type === "LIST_GEMINI_TABS") {
            return {
              ok: true,
              tabs: [{ tabId: 7, cid: "chat_inherit_1", title: "Inherit Chat", url: "https://gemini.google.com/app/chat_inherit_1", active: true }],
            };
          }
          if (msg.type === "WORKBENCH_PULL_TAB") {
            return { ok: true, snapshot: { degraded: false, turns: [] }, meta: { cid: "chat_inherit_1" } };
          }
          return { ok: true };
        },
        connect: () => ({ onMessage: { addListener: () => {} }, onDisconnect: { addListener: () => {} }, postMessage: () => {} }),
      },
      storage: {
        local: {
          get: async () => ({
            settings: { defaultMode: "auto", language: "en" },
            conversations: { chat_inherit_1: { cid: "chat_inherit_1", mode: "inherit", url: "https://gemini.google.com/app/chat_inherit_1" } },
            consoleAuth: { baseURL: "https://graft.example.com", token: "gplg1_tok" },
            consoleSnapshot: storageSnapshot,
          }),
          set: async () => {},
        },
        onChanged: { addListener: () => {} },
      },
    },
    WebAntigravityI18n: require("../shared/i18n.js"),
    WebAntigravityTools: require("../shared/tools.js"),
    WebAntigravityModes: require("../shared/modes.js"),
    GraftSafeMarkdown: require("../shared/safe-markdown.js"),
    GraftWorkbenchPort: require("../workbench/workbench-port.js"),
    GraftWorkbenchRender: require("../workbench/workbench-render.js"),
    GraftRTCTaskClient: {
      CODE_REMOTE_VIEW_DISABLED,
      createRTCTaskClient: (opts) => {
        capturedRtcHooks = opts;
        return {
          isLatched: () => false,
          connect: async () => ({ connected: true }),
          disconnect: async () => {},
        };
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(wbSrc, sandbox, { filename: "workbench.js" });
  await new Promise((r) => setTimeout(r, 25));

  // 1. Mode bar has strictly 4 valid modes (no inherit/undefined chip) and highlights defaultMode="auto".
  const modeBtns = byId.get("wb-mode-bar").childNodes;
  assert.equal(modeBtns.length, 4, "mode bar must render strictly 4 valid modes");
  assert.deepEqual(modeBtns.map((b) => b.textContent), ["Review", "Ask", "Auto", "Turbo"]);
  assert.equal(modeBtns[2].getAttribute("aria-pressed"), "true", "inherit conversation must fall back to global defaultMode");

  // 2. Agent with capabilities_ext=["webrtc_view_disabled"] shows Rejected badge proactively.
  const agentItems = byId.get("wb-agent-list").childNodes;
  assert.equal(agentItems.length, 2);
  assert.match(agentItems[1].textContent, /Rejected by Agent/);

  // 3. Pinned priority approvals & active calls stay visible even when WebRTC transitions to connected.
  capturedRtcHooks.onStateChange({ state: "connected", agentId: "agt_live" });
  assert.equal(byId.get("wb-priority-section").hidden, false, "priority section must stay visible while P2P connected");
  assert.equal(byId.get("wb-priority-count").textContent, "2");
  const priorityButtons = byId.get("wb-priority-list").querySelectorAll("button");
  priorityButtons[0].dispatch("click");
  assert.ok(
    runtimeMessages.some((m) => m.type === "CONSOLE_DECIDE_APPROVAL" && m.approvalId === "apr_p0_1" && m.decision === "allow"),
    "clicking Allow in pinned priority zone while P2P connected must dispatch CONSOLE_DECIDE_APPROVAL",
  );

  // 4. Subtab keyboard navigation updates ARIA attributes and aria-labelledby.
  subtabBtns[0].dispatch("keydown", { key: "ArrowRight", preventDefault: () => {} });
  assert.equal(subtabBtns[1].getAttribute("aria-selected"), "true");
  assert.equal(subtabBtns[1].getAttribute("tabindex"), "0");
  assert.equal(subtabBtns[0].getAttribute("aria-selected"), "false");
  assert.equal(subtabBtns[0].getAttribute("tabindex"), "-1");
  assert.equal(byId.get("wb-rtc-records").getAttribute("aria-labelledby"), "wb-subtab-operations");
  assert.equal(subtabBtns[1]._focused, true);

  subtabBtns[1].dispatch("keydown", { key: "End", preventDefault: () => {} });
  assert.equal(subtabBtns[5].getAttribute("aria-selected"), "true");
  assert.equal(byId.get("wb-rtc-records").getAttribute("aria-labelledby"), "wb-subtab-logs");
});

test("NEG-TUI-09: storage.onChanged for settings/consoleSnapshot/logs must NOT replace chatStream turn DOM nodes", async () => {
  const fs = await import("node:fs");
  const path = await import("node:path");
  const vm = await import("node:vm");
  const { fileURLToPath } = await import("node:url");
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const wbSrc = fs.readFileSync(path.resolve(dir, "../workbench/workbench.js"), "utf8");

  const byId = new Map();
  const subtabBtns = [];
  const createTracked = (tag, id = "", extra = {}) => {
    const el = makeElement(tag);
    el.id = id;
    el.hidden = Boolean(extra.hidden);
    el.dataset = extra.dataset || {};
    const listeners = new Map();
    Object.defineProperty(el, "textContent", {
      configurable: true,
      get() {
        return el.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
      },
      set(val) {
        el.replaceChildren(String(val));
      },
    });
    el.addEventListener = (type, fn) => {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    };
    el.dispatch = (type, ev = {}) => {
      for (const fn of listeners.get(type) || []) fn(ev);
    };
    el.focus = () => {
      el._focused = true;
    };
    el.classList = {
      toggle: (cls, force) => {
        const set = new Set(String(el.className || "").split(/\s+/).filter(Boolean));
        const shouldHave = force === undefined ? !set.has(cls) : Boolean(force);
        if (shouldHave) set.add(cls);
        else set.delete(cls);
        el.className = [...set].join(" ");
        return shouldHave;
      },
      add: (cls) => el.classList.toggle(cls, true),
      remove: (cls) => el.classList.toggle(cls, false),
      contains: (cls) => String(el.className || "").split(/\s+/).includes(cls),
    };
    if (id) byId.set(id, el);
    return el;
  };

  for (const id of [
    "wb-mode-bar", "wb-btn-sync", "wb-btn-focus-tab", "wb-btn-lang", "wb-toast-region",
    "wb-convs-count", "wb-conv-list", "wb-agents-count", "wb-agent-list", "wb-dom-degraded-banner",
    "wb-chat-stream", "wb-reader-drawer", "wb-reader-title", "wb-reader-lang",
    "wb-reader-mode-rendered", "wb-reader-mode-source", "wb-reader-mode-split", "wb-reader-close",
    "wb-reader-rendered", "wb-reader-source", "wb-prompt-form", "wb-prompt-input",
    "wb-btn-draft", "wb-btn-send", "wb-feedback", "wb-priority-section", "wb-priority-count",
    "wb-priority-list", "wb-artifacts-count", "wb-artifacts-list", "wb-rtc-badge",
    "wb-rtc-agent-label", "wb-btn-rtc-retry", "wb-btn-rtc-disconnect", "wb-rtc-resources", "wb-rtc-records",
  ]) {
    createTracked("div", id);
  }
  for (const sub of ["sessions", "operations", "commands", "files", "prs", "logs"]) {
    const btn = createTracked("button", `wb-subtab-${sub}`, { dataset: { subtab: sub } });
    btn.className = sub === "sessions" ? "wb-subtab active" : "wb-subtab";
    subtabBtns.push(btn);
  }

  let storageChangedCb = null;
  const sandbox = {
    globalThis: null,
    location: { search: "" },
    URLSearchParams,
    setTimeout,
    clearTimeout,
    document: {
      documentElement: { lang: "en" },
      getElementById: (id) => byId.get(id) || null,
      querySelectorAll: (sel) => (sel === ".wb-subtab" ? subtabBtns : []),
      createElement: (tag) => createTracked(tag),
      createTextNode: (txt) => ({ nodeType: 3, nodeValue: String(txt), textContent: String(txt) }),
    },
    chrome: {
      runtime: {
        sendMessage: async (msg) => {
          if (msg.type === "LIST_GEMINI_TABS") {
            return { ok: true, tabs: [{ tabId: 9, cid: "chat_sel_1", title: "Selection Chat", url: "https://gemini.google.com/app/chat_sel_1", active: true }] };
          }
          if (msg.type === "WORKBENCH_PULL_TAB") {
            return {
              ok: true,
              snapshot: { degraded: false, turns: [{ role: "user", text: "Hello selection" }, { role: "model", text: "Keep my DOM node stable" }] },
              meta: { cid: "chat_sel_1" },
            };
          }
          return { ok: true };
        },
        connect: () => ({ onMessage: { addListener: () => {} }, onDisconnect: { addListener: () => {} }, postMessage: () => {} }),
      },
      storage: {
        local: {
          get: async () => ({
            settings: { defaultMode: "auto", language: "en" },
            conversations: {},
            consoleAuth: { baseURL: "https://graft.example.com", token: "gplg1_tok" },
            consoleSnapshot: { agents: [], active_calls: [], pending_approvals: [], recent_calls: [] },
          }),
          set: async () => {},
        },
        onChanged: {
          addListener: (fn) => { storageChangedCb = fn; },
        },
      },
    },
    WebAntigravityI18n: require("../shared/i18n.js"),
    WebAntigravityTools: require("../shared/tools.js"),
    WebAntigravityModes: require("../shared/modes.js"),
    GraftSafeMarkdown: require("../shared/safe-markdown.js"),
    GraftWorkbenchPort: require("../workbench/workbench-port.js"),
    GraftWorkbenchRender: require("../workbench/workbench-render.js"),
    GraftRTCTaskClient: {
      CODE_REMOTE_VIEW_DISABLED,
      createRTCTaskClient: () => ({
        isLatched: () => false,
        connect: async () => ({ connected: true }),
        disconnect: async () => {},
      }),
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(wbSrc, sandbox, { filename: "workbench.js" });
  await new Promise((r) => setTimeout(r, 25));

  const chatStream = byId.get("wb-chat-stream");
  assert.equal(chatStream.childNodes.length, 2, "expected 2 rendered chat turns");
  const firstTurnBefore = chatStream.childNodes[0];
  const secondTurnBefore = chatStream.childNodes[1];

  assert.equal(typeof storageChangedCb, "function", "expected chrome.storage.onChanged listener");
  storageChangedCb({ logs: { newValue: [{ action: "approve" }] } }, "local");
  assert.strictEqual(chatStream.childNodes[0], firstTurnBefore, "NEG-TUI-09: logs change must not rebuild chatStream");

  storageChangedCb({ settings: { newValue: { defaultMode: "turbo", language: "en" } } }, "local");
  assert.strictEqual(chatStream.childNodes[0], firstTurnBefore, "NEG-TUI-09: settings change must not rebuild chatStream");

  storageChangedCb({
    consoleSnapshot: {
      newValue: {
        agents: [{ id: "agt_1", name: "box", status: "online" }],
        active_calls: [{ call_id: "c1", agent_id: "agt_1", tool: "run_tests" }],
        pending_approvals: [],
        recent_calls: [],
      },
    },
  }, "local");
  assert.strictEqual(chatStream.childNodes[0], firstTurnBefore, "NEG-TUI-09: consoleSnapshot change must not rebuild chatStream");
  assert.strictEqual(chatStream.childNodes[1], secondTurnBefore, "NEG-TUI-09: second turn DOM node must stay identical");

  // Also verify keyboard activation (tabindex/role/Enter/Space) on conversation items & artifacts,
  // plus Allow/Deny/Kill descriptive aria-label, anti-double-click pending lock, and failure feedback.
  const convItems = byId.get("wb-conv-list").childNodes;
  assert.equal(convItems[0].getAttribute("tabindex"), "0");
  assert.equal(convItems[0].getAttribute("role"), "button");

  const wbPort = require("../workbench/workbench-port.js");
  const i18n = require("../shared/i18n.js");
  const tr = (k, p) => i18n.t("en", k, p);
  const doc = makeMiniDoc();
  let resolveApprove;
  let approveCalls = 0;
  let killCalls = 0;
  const errors = [];
  const pNodes = wbPort.buildPriorityActionNodes(
    doc,
    {
      pending_approvals: [
        { approval_id: "apr_lock_1", agent_id: "agt_1", tool: "github_merge_pr", risk_tier: "C", summary: "merge PR #99" },
      ],
      active_calls: [
        { call_id: "call_lock_1", agent_id: "agt_1", tool: "run_tests", workspace_id: "ws_1" },
      ],
    },
    tr,
    {
      onDecideApproval: () => {
        approveCalls += 1;
        return new Promise((r) => { resolveApprove = r; });
      },
      onKillCall: async () => {
        killCalls += 1;
        return { ok: false, error: "call_not_found" };
      },
      onActionError: (msg) => errors.push(msg),
    },
  );
  const [allowBtn, denyBtn] = pNodes[0].querySelectorAll("button");
  assert.match(allowBtn.getAttribute("aria-label"), /github_merge_pr.*apr_lock_1/);
  assert.match(denyBtn.getAttribute("aria-label"), /github_merge_pr.*apr_lock_1/);
  assert.match(pNodes[0].textContent, /merge PR #99/);
  allowBtn.click();
  allowBtn.click();
  denyBtn.click();
  assert.equal(approveCalls, 1, "anti-double-click pending lock must prevent duplicate approval calls while in flight");
  assert.equal(allowBtn.disabled, true);
  assert.equal(denyBtn.disabled, true);
  assert.equal(allowBtn.getAttribute("aria-busy"), "true");
  resolveApprove({ ok: false, error: "approval_expired" });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(allowBtn.disabled, false, "failed approval must re-enable button");
  assert.equal(errors[0], "approval_expired");

  const killBtn = pNodes[1].querySelector("button");
  assert.match(killBtn.getAttribute("aria-label"), /run_tests.*call_lock_1/);
  killBtn.click();
  killBtn.click();
  assert.equal(killCalls, 1, "anti-double-click pending lock must prevent duplicate kill calls");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(killBtn.disabled, false, "failed kill must re-enable button");
  assert.equal(errors[1], "call_not_found");
});
