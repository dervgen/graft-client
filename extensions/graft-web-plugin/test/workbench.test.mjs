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
          if (req.method === "subscribe_live" || req.method === "get_resources") {
            dc.onmessage({
              data: JSON.stringify({ type: "res", id: req.id, ok: true, data: { os: "linux", arch: "amd64", cpu_cores: 8, max_mode: "exec" } }),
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
          } else {
            dc.onmessage({ data: JSON.stringify({ type: "res", id: req.id, ok: true, data: {} }) });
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
  const client = createRTCTaskClient({
    RTCPeerConnectionImpl: FakePeerConnection,
    onNotice: (n) => notices.push(n),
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

  // Agent user executes `graft-agent rtc reject` -> emits agent_closing(rejected_by_user).
  lastDC.onmessage({
    data: JSON.stringify({ type: "event", event: "agent_closing", data: { reason: REASON_REJECTED_BY_USER } }),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(client.isLatched("agt_live"), true);
  assert.equal(notices.at(-1).kind, REASON_REJECTED_BY_USER);
  assert.equal(client.getCache().files.length, 0, "disconnect must wipe in-memory task cache immediately");
});
