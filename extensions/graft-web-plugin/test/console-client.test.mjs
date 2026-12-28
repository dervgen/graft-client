import assert from "node:assert/strict";
import test from "node:test";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const {
  PROTOCOL_VERSION,
  validateConsoleOrigin,
  effectiveRiskTierForAgent,
  createConsoleClient,
} = require("../background/console-client.js");

test("validateConsoleOrigin accepts https and loopback http, rejects unsafe URLs", () => {
  assert.equal(validateConsoleOrigin("https://graft.example.com/"), "https://graft.example.com");
  assert.equal(validateConsoleOrigin("http://127.0.0.1:8790/"), "http://127.0.0.1:8790");
  assert.equal(validateConsoleOrigin("http://localhost:8790"), "http://localhost:8790");
  assert.throws(() => validateConsoleOrigin("http://graft.example.com"));
  assert.throws(() => validateConsoleOrigin("https://user:pass@graft.example.com"));
  assert.throws(() => validateConsoleOrigin("https://graft.example.com?x=1"));
  assert.throws(() => validateConsoleOrigin("ftp://graft.example.com"));
  assert.throws(() => validateConsoleOrigin(123));
  assert.throws(() => validateConsoleOrigin("   "));
  assert.throws(() => validateConsoleOrigin("not a url"));
  assert.equal(validateConsoleOrigin("http://[::1]:8790/"), "http://[::1]:8790");
});

test("effectiveRiskTierForAgent escalates run_command based on real sandbox_tier", () => {
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "linux_bwrap"), "A");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "windows_wsl2_bwrap"), "A");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "macos_seatbelt"), "B");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "windows_job_restricted"), "B");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "unsandboxed_trusted"), "C");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "unknown_tier"), "C");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "toString"), "C");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "constructor"), "C");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "__proto__"), "C");
  assert.equal(effectiveRiskTierForAgent("run_command", "A", "hasOwnProperty"), "C");
  assert.equal(effectiveRiskTierForAgent("github_merge_pr", "C", "linux_bwrap"), "C");
  assert.equal(effectiveRiskTierForAgent("run_tests", "A", "unsandboxed_trusted"), "C");
  assert.equal(effectiveRiskTierForAgent("manage_deps", "B", "linux_bwrap"), "B");
  assert.equal(effectiveRiskTierForAgent("manage_deps", "B", "unsandboxed_trusted"), "C");
  assert.equal(effectiveRiskTierForAgent("read_file", "A", "unsandboxed_trusted"), "A");
  assert.equal(effectiveRiskTierForAgent("unknown_tool", undefined, "linux_bwrap"), "C");
  assert.equal(effectiveRiskTierForAgent("unknown_tool", "", "linux_bwrap"), "C");
  assert.equal(effectiveRiskTierForAgent("unknown_tool", "D", "linux_bwrap"), "C");
  assert.equal(effectiveRiskTierForAgent("unknown_tool", "toString", "linux_bwrap"), "C");
});

test("createConsoleClient sends X-Graft-Protocol and Bearer token for pairing/monitor/control", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ ok: true }),
    };
  };
  const client = createConsoleClient(mockFetch, { clientVersion: "0.1.0" });
  await client.startDevicePairing("https://graft.example.com", "chrome-sidepanel");
  await client.fetchSnapshot("https://graft.example.com", "gplg1_tok");
  await client.cancelCall("https://graft.example.com", "gplg1_tok", "call_abc", "stop");
  await client.decideApproval("https://graft.example.com", "gplg1_tok", "apr_1", "allow", "ok");
  await client.putPolicy("https://graft.example.com", "gplg1_tok", 1, { default_mode: "auto" });

  assert.equal(calls.length, 5);
  assert.equal(calls[0].url, "https://graft.example.com/api/v1/plugin/device/code");
  assert.equal(calls[0].init.headers["X-Graft-Protocol"], PROTOCOL_VERSION);
  assert.equal(calls[0].init.headers["X-Graft-Client-Version"], "0.1.0");
  assert.equal(calls[0].init.redirect, "error");
  assert.ok(calls[0].init.signal);
  assert.equal(calls[1].init.headers.Authorization, "Bearer gplg1_tok");
  assert.equal(calls[2].url, "https://graft.example.com/api/v1/plugin/calls/call_abc/cancel");
  assert.equal(calls[3].url, "https://graft.example.com/api/v1/plugin/approvals/apr_1/decide");
  assert.equal(calls[4].init.method, "PUT");

  await assert.rejects(() => client.fetchSnapshot("https://graft.example.com", ""));
  await assert.rejects(() => client.pollDeviceToken("https://graft.example.com", "   "));
  await assert.rejects(() => client.decideApproval("https://graft.example.com", "gplg1_tok", "apr_1", "maybe", ""));
});

test("createConsoleClient surfaces HTTP JSON/text errors, timeout aborts, URL encoding, and missing fetch", async () => {
  const errClient = createConsoleClient(async () => ({
    ok: false,
    status: 409,
    text: async () => JSON.stringify({ code: "revision_conflict", message: "stale revision" }),
  }));
  await assert.rejects(
    () => errClient.getPolicy("https://graft.example.com", "gplg1_tok"),
    (err) => err.status === 409 && err.code === "revision_conflict" && err.message === "stale revision",
  );

  const plainErrClient = createConsoleClient(async () => ({
    ok: false,
    status: 502,
    text: async () => "bad gateway",
  }));
  await assert.rejects(
    () => plainErrClient.getCatalog("https://graft.example.com", "gplg1_tok"),
    (err) => err.status === 502 && err.message === "HTTP 502" && err.code === "",
  );

  const encodedCalls = [];
  const encodeClient = createConsoleClient(async (url) => {
    encodedCalls.push(url);
    return { ok: true, status: 200, text: async () => "" };
  });
  assert.equal(await encodeClient.cancelCall("https://graft.example.com/sub/", "tok", "call/a b", ""), null);
  assert.equal(encodedCalls[0], "https://graft.example.com/sub/api/v1/plugin/calls/call%2Fa%20b/cancel");

  const abortClient = createConsoleClient(
    (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => reject(new Error("aborted")));
      }),
    { timeoutMs: 15 },
  );
  await assert.rejects(() => abortClient.fetchSnapshot("https://graft.example.com", "gplg1_tok"), /aborted/);

  const origFetch = globalThis.fetch;
  try {
    delete globalThis.fetch;
    assert.throws(() => createConsoleClient(), /fetch implementation is required/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("createConsoleClient supports rotateToken and bounded connectPluginStream SSE parsing", async () => {
  const calls = [];
  const sseChunks = [
    "id: ev_1\nevent: ping\ndata: {\"ts\":1}\n\n",
    "id: ev_2\nevent: approval_request\ndata: {\"approval_id\":\"apr_42\",",
    "\"tool\":\"github_merge_pr\"}\n\n",
  ];
  const encoder = new TextEncoder();
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("/api/v1/plugin/token/rotate")) {
      return { ok: true, status: 200, text: async () => JSON.stringify({ token: "gplg1_new" }) };
    }
    let idx = 0;
    return {
      ok: true,
      status: 200,
      body: {
        getReader: () => ({
          read: async () => {
            if (idx >= sseChunks.length) return { done: true, value: undefined };
            return { done: false, value: encoder.encode(sseChunks[idx++]) };
          },
          releaseLock: () => {},
        }),
      },
    };
  };

  const client = createConsoleClient(mockFetch, { clientVersion: "0.2.0" });
  const rot = await client.rotateToken("https://graft.example.com", "gplg1_old");
  assert.equal(rot.token, "gplg1_new");
  assert.equal(calls[0].init.method, "POST");

  const events = [];
  let opened = false;
  await client.connectPluginStream("https://graft.example.com", "gplg1_new", {
    lastEventId: "ev_0",
    onOpen: () => { opened = true; },
    onEvent: (ev) => events.push(ev),
  });
  assert.equal(opened, true);
  assert.equal(calls[1].init.headers["Last-Event-ID"], "ev_0");
  assert.equal(events.length, 2);
  assert.equal(events[0].event, "ping");
  assert.equal(events[1].event, "approval_request");
  assert.equal(events[1].data.approval_id, "apr_42");

  // Buffer overflow fails closed cleanly.
  const overflowClient = createConsoleClient(async () => ({
    ok: true,
    status: 200,
    body: {
      getReader: () => ({
        read: async () => ({ done: false, value: encoder.encode("x".repeat(300 * 1024)) }),
        releaseLock: () => {},
      }),
    },
  }));
  await assert.rejects(
    () => overflowClient.connectPluginStream("https://graft.example.com", "gplg1_new"),
    /SSE buffer overflow/,
  );
});

test("createConsoleClient supports 5 /api/v1/plugin/rtc/* endpoints and nested solumerrors 403 remote_view_disabled", async () => {
  const calls = [];
  const encoder = new TextEncoder();
  const rtcClient = createConsoleClient(async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("/api/v1/plugin/rtc/sessions/rtc_1/events")) {
      let sent = false;
      return {
        ok: true,
        status: 200,
        body: {
          getReader: () => ({
            read: async () => {
              if (sent) return { done: true, value: undefined };
              sent = true;
              return {
                done: false,
                value: encoder.encode('event: rtc_signal\ndata: {"session_id":"rtc_1","kind":"answer","sdp":"v=0"}\n\n'),
              };
            },
            releaseLock: () => {},
          }),
        },
      };
    }
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ session_id: "rtc_1", enabled: true }),
    };
  });

  await rtcClient.getRTCConfig("https://graft.example.com", "gplg1_tok");
  await rtcClient.createRTCSession("https://graft.example.com", "gplg1_tok", "agt_1", "v=0\r\n");
  const rtcEvents = [];
  await rtcClient.connectRTCSessionEvents("https://graft.example.com", "gplg1_tok", "rtc_1", {
    onEvent: (ev) => rtcEvents.push(ev),
  });
  await rtcClient.postRTCSessionSignal("https://graft.example.com", "gplg1_tok", "rtc_1", {
    kind: "candidate",
    candidate: "candidate:1 1 UDP 1 127.0.0.1 9999 typ host",
  });
  await rtcClient.closeRTCSession("https://graft.example.com", "gplg1_tok", "rtc_1");

  assert.equal(calls.length, 5);
  assert.equal(calls[0].url, "https://graft.example.com/api/v1/plugin/rtc/config");
  assert.equal(calls[1].url, "https://graft.example.com/api/v1/plugin/rtc/sessions");
  assert.equal(calls[1].init.method, "POST");
  assert.equal(
    JSON.parse(calls[1].init.body).sdp,
    "v=0\r\n",
    "createRTCSession must preserve trailing CRLF required by RFC 4566 / Pion SDP parser",
  );
  assert.equal(calls[2].url, "https://graft.example.com/api/v1/plugin/rtc/sessions/rtc_1/events");
  assert.equal(rtcEvents.length, 1);
  assert.equal(rtcEvents[0].data.kind, "answer");
  assert.equal(calls[3].url, "https://graft.example.com/api/v1/plugin/rtc/sessions/rtc_1/signal");
  assert.equal(calls[4].url, "https://graft.example.com/api/v1/plugin/rtc/sessions/rtc_1");
  assert.equal(calls[4].init.method, "DELETE");

  // Nested solumerrors envelope: {"error":{"code":"remote_view_disabled","message":"disabled locally"}}
  const disabledClient = createConsoleClient(async () => ({
    ok: false,
    status: 403,
    text: async () =>
      JSON.stringify({
        error: {
          code: "remote_view_disabled",
          message: "agenthub: remote task viewing is disabled locally on target agent",
        },
      }),
  }));
  await assert.rejects(
    () => disabledClient.createRTCSession("https://graft.example.com", "gplg1_tok", "agt_dis", "v=0\r\n"),
    (err) => err.status === 403 && err.code === "remote_view_disabled" && /disabled locally/.test(err.message),
  );
});
