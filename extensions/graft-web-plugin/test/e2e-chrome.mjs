import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function findChromeBinary() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates =
    process.platform === "win32"
      ? [
          "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
        ]
      : process.platform === "darwin"
        ? ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
        : ["/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"];
  return candidates.find((p) => fs.existsSync(p)) || "";
}

function copyExtForLocalMock(dstDir, mockOriginPattern) {
  fs.cpSync(extDir, dstDir, {
    recursive: true,
    filter: (src) => path.basename(src) !== "test",
  });
  const manifestPath = path.join(dstDir, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  manifest.host_permissions = [...new Set([...manifest.host_permissions, mockOriginPattern])];
  manifest.content_scripts = manifest.content_scripts.map((cs) => ({
    ...cs,
    matches: [...new Set([...cs.matches, mockOriginPattern])],
  }));
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
}

function makeCDPClient(wsUrl) {
  let seq = 0;
  const pending = new Map();
  const eventListeners = new Map();
  const ws = new WebSocket(wsUrl);

  const openPromise = new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", (ev) => reject(ev.error || new Error("WebSocket error")), { once: true });
  });

  ws.addEventListener("message", (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(`${msg.error.code}: ${msg.error.message}`));
      else resolve(msg.result);
      return;
    }
    if (msg.method) {
      const key = `${msg.sessionId || ""}:${msg.method}`;
      for (const fn of eventListeners.get(key) || []) fn(msg.params);
    }
  });

  return {
    ready: () => openPromise,
    send: (method, params = {}, sessionId) =>
      new Promise((resolve, reject) => {
        const id = ++seq;
        pending.set(id, { resolve, reject });
        const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
        ws.send(JSON.stringify(payload));
      }),
    on: (method, fn, sessionId = "") => {
      const key = `${sessionId}:${method}`;
      const list = eventListeners.get(key) || [];
      list.push(fn);
      eventListeners.set(key, list);
    },
    close: () => {
      try {
        ws.close();
      } catch (_err) {
        // Ignore close races.
      }
    },
  };
}

function startMockServer() {
  const html = `<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Mock Gemini - Google Gemini</title></head>
<body>
  <script>
    window.__clicks = { caseA: 0, caseB: 0, caseC: 0, caseD: 0, caseE: 0, caseF: 0 };
  </script>
  <mat-dialog-container id="case-a">
    <div>Allow graft to call <span>read_</span><span>file</span>?</div>
    <button type="button">Deny</button>
    <button type="button" id="btn-a">Allow once</button>
  </mat-dialog-container>
  <div role="dialog" id="case-b">
    <my-shadow-card id="shadow-host"><span>github_merge_pr</span></my-shadow-card>
    <button type="button">Deny</button>
    <button type="button" id="btn-b">Allow once</button>
  </div>
  <div role="dialog" id="case-c">
    Allow OtherApp to call read_file in <div contenteditable>graft</div>?
    <button type="button">Deny</button>
    <button type="button" id="btn-c">Allow once</button>
  </div>
  <div role="dialog" id="case-d" style="opacity:0">
    Allow graft to call read_file?
    <button type="button">Deny</button>
    <button type="button" id="btn-d">Allow once</button>
  </div>
  <div role="dialog" id="case-e" inert>
    Allow graft to call read_file?
    <button type="button">Deny</button>
    <button type="button" id="btn-e">Allow once</button>
  </div>
  <div role="dialog" id="case-f" style="visibility:hidden">
    Allow graft to call read_file?
    <button type="button">Deny</button>
    <button type="button" id="btn-f">Allow once</button>
  </div>
  <script>
    document.getElementById("btn-a").addEventListener("click", () => { window.__clicks.caseA += 1; });
    document.getElementById("btn-b").addEventListener("click", () => { window.__clicks.caseB += 1; });
    document.getElementById("btn-c").addEventListener("click", () => { window.__clicks.caseC += 1; });
    document.getElementById("btn-d").addEventListener("click", () => { window.__clicks.caseD += 1; });
    document.getElementById("btn-e").addEventListener("click", () => { window.__clicks.caseE += 1; });
    document.getElementById("btn-f").addEventListener("click", () => { window.__clicks.caseF += 1; });
    const host = document.getElementById("shadow-host");
    const sr = host.attachShadow({ mode: "open" });
    sr.innerHTML = "<div>Allow graft to call read_file and <slot></slot>?</div>";
  </script>
</body>
</html>`;

  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function waitForDevToolsPort(userDataDir, timeoutMs = 10000) {
  const portFile = path.join(userDataDir, "DevToolsActivePort");
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(portFile)) {
      const lines = fs.readFileSync(portFile, "utf8").trim().split(/\r?\n/);
      if (lines.length >= 2 && lines[0]) {
        return `ws://127.0.0.1:${lines[0]}${lines[1]}`;
      }
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("Timed out waiting for Chrome DevToolsActivePort");
}

async function evalValue(cdp, sessionId, expression) {
  const res = await cdp.send(
    "Runtime.evaluate",
    { expression, awaitPromise: true, returnByValue: true },
    sessionId,
  );
  if (res.exceptionDetails) {
    throw new Error(`Page eval failed: ${JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result ? res.result.value : undefined;
}

async function main() {
  const chromePath = findChromeBinary();
  assert.ok(chromePath, "Chrome binary not found; set CHROME_PATH to run e2e-chrome.mjs");

  const mock = await startMockServer();
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "graft-web-plugin-e2e-"));
  const tmpExtDir = path.join(tmpRoot, "ext");
  const userDataDir = path.join(tmpRoot, "profile");
  fs.mkdirSync(userDataDir, { recursive: true });
  copyExtForLocalMock(tmpExtDir, `${mock.origin}/*`);

  const chrome = spawn(
    chromePath,
    [
      "--headless=new",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-gpu",
      "--disable-background-networking",
      "--enable-unsafe-extension-debugging",
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdio: "ignore" },
  );

  let cdp = null;
  try {
    const wsUrl = await waitForDevToolsPort(userDataDir);
    cdp = makeCDPClient(wsUrl);
    await cdp.ready();

    const loaded = await cdp.send("Extensions.loadUnpacked", { path: tmpExtDir });
    const extId = loaded && loaded.id;
    assert.ok(extId, `Extensions.loadUnpacked returned no extension id: ${JSON.stringify(loaded)}`);

    // 1. Wait for MV3 service worker registration.
    let swTarget = null;
    const swDeadline = Date.now() + 8000;
    while (Date.now() < swDeadline && !swTarget) {
      const { targetInfos } = await cdp.send("Target.getTargets");
      swTarget = targetInfos.find(
        (t) => t.type === "service_worker" && t.url.startsWith(`chrome-extension://${extId}/`),
      );
      if (!swTarget) await new Promise((r) => setTimeout(r, 150));
    }
    assert.ok(swTarget, "MV3 service worker did not register");

    // 2. Open mock page and verify real Chrome DOM auto-approval + anti-spoofing + keepalive bridge.
    const { targetId: mockTargetId } = await cdp.send("Target.createTarget", {
      url: `${mock.origin}/app/e2e_chat_1`,
    });
    const { sessionId: mockSession } = await cdp.send("Target.attachToTarget", {
      targetId: mockTargetId,
      flatten: true,
    });
    await cdp.send("Runtime.enable", {}, mockSession);
    const mockErrors = [];
    cdp.on("Runtime.exceptionThrown", (p) => mockErrors.push(p), mockSession);

    const clickDeadline = Date.now() + 6000;
    let state = null;
    while (Date.now() < clickDeadline) {
      state = await evalValue(
        cdp,
        mockSession,
        `({
          clicks: window.__clicks,
          keepaliveAttr: document.documentElement.getAttribute("data-web-antigravity-active"),
          hasBridge: Boolean(globalThis.__webAntigravityPageBridge),
          visibilityState: document.visibilityState,
        })`,
      );
      if (state && state.clicks && state.clicks.caseA === 1) break;
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.equal(state.clicks.caseA, 1, `Case A split-span Tier A dialog must auto-click: ${JSON.stringify(state)}`);
    assert.equal(state.clicks.caseB, 0, "Case B Shadow DOM + <slot> Tier C must NOT click");
    assert.equal(state.clicks.caseC, 0, "Case C bare contenteditable spoof must NOT click");
    assert.equal(state.clicks.caseD, 0, "Case D opacity:0 dialog must NOT click");
    assert.equal(state.clicks.caseE, 0, "Case E inert dialog must NOT click");
    assert.equal(state.clicks.caseF, 0, "Case F visibility:hidden dialog must NOT click");
    assert.equal(state.keepaliveAttr, "1", "keepalive attr must be active in default Auto mode");
    assert.equal(state.hasBridge, true, "MAIN-world page-bridge.js must be injected at document_start");
    assert.equal(state.visibilityState, "visible");
    assert.equal(mockErrors.length, 0, `unexpected mock page exceptions: ${JSON.stringify(mockErrors)}`);

    // 3. Open Side Panel page directly and verify zero errors, ARIA keyboard nav, i18n toggle, and stats persistence.
    const { targetId: panelTargetId } = await cdp.send("Target.createTarget", {
      url: `chrome-extension://${extId}/sidepanel/panel.html`,
    });
    const { sessionId: panelSession } = await cdp.send("Target.attachToTarget", {
      targetId: panelTargetId,
      flatten: true,
    });
    await cdp.send("Runtime.enable", {}, panelSession);
    const panelErrors = [];
    cdp.on("Runtime.exceptionThrown", (p) => panelErrors.push(p), panelSession);

    const panelDeadline = Date.now() + 5000;
    let panelStats = null;
    while (Date.now() < panelDeadline) {
      panelStats = await evalValue(
        cdp,
        panelSession,
        `({
          approved: document.getElementById("stat-approved")?.textContent,
          skipped: document.getElementById("stat-skipped")?.textContent,
          tabsCount: document.querySelectorAll(".tab-btn").length,
          langBefore: document.documentElement?.lang || "",
        })`,
      );
      if (panelStats && Number(panelStats.approved) >= 1 && Number(panelStats.skipped) >= 1) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.equal(panelStats.tabsCount, 4);
    assert.ok(Number(panelStats.approved) >= 1, `expected approved >= 1, got ${JSON.stringify(panelStats)}`);
    assert.ok(Number(panelStats.skipped) >= 1, `expected skipped >= 1, got ${JSON.stringify(panelStats)}`);

    const uiCheck = await evalValue(
      cdp,
      panelSession,
      `(async () => {
        const tasksBtn = document.getElementById("tab-btn-tasks");
        tasksBtn.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
        const policySelected = document.getElementById("tab-btn-policy").getAttribute("aria-selected");
        const policyVisible = !document.getElementById("tab-policy").hidden;
        const langBefore = document.documentElement.lang;
        document.getElementById("btn-lang-toggle").click();
        await new Promise((r) => setTimeout(r, 150));
        return { policySelected, policyVisible, langBefore, langAfter: document.documentElement.lang };
      })()`,
    );
    assert.equal(uiCheck.policySelected, "true");
    assert.equal(uiCheck.policyVisible, true);
    assert.notEqual(uiCheck.langAfter, uiCheck.langBefore);

    // 4. Verify real Side Panel behavior, tabGroups grouping, autoDiscardable: false, and storage persistence across reload.
    const extRuntimeCheck = await evalValue(
      cdp,
      panelSession,
      `(async () => {
        const behavior = await chrome.sidePanel.getPanelBehavior();
        const setRes = await chrome.runtime.sendMessage({
          type: "SET_CONVERSATION_MODE",
          cid: "e2e_chat_1",
          url: "https://gemini.google.com/app/e2e_chat_1",
          mode: "turbo",
          watched: true,
        });
        const allTabs = await chrome.tabs.query({});
        const target = allTabs.find((t) => t.url && t.url.startsWith("${mock.origin}/"));
        if (target) {
          const grpRes = await chrome.runtime.sendMessage({ type: "GROUP_TAB_NOW", tabId: target.id });
          // Non-Gemini mock URL is intentionally rejected by GROUP_TAB_NOW origin guard.
          return {
            openPanelOnActionClick: behavior.openPanelOnActionClick,
            setOk: Boolean(setRes && setRes.ok),
            originGuardError: grpRes && grpRes.error ? grpRes.error : "",
          };
        }
        return { openPanelOnActionClick: behavior.openPanelOnActionClick, setOk: false, originGuardError: "no_tab" };
      })()`,
    );
    assert.equal(extRuntimeCheck.openPanelOnActionClick, true, "openPanelOnActionClick must be true in real Chrome");
    assert.equal(extRuntimeCheck.setOk, true, `unexpected runtime check: ${JSON.stringify(extRuntimeCheck)}`);
    assert.equal(extRuntimeCheck.originGuardError, "unsupported_tab_origin");

    // Verify language toggle and conversation mode persisted across a full panel.html reload.
    await cdp.send("Page.reload", {}, panelSession);
    const reloadDeadline = Date.now() + 5000;
    let reloadedLang = "";
    while (Date.now() < reloadDeadline) {
      reloadedLang = await evalValue(cdp, panelSession, `document.documentElement?.lang || ""`);
      if (reloadedLang === uiCheck.langAfter) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    assert.equal(reloadedLang, uiCheck.langAfter, "language preference must persist across panel reload");
    const persistedConv = await evalValue(
      cdp,
      panelSession,
      `(async () => {
        const { conversations = {} } = await chrome.storage.local.get("conversations");
        return conversations.e2e_chat_1 || null;
      })()`,
    );
    assert.equal(persistedConv && persistedConv.mode, "turbo", "conversation mode must persist in chrome.storage.local");
    assert.equal(persistedConv && persistedConv.watched, true);
    assert.equal(panelErrors.length, 0, `unexpected panel exceptions: ${JSON.stringify(panelErrors)}`);

    console.log(`e2e-chrome OK: extId=${extId}, caseA=1, caseB..F=0, approved=${panelStats.approved}, skipped=${panelStats.skipped}, lang=${uiCheck.langBefore}->${reloadedLang}, sidePanelBehavior=true, originGuard=ok`);
  } finally {
    const exitPromise =
      chrome.exitCode === null
        ? new Promise((resolve) => chrome.once("exit", resolve))
        : Promise.resolve();
    if (cdp) {
      try {
        await cdp.send("Browser.close");
      } catch (_err) {
        // Browser may already be closing.
      }
      cdp.close();
    }
    const killTimer = setTimeout(() => {
      if (chrome.exitCode === null) chrome.kill("SIGKILL");
    }, 2000);
    await exitPromise;
    clearTimeout(killTimer);
    mock.server.close();
    try {
      fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (err) {
      console.warn(`[e2e-chrome] temp cleanup deferred (${err.code || err.message}): ${tmpRoot}`);
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
