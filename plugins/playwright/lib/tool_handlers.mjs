// MCP tool dispatch handlers for @graft-client/plugin-playwright.
import fs from "node:fs/promises";
import path from "node:path";
import {
  DEFAULT_MAX_IMAGE_BYTES,
  MAX_TRACE_BYTES,
  checkImageBudget,
  resolveAndValidateTargetURL,
  validateCredentialRef,
} from "../policy.mjs";
import {
  DEFAULT_ACTION_TIMEOUT_MS,
  MAX_KEYBOARD_TEXT_LEN,
  MAX_SNAPSHOT_BYTES,
  MAX_WHEEL_DELTA,
  SAFE_TRACE_NAME_RE,
  resolveViewportSpec,
  validateModifiers,
  validatePerfArgs,
  validatePointerArgs,
} from "./schemas.mjs";
import {
  defaultTraceDir,
  errText,
  okText,
  resolveTraceMaxFiles,
  truncateUTF8,
} from "./http_pin.mjs";

export function createToolCallHandler({
  policy,
  env,
  lookupAll,
  injectedSecrets,
  consoleEntries,
  networkEntries,
  rt,
  redact,
  validateActivePageURL,
  ensureActivePageAllowed,
  ensureBrowser,
  closeBrowser,
  isBrowserConnected,
  resolvePointTarget,
  withHeldModifiers,
  sleepMs,
  pruneTraces,
}) {
  async function handleToolCall(name, rawArgs = {}) {
    const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
    switch (name) {
      case "navigate": {
        const vpCheck = resolveViewportSpec(args);
        if (!vpCheck.ok) return errText(`invalid viewport: ${vpCheck.reason}`);
        const check = await resolveAndValidateTargetURL(args.url, policy, lookupAll);
        if (!check.ok) return errText(`navigation blocked: ${check.reason}`);
        const p = await ensureBrowser(policy.cdp_endpoint ? undefined : policy.headless !== false);
        if (vpCheck.viewport) {
          if (typeof p.setViewportSize !== "function") {
            return errText("viewport resizing is unavailable on active browser page");
          }
          await p.setViewportSize(vpCheck.viewport);
        }
        await p.goto(check.url, { waitUntil: args.wait_until || "domcontentloaded" });
        const finalCheck = validateActivePageURL(p.url());
        if (!finalCheck.ok) {
          try {
            await p.goto("about:blank");
          } catch { /* ignore reset errors */ }
          return errText(`navigation blocked after redirect: ${finalCheck.reason}`);
        }
        const navOut = { url: redact(p.url()), title: redact(await p.title()) };
        if (vpCheck.viewport) navOut.viewport = vpCheck.viewport;
        return okText(JSON.stringify(navOut));
      }
      case "resize": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const vpCheck = resolveViewportSpec(args);
        if (!vpCheck.ok) return errText(`invalid viewport: ${vpCheck.reason}`);
        if (!vpCheck.viewport) return errText("invalid viewport: specify viewport {width, height} or device (desktop, tablet, mobile)");
        if (typeof rt.page.setViewportSize !== "function") {
          return errText("viewport resizing is unavailable on active browser page");
        }
        await rt.page.setViewportSize(vpCheck.viewport);
        return okText(JSON.stringify({ viewport: vpCheck.viewport }));
      }
      case "snapshot": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const snap = await rt.page.locator("body").ariaSnapshot();
        return okText(truncateUTF8(redact(snap), MAX_SNAPSHOT_BYTES));
      }
      case "interact": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        if (typeof args.selector !== "string" || !args.selector.trim()) {
          return errText("selector must be a non-empty string");
        }
        const modCheck = validateModifiers(args.modifiers);
        if (!modCheck.ok) return errText(modCheck.reason);
        if (args.button !== undefined && !VALID_BUTTON_SET.has(String(args.button))) {
          return errText(`unsupported button: ${args.button}`);
        }
        const loc = rt.page.locator(args.selector);
        const clickOpts = {};
        if (args.button) clickOpts.button = String(args.button);
        if (modCheck.modifiers.length > 0) clickOpts.modifiers = modCheck.modifiers;
        const hasClickOpts = Object.keys(clickOpts).length > 0;

        if (args.action === "click") {
          if (hasClickOpts) await loc.click(clickOpts);
          else await loc.click();
        } else if (args.action === "double_click") {
          if (hasClickOpts) await loc.dblclick(clickOpts);
          else await loc.dblclick();
        } else if (args.action === "right_click") {
          await loc.click({ ...clickOpts, button: "right" });
        } else if (args.action === "hover") {
          if (modCheck.modifiers.length > 0) await loc.hover({ modifiers: modCheck.modifiers });
          else await loc.hover();
        } else if (args.action === "clear") {
          if (typeof loc.clear === "function") await loc.clear();
          else await loc.fill("");
        } else if (args.action === "fill") {
          let val = String(args.value || "");
          if (args.credential_ref) {
            const refCheck = validateCredentialRef(args.credential_ref, policy);
            if (!refCheck.ok) return errText(`invalid credential_ref: ${refCheck.reason}`);
            val = env[refCheck.ref] || "";
            if (!val) return errText("configured credential_ref is unavailable");
            injectedSecrets.add(val);
          }
          await loc.fill(val);
        } else if (args.action === "select") await loc.selectOption(String(args.value || ""));
        else if (args.action === "press") {
          const key = String(args.value || "Enter");
          if (modCheck.modifiers.length > 0) {
            await loc.press(`${modCheck.modifiers.join("+")}+${key}`);
          } else {
            await loc.press(key);
          }
        } else return errText(`unsupported action: ${args.action}`);
        return okText(`ok:${args.action}`);
      }
      case "pointer": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const check = validatePointerArgs(args);
        if (!check.ok) return errText(check.reason);
        if (!rt.page.mouse) return errText("page.mouse is unavailable on active browser page");

        const { action, button, modifiers, steps, delayMs, deltaX, deltaY } = check;
        if (action === "drag") {
          const fromPt = await resolvePointTarget(args.from);
          if (!fromPt.ok) return errText(`invalid from: ${fromPt.reason}`);
          const toPt = await resolvePointTarget(args.to);
          if (!toPt.ok) return errText(`invalid to: ${toPt.reason}`);
          await withHeldModifiers(modifiers, async () => {
            await rt.page.mouse.move(fromPt.x, fromPt.y);
            await rt.page.mouse.down({ button });
            for (let i = 1; i <= steps; i += 1) {
              const t = i / steps;
              const nx = fromPt.x + (toPt.x - fromPt.x) * t;
              const ny = fromPt.y + (toPt.y - fromPt.y) * t;
              await rt.page.mouse.move(nx, ny);
              await sleepMs(delayMs);
            }
            await rt.page.mouse.up({ button });
          });
          return okText(JSON.stringify({ ok: true, action, from: { x: fromPt.x, y: fromPt.y }, to: { x: toPt.x, y: toPt.y }, button, modifiers, steps }));
        }

        const ptRaw = args.point || args.from;
        let pt = null;
        if (ptRaw !== undefined || action !== "up") {
          pt = await resolvePointTarget(ptRaw);
          if (!pt.ok) return errText(`invalid point: ${pt.reason}`);
        }

        await withHeldModifiers(modifiers, async () => {
          if (action === "move") {
            await rt.page.mouse.move(pt.x, pt.y, { steps });
          } else if (action === "down") {
            await rt.page.mouse.move(pt.x, pt.y);
            await rt.page.mouse.down({ button });
          } else if (action === "up") {
            if (pt) await rt.page.mouse.move(pt.x, pt.y);
            await rt.page.mouse.up({ button });
          } else if (action === "click") {
            await rt.page.mouse.click(pt.x, pt.y, { button });
          } else if (action === "double_click") {
            await rt.page.mouse.dblclick(pt.x, pt.y, { button });
          } else if (action === "wheel") {
            await rt.page.mouse.move(pt.x, pt.y);
            await rt.page.mouse.wheel(deltaX, deltaY);
          }
        });
        return okText(JSON.stringify({ ok: true, action, point: pt ? { x: pt.x, y: pt.y } : null, button, modifiers, ...(action === "wheel" ? { delta_x: deltaX, delta_y: deltaY } : {}) }));
      }
      case "keyboard": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const action = String(args.action || "").trim();
        const modCheck = validateModifiers(args.modifiers);
        if (!modCheck.ok) return errText(modCheck.reason);

        if (action === "ime_compose") {
          const text = String(args.text || "");
          if (!text || text.length > MAX_KEYBOARD_TEXT_LEN) {
            return errText(`ime_compose text must be 1..${MAX_KEYBOARD_TEXT_LEN} chars`);
          }
          if (typeof rt.page.evaluate !== "function") {
            return errText("page.evaluate is unavailable on active browser page");
          }
          const res = await rt.page.evaluate((composeText) => {
            const el = document.activeElement || document.body;
            if (!el) return { dispatched: false };
            el.dispatchEvent(new CompositionEvent("compositionstart", { bubbles: true, cancelable: true, data: "" }));
            el.dispatchEvent(new CompositionEvent("compositionupdate", { bubbles: true, cancelable: true, data: composeText }));
            el.dispatchEvent(new CompositionEvent("compositionend", { bubbles: true, cancelable: true, data: composeText }));
            return { dispatched: true, targetTag: el.tagName.toLowerCase(), targetId: el.id || "" };
          }, text);
          return okText(JSON.stringify({ ok: true, action, ...res }));
        }

        if (!rt.page.keyboard) return errText("page.keyboard is unavailable on active browser page");
        if (action === "type") {
          const text = String(args.text || "");
          if (text.length > MAX_KEYBOARD_TEXT_LEN) {
            return errText(`text exceeds max length ${MAX_KEYBOARD_TEXT_LEN}`);
          }
          await rt.page.keyboard.type(text);
          return okText(JSON.stringify({ ok: true, action, length: text.length }));
        }
        const key = String(args.key || "").trim();
        if (!key) return errText("key must be a non-empty string");
        if (action === "press") {
          const combo = modCheck.modifiers.length > 0 ? `${modCheck.modifiers.join("+")}+${key}` : key;
          await rt.page.keyboard.press(combo);
        } else if (action === "down") {
          await rt.page.keyboard.down(key);
        } else if (action === "up") {
          await rt.page.keyboard.up(key);
        } else {
          return errText(`unsupported keyboard action: ${action}`);
        }
        return okText(JSON.stringify({ ok: true, action, key, modifiers: modCheck.modifiers }));
      }
      case "inspect_element": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        if (typeof rt.page.evaluate !== "function") {
          return errText("page.evaluate is unavailable on active browser page");
        }
        const selector = typeof args.selector === "string" && args.selector.trim() ? args.selector.trim() : null;
        const hasXY = args.x !== undefined && args.y !== undefined;
        let x = null;
        let y = null;
        if (hasXY) {
          x = Number(args.x);
          y = Number(args.y);
          if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0) {
            return errText("x and y must be finite non-negative numbers");
          }
        }
        const data = await rt.page.evaluate(({ sel, px, py }) => {
          const summarizeEl = (el) => {
            if (!el || !(el instanceof Element)) return null;
            const cs = window.getComputedStyle(el);
            const r = el.getBoundingClientRect();
            const out = {
              tag: el.tagName.toLowerCase(),
              id: el.id || "",
              tectonId: el.getAttribute("data-tecton-id") || "",
              testId: el.getAttribute("data-testid") || "",
              role: el.getAttribute("role") || "",
              className: typeof el.className === "string" ? el.className.slice(0, 160) : "",
              pointerEvents: cs.pointerEvents,
              zIndex: cs.zIndex,
              position: cs.position,
              overflow: cs.overflow,
              visibility: cs.visibility,
              opacity: cs.opacity,
              cursor: cs.cursor,
              rect: {
                x: Math.round(r.x * 100) / 100,
                y: Math.round(r.y * 100) / 100,
                width: Math.round(r.width * 100) / 100,
                height: Math.round(r.height * 100) / 100,
              },
            };
            if (el.tagName.toLowerCase() === "canvas") {
              const dpr = window.devicePixelRatio || 1;
              out.canvas = {
                backingWidth: el.width,
                backingHeight: el.height,
                cssWidth: Math.round(r.width * 100) / 100,
                cssHeight: Math.round(r.height * 100) / 100,
                expectedBackingWidth: Math.round(r.width * dpr),
                expectedBackingHeight: Math.round(r.height * dpr),
                dprMismatch: Math.abs(el.width - Math.round(r.width * dpr)) > 2 || Math.abs(el.height - Math.round(r.height * dpr)) > 2,
              };
            }
            return out;
          };

          const targetEl = sel ? document.querySelector(sel) : null;
          let probeX = px;
          let probeY = py;
          if ((probeX === null || probeY === null) && targetEl) {
            const tr = targetEl.getBoundingClientRect();
            probeX = tr.x + tr.width / 2;
            probeY = tr.y + tr.height / 2;
          }
          const hitStack = (probeX !== null && probeY !== null && typeof document.elementsFromPoint === "function")
            ? document.elementsFromPoint(probeX, probeY).slice(0, 8).map(summarizeEl)
            : [];
          const canvases = Array.from(document.querySelectorAll("canvas")).slice(0, 8).map(summarizeEl);
          const active = document.activeElement;
          return {
            viewport: {
              innerWidth: window.innerWidth,
              innerHeight: window.innerHeight,
              devicePixelRatio: window.devicePixelRatio || 1,
            },
            activeElement: active ? {
              tag: active.tagName.toLowerCase(),
              id: active.id || "",
              tectonId: active.getAttribute?.("data-tecton-id") || "",
              role: active.getAttribute?.("role") || "",
              isContentEditable: Boolean(active.isContentEditable),
            } : null,
            probePoint: probeX !== null && probeY !== null ? { x: probeX, y: probeY } : null,
            target: summarizeEl(targetEl),
            hitStack,
            canvases,
          };
        }, { sel: selector, px: x, py: y });
        return okText(redact(JSON.stringify(data)));
      }
      case "screenshot": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const vpCheck = resolveViewportSpec(args);
        if (!vpCheck.ok) return errText(`invalid viewport: ${vpCheck.reason}`);
        if (vpCheck.viewport) {
          if (typeof rt.page.setViewportSize !== "function") {
            return errText("viewport resizing is unavailable on active browser page");
          }
          await rt.page.setViewportSize(vpCheck.viewport);
        }
        const imgType = args.type === "png" ? "png" : "jpeg";
        const opts = { type: imgType, fullPage: Boolean(args.full_page) };
        if (imgType === "jpeg") opts.quality = 80;
        if (args.clip !== undefined && args.clip !== null) {
          if (typeof args.clip !== "object" || Array.isArray(args.clip)) {
            return errText("clip must be an object with x, y, width, height");
          }
          const cx = Number(args.clip.x);
          const cy = Number(args.clip.y);
          const cw = Number(args.clip.width);
          const ch = Number(args.clip.height);
          if (!Number.isFinite(cx) || !Number.isFinite(cy) || !Number.isFinite(cw) || !Number.isFinite(ch) || cx < 0 || cy < 0 || cw < 1 || ch < 1) {
            return errText("clip requires finite x>=0, y>=0, width>=1, height>=1");
          }
          opts.clip = { x: cx, y: cy, width: cw, height: ch };
        }
        let buf;
        if (args.selector !== undefined && args.selector !== null && args.selector !== "") {
          if (typeof args.selector !== "string" || !args.selector.trim()) {
            return errText("selector must be a non-empty string");
          }
          delete opts.clip;
          buf = await rt.page.locator(args.selector).screenshot(opts);
        } else {
          buf = await rt.page.screenshot(opts);
        }
        const budget = checkImageBudget(buf.length, policy.max_image_bytes || DEFAULT_MAX_IMAGE_BYTES);
        if (!budget.ok) return errText(`${budget.reason}; crop via selector or switch to type="jpeg"`);
        return {
          content: [
            { type: "text", text: JSON.stringify({ mime: `image/${imgType}`, bytes: buf.length }) },
            { type: "image", mimeType: `image/${imgType}`, data: buf.toString("base64") },
          ],
        };
      }
      case "console": {
        const hasExtendedFilter = Array.isArray(args.levels) || args.include_warnings === true || args.clear === false;
        const shouldClear = args.clear !== false;
        if (!hasExtendedFilter) {
          const errors = consoleEntries.filter((e) => e.level === "error").slice(0, 100).map((e) => e.text);
          if (shouldClear) {
            let removed = 0;
            for (let i = 0; i < consoleEntries.length && removed < 100;) {
              if (consoleEntries[i].level === "error") {
                consoleEntries.splice(i, 1);
                removed += 1;
              } else {
                i += 1;
              }
            }
          }
          return okText(JSON.stringify({ errors }));
        }
        const wantedLevels = new Set(
          Array.isArray(args.levels) && args.levels.length > 0
            ? args.levels.map((l) => (l === "warn" ? "warning" : String(l)))
            : ["error", "warning"],
        );
        const matched = consoleEntries.filter((e) => wantedLevels.has(e.level)).slice(0, 100);
        const errors = matched.filter((e) => e.level === "error").map((e) => e.text);
        if (shouldClear) {
          let removed = 0;
          for (let i = 0; i < consoleEntries.length && removed < 100;) {
            if (wantedLevels.has(consoleEntries[i].level)) {
              consoleEntries.splice(i, 1);
              removed += 1;
            } else {
              i += 1;
            }
          }
        }
        return okText(JSON.stringify({ errors, entries: matched }));
      }
      case "network": {
        const failedOnly = args.failed_only !== false;
        const includeWS = args.include_ws !== false;
        const minDuration = Number.isFinite(Number(args.min_duration_ms)) ? Math.max(0, Number(args.min_duration_ms)) : 0;
        const limit = Number.isInteger(args.limit) && args.limit >= 1 && args.limit <= 200 ? args.limit : 50;
        const filtered = networkEntries.filter((e) => {
          if (e.kind === "ws" && !includeWS) return false;
          if (failedOnly && !e.failed && !(minDuration > 0 && e.duration_ms >= minDuration)) return false;
          if (!failedOnly && minDuration > 0 && e.duration_ms < minDuration) return false;
          return true;
        });
        const entries = filtered.slice(-limit);
        if (args.clear === true) {
          networkEntries.length = 0;
        }
        return okText(JSON.stringify({ count: entries.length, total_buffered: networkEntries.length, entries }));
      }
      case "perf_metrics": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const check = validatePerfArgs(args);
        if (!check.ok) return errText(check.reason);
        if (typeof rt.page.evaluate !== "function") {
          return errText("page.evaluate is unavailable on active browser page");
        }
        const metrics = await rt.page.evaluate(async ({ sampleMs, canvasSel }) => {
          const deltas = [];
          await new Promise((resolve) => {
            const start = performance.now();
            let last = start;
            const tick = (now) => {
              deltas.push(now - last);
              last = now;
              if (now - start >= sampleMs) {
                resolve();
                return;
              }
              requestAnimationFrame(tick);
            };
            requestAnimationFrame(tick);
          });
          const sorted = deltas.slice(1).sort((a, b) => a - b);
          const pct = (p) => (sorted.length === 0 ? 0 : sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]);
          const avg = sorted.length > 0 ? sorted.reduce((a, b) => a + b, 0) / sorted.length : 0;
          const mem = performance.memory
            ? {
                usedJSHeapMB: Math.round((performance.memory.usedJSHeapSize / (1024 * 1024)) * 100) / 100,
                totalJSHeapMB: Math.round((performance.memory.totalJSHeapSize / (1024 * 1024)) * 100) / 100,
              }
            : null;
          let canvasStats = null;
          if (canvasSel) {
            const el = document.querySelector(canvasSel);
            if (!el || el.tagName.toLowerCase() !== "canvas") {
              canvasStats = { found: false };
            } else {
              const r = el.getBoundingClientRect();
              canvasStats = {
                found: true,
                backingWidth: el.width,
                backingHeight: el.height,
                cssWidth: Math.round(r.width * 100) / 100,
                cssHeight: Math.round(r.height * 100) / 100,
                readbackUnavailable: false,
              };
              try {
                const probe = document.createElement("canvas");
                probe.width = 64;
                probe.height = 64;
                const ctx2d = probe.getContext("2d", { willReadFrequently: true });
                if (ctx2d) {
                  ctx2d.drawImage(el, 0, 0, 64, 64);
                  const img = ctx2d.getImageData(0, 0, 64, 64).data;
                  let nonZero = 0;
                  let sumLuma = 0;
                  let sumSq = 0;
                  const n = 64 * 64;
                  for (let i = 0; i < img.length; i += 4) {
                    const rC = img[i];
                    const gC = img[i + 1];
                    const bC = img[i + 2];
                    const aC = img[i + 3];
                    if (aC > 0 && (rC > 0 || gC > 0 || bC > 0)) nonZero += 1;
                    const luma = 0.2126 * rC + 0.7152 * gC + 0.0722 * bC;
                    sumLuma += luma;
                    sumSq += luma * luma;
                  }
                  const mean = sumLuma / n;
                  const stdDev = Math.sqrt(Math.max(0, sumSq / n - mean * mean));
                  canvasStats.nonZeroRatio = Math.round((nonZero / n) * 10000) / 10000;
                  canvasStats.lumaMean = Math.round(mean * 100) / 100;
                  canvasStats.lumaStdDev = Math.round(stdDev * 100) / 100;
                  canvasStats.likelyBlank = stdDev < 1.0;
                } else {
                  canvasStats.readbackUnavailable = true;
                }
              } catch {
                canvasStats.readbackUnavailable = true;
              }
            }
          }
          return {
            sampleMs,
            frameCount: sorted.length,
            fps: avg > 0 ? Math.round((1000 / avg) * 10) / 10 : 0,
            frameMsP50: Math.round(pct(0.5) * 100) / 100,
            frameMsP95: Math.round(pct(0.95) * 100) / 100,
            frameMsMax: sorted.length > 0 ? Math.round(sorted[sorted.length - 1] * 100) / 100 : 0,
            domNodes: document.getElementsByTagName("*").length,
            memory: mem,
            canvas: canvasStats,
          };
        }, { sampleMs: check.sampleMs, canvasSel: check.canvasSelector });
        return okText(JSON.stringify(metrics));
      }
      case "trace_session": {
        const action = String(args.action || "").trim();
        const dir = defaultTraceDir(policy, env);
        if (action === "status") {
          return okText(JSON.stringify({
            active: rt.traceActive,
            name: rt.traceName || null,
            started_at: rt.traceStartedAt || null,
            trace_dir: dir,
          }));
        }
        if (action === "start") {
          const guard = await ensureActivePageAllowed();
          if (guard) return guard;
          if (rt.traceActive) return errText("a trace session is already active; call trace_session(action='stop') first");
          if (!rt.context?.tracing || typeof rt.context.tracing.start !== "function") {
            return errText("context.tracing is unavailable on active browser context");
          }
          const rawName = args.name ? String(args.name).trim() : `trace-${Date.now()}`;
          if (!SAFE_TRACE_NAME_RE.test(rawName)) {
            return errText("trace name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$");
          }
          await rt.context.tracing.start({ screenshots: true, snapshots: true, sources: false });
          rt.traceActive = true;
          rt.traceStartedAt = Date.now();
          rt.traceName = rawName;
          return okText(JSON.stringify({ active: true, name: rt.traceName, started_at: rt.traceStartedAt }));
        }
        if (action === "stop") {
          if (!rt.traceActive) return errText("no active trace session");
          if (!rt.context?.tracing || typeof rt.context.tracing.stop !== "function") {
            rt.traceActive = false;
            return errText("context.tracing.stop is unavailable");
          }
          await fs.mkdir(dir, { recursive: true, mode: 0o700 });
          const outPath = path.join(dir, `${rt.traceName}.zip`);
          try {
            await rt.context.tracing.stop({ path: outPath });
          } finally {
            rt.traceActive = false;
          }
          const st = await fs.stat(outPath).catch(() => null);
          const bytes = st ? st.size : 0;
          if (bytes > MAX_TRACE_BYTES) {
            await fs.unlink(outPath).catch(() => {});
            return errText(`trace file (${bytes} bytes) exceeded ${MAX_TRACE_BYTES} byte limit and was discarded`);
          }
          await pruneTraces(dir, resolveTraceMaxFiles(policy));
          return okText(JSON.stringify({
            active: false,
            path: outPath,
            bytes,
            view_hint: `npx playwright show-trace "${outPath}"`,
          }));
        }
        return errText(`unsupported trace_session action: ${action}`);
      }
      case "close": {
        await closeBrowser();
        return okText("closed");
      }
      default:
        return errText(`unknown tool: ${name}`);
    }
  }


  return handleToolCall;
}
