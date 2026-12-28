import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import test from "node:test";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

const i18n = require("../shared/i18n.js");
const { AGENT_TOOLS, TOOLS } = require("../shared/tools.js");

function extractPlaceholders(str) {
  return [...new Set([...str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]))].sort();
}

test("zh-CN and en dictionaries have identical keys and matching placeholders", () => {
  const zhKeys = Object.keys(i18n.MESSAGES["zh-CN"]).sort();
  const enKeys = Object.keys(i18n.MESSAGES.en).sort();
  assert.deepEqual(zhKeys, enKeys, "zh-CN and en key sets must match exactly");

  for (const key of enKeys) {
    const zhPh = extractPlaceholders(i18n.MESSAGES["zh-CN"][key]);
    const enPh = extractPlaceholders(i18n.MESSAGES.en[key]);
    assert.deepEqual(zhPh, enPh, `placeholder mismatch for key "${key}"`);
  }
});

test("resolveLocale and t() handle auto-detection, explicit overrides, and interpolation", () => {
  assert.equal(i18n.resolveLocale("auto", "zh-CN"), "zh-CN");
  assert.equal(i18n.resolveLocale("auto", "zh-TW"), "zh-CN");
  assert.equal(i18n.resolveLocale("auto", "en-US"), "en");
  assert.equal(i18n.resolveLocale("auto", "ja-JP"), "en");
  assert.equal(i18n.resolveLocale("zh-CN", "en-US"), "zh-CN");
  assert.equal(i18n.resolveLocale("en", "zh-CN"), "en");

  assert.equal(i18n.t("zh-CN", "tiersHeading", { count: TOOLS.length }), "权限分档（74 个工具）");
  assert.equal(i18n.t("en", "tiersHeading", { count: TOOLS.length }), "Permission Tiers (74 tools)");
  assert.equal(i18n.t("en", "nonexistent_key"), "nonexistent_key");
  assert.equal(i18n.t("unknown-locale", "statusOn"), "Active");
  assert.equal(i18n.t("zh-CN", "nonexistent_key"), "nonexistent_key");
  assert.equal(i18n.toolSummary("en", null), "");
  assert.equal(i18n.toolSummary("zh-CN", { summaryEn: "Only English" }), "Only English");
  assert.equal(i18n.toolSummary("en", { summaryZh: "仅中文" }), "仅中文");
  assert.equal(i18n.toolSummary("en", {}), "");

  const origChrome = globalThis.chrome;
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  try {
    globalThis.chrome = { i18n: { getUILanguage: () => "zh-HK" } };
    assert.equal(i18n.resolveLocale("auto"), "zh-CN");

    globalThis.chrome = {
      i18n: {
        getUILanguage: () => {
          throw new Error("boom");
        },
      },
    };
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { language: "en-GB" },
    });
    assert.equal(i18n.resolveLocale("auto"), "en");

    delete globalThis.chrome;
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { language: "zh-SG" },
    });
    assert.equal(i18n.resolveLocale("auto"), "zh-CN");

    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: {},
    });
    assert.equal(i18n.resolveLocale("auto"), "en");
  } finally {
    if (origChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = origChrome;
    if (origNavDesc) Object.defineProperty(globalThis, "navigator", origNavDesc);
  }
});

test("toolSummary returns localized text for all 74 active static tools (incl. 54 agent tools)", () => {
  assert.equal(AGENT_TOOLS.length, 54);
  assert.equal(TOOLS.length, 74);
  for (const tool of TOOLS) {
    const zh = i18n.toolSummary("zh-CN", tool);
    const en = i18n.toolSummary("en", tool);
    assert.ok(zh.length > 0, `${tool.name} zh summary empty`);
    assert.ok(en.length > 0, `${tool.name} en summary empty`);
  }
});

test("_locales/en and _locales/zh_CN messages.json share identical keys", () => {
  const en = JSON.parse(fs.readFileSync(path.join(extDir, "_locales/en/messages.json"), "utf8"));
  const zh = JSON.parse(fs.readFileSync(path.join(extDir, "_locales/zh_CN/messages.json"), "utf8"));
  assert.deepEqual(Object.keys(zh).sort(), Object.keys(en).sort());
  for (const key of Object.keys(en)) {
    assert.ok(en[key].message && en[key].message.length > 0, `en ${key} empty`);
    assert.ok(zh[key].message && zh[key].message.length > 0, `zh_CN ${key} empty`);
  }
});
