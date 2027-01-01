import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const guidance = require("../shared/bundle-guidance.js");
const i18n = require("../shared/i18n.js");

test("parsePlanLockedDenial extracts required_bundles and safe upgrade_url from structured or _meta payloads", () => {
  const parsed = guidance.parsePlanLockedDenial({
    structuredContent: {
      error_code: "E_SCOPE_DENIED",
      limited_by: "plan_locked",
      missing_scope: "mcp:plugins:use",
      blocked_plugin_preset: "blender",
      active_bundles: ["bundle_coding"],
      required_bundles: ["bundle_3d", "bundle_all"],
      upgrade_url: "https://graft.somlab.top/console/app?tab=billing&bundle=bundle_3d",
    },
  });
  assert.ok(parsed);
  assert.equal(parsed.blockedPluginPreset, "blender");
  assert.deepEqual([...parsed.requiredBundles], ["bundle_3d", "bundle_all"]);
  assert.equal(parsed.upgradeUrl, "https://graft.somlab.top/console/app?tab=billing&bundle=bundle_3d");

  const zhMsg = guidance.formatPlanLockedNotice(parsed, (k, p) => i18n.t("zh-CN", k, p));
  const enMsg = guidance.formatPlanLockedNotice(parsed, (k, p) => i18n.t("en", k, p));
  assert.match(zhMsg, /3D Studio/);
  assert.match(enMsg, /3D Studio/);

  const metaParsed = guidance.parsePlanLockedDenial({
    _meta: {
      graft: {
        scope_denial: {
          error_code: "E_SCOPE_DENIED",
          limited_by: "plan_locked",
          missing_scope: "mcp:dev:exec",
          required_bundles: ["bundle_coding", "bundle_all"],
          upgrade_url: "javascript:alert(1)",
        },
      },
    },
  });
  assert.ok(metaParsed);
  assert.equal(metaParsed.upgradeUrl, "");
  assert.equal(guidance.parsePlanLockedDenial({ error_code: "E_SCOPE_DENIED", limited_by: "token_scope" }), null);
});
