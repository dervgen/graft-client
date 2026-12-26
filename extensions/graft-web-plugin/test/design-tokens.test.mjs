import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(extDir, "../..");

test("web-plugin tokens.generated.css stays synced with protocol/design-tokens.json and is linked before panel.css", () => {
  const commonDir = execFileSync(
    "go",
    ["list", "-m", "-f", "{{.Dir}}", "github.com/dervgen/graft-common"],
    { cwd: repoRoot, encoding: "utf8" },
  ).trim();
  const tokens = JSON.parse(fs.readFileSync(path.join(commonDir, "protocol/design-tokens.json"), "utf8"));
  const g = tokens.brands.graft;
  const css = fs.readFileSync(path.join(extDir, "sidepanel/tokens.generated.css"), "utf8");
  const panelCss = fs.readFileSync(path.join(extDir, "sidepanel/panel.css"), "utf8");
  const html = fs.readFileSync(path.join(extDir, "sidepanel/panel.html"), "utf8");

  assert.ok(css.includes(`--accent-light: ${g.light.accent};`), "light accent must match SSOT");
  assert.ok(css.includes(`--accent-dark: ${g.dark.accent};`), "dark accent must match SSOT");
  assert.ok(css.includes(`--text-xs: ${tokens.typography.scale_px.xs};`), "text-xs must match SSOT");
  assert.ok(!css.includes("\r\n"), "tokens.generated.css must use LF line endings");
  assert.ok(!panelCss.includes("--accent-light:"), "panel.css must not duplicate SSOT --accent-light");

  const tokIdx = html.indexOf('href="tokens.generated.css"');
  const panIdx = html.indexOf('href="panel.css"');
  assert.ok(tokIdx >= 0 && panIdx > tokIdx, "panel.html must link tokens.generated.css before panel.css");
});
