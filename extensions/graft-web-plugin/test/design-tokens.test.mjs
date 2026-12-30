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
  const workbenchCss = fs.readFileSync(path.join(extDir, "workbench/workbench.css"), "utf8");
  const html = fs.readFileSync(path.join(extDir, "sidepanel/panel.html"), "utf8");

  assert.ok(css.includes(`--accent-light: ${g.light.accent};`), "light accent must match SSOT");
  assert.ok(css.includes(`--accent-dark: ${g.dark.accent};`), "dark accent must match SSOT");
  assert.ok(css.includes(`--accent-ink-light: ${g.light.accent_ink};`), "light accent-ink must match SSOT");
  assert.ok(css.includes(`--accent-ink-dark: ${g.dark.accent_ink};`), "dark accent-ink must match SSOT");
  assert.ok(css.includes(`--ok-light: ${g.light.ok_ink};`), "light ok ink must match SSOT");
  assert.ok(css.includes(`--ok-dark: ${g.dark.ok_ink};`), "dark ok ink must match SSOT");
  assert.ok(css.includes(`--ok-bg-light: ${g.light.ok_bg};`), "light ok bg must match SSOT");
  assert.ok(css.includes(`--ok-bg-dark: ${g.dark.ok_bg};`), "dark ok bg must match SSOT");
  assert.ok(css.includes(`--ok-border-light: ${g.light.ok_border};`), "light ok border must match SSOT");
  assert.ok(css.includes(`--ok-border-dark: ${g.dark.ok_border};`), "dark ok border must match SSOT");
  assert.ok(css.includes(`--text-xs: ${tokens.typography.scale_px.xs};`), "text-xs must match SSOT");
  assert.ok(!css.includes("\r\n"), "tokens.generated.css must use LF line endings");
  assert.ok(!panelCss.includes("--accent-light:"), "panel.css must not duplicate SSOT --accent-light");
  assert.equal(
    /(?:^|[;{]\s*)color\s*:\s*var\(--accent\)/m.test(panelCss),
    false,
    "panel.css must use --accent-ink or --ok for foreground text, never fill token --accent",
  );
  assert.equal(
    /(?:^|[;{]\s*)color\s*:\s*var\(--accent\)/m.test(workbenchCss),
    false,
    "workbench.css must use --accent-ink or --ok for foreground text, never fill token --accent",
  );

  const tokIdx = html.indexOf('href="tokens.generated.css"');
  const themeIdx = html.indexOf('href="theme-vars.css"');
  const panIdx = html.indexOf('href="panel.css"');
  assert.ok(tokIdx >= 0 && themeIdx > tokIdx && panIdx > themeIdx, "panel.html must link tokens.generated.css -> theme-vars.css -> panel.css");
  assert.ok(!panelCss.includes("@supports (color: light-dark("), "panel.css must not duplicate shared theme-vars.css light-dark rules");
  assert.ok(!workbenchCss.includes("@supports (color: light-dark("), "workbench.css must not duplicate shared theme-vars.css light-dark rules");
});
