import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(desktopDir, "..");

function resolveDesignTokensPath() {
  const local = path.join(repoRoot, "protocol/design-tokens.json");
  if (fs.existsSync(local)) return local;
  try {
    const commonDir = execFileSync("go", ["list", "-m", "-f", "{{.Dir}}", "github.com/dervgen/graft-common"], {
      cwd: repoRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (commonDir) {
      const fromMod = path.join(commonDir, "protocol/design-tokens.json");
      if (fs.existsSync(fromMod)) return fromMod;
    }
  } catch {
    // Fall back to sibling checkout.
  }
  const sibling = path.resolve(repoRoot, "../graft-common/protocol/design-tokens.json");
  if (fs.existsSync(sibling)) return sibling;
  return local;
}

function relLum(hex) {
  const n = hex.replace("#", "");
  assert.match(n, /^[0-9a-fA-F]{6}$/, `Invalid hex color: ${hex}`);
  const [r, g, b] = [0, 2, 4]
    .map((i) => parseInt(n.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
  const l1 = relLum(a);
  const l2 = relLum(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

test("desktop tokens.generated.css stays synced with protocol/design-tokens.json and meets WCAG AA", () => {
  const tokens = JSON.parse(fs.readFileSync(resolveDesignTokensPath(), "utf8"));
  const g = tokens.brands.graft;
  const css = fs.readFileSync(path.join(desktopDir, "src/tokens.generated.css"), "utf8");
  const styles = fs.readFileSync(path.join(desktopDir, "src/styles.css"), "utf8");

  assert.ok(styles.includes('@import "./tokens.generated.css";'), "styles.css must import tokens.generated.css");
  assert.ok(css.includes(`--accent-light: ${g.light.accent};`), "light accent must match SSOT");
  assert.ok(css.includes(`--accent-dark: ${g.dark.accent};`), "dark accent must match SSOT");
  assert.ok(css.includes(`--accent-hover-light: ${g.light.accent_hover};`), "light hover accent must match SSOT");
  assert.ok(css.includes(`--accent-hover-dark: ${g.dark.accent_hover};`), "dark hover accent must match SSOT");
  assert.ok(css.includes(`--radius-xs: ${tokens.radii.xs};`), "radius-xs must match SSOT");
  for (const [k, v] of Object.entries(tokens.typography.scale)) {
    assert.ok(css.includes(`--text-${k}: ${v};`), `--text-${k} must match SSOT`);
  }
  assert.ok(!css.includes("\r\n"), "tokens.generated.css must use LF line endings");
  const ruleHexes = styles
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .split("\n")
    .filter((line) => !/^\s*--[a-z0-9-]+:/i.test(line) && /#[0-9a-fA-F]{3,8}\b/.test(line));
  assert.deepEqual(ruleHexes, [], `desktop/src/styles.css must not contain rule-level raw hex:\n${ruleHexes.join("\n")}`);

  for (const [mode, pal] of [["light", g.light], ["dark", g.dark]]) {
    assert.ok(contrast(pal.accent_on, pal.accent) >= 4.5, `${mode} accent contrast < 4.5:1`);
    assert.ok(contrast(pal.accent_on, pal.accent_hover) >= 4.5, `${mode} accent hover contrast < 4.5:1`);
    assert.ok(contrast(pal.text, pal.surface) >= 4.5, `${mode} text/surface contrast < 4.5:1`);
    assert.ok(contrast(pal.text_muted, pal.surface) >= 4.5, `${mode} muted/surface contrast < 4.5:1`);
    assert.ok(contrast(pal.border_control, pal.surface) >= 3.0, `${mode} border_control contrast < 3.0:1`);
  }
});
