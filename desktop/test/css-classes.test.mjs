import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");
const srcDir = path.join(desktopDir, "src");

function walkTsxFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkTsxFiles(full));
    else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\.(ts|tsx)$/.test(entry.name)) out.push(full);
  }
  return out;
}

function collectCssClasses(cssText) {
  const stripped = cssText
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/url\([^)]*\)/gi, "")
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, "");
  const classes = new Set();
  for (const m of stripped.matchAll(/\.([a-zA-Z_][a-zA-Z0-9_-]*)/g)) {
    classes.add(m[1]);
  }
  return classes;
}

function extractBalancedBraces(text, startIdx) {
  let depth = 0;
  for (let i = startIdx; i < text.length; i++) {
    const ch = text[i];
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) return text.slice(startIdx + 1, i);
    }
  }
  return "";
}

function collectStaticJsxClasses(tsxText) {
  const refs = [];
  // className="foo bar"
  for (const m of tsxText.matchAll(/className\s*=\s*"([^"]+)"/g)) {
    for (const token of m[1].split(/\s+/)) {
      if (token) refs.push(token);
    }
  }
  // className={...}: inspect literal quoted segments & static template chunks (skip ${...} prefixes ending in - or --)
  for (const m of tsxText.matchAll(/className\s*=\s*(?=\{)/g)) {
    const braceStart = tsxText.indexOf("{", m.index);
    const expr = extractBalancedBraces(tsxText, braceStart);
    const withoutInterp = expr.replace(/\$\{[^}]*\}/g, " __DYN__ ");
    for (const q of withoutInterp.matchAll(/"([^"]+)"|'([^']+)'|`([^`]+)`/g)) {
      const lit = q[1] ?? q[2] ?? q[3] ?? "";
      for (const token of lit.split(/\s+/)) {
        if (!token || token.includes("__DYN__") || token.endsWith("-")) continue;
        refs.push(token);
      }
    }
  }
  return refs;
}

test("every static className (incl. expression literals) in desktop/src is defined in styles.css", () => {
  const css = fs.readFileSync(path.join(srcDir, "styles.css"), "utf8");
  const defined = collectCssClasses(css);
  const missing = [];

  for (const file of walkTsxFiles(srcDir)) {
    const rel = path.relative(desktopDir, file).replaceAll(path.sep, "/");
    const content = fs.readFileSync(file, "utf8");
    for (const cls of collectStaticJsxClasses(content)) {
      if (!defined.has(cls)) {
        missing.push(`${rel}: .${cls}`);
      }
    }
  }

  assert.deepEqual(
    missing,
    [],
    `Undefined CSS classes referenced in desktop/src:\n${missing.join("\n")}`,
  );
});
