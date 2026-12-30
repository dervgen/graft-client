import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");
const distDir = path.join(extDir, "dist");

const COPY_DIRS = ["_locales", "icons", "background", "content", "shared", "sidepanel", "workbench"];
const COPY_FILES = ["manifest.json"];
const STYLE_ENTRIES = [
  { src: "ui-src/styles/entry-sidepanel.css", out: "styles/entry-sidepanel.css" },
  { src: "ui-src/styles/entry-workbench.css", out: "styles/entry-workbench.css" },
];

const FRAMEWORK_FORBIDDEN_RE =
  /(?:from\s+["'](?:react|react-dom|zustand|@dervgen\/tecton-)|require\(\s*["'](?:react|react-dom|zustand|@dervgen\/tecton-)|@dervgen\/tecton-)/;

function copyTree(srcRoot, dstRoot) {
  fs.mkdirSync(dstRoot, { recursive: true });
  for (const entry of fs.readdirSync(srcRoot, { withFileTypes: true })) {
    if (entry.name.startsWith("._") || entry.name === ".DS_Store") continue;
    const srcPath = path.join(srcRoot, entry.name);
    const dstPath = path.join(dstRoot, entry.name);
    if (entry.isDirectory()) {
      copyTree(srcPath, dstPath);
    } else {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function sha256File(absPath) {
  return crypto.createHash("sha256").update(fs.readFileSync(absPath)).digest("hex");
}

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(abs));
    else out.push(abs);
  }
  return out;
}

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

for (const rel of COPY_FILES) {
  const src = path.join(extDir, rel);
  if (!fs.existsSync(src)) {
    throw new Error(`missing required MV3 file: ${rel}`);
  }
  fs.copyFileSync(src, path.join(distDir, rel));
}

for (const dir of COPY_DIRS) {
  const src = path.join(extDir, dir);
  if (!fs.existsSync(src)) {
    throw new Error(`missing required MV3 directory: ${dir}`);
  }
  copyTree(src, path.join(distDir, dir));
}

// Compile 4-layer CSS entries into dist/styles/ while rewriting relative imports cleanly.
for (const entry of STYLE_ENTRIES) {
  const srcPath = path.join(extDir, entry.src);
  if (!fs.existsSync(srcPath)) {
    throw new Error(`missing 4-layer CSS entry: ${entry.src}`);
  }
  const css = fs.readFileSync(srcPath, "utf8");
  const rewritten = css.replaceAll("../../sidepanel/", "../sidepanel/");
  const outPath = path.join(distDir, entry.out);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, rewritten, "utf8");
}

// Verify zero framework leakage in dist runtime core before writing build manifest.
for (const coreDir of ["background", "content", "shared"]) {
  for (const abs of walkFiles(path.join(distDir, coreDir))) {
    if (!abs.endsWith(".js") && !abs.endsWith(".mjs")) continue;
    const text = fs.readFileSync(abs, "utf8");
    if (FRAMEWORK_FORBIDDEN_RE.test(text)) {
      throw new Error(`framework coupling detected in runtime core ${path.relative(distDir, abs)}`);
    }
  }
}

const files = {};
for (const abs of walkFiles(distDir).sort()) {
  const rel = path.relative(distDir, abs).replaceAll(path.sep, "/");
  files[rel] = sha256File(abs);
}

const buildManifest = {
  schema_version: 1,
  phase: "phase0-p0b-oss-clean",
  entries: {
    sidepanel: "sidepanel/panel.html",
    workbench: "workbench/workbench.html",
    sidepanel_css_4layer: "styles/entry-sidepanel.css",
    workbench_css_4layer: "styles/entry-workbench.css",
  },
  file_count: Object.keys(files).length,
  files,
};
fs.writeFileSync(
  path.join(distDir, "build-manifest.json"),
  `${JSON.stringify(buildManifest, null, 2)}\n`,
  "utf8",
);

console.log(
  `build-mv3 OK: dual HTML entries + 4-layer CSS + ${buildManifest.file_count} files -> dist/`,
);
