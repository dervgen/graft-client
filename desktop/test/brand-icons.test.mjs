import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");

function readPng(rel) {
  const filePath = path.join(desktopDir, rel);
  const buf = fs.readFileSync(filePath);
  assert.ok(buf.length > 33, `${rel} too small to be PNG`);
  assert.equal(buf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", `${rel} invalid PNG signature`);
  const colorType = buf[25];
  const idatParts = [];
  for (let off = 8; off < buf.length; ) {
    const len = buf.readUInt32BE(off);
    if (buf.subarray(off + 4, off + 8).toString("ascii") === "IDAT") {
      idatParts.push(buf.subarray(off + 8, off + 8 + len));
    }
    off += 12 + len;
  }
  const raw = zlib.inflateSync(Buffer.concat(idatParts));
  const cornerAlpha = colorType === 6 ? raw[4] : 255;
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
    colorType,
    cornerAlpha,
    buf,
  };
}

test("desktop brand icons follow the 3-tier Icon Surface Contract", () => {
  const iconsTsx = fs.readFileSync(path.join(desktopDir, "src/icons.tsx"), "utf8");
  assert.ok(iconsTsx.includes("./graft-mark-transparent.svg"), "BrandMark must use transparent SVG");
  assert.ok(iconsTsx.includes('decoding="sync"'), "BrandMark must set decoding=sync for crisp first frame");
  assert.ok(!iconsTsx.includes("./graft-icon.png"), "BrandMark must not render rounded-rect PNG inside sidebar");

  for (const rel of ["public/graft-mark-transparent.svg", "public/favicon.svg", "public/graft-icon.svg"]) {
    const rendered = fs.readFileSync(path.join(desktopDir, rel), "utf8").replace(/<defs>[\s\S]*?<\/defs>/i, "");
    assert.ok(!/<rect[^>]*fill="#0f172a"/i.test(rendered), `${rel} must remain transparent without dark tile <rect>`);
    assert.ok(!/<rect[^>]*rx="15"/i.test(rendered), `${rel} must not contain rounded-rect background tile`);
  }

  const darkPng = readPng("public/graft-icon.png");
  const lightPng = readPng("public/graft-icon-light.png");
  const appPng = readPng("assets/icon.png");
  const applePng = readPng("public/apple-touch-icon.png");
  assert.deepEqual([darkPng.width, darkPng.height], [512, 512]);
  assert.deepEqual([lightPng.width, lightPng.height], [512, 512]);
  assert.deepEqual([appPng.width, appPng.height], [512, 512]);
  assert.deepEqual([applePng.width, applePng.height], [180, 180]);
  for (const [label, png] of [
    ["public/graft-icon.png", darkPng],
    ["public/graft-icon-light.png", lightPng],
    ["public/apple-touch-icon.png", applePng],
  ]) {
    assert.equal(png.colorType, 6, `${label} must be RGBA8`);
    assert.equal(png.cornerAlpha, 0, `${label} corner must be transparent (no background tile)`);
  }
  // Web/connector PNGs are transparent no-tile; desktop/assets/icon.png keeps its dark rounded-rect platform tile.
  assert.ok(!appPng.buf.equals(darkPng.buf), "desktop/assets/icon.png must keep platform tile separate from transparent connector PNG");

  const indexHtml = fs.readFileSync(path.join(desktopDir, "index.html"), "utf8");
  assert.ok(indexHtml.includes('href="./favicon.svg?v=2"'), "desktop/index.html must link ./favicon.svg?v=2");
  assert.ok(indexHtml.includes('href="./favicon.ico?v=2"'), "desktop/index.html must link ./favicon.ico?v=2");
  assert.ok(indexHtml.includes('href="./apple-touch-icon.png?v=2"'), "desktop/index.html must link ./apple-touch-icon.png?v=2");
});
