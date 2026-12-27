import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");

async function loadTypesModule() {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-desktop-types-"));
  const tsc = path.join(desktopDir, "node_modules", ".bin", process.platform === "win32" ? "tsc.cmd" : "tsc");
  execFileSync(
    tsc,
    [
      path.join(desktopDir, "src/types.ts"),
      "--outDir",
      outDir,
      "--module",
      "ESNext",
      "--target",
      "ES2022",
      "--moduleResolution",
      "bundler",
      "--skipLibCheck",
    ],
    { shell: process.platform === "win32" },
  );
  fs.writeFileSync(path.join(outDir, "package.json"), '{"type":"module"}\n');
  const mod = await import(pathToFileURL(path.join(outDir, "types.js")).href);
  return { mod, outDir };
}

test("desktop pure helpers format values and classify status/level tones", async () => {
  const { mod, outDir } = await loadTypesModule();
  try {
    assert.equal(mod.formatDuration(undefined), null);
    assert.equal(mod.formatDuration(250), "250ms");
    assert.equal(mod.formatDuration(1500), "1.50s");
    assert.equal(mod.statusTone("completed"), "ok");
    assert.equal(mod.statusTone("pending"), "warn");
    assert.equal(mod.statusTone("killed"), "danger");
    assert.equal(mod.statusTone("custom"), "neutral");
    assert.equal(mod.levelTone("error"), "danger");
    assert.equal(mod.levelTone("warning"), "warn");
    assert.equal(mod.levelTone("info"), "ok");
    assert.equal(mod.formatJSONPreview('{"a":1}'), '{\n  "a": 1\n}');
    assert.equal(mod.formatJSONPreview("not-json"), "not-json");
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("validateConfigDraft and validateHostURL enforce resource and URL bounds", async () => {
  const { mod, outDir } = await loadTypesModule();
  try {
    const goodCfg = {
      console_url: "https://graft.example.com",
      agent_name: "laptop",
      max_mode: "exec",
      max_exec_concurrency: 2,
      resources: {
        max_memory_mb: 2048,
        tmpfs_mb: 0,
        max_disk_gb: 20,
        command_timeout_seconds: 120,
      },
      logging: {
        retention_days: 3,
        max_file_mb: 10,
      },
    };
    assert.deepEqual(mod.validateConfigDraft(goodCfg), {});

    const badCfg = {
      ...goodCfg,
      console_url: "ftp://bad.example.com",
      max_exec_concurrency: 99,
      resources: {
        max_memory_mb: 64,
        tmpfs_mb: -1,
        max_disk_gb: 0,
        command_timeout_seconds: 1,
        max_workspaces: 999,
        max_workdirs: 0,
        workspace_ttl_hours: 9999,
        workspace_idle_ttl_hours: 0,
        auto_gc_interval_minutes: 0,
      },
      logging: {
        retention_days: 4,
        max_file_mb: 500,
      },
    };
    const errs = mod.validateConfigDraft(badCfg);
    for (const key of [
      "console_url",
      "max_memory_mb",
      "tmpfs_mb",
      "max_disk_gb",
      "max_exec_concurrency",
      "command_timeout_seconds",
      "max_workspaces",
      "max_workdirs",
      "workspace_ttl_hours",
      "workspace_idle_ttl_hours",
      "auto_gc_interval_minutes",
      "retention_days",
      "max_file_mb",
    ]) {
      assert.ok(errs[key], `expected validation error for ${key}`);
    }

    assert.equal(mod.validateHostURL("https://github.com"), null);
    assert.ok(mod.validateHostURL(""));
    assert.ok(mod.validateHostURL("ssh://github.com"));
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});
