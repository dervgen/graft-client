import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.resolve(here, "../server.mjs");

function startServer(env = {}) {
  const child = spawn(process.execPath, [serverPath], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, ...env },
  });
  const rl = readline.createInterface({ input: child.stdout });
  const pending = new Map();
  rl.on("line", (line) => {
    const msg = JSON.parse(line);
    const resolve = pending.get(msg.id);
    if (resolve) {
      pending.delete(msg.id);
      resolve(msg);
    }
  });
  let nextId = 1;
  return {
    send(method, params) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`timeout waiting for response to ${method}`));
        }, 5000);
        pending.set(id, (msg) => {
          clearTimeout(timer);
          resolve(msg);
        });
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });
    },
    async close() {
      child.stdin.end();
      await new Promise((resolve) => child.once("exit", resolve));
      rl.close();
    },
  };
}

test("playwright stdio server handles initialize, tools/list, policy blocks, and unknown methods", async () => {
  const srv = startServer({ GRAFT_PLUGIN_CONFIG: JSON.stringify({ allow_hosts: ["127.0.0.1"] }) });
  try {
    const init = await srv.send("initialize", {});
    assert.equal(init.result.protocolVersion, "2025-03-26");
    assert.ok(init.result.capabilities.tools);

    const list = await srv.send("tools/list", {});
    const names = list.result.tools.map((t) => t.name);
    for (const want of ["navigate", "snapshot", "interact", "screenshot", "console", "auth_open", "close"]) {
      assert.ok(names.includes(want), `missing tool ${want}`);
    }

    const blockedGemini = await srv.send("tools/call", {
      name: "navigate",
      arguments: { url: "https://gemini.google.com/app" },
    });
    assert.equal(blockedGemini.result.isError, true);
    assert.match(blockedGemini.result.content[0].text, /navigation blocked/i);

    const blockedIMDS = await srv.send("tools/call", {
      name: "navigate",
      arguments: { url: "http://169.254.169.254/latest/meta-data/" },
    });
    assert.equal(blockedIMDS.result.isError, true);

    const blockedAuth = await srv.send("tools/call", {
      name: "auth_open",
      arguments: { url: "https://gemini.google.com" },
    });
    assert.equal(blockedAuth.result.isError, true);
    assert.match(blockedAuth.result.content[0].text, /auth_open blocked/i);

    const confirmAuth = await srv.send("tools/call", {
      name: "auth_open",
      arguments: { url: "http://127.0.0.1:8080/login" },
    });
    assert.equal(confirmAuth.result.isError, true);
    assert.match(confirmAuth.result.content[0].text, /interactive desktop confirmation/i);

    const noPageInteract = await srv.send("tools/call", {
      name: "interact",
      arguments: { action: "fill", selector: "#pw", credential_ref: "MY_PASS" },
    });
    assert.equal(noPageInteract.result.isError, true);

    const consoleRes = await srv.send("tools/call", { name: "console", arguments: {} });
    assert.deepEqual(JSON.parse(consoleRes.result.content[0].text), { errors: [] });

    const closeRes = await srv.send("tools/call", { name: "close", arguments: {} });
    assert.equal(closeRes.result.content[0].text, "closed");

    const unknownTool = await srv.send("tools/call", { name: "does_not_exist", arguments: {} });
    assert.equal(unknownTool.result.isError, true);
    assert.match(unknownTool.result.content[0].text, /unknown tool/i);

    const unknownMethod = await srv.send("nope/method", {});
    assert.equal(unknownMethod.error.code, -32601);
  } finally {
    await srv.close();
  }
});
