---
type: Architecture
title: "graft-client 架构设计文档 (Layer 1 · Apache-2.0 本地出向代理与多端载体)"
description: "Apache-2.0 开源本地代理 graft-client 的统一四支柱架构文档，涵盖零入向端口出向隧道、诚实 bwrap 沙箱、SQLite WAL 三文件原子隔离、Electron 硬化桌面端与零构建 MV3 扩展。"
tags: [architecture, graft-client, layer1, go, electron, chrome-mv3, bwrap, apache-2.0]
status: active
last_revised: 2027-01-02
stale_after: 2027-07-02T00:00:00Z
related_repos: [graft-client, solum, graft-common, graft-server, graft-test, somlab-site, castra]
---

# `graft-client` 架构设计文档（Layer 1 · 本地出向代理、桌面端与浏览器扩展）

> **定位**：Apache-2.0 开源、零公网入向端口、零 CGO（Go `1.27.4`）的本地受控代理与三端载体（`cmd/graft-agent` + `desktop/` Electron 桌面端 + `extensions/graft-web-plugin/` 零构建 Chrome MV3 扩展），通过纯出向 HTTPS SSE+POST 隧道接入 `graft-server`。
> **核心手册**：[`docs/core-handbook.md`](docs/core-handbook.md) · **专属 Review 技能**：[`.agents/skills/graft-client-review/SKILL.md`](.agents/skills/graft-client-review/SKILL.md)

---

## 1. 顶层设计 (Top-Level Design)

`graft-client` 坚持 **“零公网监听、诚实沙箱声明、双侧凭据脱敏、Apache-2.0 开源洁净”** 四原则：所有能力仅通过本机回环受鉴权 `ui-api` 与纯出向隧道暴露，`desktop/` 机械隔离零 Tecton 依赖，严禁抓取 Gemini Cookie/CDP/XHR 或泄露任何私有域名/IP。

```text
Cloud     : graft-server (HTTPS 纯出向 SSE+POST 隧道 + WebRTC/X25519)
               ▲ (双侧 graft-common/redact 脱敏)
               │
Layer 1   : graft-client (Apache-2.0 · Go 1.27.4 · CGO_ENABLED=0)
              ├── cmd/graft-agent     : 54 语义工具 · 7/7 宿主桥 · bwrap/白名单 · SQLite WAL agent.db
              ├── plugins/catalog.json : 24 个默认禁用 MCP 服务器预置目录
              ├── desktop/            : Electron + React 19 (严禁 Tecton · CSP connect-src 'none')
              └── extensions/         : 零构建 Chrome MV3 Side Panel (77 静态工具 · 纯 DOM AST)
```

---

## 2. 核心概念 (Core Concepts)

| 核心概念 | 权威载体 | 全局统一语义与边界 |
|---|---|---|
| **诚实沙箱与 AppArmor 边界** | `cmd/graft-agent` · `deploy/apparmor-bwrap` | 诚实上报 `linux_bwrap` 或 `unsandboxed_trusted`，绝不在未隔离环境伪报已沙箱化；支持 Ubuntu 24.04 非特权 userns。 |
| **SQLite WAL 三文件原子隔离** | `modernc.org/sqlite` (`agent.db`) | 启动 `O(1)` 100B 头探针 + `metaCleanShutdown` 检查 + `128 MiB` 体积锁；坏库将 `.db`/`.db-wal`/`.db-shm` 三文件原子归档。 |
| **24 预置与 7/7 宿主桥接** | `plugins/catalog.json` | 24 个精选 MCP 预置默认全部关闭需用户显式开启；7/7 完整宿主桥支持本地工作区受控执行。 |
| **零构建 MV3 与纯 DOM AST** | `extensions/graft-web-plugin/` | 无打包链直载；`safe-markdown.js` 仅用 `createElement`/`createTextNode`（`<= 256 KiB`），认证拒收置位 `rejectedLatch` 防重连风暴。 |

---

## 3. 核心模块 (Core Modules)

| 目录 / 载体 | 关键职责 |
|---|---|
| **`cmd/graft-agent/` & `internal/`** | 出向隧道客户端、54 语义工具执行器、回环 `ui-api`（stdin `>= 16B` Bearer）、`streamable_http` 传输与本地审计 WAL。 |
| **`plugins/` & `deploy/`** | 24 个 MCP 预置目录（含第 24 号 `castra`）与 `apparmor-bwrap` / `systemd --user` 部署模板。 |
| **`desktop/`** | Electron + React 19 桌面控制台（消费 `graft-common` 令牌、`indigo` 主题、`check-no-tecton.mjs` 守卫）。 |
| **`extensions/graft-web-plugin/`** | Chrome MV3 侧栏与 Workbench，纯 DOM AST 渲染与 `isSafeHref` 链接白名单。 |

---

## 4. 关键约定与工程红线 (Conventions & Invariants)

1. **不可绕过 SSRF 与 Windows Shim 封锁**：`streamable_http` 永久封禁云元数据地址（`169.254.169.254`/`100.100.100.200/32`/`fd00:ec2::254`），即使开启 `allow_cgnat_mesh` 亦不得放行；Windows 严禁执行 `.cmd`/`.bat`/`.ps1` shim 绕过白名单；非回环 `login` 强制 HTTPS。
2. **更新公钥 Fail-Closed 与开源洁净**：`just release` 缺失 `-ldflags` 注入的 `GRAFT_UPDATE_PUBKEYS` 直接失败；全仓必过 `check-oss-hygiene.sh`（零私有域名/IP）与 `check-no-tecton.mjs`（零 Tecton）。
3. **Electron 硬化与 `systemd --user` 约束**：`desktop/` 硬锁 CSP `connect-src 'none'` 且禁 `dangerouslySetInnerHTML`，严禁手改 `tokens.generated.css`；`systemd --user` 单元特意不设 `NoNewPrivileges`/`PrivateTmp` 以确保 `bwrap` 正常工作；`gotmp_setup` 保持短 `TMPDIR` 规避 104B `AF_UNIX sun_path` 截断。
4. **门禁与 Review 入口**：提交前必跑 `just check`、`just desktop-check`、`just ext-check`、`just playwright-test`、`just check-all`；详见 [`docs/core-handbook.md`](docs/core-handbook.md) 与 [`.agents/skills/graft-client-review/SKILL.md`](.agents/skills/graft-client-review/SKILL.md)。
