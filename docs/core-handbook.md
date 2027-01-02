---
title: "graft-client 核心架构与工程手册"
description: "Apache-2.0 本地出向代理、bwrap 诚实沙箱、SQLite 三文件隔离、Electron 硬化桌面端与零构建 MV3 扩展的核心手册。"
type: reference
status: active
owner: dervgen-architecture
plan: PLAN-0430
repo: graft-client
related_repos: [solum, graft-common, graft-server, graft-test, somlab-site, castra]
---

# `graft-client` 核心架构与工程手册 (`core-handbook`)

> 本手册沉淀 `graft-client`（Layer 1，Apache-2.0 开源本地代理 `cmd/graft-agent`、Electron 桌面端 `desktop/` 与零构建 Chrome MV3 扩展 `extensions/graft-web-plugin/`）的核心概念、铁律规则、隐含约定与端到端核心流程，作为研发维护与 `graft-client-review` 零信任审查的单一事实来源（SSOT）。

## 1. 核心概念

- **生态定位与三大端侧载体**：`graft-client` 是运行在开发者本机的零入向端口受控代理（Apache-2.0，Go `1.27.4` 零 CGO），由三部分组成：
  - `cmd/graft-agent`：通过纯出向 SSE + POST 隧道连接 `graft-server`，在本地提供 54 个语义 MCP 工具、7/7 完整接线的宿主桥接（host bridges）以及基于纯 Go SQLite WAL（`modernc.org/sqlite`）的本地审计库 `agent.db`。
  - `plugins/catalog.json`：24 个精选 MCP 服务器预置目录（含第 24 号 `castra` 预置，全部默认禁用，须用户显式启用）。
  - `desktop/`（Electron + React 19，**严禁引入 Tecton**）与 `extensions/graft-web-plugin/`（零构建 Chrome MV3 Side Panel + Workbench，含 74 个活跃静态工具与 3 个兼容守卫〔共 77 项静态规则〕及纯 DOM AST Markdown 渲染器）。
  - `deploy/apparmor-bwrap`：面向 Ubuntu 24.04 非特权 user namespace 的 AppArmor 策略配置。
- **非职责边界**：
  - **零入向监听公网端口**（仅本机回环 `ui-api` 供桌面端连接）。
  - `desktop/` 严禁依赖 `@dervgen/tecton-*`（受 `check-no-tecton.mjs` 强制门禁封锁）。
  - 严禁抓取/拦截 Gemini Cookie、CDP 或 XHR；严禁包含任何 DervGen 内部私有域名或私网 IP（受 `check-oss-hygiene.sh` 守卫）。

## 2. 核心规则

- **零 CGO 跨平台与诚实沙箱声明**：全仓 `CGO_ENABLED=0`（使用 `modernc.org/sqlite` 与 `pion/webrtc/v4`）；必须诚实上报运行态沙箱级别（`linux_bwrap` vs `unsandboxed_trusted`），严禁在未隔离环境伪报已沙箱化。
- **本机鉴权、传输与双侧脱敏红线**：
  - 本机回环 `ui-api` 强制校验通过 stdin 传入的 `>= 16 B` Bearer Token；非回环 `login` 强制 HTTPS；
  - 所有出向/入向数据流强制双侧执行 `graft-common/redact`；
  - `just release` 在缺少 `-ldflags` 注入的 `GRAFT_UPDATE_PUBKEYS` 更新验证公钥时必须 **Fail-Closed** 中止构建。
- **SSRF、Windows Shim 与 Electron 加固底线**：
  - `streamable_http` 传输拥有永久不可绕过的云元数据 SSRF 黑名单（`169.254.169.254`、`100.100.100.200/32`、`fd00:ec2::254`），**即使启用 `allow_cgnat_mesh` 也不得放行**；
  - Windows 下严禁执行 `.cmd` / `.bat` / `.ps1` shim 绕过命令白名单；
  - Electron `desktop/` 强制硬化 CSP `connect-src 'none'` 且严禁使用 `dangerouslySetInnerHTML`。

## 3. 隐含约定

- **SQLite WAL 自愈与三文件原子隔离**：`agent.db` 启动时执行 `O(1)` 100 字节文件头探针与 `metaCleanShutdown` 标记核验；数据库体积硬上限 `128 MiB` 并配合增量 Vacuum；检测到损坏时必须将 `agent.db` + `agent.db-wal` + `agent.db-shm` **三文件原子隔离归档**，归档失败返回 `ErrAuditDBQuarantineFailed`（绝不留下半截 WAL 污染新库）。
- **Chrome MV3 安全渲染与防重连风暴**：`safe-markdown.js` 仅通过纯 DOM AST（`createElement`/`createTextNode`）渲染，长度上限 `MAX_MARKDOWN_CHARS = 256 KiB`，`isSafeHref` 仅允许 `https:` 与本机回环链接；认证遭拒时置位 `rejectedLatch` 立即停止自动重连风暴。
- **Linux `systemd --user` 与 `sun_path` 陷阱**：用户态服务单元**特意不设置 `NoNewPrivileges` 与 `PrivateTmp`**，以确保 setuid `bwrap` 能正常创建隔离命名空间；`justfile` 的 `gotmp_setup` 保持 `TMPDIR` 路径足够短以规避 104 字节 `AF_UNIX` `sun_path` 截断。
- **桌面视觉与令牌一致性**：严禁手改 `tokens.generated.css`（源自 `graft-common`）；桌面端主题色板固定 `"indigo"`，门禁强制拦截未定义 CSS 类名与小数像素（fractional px）。

## 4. 核心流程

1. **本地 Agent 启动、自检与出向隧道建立**：
   - `graft-agent` 对 `agent.db` 执行 100B 头探针与 `metaCleanShutdown` 检查（坏库走三文件原子隔离）-> 探测并诚实上报 `linux_bwrap` 或 `unsandboxed_trusted` -> 启动带 `>=16B` stdin Bearer 的回环 `ui-api` -> 建立纯出向 HTTPS SSE+POST 隧道接入 `graft-server`。
2. **MCP 工具执行、插件预置与前端交互流程**：
   - 接收经 `graft-server` 6 层权限收缩后的工具调用 -> `bwrap`/白名单执行（Windows 拦 `.cmd`/`.bat`/`.ps1`，`streamable_http` 永久封禁云元数据）-> 双侧 `graft-common/redact` 脱敏并写 WAL 审计；桌面端（Electron `connect-src 'none'`）与 MV3 扩展（纯 DOM AST + `rejectedLatch`）提供可视化审批与状态监控。
3. **跨端验证与签名发包流程**：
   - 依次执行 `just check`、`just desktop-check`、`just ext-check`、`just playwright-test`、`just check-all`；发布前传入 `GRAFT_UPDATE_PUBKEYS` 执行 `just release`。

## 5. 关联 Review 与权威入口

- 本仓审查技能：[`.agents/skills/graft-client-review/SKILL.md`](../.agents/skills/graft-client-review/SKILL.md)
- 上游依赖：`solum`（`solum-review`）、`graft-common`（`graft-common-review`）
- 协同对端与验证：`graft-server`（`graft-server-review`）、`graft-test`（`graft-test-review`）、`somlab-site`（`somlab-site-review`）、`castra`（`castra-review`，第 24 号预置）
- 仓内权威文档：[`AGENTS.md`](../AGENTS.md)
