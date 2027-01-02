---
name: graft-client-review
description: "Zero-trust code review for graft-client: Apache-2.0 hygiene, bwrap/SQLite quarantine, metadata SSRF, Electron CSP, MV3 AST, and zero-Tecton."
---

# `graft-client` 零信任代码审查 (`graft-client-review`)

## 1. 继承与域技能挂载

- **基础框架**：严格继承 `review-framework`（8 维框架、严重度标准与零信任证据 SOP）。
- **核心手册前置必读**：审查前必须核对 [`docs/core-handbook.md`](../../../docs/core-handbook.md)。
- **挂载 Layer 2A 域技能**：
  - `review-backend-and-security`（零 CGO / `bwrap` 诚实沙箱 / SQLite 三文件隔离 / 元数据 SSRF / Windows Shim 封锁 / 签名公钥 Fail-Closed）
  - `review-ui-and-design-system`（`desktop/` 零 Tecton、Electron `connect-src 'none'`、`tokens.generated.css`、MV3 纯 DOM AST）
  - `review-cross-repo-integration`（`graft-common` 锁步、`graft-server` 隧道对端、`castra` 第 24 预置、`somlab-site` 下载版号）

## 2. 跨仓联审矩阵

| 方向 | 关联仓库 | 对应 Review Skill | 必须触发联审的变更边界 |
|---|---|---|---|
| 上游 | `graft-common` / `solum` | `graft-common-review` / `solum-review` | 54 MCP 工具、`redact`、`workspace` 路径校验、`tokens.generated.css` |
| 协同 | `graft-server` | `graft-server-review` | SSE+POST 隧道、盲转 WebRTC/X25519、协议版本与错误码 |
| 协同 | `castra` / `somlab-site` | `castra-review` / `somlab-site-review` | `plugins/catalog.json` 第 24 号 `castra` 预置、发布版本号（`somlab-site` 15 文件同步） |
| 验证 | `graft-test` | `graft-test-review` | 离线 `linux_bwrap` 验收、双二进制 E2E 与红队测试 |

## 3. 本仓专属零信任检查项

### P0（阻断合入）
1. **Apache-2.0 洁净度与零入向/零爬虫底线**：是否泄露任何 DervGen 私有域名/内网 IP（`check-oss-hygiene.sh`）；是否监听非回环入向端口或放宽回环 `ui-api` `>=16B` stdin Bearer 校验；是否出现 Gemini Cookie/CDP/XHR 拦截逻辑；非回环 `login` 是否允许明文 HTTP。
2. **沙箱诚实度、SSRF 与命令注入**：是否在未隔离环境伪报 `linux_bwrap`；`streamable_http` 开启 `allow_cgnat_mesh` 时是否仍永久封禁 `169.254.169.254`/`100.100.100.200/32`/`fd00:ec2::254`；Windows 是否放行 `.cmd`/`.bat`/`.ps1` shim；是否绕过双侧 `graft-common/redact`；`just release` 缺 `GRAFT_UPDATE_PUBKEYS` 是否未 Fail-Closed。
3. **Electron 与 MV3 端侧安全**：`desktop/` 是否引入 Tecton（`check-no-tecton.mjs`）、削弱 `connect-src 'none'` 或使用 `dangerouslySetInnerHTML`；`extensions/graft-web-plugin/safe-markdown.js` 是否引入 `innerHTML`、突破 `256 KiB` 上限、放宽 `isSafeHref`（仅 `https:`/回环）或破坏 `rejectedLatch`。
4. **SQLite 损坏隔离与 `systemd` 兼容**：损坏隔离是否漏搬 `-wal`/`-shm` 三文件或吞掉 `ErrAuditDBQuarantineFailed`；Linux `systemd --user` 是否误加 `NoNewPrivileges` 或 `PrivateTmp` 导致 setuid `bwrap` 失效。

### P1（必须修复或给出强证据）
1. **预置与视觉守卫**：`plugins/catalog.json`（24 预置）新增项是否默认禁用；是否手改 `tokens.generated.css`、偏离 `"indigo"` 色板或引入未定义 CSS 类/小数像素；`agent.db` 是否保持 100B O(1) 探针与 `128 MiB` 上限。
2. **全端门禁**：Go、Electron Desktop、MV3 扩展与 Playwright 端到端测试全部绿色。

### P2（质量与卫生）
1. `gotmp_setup` 维持短 `TMPDIR` 防 104B `AF_UNIX` `sun_path` 溢出；仓库保持零 CGO 可跨平台编译。

## 4. 常见“假绿”陷阱

- 仅修改 `cmd/graft-agent` 并跑 `just check`，却漏跑 `just desktop-check`、`just ext-check` 与 `just playwright-test`。
- 在 Linux systemd 硬化审计中“好心”给 `systemd --user` unit 加上 `NoNewPrivileges=yes`，导致真实环境 `bwrap` 全部无法启动。
- 修改 `agent.db` 隔离逻辑时仅重命名主文件而留下 `-wal`/`-shm`，导致新库立即损坏。

## 5. Tier 1 必跑验证门禁

```bash
just check
just desktop-check
just ext-check
just playwright-test
just check-all
```
