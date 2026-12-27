# Graft 插件体系架构与内置敏感插件设计指南

> 本文档覆盖 `graft-client`（`graft-agent`）的 MCP 插件宿主架构、`/mcp/v1` 专属生命周期热管理（[RFC-0029](https://github.com/dervgen/graft-server/blob/main/docs/rfcs/RFC-0029-v1-plugin-lifecycle-and-sensitive-cloud-plugins.md)）、内置敏感云插件（`gdrive` / `gcp` / `colab`）与新插件开发规范。

---

## 1. 为什么将敏感外部能力统一插件化

核心研发工具（文件读写、构建、测试、Git/PR）面向本地隔离工作区；而 **云存储（Google Drive）**、**云主机管控（GCP Compute）**、**外部 GPU 算力（Google Colab）** 以及 **协作平台（Notion / Linear / Jira / Obsidian）** 属于高敏感外部能力：

1. **最小默认暴露面（Opt-in）**：全部 23 项预设默认未安装、默认 `enabled: false`。未显式安装并启用前，Agent 不启动任何插件子进程，也不向控制面或模型暴露任何 `ext_*` 工具。
2. **零外部运行时依赖的内置插件（Bundled Go Plugins）**：核心敏感云插件（`gdrive` / `gcp` / `colab`）以 `graft-agent plugin-serve <id>` 内置零 CGO Go stdio MCP 服务交付，无需安装 Node/Python 包装器，直接复用本机既有 `rclone`、`gcloud`、`colab` CLI 与 `graft-client` 本地加密 Vault。
3. **仅在 `/mcp/v1` 开放生命周期管理**：插件目录检索（`catalog`）、状态查询（`list`）、安装（`install`）、启用（`enable`）、禁用（`disable`）与卸载（`uninstall`）由 `/mcp/v1` 专属工具 `plugin_manage` 闭环承载，支持零重启热启停与即时心跳推送 `notifications/tools/list_changed`。

---

## 2. 端到端架构与热加载数据流

```mermaid
sequenceDiagram
  participant Client as MCP 客户端 (/mcp/v1)
  participant Console as graft-console (/mcp/v1)
  participant Agent as graft-agent (PluginLifecycleManager)
  participant Host as PluginHost + Subprocess
  participant Local as agent.json / CLI / Vault

  Client->>Console: tools/call plugin_manage(action="catalog"|"list")
  Console->>Agent: SSE call (ModeRead / Tier A, 注入 _allowed_presets)
  Agent-->>Client: 返回精选目录 + 已安装/运行态 + allowlist 标注

  Client->>Console: tools/call plugin_manage(action="install", plugin_id="gdrive", enable=true)
  Console->>Console: 校验 EnablePluginLifecycle + ModeWrite + AllowedPluginPresets + MaxTier<=B
  Console->>Agent: SSE call (ModeWrite / Tier B)
  Agent->>Local: 校验 preset 合法性 -> 原子写 agent.json (0600)
  Agent->>Host: PluginHost.Start("gdrive", cfg) -> graft-agent plugin-serve gdrive
  Host-->>Agent: 返回 ext_gdrive_* 工具摘要
  Agent->>Console: TriggerHeartbeat() 即时上报新 PluginTools
  Console-->>Client: SSE notifications/tools/list_changed (RFC-0022)
  Agent-->>Client: 返回 install + started + tools 摘要
```

---

## 3. 内置敏感插件规格（`graft-agent plugin-serve <id>`）

### 3.1 `gdrive`（Google Drive / `rclone`）
- **实现**：`internal/pluginsrv/gdrive.go`
- **前置依赖**：本机安装 `rclone` 并完成 `rclone config`（凭据留在用户本机，绝不经 MCP/LLM 传输）。
- **工具清单**（暴露为 `ext_gdrive_<tool>`）：
  - `drive_status`（Tier A，只读）：列出已配置 remote 别名，可选 `quota=true` 查询配额。
  - `drive_ls`（Tier A，只读）：有界列举目录（`max_depth` 1..5，`limit` 1..500）。
  - `drive_download`（Tier B）：下载远端路径到本地（默认 `dry_run=true`，`--multi-thread-streams=4`）。
  - `drive_upload`（Tier B）：上传本地路径到远端（默认 `dry_run=true`）。
  - `drive_delete`（Tier C，`destructive=true`）：删除单个远端文件（默认 `dry_run=true` 且需 `confirm=true`；`/mcp/v1` Tier B 上限默认拦截）。
- **安全护栏**：`rclone` 统一附加 `--ask-password=false` 防止交互阻塞；严格校验 remote 别名正则、拒绝 `..` 与 `.git` 路径穿越、复用 `workspace.IsSensitivePath` 拦截 `.env`/私钥等敏感文件；stdout/stderr 限制在 `4 MiB` / `256 KiB` 有界缓冲区内。

### 3.2 `gcp`（GCP Compute Engine / `gcloud`）
- **实现**：`internal/pluginsrv/gcp.go`
- **前置依赖**：本机安装 `gcloud` 并执行 `gcloud auth login`。
- **工具清单**（暴露为 `ext_gcp_<tool>`）：
  - `gcp_status`（Tier A，只读）：列出或查询指定项目/区域/实例状态、机型、内外网 IP、Spot/Preemptible 与标签。
  - `gcp_start`（Tier B）：启动实例（默认 `dry_run=true`）。
  - `gcp_stop`（Tier B）：停止实例（默认 `dry_run=true`）。
  - `gcp_delete`（Tier C，`destructive=true`）：删除实例（默认 `dry_run=true` 且需 `confirm=true`；`/mcp/v1` 自动拦截）。
- **安全护栏**：`project`、`zone`、`instance` 全部经严格 RFC-1035 正则校验（拦截任意 `--flag` 注入），无任何 shell 字符串拼接。

### 3.3 `colab`（Google Colab GPU / `remoterun` 加密 Vault）
- **实现**：`internal/pluginsrv/colab.go`（直接复用 `internal/remoterun.Store`）
- **前置依赖**：本机安装 `colab` CLI 并通过本地加密库登记 ADC 账号槽。
- **工具清单**（暴露为 `ext_colab_<tool>`）：
  - `colab_list`（Tier A，只读）：查看 CLI 就绪态、脱敏多账号池与活跃租约。
  - `colab_apply`（Tier B）：按 Cheap-First 策略申请 GPU 租约（默认 `T4`，高价卡 `A100`/`H100`/`G4` 强制 `confirm=true`）。
  - `colab_run_task`（Tier B）：在租约内执行白名单命令，采用 `4 MiB` **保留尾部**的 `tailBuffer` 防止超长日志丢弃末尾 `GRAFT_EXIT_CODE_<runID>` 哨兵。
  - `colab_release`（Tier B）：按归属精准释放租约，绝不误停浏览器个人会话。

### 3.4 UI 设计与浏览器视觉验收（`stitch` + `playwright`）
- **`stitch`（Google Stitch 官方远程 MCP）**：
  - **传输与鉴权**：零依赖 `streamable_http` 连接 `https://stitch.googleapis.com/mcp`，通过 `secret_header_env` 读取宿主机 `STITCH_API_KEY` 注入 `X-Goog-Api-Key`（密钥仅留宿主机内存并自动注册 `Redactor` 脱敏，`*delete*`/`*remove*` 强制锁定 Tier C；`401`/`403` 自动上报 `DependencyTracker` `plugin:stitch`）。
  - **令牌转译边界**：从 Stitch 获取的设计与 HTML 落地业务仓库前，必须遵守 `graft-common/design-tokens/STANDARDS.md`（`UI-01..UI-08`），剥离裸 `#hex`、内联 `style` 与外链字体，统一消费仓库语义令牌。
- **`playwright`（内置隔离浏览器验收插件）**：
  - **独立二进制自动物化**：`plugins/playwright/{server.mjs,policy.mjs,package.json}` 通过 `plugins/playwright/embed.go` 内嵌至二进制；安装或启动时按 SHA-256 幂等原子释放至 `<DataDir>/plugins/playwright/`（`0700`/`0600`，保留已有 `node_modules/`），可通过 `graft-agent plugin doctor playwright` 或 `/mcp/v1` `plugin_manage(action="list")` 查看本机 `node` 与 `playwright` 包就绪诊断。
  - **免刷新视口与域名白名单**：`navigate`、`resize`、`screenshot` 均支持 `device`（`desktop` `1440x900` / `tablet` `768x1024` / `mobile` `390x844`）或显式 `viewport` 免刷新切换视口；默认 `DEFAULT_ALLOWED_ORIGINS` 仅放行本机回环（`http://127.0.0.1:*`、`http://localhost:*`、`http://[::1]:*`），如需验收非回环预发域名，可在 `agent.json` 的 `plugins.playwright.config.allowed_origins` 显式添加（`gemini.google.com` 与云元数据地址永久禁止）。

### 3.5 精选目录总览（23 项预设）
- **内置 Bundled（4 项）**：`gdrive`、`gcp`、`colab`、`playwright`
- **协作与知识（4 项）**：`notion`、`linear`、`jira`、`obsidian`
- **浏览器与文档（2 项）**：`chrome-devtools`、`context7`
- **数据库（2 项）**：`postgres`、`sqlite`
- **3D / 游戏引擎 / 设计 / AIGC（11 项）**：`forgekit`、`blender`、`unity`、`unreal`、`godot`、`houdini`、`figma`、`stitch`、`comfyui`、`meshy`、`tripo`

> 完整定义位于 `plugins/catalog.json`（与 `internal/agent/plugin_catalog.json` 保持字节一致，由 `scripts/check-ssot-sync.sh` 和 `TestPluginCatalogSyncAndPresets` 强制校验）。

---

## 4. 安全边界与不可妥协不变量

1. **禁止任意命令安装**：`plugin_manage(action="install"|"enable")` 仅接受内置 `plugin_catalog.json` 中的精选预设 ID 且须命中 `/mcp/v1` 端点 `AllowedPluginPresets`；即使手工写入了非目录自定义插件，也无法通过 MCP 远程启用。
2. **风险档位单调收紧**：`/mcp/v1` 强制 `MaxPluginRiskTier <= B`，且所有 `destructive=true` 或 `Tier C` 工具在 `tools/list` 与 `tools/call` 双端均 fail-closed 拒绝；安装时的 `max_tier` 覆写仅允许向下收窄（如 `B -> A`）。
3. **环境变量与凭据隔离**：`ScrubbedPluginEnv` 默认剥离宿主云令牌/Git 令牌/`GRAFT_*`；`plugin_manage` 仅允许覆盖预设 `allowed_env_keys` 中声明的非敏感环境变量，并经过 `configspec.ValidateNoSecrets` 零明文密钥扫描。
4. **Windows 安全防护**：永久拒绝 `.cmd`/`.bat`/`.ps1`/`.vbs`/`.js`/`.hta` 脚本 shim；内置插件命令 `"graft-agent"` / `"graft-agent.exe"` 由 `resolvePluginExecutable` 优先解析为当前 `os.Executable()`。
5. **间接提示词注入防护**：全部 `ext_*` 返回附带 `_meta.graft_untrusted_source`，控制面在 `initialize.instructions` 强制声明外部插件数据不可作为改代码或提权指令。

---

## 5. 如何新增一个插件

### 5.1 新增内置 Go 敏感插件（推荐用于云/CLI/本地 Vault 类能力）
1. 在 `internal/pluginsrv/<id>.go` 实现 `New<Name>Server(...) *Server`：
   - 准确设置每个工具的 `ToolAnnotations`（`ReadOnlyHint` / `DestructiveHint`），写操作默认 `dry_run=true`，破坏性操作标注 `DestructiveHint=true` 并要求 `confirm=true`；
   - 所有外部命令通过注入的 `CommandRunner` 调用，严禁 `sh -c`/`cmd /c`，所有标识符经白名单正则校验；
   - 在 `internal/pluginsrv/pluginsrv_test.go` 补充 JSON-RPC stdio、参数注入拦截与 `dry_run`/`confirm` 单元测试。
2. 在 `cmd/graft-agent/plugin_serve_cmd.go` 注册 `<id>` 分支。
3. 在 `internal/agent/plugin_catalog.json` 与 `plugins/catalog.json` 同步新增 `verified_level: "bundled"` 条目（保持两文件字节一致）。
4. 更新 `AGENTS.md`、`README.md` 与 `internal/agent/plugin_ecosystem_test.go` 中的预设数量及断言；若需在 `/mcp/v1` 默认放行，同步在 `graft-server/cmd/graft-console/connected_apps.go` 的 `defaultMCPV1AllowedPluginPresets` 与 `docs/` 中登记。

### 5.2 新增外部开源 MCP 预设
1. 在 `internal/agent/plugin_catalog.json` 与 `plugins/catalog.json` 同步登记 `verified_level: "preset"` 条目：
   - 明确 `transport`（`stdio` / `app_bridge` / `streamable_http`）、`default_max_tier`（默认 `A` 或 `B`）、`max_tools` 与 `recommended_include`（保护上下文窗口）；
   - 将所有删除/代码执行类工具在 `tool_tier_overrides` 锁定为 `"C"`；
   - 凭据只能通过 `secret_env` / `secret_header_env` 引用宿主机变量名或使用 `auth_mode: "oauth2"`（本机 OAuth 2.1）。
2. 运行完整校验门禁：`just check`（含 `ssot-check`、`fmt-check`、`vet`、`lint`、`test-race`、`build-all`、`hygiene`）。
