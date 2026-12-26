# graft-client UI 设计与编码规范（Desktop & Chrome MV3 Side Panel）

> 本文档为 `graft-client` 两类客户端界面（`desktop/` Electron + React 应用与 `extensions/graft-web-plugin/` 零构建 Chrome MV3 侧边栏插件）的仓库级权威规范，细化跨仓单一事实源 [`graft-common/design-tokens/STANDARDS.md`](https://github.com/dervgen/graft-common/blob/main/design-tokens/STANDARDS.md)（`UI-01`..`UI-08`）。所有 CSS、TSX、HTML 与令牌同步变更合入前必须对照本规范与自动化门禁检查。

## 1. 适用范围与核心边界

| 界面端 | 源码目录 | 样式来源 | 硬边界 |
|---|---|---|---|
| **Desktop GUI** | `desktop/src/` | `desktop/src/tokens.generated.css`（由 `graft-common/design-tokens/tokens.json` 生成） | 零 `@dervgen/tecton-*` 依赖、`connect-src 'none'`、严禁未定义类名 |
| **Chrome MV3 Side Panel** | `extensions/graft-web-plugin/sidepanel/` | `sidepanel/tokens.generated.css`（由 `graft-common/design-tokens/tokens.json` 生成） | 零构建、严格 CSP `style-src 'self'`、零 RPC/Cookie 拦截 |

## 2. 令牌单一事实源（`UI-01` / `UI-03`）

1. **禁止手动编辑**：`desktop/src/tokens.generated.css` 与 `extensions/graft-web-plugin/sidepanel/tokens.generated.css` 均由 `graft-common/design-tokens/gen-tokens.mjs` 从 `graft-common/design-tokens/tokens.json` 同步生成，严禁直接手改。
2. **默认调色板锁定**：Desktop 端默认主题调色板必须为 `"indigo"`（与 Tecton Indigo 对齐，`desktop/public/theme-init.js` 与 `desktop/src/types.ts` 保持一致）；用户仍可手动切换至保留的预设调色板（如 `"teal"`），基础语义令牌必须来自 `tokens.generated.css`。
3. **字号与圆角阶梯**：禁止零散像素圆角（如 `99px` 一律改为 `var(--radius-full)`）；Web Plugin 严格消费生成的 `--text-xs` (`11px`)、`--text-sm` (`12px`)、`--text-base` (`13px`)、`--text-stat` (`15px`)，禁止使用 `10.5px`/`11.5px`/`12.5px`/`13.5px` 等分数像素。

## 3. Desktop（`desktop/`）规范（`UI-02` / `UI-04` / `UI-05` / `UI-07`）

1. **导入顺序**：`desktop/src/styles.css` 必须通过 `@import "./tokens.generated.css";` 在顶部引入生成令牌，不得复制遮蔽 `--accent-light` / `--accent-dark` 等 SSOT 变量。
2. **零未定义 CSS 类**：TSX 中所有静态 `className="..."` 与条件表达式字符串字面量引用的类名必须在 `desktop/src/styles.css` 中定义，由 `desktop/test/css-classes.test.mjs` 自动拦截。
3. **同行控件与布局防碎裂**：
   - 同一水平行（`DaemonControls`、`ConnectionAuthCard`、`.filter-bar`、`.check-control`、`.project-select`）内按钮、下拉框与开关高度必须对齐。
   - 多项调色板/卡片网格（如 `.palette-grid`）禁止写死固定列数导致新增选项时出现孤儿尾行，统一使用 `repeat(auto-fit, minmax(10.5rem, 1fr))`。
   - 空状态或正文中的短代码/产品标识（如 `graft-agent`）需使用 `.nowrap` 避免在单词连字符处折断。
4. **粗指针热区与无障碍**：`@media (pointer: coarse)` 必须覆盖按钮、输入、`.check-control`、`.check-row` 与 `.master-toggle`（最小高度 `2.75rem`），并保留完整 `:focus-visible`、`prefers-reduced-motion` 与 `forced-colors` 支持。
5. **Zero-Tecton 与安全硬化**：保持 `contextIsolation: true`、`nodeIntegration: false`、`sandbox: true`、CSP `connect-src 'none'`，并通过 `desktop/test/check-no-tecton.mjs`。

## 4. Chrome Side Panel（`extensions/graft-web-plugin/`）规范（`UI-02` / `UI-05` / `UI-07`）

1. **加载顺序与去重**：`sidepanel/panel.html` 必须先引入 `href="tokens.generated.css"` 再引入 `href="panel.css"`；`panel.css` **严禁**重复声明 `--accent-light:` 等 SSOT 变量。
2. **组件选择器解耦**：`.chip-btn` 等芯片按钮必须位于裸 `button {}` 规则之后并显式定义自身圆角、内边距与高度，避免被通用按钮样式污染。
3. **严格 MV3 CSP**：严禁内联 `<script>` 或内联 `style="..."`（`style-src 'self'`）；所有文本文件保持 UTF-8 无 BOM、`LF` 换行。

## 5. 品牌图标分层契约（Icon Surface Contract）

细化跨仓规范 `graft-common/design-tokens/STANDARDS.md` 第 9 节，`graft-client` 端按表面区分底板：

| 表面 | 目标形态 | 资产与位置 | 取舍说明 |
|---|---|---|---|
| **Desktop 侧边栏 / 标签页 Favicon / 外部连接器副本** | **透明底、无圆角矩形底板** | `desktop/public/favicon.svg` / `favicon.ico` 与 `desktop/src/icons.tsx` 的 `BrandMark` 均使用透明 `graft-mark-transparent.svg`（`decoding="sync"`）；`desktop/public/graft-icon*.{png,svg}` 同步为透明无底板版并与 `somlab-site` / `graft-server` 字节级一致，由 `desktop/test/brand-icons.test.mjs` 锁定。 | 应用侧边栏已有独立容器底色，连接器图标按产品偏好采用透明背景；避免双重外框。 |
| **Desktop 应用 & Chrome 扩展图标** | **深色圆角矩形底板** | `desktop/assets/icon.{png,ico}`、`extensions/graft-web-plugin/icons/icon-{16,48,128}.png`（iOS/PWA 兜底 `desktop/public/apple-touch-icon.png` 保持全出血不透明方底）。 | 任务栏、Dock、扩展栏与未知桌面壁纸需要实体圆角边界保证辨识度。 |
| **系统托盘图标** | **OS 模板透明图标** | `desktop/assets/tray-*.{png,ico}` | 遵循 macOS / Windows 托盘深浅色适配规范，不加背景底板。 |

## 6. 自动化验证门禁（`UI-08`）

合入任何桌面端、扩展端或令牌变更前必须执行：

```bash
# Desktop 全链路校验（含 check-no-tecton、css-classes、design-tokens、lint、typecheck、build）
just desktop-check

# Chrome Side Panel 校验（含 design-tokens 与 validate.mjs 漂移/合规检查）
just ext-check
```
