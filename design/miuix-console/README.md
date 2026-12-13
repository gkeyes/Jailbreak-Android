# miuix-console（界面模块）

只负责渲染与本地交互（翻页、菜单、确认框），业务动作由宿主
（`com.gkeyes.lhasa26.ConsoleActivity`）通过 `FoldEvent` 执行。

## 确认框归属（重要）

**确认框统一由本模块的 `FoldDialogs` 负责。**

- `FoldConsole.onRequest` 会拦截 `HELP / SETTINGS / CLEAN / SOFT_REBOOT / REBOOT / EXPORT_DETAIL`，
  弹一次 Miuix 玻璃态对话框；用户点“确认”之后才把事件转发给 `onEvent`。
  其中 `EXPORT`（导出摘要）**不弹窗**，直接转发；只有含日志原文的 `EXPORT_DETAIL` 需要二次确认。
- 因此宿主收到 `SOFT_REBOOT` / `REBOOT` / `EXPORT_DETAIL` 时**必须直接执行**，不能再弹原生
  `AlertDialog`——否则用户会看到两个风格不同的确认框（2026-11-23 修过一次）。
- `HELP` 完全由本模块消费（`GlassBottomSheet` / `OverlayBottomSheet`），
  宿主侧不要保留帮助分支，那是死代码。

## 日志导出

「记录」页有两个入口，行为与边界见根目录 `docs/console-log-export.md`：

- **导出摘要**（`FoldEvent.EXPORT`）：不含日志原文，只带版本、会话号、耗时、行数、是否截断，
  以及 kind/root_path/active_path/chain_elapsed_ms/stage/profile_sha256/device/build/kernel。
  其中 `kind` 区分 run / retry_ksu / diagnose / maintenance；`root_path` 记会话归属的路径
  （`retry_ksu` 记被重试的那条链），`active_path` 与 `chain_elapsed_ms` 只在 `kind=run` 出现，
  `device/build/kernel` 与链结果在导出时取，诊断/维护会话不带链上字段。字段语义见 `docs/console-log-export.md`。

  本地验证：`tools/check_console_java.sh`（编译 core 全量 + 宿主 + 日志模块，能拦住符号错误，
  不需要跑完整 Gradle 构建）。
- **另存脱敏日志…**（`FoldEvent.EXPORT_DETAIL`）：走本模块的确认框，提示可能含设备信息后
  才写入 `Download/lhasa26/`，正文经 `LogRedactor` 过滤。
- 本次会话没有日志时：摘要按钮禁用、明细入口隐藏（`FoldPages.kt` 里 `lineCount > 0` 判断）。

## 帮助文案

帮助内容写在 `FoldOverlays.kt` 的 `FoldDialogs` 里，共六步。
**行为变了就要同步改这里**，否则用户按旧文案操作会困惑：

1. 授权 Shizuku（点主按钮会自动拉起并请求授权）
2. 接口诊断（只读，不改内核状态）
3. 一键临时 ROOT（测 slide → 跑利用 → 起 rootd）
4. 自动接管 KernelSU（late-load 内核模块，最容易触发重启的一步）
5. 软重启 = 重载框架（`stop; start`，zygote 重新拉起，Zygisk/LSPosed 重新注入）
6. 重启后临时 ROOT 失效，需要重跑

## 布局

- 宽度 ≥ 700dp 用左侧导航栏；宽版两列只在带栏（宽度再扣掉栏宽与留白，约 958dp 以上）且
  `fontScale ≤ 1.35` 时出现——不带栏时宽度上限不到 700dp，永远进不了宽版。
  判断代码在 `FoldConsole.kt` 的 `rail` / `wide`。
- 折叠屏展开/闭合会改变 density，`AndroidManifest` 的 `configChanges` 必须覆盖
  `density|screenLayout|screenSize|uiMode|fontScale|locale`，否则 Activity 会重建，
  而宿主 `onDestroy` 里有 `engine.stop()`，会在提权中途把会话掐掉。
