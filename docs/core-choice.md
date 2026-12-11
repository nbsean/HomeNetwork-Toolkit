# 代理内核：正式版与 Smart 测试版

HomeNet 不下载、不替换代理内核文件，用的是 OpenClash 里已经装好的内核。两种内核都能用，区别如下。

| | 官方正式版（MetaCubeX mihomo，v1.19.34 及以上） | Smart 测试版（vernesong/mihomo 的 Alpha 分支） |
|---|---|---|
| 版本号 | `vX.Y.Z`，HomeNet 直接按版本判断支持哪些功能 | `alpha-smart-<提交编号>`，读不出版本号 |
| Smart 策略组、LightGBM 模型 | 不支持（配置里出现 `type: smart` 会被内核拒绝） | 支持 |
| 发布方式 | 正式版本，可固定版本 | 只有一个滚动更新的预发布，旧版本不保留 |
| AnyTLS、XHTTP、Reality ML-KEM、证书指纹 | 支持（按版本号判断） | 支持（应用前在内存里实际检查一遍配置确认） |

2026-12-08 在测试路由器上实测：官方正式版 v1.19.34 下，生成配置、热重载、安全审计、订阅节点和自建 AnyTLS 节点都正常；关掉 Smart 后 OpenClash 把 Smart 组恢复成 url-test 测速组。

## 怎么选

- **需要 Smart 策略组**（按延迟、丢包与历史表现自动选节点）：只能选 **Smart 测试版**（目前没有支持 Smart 的正式版内核）。
- **更看重稳定和可预期**：选 **官方正式版**，测速组按常规 `url-test` 工作。
- **低内存路由器**（可用内存常低于 48 MiB）：强烈建议选 **官方正式版**。
  - Smart 测试版读不出版本号，HomeNet 需在内存中启动内核预检配置以确认协议支持；
  - 可用内存低于 48 MiB 时会跳过该预检，导致 AnyTLS、XHTTP 等高版本协议节点被拒绝（提示「代理内核版本过低或无法识别」）。

## 切换步骤

::: warning 操作顺序很重要
务必**先修改 HomeNet 的 Smart 设置并生效，再替换内核文件**。如果「Smart 已开启但内核不是 Smart 版」，OpenClash 启动时会尝试自行下载 Smart 内核，下载失败将导致自身停用。
:::

**从 Smart 测试版换成官方正式版**

1. HomeNet 控制台「线路与分流 → 更多设置 → 常规设置」，「Smart 内核模式」选「不启用」，生效。HomeNet 会同时关闭 OpenClash 的 Smart 相关开关（`smart_enable`、`auto_smart_switch`、`core_type`）。
2. 在 OpenClash 里把内核换成官方正式版（Meta 内核），重启 OpenClash。
3. 回到 HomeNet 控制台，概览页「代理内核」会显示 `Mihomo v1.19.34（正式版）` 这样的版本。

**从官方正式版换回 Smart 测试版**

1. 先在 OpenClash 里装好 Smart 内核。
2. HomeNet 控制台「线路与分流 → 更多设置 → 常规设置」，把「Smart 内核模式」选「启用」，生效。
3. 概览页「代理内核」显示 `Mihomo Smart 测试版（版本号未知）`。

如果 Smart 设置和内核对不上，HomeNet 会拒绝生成配置并提示「Smart 设置与已安装的代理内核不符」，不会改动正在运行的配置。

## 不做的事

- HomeNet 不会自动下载或替换内核文件：替换出错会直接断网，内核来源也应由你自己决定。
- CI 不用 Smart 测试版检查配置：它没有固定版本，会让日常构建的结果随上游变化。CI 用官方 v1.19.2 和 v1.19.34 检查生成的配置。
