> 归属：[供应商插件区](../README.md)

# OpenCode Zen Free 供应商插件

`opencode-zen-free` 是 `eucli-box` 的原生 Go 单文件供应商插件，无需账号或付费 Key，直接通过 OpenCode Zen 的免费公共通道聚合调用免费模型。

## 核心能力

- 自动同步 `opencode.ai/inference/v1/models`、`models.opencode.ai/api.json` 与官方文档中的最新免费模型，自动过滤已下线模型与非对话模型。
- 自动构造 OpenCode 2.x 客户端请求头、会话追踪标识与 `<env>` 环境块，并对非 OpenCode 内置工具进行 `fn_<sha256[:12]>` 透明双向映射。
- 支持流式输出与非流式聚合响应，处理上游流提前截断等异常场景。

## 开源致谢

协议设计与适配逻辑参考并移植自 `@magpie-community/opencode-zen-free-auth`（MIT License）。
