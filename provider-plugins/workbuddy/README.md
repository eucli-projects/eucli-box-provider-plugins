> 归属：[供应商插件区](../README.md)

# WorkBuddy 供应商插件

`workbuddy` 是 `eucli-box` 的原生 Go 单文件供应商插件，支持接入腾讯 WorkBuddy 中国版（`copilot.tencent.com`）与国际版（`www.workbuddy.ai`）。

## 核心能力

- **多账号实例隔离**：可在 `eucli-box` 中基于本插件创建多个供应商实例，分别配置国内版/国际版并登录不同账号，各实例凭据互不干扰。
- **双认证方式**：支持浏览器交互登录（含个人号与企业/教育版账号、自动续期与单飞刷新锁）以及 API Key 模式。
- **免费模型筛选**：支持「仅使用免费模型」实例开关，防止误消耗付费额度。
- **双协议自适应**：中国版 Claude 模型自动走 Anthropic Messages 原生协议，其余模型（包括免费 DeepSeek）走 OpenAI Chat Completions，并自动处理非流式聚合与思考签名透传。

## 开源致谢

协议设计与适配逻辑参考并移植自 `@magpie-community/opencode-workbuddy-auth`（MIT License）。
