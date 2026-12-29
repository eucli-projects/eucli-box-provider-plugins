> 归属：[供应商插件区](../README.md)

# OpenAI ChatGPT 官方订阅供应商插件

`openai-chatgpt` 是 `eucli-box` 的原生 Go 单文件供应商插件，通过 OpenAI 官方 **Sign in with ChatGPT**（OAuth 2.0 + PKCE + OIDC 动态客户端注册）登录 ChatGPT 订阅账号，并以**零协议翻译直通**模式承载宿主的一等公民 `openai_responses` 协议请求（`POST https://api.openai.com/v1/responses`，强制 `stream: true`、`store: false`）。

## 核心能力

- **官方合规 OAuth 授权**：遵循 OpenAI Sign in with ChatGPT 规范（`dynamic_agent_client` 首次注册、按账号持久化下发的 `oaiapp_*` 客户端 ID、OIDC JWKS RS256 验签、本机 `127.0.0.1` 临时回环回调与注销撤销）。
- **多账号保存与手动切换**：支持在同一个供应商实例内登录并保存多个 ChatGPT 账号，展示每个账号的邮箱、生效标记与过期状态，由用户手动点击切换当前生效账号，严格不做自动轮询或自动跨号故障转移。
- **本地加密与并发安全刷新**：Windows 端通过系统 DPAPI（CurrentUser）加密持久化全部账号凭据，并为每个账号独立加锁串行刷新滚动 Refresh Token。
- **原生 Responses 零翻译直通**：直接转发宿主构造的规范 `openai_responses` 请求（保留前置 `developer` 提示词、会话级 `prompt_cache_key`、加密思考块与工具调用，仅剥离官方订阅不支持的少数参数），并将上游原始 Responses SSE 流零改写透传回宿主，同时自动识别官方模型与思考能力。

## 开源参考

OAuth 协议流程与多账号档案模型参考 OpenAI 官方开源项目 `openai/sign-in-with-chatgpt-devkit`。
