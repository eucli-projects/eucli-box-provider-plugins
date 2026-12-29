> 归属：[仓库总入口](../README.md)

# provider-plugins

每个子目录都是一个完全自治的供应商插件发布物，通过标准输入输出（按行 JSON）与 `eucli-box` 宿主通信。

## 已入住供应商插件

| 插件 | 干嘛的 | 什么时候必读 |
| --- | --- | --- |
| [opencode-zen-free](opencode-zen-free/README.md) | OpenCode Zen 免费模型聚合插件（免登录） | 查看或修改 OpenCode Zen 免费通道插件时 |
| [workbuddy](workbuddy/README.md) | WorkBuddy 多账号登录与多模型插件（支持国内版 / 国际版） | 查看或修改 WorkBuddy 插件时 |
| [openai-chatgpt](openai-chatgpt/README.md) | OpenAI 官方 ChatGPT 订阅插件（支持多账号保存与手动切换） | 查看或修改 OpenAI ChatGPT 官方订阅插件时 |

## 目录约定

```text
provider-plugins/<plugin-id>/
├── manifest.json         # 插件元数据、托管策略、默认协议、认证方式与实例配置 Schema
├── config.json           # 默认实例配置
├── changelog.json        # 版本变更记录
├── README.md             # 使用说明与开源许可致谢
├── cmd/<plugin-id>/      # 可执行入口与数据迁移入口
└── internal/             # 插件私有实现（不跨插件共享）
```
