# provider-plugins

每个子目录都是一个完全自治的供应商插件发布物，通过标准输入输出（按行 JSON）与 `eucli-box` 宿主通信。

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
