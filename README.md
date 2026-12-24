# eucli-box-provider-plugins

`eucli-box` 官方供应商插件源码仓库。每个供应商插件均以原生单文件 Go 可执行程序交付，零外部语言运行时依赖，按独立发布物管理、测试、打包并同步到 `eucli-projects/eucli-box-series-release` 统一发行索引。

## 目录结构

```text
eucli-box-provider-plugins/
├── go.mod
├── eucli-run.json
├── README.md
├── .github/workflows/release.yml
└── provider-plugins/
    ├── README.md
    ├── opencode-zen-free/          # OpenCode Zen 免费模型聚合插件（免登录）
    │   ├── manifest.json
    │   ├── config.json
    │   ├── changelog.json
    │   ├── README.md
    │   ├── cmd/opencode-zen-free/
    │   └── internal/
    └── workbuddy/                  # WorkBuddy 登录与多模型插件（支持国内版 / 国际版）
        ├── manifest.json
        ├── config.json
        ├── changelog.json
        ├── README.md
        ├── cmd/workbuddy/
        └── internal/
```

## 自治原则

- 插件不依赖宿主源码仓库，也不与其他插件共享内部包；每个插件目录独立自带协议与数据迁移实现。
- 插件凭据与实例状态只写入宿主分配的 `instanceDataDir`，多实例之间天然隔离，支持同一插件创建多个账号供应商。

## 致谢与许可

首批两款供应商插件的协议适配设计参考并移植自 `magpie-community/plugins`（MIT License）的 `@magpie-community/opencode-zen-free-auth` 与 `@magpie-community/opencode-workbuddy-auth`，使用 Go 完全重写为原生单文件可执行程序。
