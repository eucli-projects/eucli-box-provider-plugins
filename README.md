# eucli-box-provider-plugins

`eucli-box` 官方供应商插件源码仓库。每个供应商插件均以原生单文件 Go 可执行程序交付，零外部语言运行时依赖，按独立发布物管理、测试、打包并同步到 `eucli-projects/eucli-box-series-release` 统一发行索引。

## 自治原则

- 插件不依赖宿主源码仓库，也不与其他插件共享内部包；每个插件目录独立自带协议与数据迁移实现。
- 插件凭据与实例状态只写入宿主分配的 `instanceDataDir`，多实例之间天然隔离，支持同一插件创建多个账号供应商。

## 场景速查

- **本地静态检查与单测**：运行 `eucli-run run eucli-box-provider-plugins vet`、`test` 与 `doc-check`（并发竞态检查跑 `test-race`；`doc-check` 执行 `edm check --strict .`，对应云端 `.github/workflows/doc-check.yml` 门禁），或直接执行 `go test -count=1 ./provider-plugins/...`。云端 `.github/workflows/ci.yml` 在 Linux / Windows 双平台自动执行 `go vet`、`go test -count=1 -race` 与全部供应商插件编译校验。
- **本地编译全部插件**：运行 `eucli-run run eucli-box-provider-plugins build-all`，编译产物输出至各插件的 `binary/<plugin-id>.exe`。
- **新增或发布供应商插件**：目录结构约定见 [供应商插件区](provider-plugins/README.md)；发布统一触发 `.github/workflows/release.yml`（预演加 `-f dry_run=true`）。

## 完整总目录

### 一、官方供应商插件（[供应商插件区](provider-plugins/README.md)）

| 插件 | 干嘛的 | 什么时候翻阅 |
| --- | --- | --- |
| [opencode-zen-free](provider-plugins/opencode-zen-free/README.md) | OpenCode Zen 免费模型聚合插件（免登录、自动同步免费模型与工具名双向映射） | 修改免费模型同步、请求头构造或流式协议转换时 |
| [workbuddy](provider-plugins/workbuddy/README.md) | WorkBuddy 多账号多模型插件（支持国内版/国际版、浏览器登录与 API Key、双协议自适应） | 修改 WorkBuddy 认证续期、双协议路由或免费模型筛选时 |

## 正式发布

### 默认方式（云端发布）

通过 GitHub Actions 手动触发 `.github/workflows/release.yml`（`workflow_dispatch`）：

```powershell
# 预演远端发布与统一索引更新（不修改 GitHub）
gh workflow run release.yml -f artifact_id=<plugin-id> -f dry_run=true

# 正式发布至本仓 GitHub Releases 并原子更新统一索引
gh workflow run release.yml -f artifact_id=<plugin-id>
```

工作流底层调用 `eucli-projects/eucli-box-release-workflows/.github/workflows/release-box-artifact.yml@main`（`kind: provider-plugin`），自动运行插件单元测试、只读源码构包、发布至本仓 GitHub Releases 并原子更新 [eucli-projects/eucli-box-series-release](https://github.com/eucli-projects/eucli-box-series-release) 的 `release-catalog/index.json`（组织公开仓自动继承 `INDEX_REPO_TOKEN`）。

### 可选方式（本地发布）

仅在明确要求本地执行时，使用同一套零依赖域发布引擎 `eucli-projects/eucli-box-release-workflows`（配合 Layer-1 核心仓 `eucli-projects/release-workflows`）：

```powershell
node <eucli-box-release-workflows>/bin/box-release.mjs --core <release-workflows> --repo . --kind provider-plugin --id <plugin-id> --dry-run
```

## 致谢与许可

首批两款供应商插件的协议适配设计参考并移植自 `magpie-community/plugins`（MIT License）的 `@magpie-community/opencode-zen-free-auth` 与 `@magpie-community/opencode-workbuddy-auth`，使用 Go 完全重写为原生单文件可执行程序。

<!-- edm-dep: eucli-run.json @ c459761df353 -->
