# eucli-box-provider-plugins

`eucli-box` 官方供应商插件源码仓库。每个供应商插件均以原生单文件 Go 可执行程序交付，零外部语言运行时依赖，按独立发布物管理、测试、打包并同步到 `eucli-projects/eucli-box-series-release` 统一发行索引。

## 自治原则

- 插件不依赖宿主源码仓库，也不与其他插件共享内部包；每个插件目录独立自带协议与数据迁移实现。
- 插件凭据与实例状态只写入宿主分配的 `instanceDataDir`，多实例之间天然隔离，支持同一插件创建多个账号供应商。

## 场景速查

- **快速本地自检**：运行 `eucli-run run eucli-box-provider-plugins verify-fast`（或直接运行 `go -C .dev-tools run ./cmd/run-actions --root .. verify-fast`，覆盖 `gofmt`/`go vet`/`golangci-lint`、密钥扫描、`edm` 文档体检、单一事实源/多栈 Lint/硬编码超时基线、测试体系元自检与插件/底座全部单测）。
- **离线全量验收 / 云端 CI**：离线全量运行 `verify-all-local`（含可复现构建、隔离探针、造数验收、基准与占位检查），默认经 `verify-all` 由 `ci-route` 路由至双平台云端 `.github/workflows/ci.yml` 并在结束后自动归档当次日志；可随时跑 `ci-logs-sync` 增量同步最近 100 次云端测试与发版日志复盘；并发竞态检查跑 `test-race`。
- **本地编译全部插件**：运行 `eucli-run run eucli-box-provider-plugins build-all`，编译产物输出至各插件的 `binary/<plugin-id>.exe`。
- **新增或发布供应商插件**：目录结构约定见 [供应商插件区](provider-plugins/README.md)；发布统一触发 `.github/workflows/release.yml`（预演加 `-f dry_run=true`）。

## 完整总目录

### 一、官方供应商插件（[供应商插件区](provider-plugins/README.md)）

| 插件 | 干嘛的 | 什么时候翻阅 |
| --- | --- | --- |
| [opencode-zen-free](provider-plugins/opencode-zen-free/README.md) | OpenCode Zen 免费模型聚合插件（免登录、自动同步免费模型与工具名双向映射） | 修改免费模型同步、请求头构造或流式协议转换时 |
| [workbuddy](provider-plugins/workbuddy/README.md) | WorkBuddy 多账号多模型插件（支持国内版/国际版、浏览器登录与 API Key、双协议自适应） | 修改 WorkBuddy 认证续期、双协议路由或免费模型筛选时 |
| [openai-chatgpt](provider-plugins/openai-chatgpt/README.md) | OpenAI 官方 ChatGPT 订阅插件（Sign in with ChatGPT 多账号保存与手动切换、Responses 流式转换） | 修改 OpenAI 官方订阅 OAuth 认证、多账号切换或 Responses 协议适配时 |

### 二、开发与治理支撑底座（[开发工具总索引](.dev-tools/README.md)）

| 模块 / 工具 | 干嘛的 | 什么时候翻阅 |
| --- | --- | --- |
| [共享支撑底座 (`common/`)](.dev-tools/common/README.md) | 零依赖公共支撑：自隔离会话、进程树回收、哨兵目录、零污染守卫、造数引擎与 CI 路由 | 维护或扩展仓库级验证原子时 |
| [跨平台动作执行器 (`run-actions`)](.dev-tools/cmd/run-actions/README.md) | 按 `eucli-run.json` 顺序或有界并行编排薄封装动作并带循环调用栈保护 | 维护分层验证入口时 |
| [云端 CI 路由器 (`ci-route`)](.dev-tools/cmd/ci-route/README.md) | 将 `verify-all` / `verify-instances` 默认路由云端 CI（跑完自动归档日志）并保留 `*-local` 兜底 | 排查云端验证路由或离线兜底时 |
| [云端日志滚动档案 (`ci-logs`)](.dev-tools/cmd/ci-logs/README.md) | 增量拉取最近 100 次云端测试与发版完整日志、作业耗时与汇总索引，自适应单仓/多分支空间落点并自带局部忽略 | 定期复盘云端耗时瓶颈、偶发抖动与历史失败根因时 |
| [测试数据生成器 (`eucli-testdata`)](.dev-tools/cmd/eucli-testdata/README.md) | **推荐日常开发与排障首选**：确定性外部目录测试数据生成器（`list` / `generate` / `clean`） | 日常开发、联调、压测、复现缺陷准备隔离数据时 |

### 三、独立验证原子（均可独立直调且自带负向反证）

| 验证原子 | 干嘛的 | 覆盖边界 |
| --- | --- | --- |
| [静态文档体检 (`verify-doc-check`)](.dev-tools/cmd/verify-doc-check/README.md) | `edm` 严格一跳文档门禁与双项负向反证 | 死链、野文档、一跳深度与依赖锚点 |
| [静态密钥扫描 (`verify-secret-scan`)](.dev-tools/cmd/verify-secret-scan/README.md) | `gitleaks` 三模式脱敏扫描与陷阱负向反证 | 工作区、暂存区、全历史与官方规则继承 |
| [静态代码检查 (`verify-static-lint`)](.dev-tools/cmd/verify-static-lint/README.md) | `gofmt`、`go build`、`go vet` 与 `golangci-lint` | 根插件模块与 `.dev-tools` 双模块基线门禁 |
| [单一事实源基线 (`verify-ssot`)](.dev-tools/cmd/verify-ssot/README.md) | 通用基线 + 模板提示：核对受管版本清单一致性并输出五类单一事实源核查方向 | 跨清单版本漂移/畸形清单拦截及 `template_baseline` 定制引导 |
| [多栈 Lint 配置基线 (`verify-lint-baseline`)](.dev-tools/cmd/verify-lint-baseline/README.md) | 通用基线 + 模板提示：递归核对 Rust/TS/Python 严格 Lint 配置基线（`LINT-09/10/11`） | 无对应栈自动跳过与 `template_baseline` 定制引导 |
| [硬编码超时反模式基线 (`verify-timeout-baseline`)](.dev-tools/cmd/verify-timeout-baseline/README.md) | 通用基线 + 模板提示：全仓扫描非测试 Go 与 JS/TS 裸写硬编码超时（`AP-01`） | Go `http.Client.Timeout` / `context.WithTimeout` 拦截与定制引导 |
| [测试体系元自检 (`verify-test-system`)](.dev-tools/cmd/verify-test-system/README.md) | 校验测试治理体系自身全部硬规范 | 导入与插件同级隔离（`ISO-02`）、原子、`.golangci.yml`/密钥/Git/CI（`CI-01`/`CI-02`）、文件行数（`SIZE-01`）、一跳文档与洁净度 |
| [隔离与进程树自检 (`verify-isolation`)](.dev-tools/cmd/verify-isolation/README.md) | 真实探针黑盒验证五项隔离与进程树不变量 | 并发、锁/端口冲突、优先级、孙进程清零与零污染 |
| [测试数据基线与端到端验收 (`verify-testdata`)](.dev-tools/cmd/verify-testdata/README.md) | 通用基线 + 模板提示：校验 `eucli-testdata` 目录与全生命周期确定性契约，并提醒日常推荐用法及按仓接入业务主题 | `--static` 快速目录核验与模板提示接入 `verify-static`，全套确定性/追加保旧/路径守卫/安全回收与零污染黑盒验收接入 `verify-instances-local` |
| [可复现构建验收 (`verify-repro-build`)](.dev-tools/cmd/verify-repro-build/README.md) | 双目录独立缓存验证全部供应商插件二进制 SHA-256 逐字节一致 | 校验 `opencode-zen-free` 与 `workbuddy` 可复现构建及工作区零污染 |
| [性能基准验收 (`verify-benchmark`)](.dev-tools/cmd/verify-benchmark/README.md) | 预热加多轮采样的中位数/P95 性能门禁原子 | 内置自基准与外部命令基准、绝对阈值与基线回归双重门禁 |

### 四、按仓定制占位入口（运行即提示补全或删除）

| 占位入口 | 对应场景 | 处理方式 |
| --- | --- | --- |
| [功能正确性 (`verify-functional`)](.dev-tools/cmd/verify-functional/README.md) | 供应商插件协议契约、异常分支、历史回归与属性/模糊测试 | 运行查看指引；适用时就地替换，不适用直接删除 |
| [数据迁移与恢复 (`verify-data-migration`)](.dev-tools/cmd/verify-data-migration/README.md) | 插件 `--data-migration` 跨版本升级、凭据兼容与故障恢复安全 | 运行查看指引；适用时就地替换，不适用直接删除 |
| [云端构建缓存互通 (`verify-build-cache`)](.dev-tools/cmd/verify-build-cache/README.md) | 核对日常 CI 与发版工作流的 Go 构建缓存策略互通 | 运行查看指引；适用时就地落实，不适用直接删除 |
| [路径与文件名函数化归口 (`verify-path-centralization`)](.dev-tools/cmd/verify-path-centralization/README.md) | 插件配置、数据版本与凭据文件路径统一函数化派生（去硬拼接） | 运行查看指引；适用时就地替换，不适用直接删除 |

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

<!-- edm-dep: eucli-run.json @ 646087a27ee0 -->
