# cpr-video-router（CPRS 视频账号路由插件 v0.3.4）

面向 **Codex Proxy RS (`>=3.67.0, <4.0.0`)** 的独立网关插件（`skauto.cpr-video-router`），与 [`SkAuto2/cpr-sense-mcp`](https://github.com/SkAuto2/cpr-sense-mcp) 配合即可实现 **1 把主 Key + 0 额外分组** 的完整本地音频直读与视频理解。

## 核心能力

- **零干扰对话轮询**：普通请求（`/v1/responses` 等）直接 `Delegate`，完全保持多账号原生负载均衡。
- **精准单 Key 视频调度**：基于 `scheduler v4` 的 `CallContext.request.uri` 识别 `/v1/openai/backend-api/files`、`/v1/openai/backend-api/files/*/uploaded`、`/v1/openai/backend-api/ps/mcp`，仅路由到已勾选的视频 OAuth 账号；正确处理 `Pinned` 归属放行、繁忙原生排队与 `FollowOnly` 显式覆盖。
- **有界并发视频权限探测与状态加载**：经各账号在 CPRS 绑定的代理向 `https://chatgpt.com/backend-api/ps/mcp` 并发执行轻量 `initialize` + `tools/list` + `DELETE` 清理（4 并发探测、8 并发本地额度/记录读取，不传文件、不耗模型额度），支持一键勾选全部包含 `video_understanding` 工具的账号。
- **`observer v2` 终态耗时回填与视频智能熔断**：
  - 自动在「最近视频路由决策记录」中回填每次视频请求的最终结果（成功/失败）、HTTP 状态码与耗时。
  - 某个视频账号在视频接口返回 `401/403` 或连续 3 次上游故障时（忽略 `400` 客户端参数错误），仅对该账号的**视频路由**触发临时冷却（默认 20 分钟，不影响日常聊天），自动切流至其余健康视频账号；若仅配置了 1 个视频账号则自动保底放行防锁死，同时支持在管理页一键手动解除熔断。
- **可选新号后台自动探测入池（`maintenance v1`）**：默认关闭；可在插件设置中开启 `autoProbeNewAccounts` 与 `autoEnableProbedAccounts`，对新导入且未探测过的 OAuth 账号自动执行一次轻量探测并按需自动勾选入池。
- **内置 `cpr-sense-mcp` / `cpr-video-mcp.py` 配置生成器**：默认生成最简 `npx -y cpr-sense-mcp@latest --config ~/.codex/config.toml` 一体化单 Key 音视频配置（原生不限目录、不弹窗；如需限定目录或弹窗确认可在 `args` 追加可选 `--root` / `--confirm`），也可切换导出官方 `cpr-video-mcp.py` 配置。
- **GitHub Release 在线更新与多平台自动构建**：推送 `v*` 标签自动编译打包 `x86_64-unknown-linux-gnu`、`aarch64-unknown-linux-gnu` 与 `aarch64-apple-darwin` 并发布 GitHub Release，可在 CPRS 插件页关联 `SkAuto2/cpr-video-router` 直接在线检查与更新。

## 安装与绑定说明

1. 在 CPRS 管理后台「插件」页上传 `skauto.cpr-video-router-0.3.4-x86_64-unknown-linux-gnu.tar.gz`，或关联 GitHub 仓库 `SkAuto2/cpr-video-router` 在线安装/更新（升级时在插件详情「版本」中切换到 `0.3.4`，已保存的 `routing` 白名单与 `probes` 探测记录无缝继承）。
2. 检查能力绑定：
   - **`scheduler`**：Provider 选 `openai`（或留空），**模型（models）务必留空**（`ps/mcp` 的 `initialize` / `tools/list` 不带模型名）。
   - **`observer`（v0.3.0 推荐）**：事件勾选 `request_completed`，Provider 选 `openai`（或留空），模型留空，故障策略保持 `observe`。

## 本地测试与打包

```bash
cargo test --manifest-path backend/Cargo.toml
cargo clippy --manifest-path backend/Cargo.toml --all-targets
./scripts/package.sh x86_64-unknown-linux-gnu
```
