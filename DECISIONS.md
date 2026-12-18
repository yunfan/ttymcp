# 用户决策记录（偏好、硬约束与最佳实践）

> 本文件纳入 Git 仓库跟踪，用于持续记录架构决策、偏好与约束。

## 一、硬约束（Hard Constraints）

1. **Agent 接入协议必须是 MCP Endpoint**：
   - 短链接直接作为标准 MCP Server 端点供 Code Agent 接入。
   - 除终端操作 Tools 外，**必须通过 MCP 协议本身提供上下文信息与其他资源说明**（`initialize.instructions`、`resources/list`、`resources/read`、`prompts`）。
2. **免审批模型 + 本地双向协同可输入 + 全透明可观测**：
   - **无需逐条审批**：将访问凭据交给 Code Agent 即代表信任与授权。
   - **本地默认必须可正常输入**：终端分享出去后，用户本地终端**必须保持可交互输入**（与 Agent 实时双向共用同一 PTY，像正常本地 Shell 一样操作；输入 `exit` 或按 `Ctrl-]` 结束共享并销毁接口），绝不能默认锁死本地键盘输入。
   - **本地侧必须支持实时查看、完整记录、随时回放** Agent 在 TTY 中的一切操作。
3. **部署拓扑（反代后置、不碰 SSL 证书）**：
   - Hub 服务部署在 Caddy / Nginx 反向代理之后，Hub 仅监听明文 HTTP/WebSocket，**严禁在 Hub 内堆砌 SSL/ACME 证书管理逻辑**。
   - 本地客户端需支持连接反代后的 `wss://`（以及开发态 `ws://`）。
4. **匿名开启 + MCP 访问密码必选 + 一次性链接交付 + 后台超时上限与定制前缀**：
   - **开启鉴权与访问鉴权分离**：
     - **开启侧**：管理员可在后台切换「允许用户匿名开启共享」与「需客户端开启 Token（可绑定定制路径前缀 `/mcp/<前缀>/<随机串>`）」。
     - **访问侧（硬性安全约束）**：**无论是否匿名开启，访问暴露出的 MCP 接口必须有密码（Access Token）校验**（支持 `Authorization: Bearer <访问Token>`、`X-Access-Token` 或 `?token=`），严禁无密码裸奔访问。
   - **开启接口返回四要素与 Agent 提示词驱动的一次性链接接入**：
     - 用户本地开启共享后直接输出：**① MCP 入口**、**② 访问 Token（密码）**、**③ 机制一句话简介**、**④ 一次性链接（`/once/<token>`）**，并在下方直接生成一段**发给 Code Agent 的提示词**（提示词文本块前后必须留有独立空行且无多余缩进/引号包裹，方便终端鼠标拖拽或三击精准复制，避免误复制分隔线或标题）。
     - **访问方 / Agent 访问一次性链接**即一步拿到完整 MCP 入口、Bearer 访问 Token 与接入说明（同时兼容 Agent `WebFetch` 与 `curl` 直接读取即焚；仅对 `HEAD`、浏览器预取 `Sec-Purpose: prefetch` 与聊天软件预览爬虫 UA 免销毁防误焚），首次读取后该一次性链接**立即销毁（`410 Gone`）**。
   - **超时参数提交与管理后台上限约束**：
     - 用户开启接口时可提交超时参数（`--timeout`/`-t`/`--ttl` 总超时与 `--idle-timeout`/`--idle` 空闲超时），但**严格不允许超过管理后台设置的上限**（超限立即明确拒绝）。
     - 管理后台 `/admin` 支持动态设置并持久化默认总超时、最大总超时限制、最大空闲超时限制，同时可查看活动/历史链接、管理开启 Token 与强制失效链接。
5. **工程与流程铁律**：
   - 保持简洁，拒绝过度工程化（Over-engineering）。
   - 研发设计必须全面考虑边界与异常，不留隐患。
   - 任务计划文件（`PLAN.md`）、决策记录（`DECISIONS.md`）与进度清单（`todo.check`）存放在工作区目录并**纳入 Git 仓库跟踪**（用户显式决策：便于跨会话与后续版本持续跟踪）。
   - 反对盲目全面测试，仅对改动影响范围做**定向测试**（确需全面测试须先征得用户同意）。
   - 推送远程主线后必须同步更新本地主线。
   - **本地收尾编译硬约束**：**每次任务或代码修改完成后，必须在当前开发者本地机器上按本机操作系统与处理器架构（如当前为 Linux `x86_64`，直接执行常规 `cargo build --release` 即可，不绑定 `target-cpu=native` 微架构指令集，也不在本地交叉编译其它平台）编译出客户端 `ttymcp` 与服务端 `ttymcp-hub` 的通用 `release` 二进制**，确保 `target/release/` 产物既可在本机运行也可直接拷贝至同架构服务器使用。
   - **双远端分工与精准产物矩阵（CNB 日常高速开发 + GitHub Release 精准发包）**：
     - **`cnb`** (`https://cnb.cool/geek42.info/ttymcp`)：作为本地 `main` 默认上游，用于日常高频同步（国内访问速度快）。
     - **`github`** (`git@github.com:yunfan/ttymcp.git`)：作为发布目标仓库，支持 **`v*` 标签自动发版** 与 **网页端 `Run workflow` 填入版本号一键紧急发版**（`workflow_dispatch` 同样直出 Release 下载包）。
     - **产物范围严格收敛（不折腾多余架构）**：
       - **服务端 `ttymcp-hub`**：**仅构建 `linux-x86_64`**。
       - **本地客户端 `ttymcp`**：构建 **`linux-x86_64`**、**`linux-arm64`**、**`darwin-arm64`**（Apple Silicon），以及 **`linux-arm64-static` 纯静态包**（`aarch64-unknown-linux-musl` + 内置根证书 + 无 `/etc/resolv.conf` 时的 UDP DNS 回退 + `$PREFIX/bin/sh` Termux Shell 探测，确保 Android Termux / Alpine 等环境零依赖直接运行）。

## 二、技术偏好（Preferences）

1. **语言与体积要求**：
   - 偏好 **Rust / Zig** 编译型语言。
   - **本地客户端极其看重二进制体积小巧**、启动快、零运行时拖累。
2. **选型落地决策（Rust 极简双端架构）**：
   - 当前环境具备稳定版 `rustc 1.98.1`（而本机 Zig 为 `0.17.0-dev` 开发快照，标准库 HTTP/TLS/Io 处于破坏性演进期，易留维护隐患）。
   - 采用 **Rust Cargo Workspace**，对本地端实施极致瘦身约束：
     - **本地端 (`ttymcp`)**：**禁用 `tokio` 等重型异步运行时、禁用 `clap` 派生宏、禁用重型依赖**；采用纯原生系统线程 + `libc::forkpty` + 轻量同步 WebSocket (`tungstenite` + 系统 `native-tls`) + 极简 JSON，配合 `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`，将单二进制控制在 **< 1 MB** 量级。
     - **服务端 (`ttymcp-hub`)**：单二进制内嵌 SQLite 状态存储与单页零构建依赖的原生 HTML Admin 后台。

## 三、设计最佳实践（Best Practices）

1. **录制格式标准化**：本地端直接录制为通用 **asciicast v2 (`.cast`, NDJSON)** 格式，同时记录输出 `"o"`、Agent 输入 `"i"` 与 MCP 调用标记 `"m"`；客户端自带 `ttymcp replay` / `ttymcp records` 子命令，无需外部依赖即可倍速/原速回放。
2. **本地双向协同与快捷断开体验**：本地默认处于**双向协同输入模式**（用户在本地正常敲命令、`Ctrl-C` 正常中断 Shell 内前台任务，输入 `exit` / `Ctrl-D` 或随时按 `Ctrl-]` 立即切断 WebSocket 并销毁远端接口）；仅在显式指定 `--readonly` 时关闭本地键盘输入。
3. **反代穿透与保活**：Hub 支持 `--public-url`（及 `X-Forwarded-Proto/Host` 回退）生成外部短链接；内置 20s WebSocket Ping/Pong 保活与 SSE `X-Accel-Buffering: no`，彻底规避 Nginx/Caddy 默认 60s 空闲断连与响应缓冲隐患。
4. **中文 UTF-8 截断与洪泛保护**：PTY 字节流在跨 `read()` 边界处保留尾部未完成 UTF-8 字节再解码，杜绝中文乱码；固定容量环形缓冲区（1MB）+ 单次 MCP 响应字节上限（默认 32KB）防止大日志撑爆内存或 Agent 上下文。
5. **人类访问自解释（直接展示用法）**：当人类通过浏览器或 `curl` 直接访问服务端（如 `/`、`/mcp/`，或在浏览器点开 `/mcp/<short_id>` 短链）时，不返回冷冰冰的空错或挂起流，而是自动结合当前访问域名展示开箱即用、可一键复制的使用指南与接入配置（同时严格按 `Accept` 区分，绝不干扰标准 MCP 客户端协议交互）。
