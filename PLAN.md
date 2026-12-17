# `ttymcp` 架构设计与实施计划

> 本文件纳入 Git 仓库跟踪，用于持续跟踪设计与演进。

## 1. 系统定位与总体拓扑

```text
+-----------------------+         wss:// (通过 Caddy/Nginx)         +-------------------------+
| 本地端: ttymcp (二进制) |  =====================================>  | 服务端: ttymcp-hub       |
| - libc::forkpty 真实终端|         http://127.0.0.1:PORT/ws        | - WS 隧道注册与路由保活   |
| - 本地终端实时回显       |                                         | - MCP Endpoint 协议网关  |
| - asciicast(.cast)录制 |                                         | - Token 鉴权 & TTL 失效器 |
| - 内置 replay 本地回放  |                                         | - SQLite 持久化记录       |
+-----------------------+                                         | - /admin 内嵌单页管理后台 |
                                                                  +-------------------------+
                                                                               ^
                                                                               | https://hub/mcp/<short_id>
                                                                               | (MCP Streamable HTTP + SSE 兼容)
                                                                  +-------------------------+
                                                                  | 外部 Code Agent          |
                                                                  | (Claude/Cursor/Codex 等) |
                                                                  +-------------------------+
```

---

## 2. 模块划分（Cargo Workspace）

保持最小工程结构，仅 3 个轻量 crate：
1. `crates/proto`：Hub 与本地端共享的极简 WebSocket JSON 消息结构与公共工具（ANSI 清理、UTF-8 流式安全解码器、时间/ID 工具），仅依赖 `serde` / `serde_json`。
2. `crates/client`（产物二进制 `ttymcp`）：
   - **零异步运行时**（纯 OS 线程 + `poll` + `libc` PTY），链接系统 OpenSSL (`native-tls`) 支持 `ws://` 与 `wss://`。
   - 子命令：
     - `ttymcp share [options]`（默认行为）：启动本地 PTY、连接 Hub、打印 MCP 短链接、实时回显并录制 `.cast`。
     - `ttymcp records`：列出本地历史录制文件（时间、短链 ID、目录、时长、大小）。
     - `ttymcp replay <file|id> [--speed 2.0] [--cat]`：本地终端直接原速/倍速回放或全文输出。
3. `crates/hub`（产物二进制 `ttymcp-hub`）：
   - 基于 `axum` + `rusqlite`（链接系统 `-lsqlite3`）实现纯明文 HTTP + WebSocket 服务（直接挂在 Caddy/Nginx 后）。
   - 单二进制内嵌 `/admin` 管理页面（零外部静态文件依赖、零前端构建工具链）。

---

## 3. 核心机制与防隐患设计

### 3.1 Token 体系与失效策略（全面覆盖生命周期）

| 凭证类型 | 用途 | 存储方式 | 失效方式 |
| :--- | :--- | :--- | :--- |
| **Admin Token** | 登录 `/admin` 后台及调用管理 API | 启动参数 `--admin-token` 或环境变量 `TTYMCP_ADMIN_TOKEN`（未配置时自动生成强随机串打印到 stderr） | 进程级配置 + HttpOnly Strict Cookie 会话过期 |
| **Client Access Token** | 允许本地 `ttymcp` 连入 Hub 创建短链 | SQLite `tokens` 表（仅存 SHA-256 哈希与展示前缀 `tk_xxx`；支持启动参数 `--bootstrap-token` 初始化） | 1. 到达 `expires_at` 自动失效<br>2. Admin 后台手动吊销（可选同步踢掉该 Token 下的活动短链） |
| **Short Link (`short_id`)** | 交给 Code Agent 的临时 MCP URL `/mcp/<short_id>` | 16 位 CSPRNG Base62（约 95 bit 熵，兼具短链可读性与不可枚举性），持久化于 SQLite `sessions` 表 | 1. **硬 TTL 到期**（`expires_at`，受客户端请求与 Hub `--max-ttl` 双重约束）<br>2. **空闲超时**（`idle_timeout_sec`，默认 30m 无 MCP 请求自动失效）<br>3. **本地主动退出**（本地 `Ctrl-C` 发送关闭帧，0ms 立即失效）<br>4. **WS 异常断连**（超出短暂重连宽限期默认 10s 未恢复即标记 `ws_dropped`）<br>5. **Admin 手动强制断开**（标记 `admin_revoked` 并主动踢断 WS）<br>6. **Hub 重启自愈**（启动时自动将残留 `active` 状态清理为 `hub_restarted`，杜绝僵尸活动链接） |

### 3.2 MCP Endpoint 协议设计（Tools + Context + Resources）

- **传输层双兼容**：
  - 主端点：`POST/GET/DELETE /mcp/<short_id>` —— 标准 **MCP Streamable HTTP**（`2025-03-26` / `2025-06-18` 规范），主流 Agent 直接填此 URL 即可。
  - 兼容端点：`GET /mcp/<short_id>/sse` + `POST /mcp/<short_id>/message` —— 兼容旧版 **HTTP+SSE**（`2024-11-05` 规范），复用同一套 JSON-RPC 分发器。
  - 已失效或不存在的 `short_id` 统一返回明确的 `410 Gone` / `404 Not Found` JSON-RPC 错误。

- **上下文与资源暴露（满足“用 MCP 协议提供上下文和资源说明”）**：
  - 本地启动支持附加说明与资源：
    - `--note "说明文本"` 或 `--note-file ./CONTEXT.md`
    - `--resource <name>=<path>` 或 `--resource <path>`（可多次指定，向 Agent 暴露只读说明文档/配置样例/环境手册）
  - **`initialize` 响应 `instructions`**：自动注入目标机器概况（主机名、OS/Arch、用户、Shell、初始工作目录、终端尺寸、会话剩余有效期）、用户 `--note` 上下文说明，以及可用 MCP Resources 清单指引。
  - **`resources/list` & `resources/read`**：
    - `tty://context/info`：结构化环境信息与用户上下文说明。
    - `tty://screen/recent`：终端最近输出快照（自动去 ANSI 控制符，供 Agent 快速感知当前屏幕现场）。
    - `tty://files/<name>`：用户通过 `--resource` 显式挂载的本地文件说明内容（按需通过 WS 从本地实时读取并做大小限制如 256KB，只读且严格限于白名单文件，绝不越权读取任意磁盘路径）。
  - **`prompts/list` & `prompts/get`**：
    - `session_context`：一键汇总当前 TTY 背景说明与挂载资源摘要。

- **MCP Tools（正交极简，完美适配真实有状态 PTY）**：
  1. `tty_send`：向真实 PTY 写入输入（支持命令如 `"ls -la\n"`、交互应答 `"y\n"`、控制信号如 `ctrl_c` / `ctrl_d` / `ctrl_z` / 特殊按键），并支持等待输出稳定（`wait_ms` 总超时 + `idle_ms` 静默收敛窗口 + 可选 `until` 匹配串），直接返回本次产生的新输出及最新 `cursor`。
     - *优势*：保留 `cd`、虚拟环境、`export`、`ssh` 跳板、`python/psql/gdb` REPL 等一切有状态会话，且不会向用户终端注入丑陋的 `echo __SENTINEL__` 污染屏幕和录像。
  2. `tty_read`：按 `cursor` 增量读取或按 `tail_bytes` 读取最近终端输出缓冲（默认 `strip_ansi: true` 节省 Token，可选 `false` 获取原始终端流；支持 `wait_ms` 长轮询等待编译/长任务后续输出）。
  3. `tty_status`（及可选 `tty_resize`）：查看当前 PTY 存活状态、窗口尺寸、缓冲游标、会话剩余 TTL。

### 3.3 本地端可观测、录制与回放（`ttymcp`）

- **实时显示**：
  - 连接成功后在终端顶部输出清晰状态框（MCP 短链 URL、过期时间、录像文件路径、退出快捷键提示）。
  - PTY 所有输出实时写向本地 `stdout`；当 Agent 通过 `tty_send` 注入输入时，除了 PTY 自身的回显外，本地录制流额外打上 `"i"` 与 `"m"` 事件标记。
  - **安全熔断**：默认 Watch 模式下本地按 `Ctrl-C` 捕获 `SIGINT`，立即主动通知 Hub 销毁短链、向子进程组发送 `SIGHUP` 回收进程防孤儿进程、刷盘 `.cast` 文件并提示回放命令；若开启 `-i` 本地协同输入模式，则进入 raw mode 并以 `Ctrl-]` 作为退出热键。
- **录制与回放**：
  - 默认保存在 `~/.local/share/ttymcp/records/<timestamp>-<short_id>.cast`（可通过 `--record <path>` 或 `--no-record` 控制），文件权限设为 `0600` 保护隐私。
  - 标准 **asciicast v2** 格式：首行 JSON 元数据，后续行 `[elapsed_sec, "o"|"i"|"m", payload]`，每次写入后及时 flush，断电/崩溃不丢前序录像。
  - `ttymcp replay` 支持 `--speed <倍速>`、`--max-idle <秒>`（跳过漫长发呆等待，默认 2.0s）、`--cat`（直接倾倒全文供快速检视）、`--show-markers`（高亮显示每次 MCP Tool 调用时刻）。

### 3.4 Hub 存储与 Admin 后台（`ttymcp-hub`）

- **SQLite 表结构（开启 WAL 模式 + `busy_timeout`）**：
  - `tokens`: `id, name, token_prefix, token_hash, created_at, expires_at, revoked_at, last_used_at, max_ttl_sec`
  - `sessions`: `short_id, token_id, token_name, client_ip, hostname, username, os, shell, cwd, note, created_at, expires_at, last_active_at, ended_at, status, end_reason, mcp_calls, bytes_in, bytes_out`
- **Admin 后台 (`/admin`)**：
  - 支持 Token 登录页（校验通过写入 `HttpOnly; SameSite=Strict` Cookie）。
  - 三个核心视图一屏清晰呈现（自动定时刷新 + 手动刷新）：
    1. **活动链接（Active Links）**：展示短链（一键复制 MCP URL）、所属 Token、主机/目录/备注、连接时长、剩余 TTL/空闲倒计时、MCP 调用次数、流量、**[强制失效]** 按钮。
    2. **历史过往链接（History Links）**：按时间倒序分页/筛选展示所有已结束链接，清晰标注结束原因（`client_closed` / `ttl_expired` / `idle_expired` / `admin_revoked` / `token_revoked` / `ws_dropped` / `hub_restarted`）、总存续时长与调用统计。
    3. **接入 Token 管理（Access Tokens）**：创建新客户端 Token（指定备注名、有效期、单会话最大 TTL，明文仅创建时展示一次）、查看已有 Token 使用情况、**[吊销 Token]**。
- **反代友好设计（Caddy / Nginx）**：
  - CLI/Env 配置：`--listen 127.0.0.1:8787`、`--public-url https://tty.example.com`、`--db ./ttymcp-hub.db`、`--admin-token ...`。
  - 20s 周期 WS Ping/Pong 心跳防止反代超时掐线；SSE 响应附带 `X-Accel-Buffering: no`。
  - 提供开箱即用的 Caddyfile 与 Nginx 反代配置示例写入 `README.md`。

---

## 4. 实施阶段与定向验证策略

1. **阶段 1**：初始化 Cargo Workspace 与 `crates/proto`（协议帧、UTF-8 流解码、ANSI 过滤器 + 针对性单测）。
2. **阶段 2**：实现 `crates/hub`（SQLite 存储层、Token/Session 生命周期管理、WS 路由与心跳、MCP Streamable HTTP + SSE 端点、内嵌 `/admin` 后台 + 核心接口定向验证）。
3. **阶段 3**：实现 `crates/client`（`libc::forkpty` 终端管理、环形缓冲、WS 客户端、`.cast` 录制器、`records`/`replay` 回放器、进程组清理 + 编译体积检查）。
4. **阶段 4**：端到端闭环定向联调（启动 Hub -> 创建 Token -> 启动本地 `ttymcp` 挂载上下文与资源 -> 模拟 Code Agent 走 MCP 协议完成 `initialize` / `resources/read` / `tools/call(tty_send, tty_read)` -> 验证 Admin 活动/失效状态切换 -> 验证本地 `.cast` 录制与 `replay` 回放）并完善 `README.md`（含 Caddy/Nginx 配置样例）。
