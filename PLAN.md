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
| **Client Opening Token / 匿名开启模式** | 控制谁允许连入 `/ws` 开启共享会话，并可选为特定用户绑定路径前缀 `/mcp/<前缀>/<short_id>` | SQLite `tokens` 表 + `settings` 表持久化 `allow_anonymous` 及全局超时上限（`default_ttl_sec`、`max_ttl_sec`、`max_idle_sec`） | 1. 管理员可在 `/admin` 动态切换「允许用户匿名开启接口」与「仅持开启 Token 用户可开启」，并动态设置超时上限<br>2. 用户开启时提交的 `--timeout`/`--idle-timeout` 超出后台上限时直接拒绝 |
| **MCP Access Token（会话访问密码）** | **强制保护每个 `/mcp/...` 接口**，调用方必须携带 `Authorization: Bearer <access_token>`（或 `X-Access-Token` / `?token=`） | 会话创建时由 Hub 生成强随机 `at_...`（或客户端 `--password` 指定），仅驻留内存并以常量时间比对 | 随会话生命周期同步失效；未授权请求一律返回 `401 Unauthorized` |
| **One-Time Link（一次性分享链接）** | `/once/<once_token>`，供访问方一次性获取 **MCP 入口 + 访问 Token + 机制一句话简介 + 即用配置** | 166-bit CSPRNG 一次性令牌，驻留内存 `once_index` | 1. **阅后即焚**：首次提取后原子销毁，再次访问返回 `410 Gone`<br>2. **防聊天预览误毁**：浏览器 `GET` 展示点击提取按钮（`POST` 原子销毁），`curl`/Agent 直接请求原子提取即焚<br>3. 会话结束时自动连带清理 |
| **Short Link (`short_id`)** | 交给 Code Agent 的临时 MCP URL `/mcp/<short_id>` | 16 位 CSPRNG Base62（约 95 bit 熵，兼具短链可读性与不可枚举性），持久化于 SQLite `sessions` 表 | 1. **硬 TTL 到期**（`expires_at`，受客户端请求与 Hub `--max-ttl` 双重约束）<br>2. **空闲超时**（`idle_timeout_sec`，默认 30m 无 MCP 请求自动失效）<br>3. **本地主动退出**（本地 `Ctrl-C` 发送关闭帧，0ms 立即失效）<br>4. **WS 异常断连**（超出短暂重连宽限期默认 10s 未恢复即标记 `ws_dropped`）<br>5. **Admin 手动强制断开**（标记 `admin_revoked` 并主动踢断 WS）<br>6. **Hub 重启自愈**（启动时自动将残留 `active` 状态清理为 `hub_restarted`，杜绝僵尸活动链接） |

### 3.2 MCP Endpoint 协议设计（Tools + Context + Resources）

- **传输层双兼容与定制路径前缀**：
  - 默认端点：`POST/GET/DELETE /mcp/<short_id>`（Streamable HTTP）及 `GET /mcp/<short_id>/sse` + `POST /mcp/<short_id>/message`（Legacy HTTP+SSE）。
  - 定制前缀端点（当 Token 配置了 `custom_prefix` 时）：`POST/GET/DELETE /mcp/<prefix>/<short_id>` 及 `GET /mcp/<prefix>/<short_id>/sse` + `POST /mcp/<prefix>/<short_id>/message`。
  - 严格前缀归属校验：带 `path_prefix` 创建的会话仅在匹配对应 `/mcp/<prefix>/<short_id>` 时放行，跨前缀或裸路径访问一律返回 `404`。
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

- **实时显示与双向输入**：
  - 连接成功后在进入 raw 模式与启动子 Shell 之前，于终端顶部清晰输出四要素（机制一句话简介、MCP 入口、访问 Token、一次性分享链接）、超时设置、录像路径、退出提示，以及**一段可直接复制给 Code Agent 的提示词**（引导 Agent 访问该一次性链接并根据返回内容接入 MCP）。
  - **默认双向可交互输入**：本地键盘输入实时写入 PTY，用户可与 Agent 同步操作同一个 Shell（本地 `Ctrl-C` 正常发进 PTY 中断子命令；输入 `exit` / `Ctrl-D` 或按 `Ctrl-]` 立即切断隧道并销毁远端接口；可选 `--readonly` 仅观看）。
- **录制与回放**：
  - 默认保存在 `~/.local/share/ttymcp/records/<timestamp>-<short_id>.cast`（可通过 `--record <path>` 或 `--no-record` 控制），文件权限设为 `0600` 保护隐私。
  - 标准 **asciicast v2** 格式：首行 JSON 元数据，后续行 `[elapsed_sec, "o"|"i"|"m", payload]`，每次写入后及时 flush，断电/崩溃不丢前序录像。
  - `ttymcp replay` 支持 `--speed <倍速>`、`--max-idle <秒>`（跳过漫长发呆等待，默认 2.0s）、`--cat`（直接倾倒全文供快速检视）、`--show-markers`（高亮显示每次 MCP Tool 调用时刻）。

### 3.4 Hub 存储与 Admin 后台（`ttymcp-hub`）

- **SQLite 表结构（开启 WAL 模式 + `busy_timeout` + 幂等字段自动迁移）**：
  - `settings`: `key, value`（持久化 `allow_anonymous` 等运行时管理开关）
  - `tokens`: `id, name, token_prefix, token_hash, created_at, expires_at, revoked_at, last_used_at, max_ttl_sec, custom_prefix`
  - `sessions`: `short_id, path_prefix, token_id, token_name, client_ip, hostname, username, os, shell, cwd, note, created_at, expires_at, last_active_at, ended_at, status, end_reason, mcp_calls, last_tool`
- **Admin 后台 (`/admin`)**：
  - 支持 Token 登录页（校验通过写入 `HttpOnly; SameSite=Strict` Cookie）。
  - 三个核心视图一屏清晰呈现（自动定时刷新 + 手动刷新）：
    1. **活动链接（Active Links）**：展示短链（一键复制 MCP URL）、所属 Token、主机/目录/备注、连接时长、剩余 TTL/空闲倒计时、MCP 调用次数、流量、**[强制失效]** 按钮。
    2. **历史过往链接（History Links）**：按时间倒序分页/筛选展示所有已结束链接，清晰标注结束原因（`client_closed` / `ttl_expired` / `idle_expired` / `admin_revoked` / `token_revoked` / `ws_dropped` / `hub_restarted`）、总存续时长与调用统计。
    3. **接入 Token 管理（Access Tokens）**：创建新客户端 Token（指定备注名、有效期、单会话最大 TTL，明文仅创建时展示一次）、查看已有 Token 使用情况、**[吊销 Token]**。
- **反代友好设计（Caddy / Nginx）**：
  - CLI/Env 配置：`--listen 127.0.0.1:8787`、`--public-url https://tty.example.com`、`--db ./ttymcp-hub.db`、`--admin-token ...`。
  - 20s 周期 WS Ping/Pong 心跳防止反代超时掐线；SSE 响应附带 `X-Accel-Buffering: no`。
  - **路由容错、尾斜杠兼容与人类访问用法页**：
    - 访问 `/`（及浏览器访问 `/mcp/`）时，自动按当前访问域名生成三步上手指南（Token 签发、`ttymcp` 本地共享与录像回放命令、Claude Code / Cursor 等 MCP 接入配置），浏览器端支持一键复制，`curl` 端输出简洁纯文本速查；对所有动态插值的 Host/URL 严格做 HTML 转义防 XSS。
    - 浏览器直接点开 `/mcp/{short_id}`（`Accept: text/html` 且非 `text/event-stream`）时，展示该具体短链的在线/失效状态及已填好 `<short_id>` 的 Agent 接入命令，避免浏览器误挂起在 SSE 流上；标准 MCP 客户端不受任何影响。
    - 提供 `/favicon.ico` (`204`)，并对 `/admin/`、`/ws/`、`/healthz/`、`/mcp/{short_id}/` 等统一兼容尾斜杠；Admin 前端按当前路径前缀计算 API 地址，同时兼容根域名与二级子路径反代。
  - 提供开箱即用的 Caddyfile 与 Nginx 反代配置示例写入 `README.md`。

---

## 4. 实施阶段与定向验证策略

1. **阶段 1**：初始化 Cargo Workspace 与 `crates/proto`（协议帧、UTF-8 流解码、ANSI 过滤器 + 针对性单测）。
2. **阶段 2**：实现 `crates/hub`（SQLite 存储层、Token/Session 生命周期管理、WS 路由与心跳、MCP Streamable HTTP + SSE 端点、内嵌 `/admin` 后台 + 核心接口定向验证）。
3. **阶段 3**：实现 `crates/client`（`libc::forkpty` 终端管理、环形缓冲、WS 客户端、`.cast` 录制器、`records`/`replay` 回放器、进程组清理 + 编译体积检查）。
4. **阶段 4**：端到端闭环定向联调与 `README.md` 编写。
5. **阶段 5**：双远端发布流水线（`cnb` 日常主线 + `github` `git@github.com:yunfan/ttymcp.git` 基于 `.github/workflows/release.yml` 在 `v*` Tag 触发免费 Runner 构建 Linux `x86_64`/`arm64` 与 macOS `arm64`/`x86_64` Release 二进制压缩包及 `SHA256SUMS.txt`）。
