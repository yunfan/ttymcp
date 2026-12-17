# ttymcp

`ttymcp` 是一个基于 WebSocket 隧道的轻量级本地 TTY 共享与 **MCP (Model Context Protocol)** 网关服务。  
用户可在本地一键暴露一个真实有状态 PTY（无需公网 IP、无需开放 SSH），生成带有效期的临时 MCP 短链接交给外部/云端 Code Agent（如 Claude Code、Cursor、Codex 等）临时执行任务；本地全程实时回显并录制标准 asciicast (`.cast`) 以便随时回放。

## 核心特性

- **极简双端二进制**：
  - `ttymcp`（本地端）：纯原生线程 + `libc::forkpty` + 轻量同步 WS（支持 `ws://` / `wss://`），无异步运行时膨胀，单二进制小巧无拖累。
  - `ttymcp-hub`（服务端）：纯明文 HTTP + WebSocket 服务（直接挂在 Caddy / Nginx 后，不折腾 SSL 证书），内置 SQLite 持久化与零前端构建依赖的单页 `/admin` 管理后台。
- **标准 MCP Endpoint（操作 + 上下文 + 资源）**：
  - 主端点 `/mcp/<short_id>` 原生支持 **Streamable HTTP**，同时兼容 `/mcp/<short_id>/sse` 旧版客户端。
  - 自动在 MCP `initialize.instructions`、`resources`（`tty://context/info`、`tty://screen/recent`、`tty://files/<name>`）和 `prompts` 中提供目标主机环境、`--note` 上下文说明及 `--resource` 挂载的只读参考文档。
  - 提供真实有状态 PTY 工具：`tty_send`、`tty_read`、`tty_status`、`tty_resize`（保留 `cd`、环境变量、虚拟环境、SSH 会话及各类交互式 REPL）。
- **免审批 + 本地可观测与紧急熔断**：
  - 本地终端实时回显 Agent 操作；默认观看模式下按 **`Ctrl-C` 立即切断隧道并销毁远端短链**（也可加 `-i` 开启本地协同输入模式，按 `Ctrl-]` 退出）。
  - 自动录制为 `0600` 权限的 **asciicast v2 (`.cast`)** 文件，内置 `ttymcp records` 与 `ttymcp replay`（支持倍速、跳过空闲、`--cat` 直接查看）。
- **Token 体系与多重失效控制**：
  - Admin 后台可签发/吊销客户端接入 Token（支持有效期与单会话最大时长限制），实时查看**活动链接**与**历史过往链接**（含失效原因与调用计数），支持一键强制失效。
  - 短链具备硬 TTL、空闲超时、本地退出即毁、断连超时清理与 Hub 重启残留自愈机制。

---

## 编译（含国内 Cargo 镜像配置）

### 1. 系统依赖

以 Debian / Ubuntu 为例（本地端仅需 OpenSSL，服务端还需 SQLite）：

```bash
sudo apt update && sudo apt install -y build-essential pkg-config libssl-dev libsqlite3-dev
```

### 2. 配置 Rust Crates 国内稀疏索引镜像

写入 `~/.cargo/config.toml`（推荐使用中科大 USTC 或清华 TUNA 稀疏索引，实测比 rsproxy 更稳定）：

```toml
[source.crates-io]
replace-with = "ustc"

[source.ustc]
registry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"
# 备选清华源：
# registry = "sparse+https://mirrors.tuna.tsinghua.edu.cn/git/crates.io-index/"

[net]
retry = 5
```

> 若不想改动全局 `~/.cargo/config.toml`，也可在单次编译时临时覆盖：
> ```bash
> # 全局未改过 replace-with 时：
> cargo build --release --config 'source.crates-io.replace-with="ustc"' --config 'source.ustc.registry="sparse+https://mirrors.ustc.edu.cn/crates.io-index/"'
>
> # 全局已配过 replace-with = "rsproxy-sparse" 时，直接覆盖其地址：
> cargo build --release --config 'source.rsproxy-sparse.registry="sparse+https://mirrors.ustc.edu.cn/crates.io-index/"'
> ```

### 3. 构建双端二进制

```bash
# 同时编译服务端与本地端
cargo build --release

# 或按端单独编译：
cargo build --release -p ttymcp-hub   # 仅编译服务端 -> target/release/ttymcp-hub (~1.2 MB)
cargo build --release -p ttymcp       # 仅编译本地端 -> target/release/ttymcp     (~716 KB)
```

---

## 分端部署与使用指南

### 一、服务端部署（`ttymcp-hub` + systemd + Caddy）

仓库 [deploy/](file:///home/jyf/repo/ttymcp/deploy) 目录已提供现成的配置文件模板：
- `deploy/ttymcp-hub.service`：systemd 服务单元（含 `StateDirectory` 自动建库目录、沙箱隔离与平滑退出）
- `deploy/hub.env.example`：环境变量配置模板（Hub 支持通过 `--env-file <路径>` 显式加载、通过 systemd `EnvironmentFile=` 注入，或自动读取工作目录下的 `./hub.env`）
- `deploy/Caddyfile.example`：Caddy 反向代理配置模板（含独立域名与二级子路径两种方案）

1. **安装二进制与 systemd 配置**：
   ```bash
   sudo install -m 0755 target/release/ttymcp-hub /usr/local/bin/ttymcp-hub
   sudo install -d -m 0755 /etc/ttymcp
   sudo install -m 0600 deploy/hub.env.example /etc/ttymcp/hub.env
   sudo install -m 0644 deploy/ttymcp-hub.service /etc/systemd/system/ttymcp-hub.service
   ```

2. **修改 `/etc/ttymcp/hub.env` 中的管理密码**：
   ```bash
   # 生成随机高强度密码并编辑 /etc/ttymcp/hub.env 填入 TTYMCP_ADMIN_TOKEN
   openssl rand -base64 24
   sudo vim /etc/ttymcp/hub.env
   ```

3. **启动并管理 systemd 服务**：
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now ttymcp-hub

   # 常用运维命令：
   sudo systemctl status ttymcp-hub          # 查看运行状态
   sudo journalctl -u ttymcp-hub -f          # 实时查看服务日志
   sudo systemctl restart ttymcp-hub         # 修改 /etc/ttymcp/hub.env 后平滑重启
   sudo systemctl stop ttymcp-hub            # 停止服务（自动通知并断开当前在线隧道）
   ```

4. **配置 Caddy 反向代理（参考 `deploy/Caddyfile.example`）**：
   在 `/etc/caddy/Caddyfile` 中加入：
   ```caddyfile
   tty.example.com {
       encode zstd gzip

       @mcp_sse path /mcp/*/sse
       handle @mcp_sse {
           reverse_proxy 127.0.0.1:8787 {
               flush_interval -1
           }
       }

       handle {
           reverse_proxy 127.0.0.1:8787
       }
   }
   ```
   校验并重载 Caddy：
   ```bash
   sudo caddy validate --config /etc/caddy/Caddyfile
   sudo systemctl reload caddy
   ```
   > **关于 Host / `TTYMCP_PUBLIC_URL`**：配合 Caddy 独立域名反代时，**无需**在 Hub 上配置 `--public-url`（或 `TTYMCP_PUBLIC_URL`），Hub 会自动根据 Caddy 注入的 `X-Forwarded-Proto` 与 `X-Forwarded-Host` / `Host` 拼出 `https://tty.example.com/mcp/<short_id>`。仅当挂在二级子路径下（如 Caddy `handle_path /ttymcp/*` 剥离了前缀）或多域名希望固定单一出口域名时，才需显式设置 `TTYMCP_PUBLIC_URL=https://example.com/ttymcp`。

5. **签发接入 Token**：
   浏览器访问 `https://tty.example.com/admin`，输入 `TTYMCP_ADMIN_TOKEN` 登录，点击 **签发接入 Token** 生成 `tk_...` 交给本地端使用。

---

### 二、用户本地端部署（`ttymcp`）

1. **放入 PATH**：
   ```bash
   sudo install -m 0755 target/release/ttymcp /usr/local/bin/ttymcp
   ```

2. **配置默认环境变量**（写入 `~/.bashrc` 或 `~/.zshrc`，之后日常无需每次敲地址和 Token）：
   ```bash
   export TTYMCP_HUB="wss://tty.example.com/ws"
   export TTYMCP_TOKEN="tk_你的客户端接入Token"
   ```

3. **日常一键共享当前目录终端**：
   ```bash
   # 进入需要协助的工程目录，直接运行：
   ttymcp --ttl 1h --note "本地联调环境，已连内网测试库" --resource ./README.md
   ```
   - 终端顶部即刻输出 `https://tty.example.com/mcp/<short_id>`。
   - 本地实时回显所有操作；任务完成或需紧急中断时按 **`Ctrl-C`** 立即断开并销毁该短链接（加 `-i` 可开启本地协同输入，按 `Ctrl-]` 退出）。
   - 查看与回放历史记录（默认保存在 `~/.local/share/ttymcp/records/`）：
     ```bash
     ttymcp records
     ttymcp replay latest --speed 2.0 --show-markers
     ttymcp replay latest --cat
     ```

---

### 三、Code Agent 端接入（临时消费端）

拿到本地端打印出的临时短链 `https://tty.example.com/mcp/<short_id>` 后直接填入对应 Agent：

- **Claude Code**：
  ```bash
  claude mcp add --transport http local-tty https://tty.example.com/mcp/<short_id>
  # 用完后移除：
  claude mcp remove local-tty
  ```
- **Cursor / Windsurf / 通用 Streamable HTTP MCP 配置**：
  ```json
  {
    "mcpServers": {
      "local-tty": {
        "url": "https://tty.example.com/mcp/<short_id>"
      }
    }
  }
  ```
- **仅支持旧版 SSE 的 Agent**：改用终端同时打印出的 `/mcp/<short_id>/sse` 地址即可。

---

## 反向代理配置示例

Hub 内置 20 秒 WebSocket 心跳保活与 `X-Accel-Buffering: no` 响应头，直接挂在 Caddy 或 Nginx 后即可：

### Caddy (`Caddyfile`，完整版见 `deploy/Caddyfile.example`)

```caddyfile
tty.example.com {
    encode zstd gzip

    @mcp_sse path /mcp/*/sse
    handle @mcp_sse {
        reverse_proxy 127.0.0.1:8787 {
            flush_interval -1
        }
    }

    handle {
        reverse_proxy 127.0.0.1:8787
    }
}
```

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name tty.example.com;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket 与 MCP SSE 支持
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
}
```

---

## MCP 能力一览

| 类别 | 名称 / URI | 说明 |
| :--- | :--- | :--- |
| **Tool** | `tty_send` | 向真实 PTY 写入文本/命令或特殊按键（`enter`, `ctrl_c`, `ctrl_d` 等），等待输出稳定后返回增量文本与 `next_cursor` |
| **Tool** | `tty_read` | 按 `cursor` 增量读取或按 `tail_bytes` 读取最近终端缓冲，支持 `wait_ms` 长轮询持续观察长耗时命令 |
| **Tool** | `tty_status` | 查询 PTY 存活状态、退出码、终端尺寸、缓冲游标范围与短链剩余 TTL |
| **Tool** | `tty_resize` | 调整远端 PTY 窗口行列尺寸 |
| **Resource** | `tty://context/info` | 目标机器环境元数据、剩余有效期及用户 `--note` 上下文说明 |
| **Resource** | `tty://screen/recent` | 最近终端屏幕输出快照（自动剥离 ANSI 转义符） |
| **Resource** | `tty://files/<name>` | 本地通过 `--resource` 显式挂载的只读参考文档内容 |
| **Prompt** | `tty_context` | 一键获取当前 TTY 环境背景、用户说明与挂载资源索引 |
