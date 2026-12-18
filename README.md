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
- **免审批 + 本地双向协同可输入 + 全程录像**：
  - **本地与 Agent 双向共用同一终端**：默认保持本地终端正常可输入（`Ctrl-C` 正常中断 Shell 内当前命令）；输入 `exit` 或随时按 **`Ctrl-]`** 即可结束共享并立即销毁远端 MCP 接口（可选 `--readonly` 开启只读观看模式）。
  - 自动录制为 `0600` 权限的 **asciicast v2 (`.cast`)** 文件，内置 `ttymcp records` 与 `ttymcp replay`（支持倍速、跳过空闲、`--cat` 直接查看）。
- **匿名开启 + 强制访问密码 + 一次性阅后即焚链接 + 后台超时上限**：
  - **开启与访问鉴权分离**：Admin 后台可切换「允许用户匿名开启接口」与「需开启 Token（支持定制路径前缀 `/mcp/<前缀>/<short_id>`）」；**无论是否匿名开启，所有 MCP 接口均强制要求独立的会话访问 Token（密码）鉴权**。
  - **四要素输出与一次性链接**：本地开启成功后直接输出 **机制一句话简介、MCP 入口、访问 Token、以及一次性链接 `/once/<token>`**；访问方打开一次性链接提取凭据后立即销毁（防聊天软件预览误焚）。
  - **超时上限管控**：Admin 后台可动态设置默认总超时、最大总超时上限与最大空闲超时上限（SQLite 持久化）；用户开启接口提交的 `--timeout` / `--idle-timeout` 不可超过后台上限。

---

## 预编译二进制下载（GitHub Releases）

可直接从 [GitHub Releases](https://github.com/yunfan/ttymcp/releases) 下载预编译二进制包（含 `SHA256SUMS.txt` 校验）：

- **本地客户端 `ttymcp`**：
  - `linux-x86_64`：常规 Linux x64 桌面与服务器
  - `linux-arm64`：常规 Linux ARM64 环境
  - `linux-arm64-static`：**纯静态 `musl` 版（内置根证书与无 `/etc/resolv.conf` UDP DNS 回退，适配 Android Termux / Alpine 等环境直接运行）**
  - `darwin-arm64`：macOS Apple Silicon（M 系列芯片）
- **服务端 `ttymcp-hub`**（附带 `deploy/` 配置模板）：
  - `linux-x86_64`

```bash
# 示例 1：Linux x86_64 下载本地客户端
curl -fsSL https://github.com/yunfan/ttymcp/releases/latest/download/ttymcp-v0.1.0-linux-x86_64.tar.gz | tar -xz
sudo install -m 0755 ttymcp /usr/local/bin/ttymcp

# 示例 2：Android Termux 下载纯静态 ARM64 客户端
curl -fsSL https://github.com/yunfan/ttymcp/releases/latest/download/ttymcp-v0.1.0-linux-arm64-static.tar.gz | tar -xz
install -m 0755 ttymcp "$PREFIX/bin/ttymcp"
```

> **双仓库发版与紧急发版**：日常开发使用国内高速 `cnb` 远端同步（`git push cnb main`）。发版有两种方式：① 命令行打 `v*` 标签推送到 `github`（`git push github main && git tag v0.1.1 && git push cnb v0.1.1 && git push github v0.1.1`）；② **紧急发版**：直接在 GitHub 网页 `Actions -> Release Binaries` 右上角点击 **`Run workflow`**，填入标签名即可一键构建并发布到 GitHub Releases。

---

## 源码编译（含国内 Cargo 镜像配置）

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

       @mcp_sse path /mcp/*/sse /mcp/*/*/sse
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

5. **配置鉴权模式或签发接入 Token**：
   浏览器访问 `https://tty.example.com/admin`，输入 `TTYMCP_ADMIN_TOKEN` 登录：
   - 可按需点击 **签发接入 Token** 生成 `tk_...`（可选填**定制前缀**如 `jyf`，使该用户生成的短链形如 `/mcp/jyf/<short_id>`，也可随时在列表中点“定制”修改前缀）；
   - 或在顶部一键开启 **允许匿名免 Token 直签**，开启后本地客户端无需 `--token` 即可直接生成短链。

---

### 二、用户本地端部署（`ttymcp`）

1. **放入 PATH**：
   ```bash
   sudo install -m 0755 target/release/ttymcp /usr/local/bin/ttymcp
   ```

2. **配置默认环境变量**（写入 `~/.bashrc` 或 `~/.zshrc`，之后日常无需每次敲地址和 Token；若服务端开启了匿名直签模式可不配 `TTYMCP_TOKEN`）：
   ```bash
   export TTYMCP_HUB="wss://tty.example.com/ws"
   export TTYMCP_TOKEN="tk_你的客户端接入Token"
   ```

3. **日常一键共享当前目录终端**：
   ```bash
   # 进入需要协助的工程目录，直接运行（--timeout 不可超过后台设置的上限）：
   ttymcp --timeout 1h --note "本地联调环境，已连内网测试库" --resource ./README.md
   ```
   - 终端顶部即刻输出 **4 项信息**：**机制一句话简介**、**MCP 入口**、**访问 Token（密码）**、以及**一次性阅后即焚链接 `/once/<token>`**。
   - **本地终端默认保持正常可输入**（与 Agent 实时共用同一 PTY）；结束共享时在 Shell 输入 `exit` 或按 **`Ctrl-]`** 即可立即断开并销毁远端接口。
   - 查看与回放历史记录（默认保存在 `~/.local/share/ttymcp/records/`）：
     ```bash
     ttymcp records
     ttymcp replay latest --speed 2.0 --show-markers
     ttymcp replay latest --cat
     ```

---

### 三、Code Agent 端接入（提示词 + 一次性短链接）

本地运行 `ttymcp` 开启成功后，终端底部会直接生成一段**发给 Code Agent 的提示词**，直接复制粘贴给 Claude Code / Codex / Cursor 等 Agent 即可：

```text
请访问一次性短链接 https://tty.example.com/once/<once_token> 获取本地共享终端的 MCP 接入信息（仅可读取一次，读取后即焚），并根据其输出的内容连接和访问该 MCP 接口。
```

- Agent 访问该一次性短链接后，将一步拿到 **MCP 入口**、**`Authorization: Bearer <访问Token>`**、目标终端上下文以及接入方式说明，随后该一次性短链接**立即销毁（再次访问返回 `410 Gone`）**；
- 聊天软件（飞书/微信/Slack/Telegram 等）链接预览爬虫或 `HEAD` 请求不会触发销毁，确保只有真正的访问方或 Agent 首次读取时才消耗该链接。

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
