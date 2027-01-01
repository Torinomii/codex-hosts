<h1 align="center">codex-hosts</h1>

<p align="center">保存主机，掌握凭据，让 Codex 完成远程任务。</p>

<p align="center">
  <a href="../../Cargo.toml"><img src="https://img.shields.io/static/v1?label=version&message=0.4.6&color=2563eb" alt="v0.4.6" /></a>
  <a href="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml"><img src="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml/badge.svg" alt="Build release" /></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-D22128.svg" alt="Apache 2.0 许可证" /></a>
  <img src="https://img.shields.io/badge/Windows-10%2B-0078D4?logo=windows&logoColor=white" alt="Windows 10 或更高版本" />
  <a href="https://linux.do/"><img src="https://img.shields.io/badge/LINUX-DO-FFB003" alt="LINUX DO Community" /></a>
</p>

<p align="center">
  <a href="../../README.md">English</a> · <a href="README_zh-CN.md">简体中文</a> · <a href="README_zh-TW.md">繁體中文</a> · <a href="README_ja.md">日本語</a>
</p>

<p align="center">
  <a href="https://github.com/Torinomii/codex-hosts/releases">下载</a> · <a href="#安装">安装</a> · <a href="#快速上手">快速上手</a> · <a href="#版本记录">版本记录</a> · <a href="#技术参考">技术参考</a>
</p>

供 Codex 使用的 Windows SSH / Telnet 主机管理工具与 MCP 服务器。只需保存一次主机（本地、Bitwarden 或 1Password），就能让 Codex 执行远程命令、通过 SFTP 传输文件、将远端端口转发到本机，或使用内存级临时密码运行本地命令。密码、私钥口令和 FIDO PIN 始终留在本机，从不进入对话或工具参数。

<p align="center">
  <img src="../../Main.png" alt="显示本地、Bitwarden 与 1Password 主机的 Codex Hosts 主界面" width="960" />
</p>

## 功能概览

| 能力 | 可以做什么 |
| --- | --- |
| 主机管理 | 保存带备注和标签的 SSH / Telnet 主机（含网络设备），支持搜索、筛选、导入导出与批量管理。 |
| 凭据存放 | 登录凭据可保存在 Windows 凭据管理器、Bitwarden 文件夹或 1Password 保险库。 |
| 多种认证 | 密码、OpenSSH 私钥、FIDO / YubiKey、Windows OpenSSH Agent 和 Pageant。 |
| 远程命令 | 执行命令、传入精确 `stdin`、以明确指定的用户运行 `sudo` / `su`，或并发/批量执行。 |
| 文件传输（SFTP） | 原生 SFTP 流式传输任意大小文件与目录树，支持原子上传、断点续传、后台任务与 SHA-256 校验。 |
| 端口转发 | 通过已保存主机与跳板链开启仅监听回环地址的 SSH 本地端口转发，方便本机访问远端服务。 |
| 连接与审批 | 主机指纹校验、跳板链、可选旧算法 SSH 兼容、可选会话保持、按主机开启调用前审批，以及默认关闭的审计日志。 |
| 临时密码 | 将 API Key、Token 仅保存在进程内存中，并按字段名注入本地程序的环境变量。 |

## 0.4.6 更新亮点

- **网络设备模式**：为交换机、路由器和防火墙新增可选的串行 SSH / Telnet 命令行模式，支持会话复用、自动分页、受限日志采样，以及默认离线预览的 DCFOS 诊断与配置辅助。
- **旧版 SSH 算法开关**：在高级设置中新增按主机开启的**旧版 SSH 算法**选项；当远端旧设备拒绝现代默认算法时，应用会弹窗提示风险并由用户确认是否开启。
- **MCP 自动热重载与低资源占用**：`--mcp` 在空闲时自动热重载新编译版本（桌面窗口同步提示一键重启加载新版本），同时通过只读内存映射字体、更低 GPU 占用与托盘自动收缩内存大幅降低常驻占用。

## 安装

最快的方式是让 Codex 安装。把以下内容粘贴给 Codex：

```text
从 https://github.com/Torinomii/codex-hosts/releases/latest 安装最新版 codex-hosts 并校验 .sha256。先问我要安装到哪个固定目录，解压后运行 pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage -NonInteractive -Install（覆盖旧安装前先问我再加 -ReplaceExisting，失败时不要改用复制），再按包内 skill/codex-hosts/references/setup.md 注册 MCP 服务器。
```

Codex 会下载并校验最新 Release、安装到你选择的位置并注册 MCP 服务器，全程无需编译。

| 方式 | 所需环境 | 入口 |
| --- | --- | --- |
| 让 Codex 安装（推荐） | Codex + GitHub Release 环境 | 上方提示词 |
| GitHub Release | 64 位 Windows 10+、PowerShell 7.2+ | `install.cmd` 或下方命令 |
| 源码构建 | 上述环境，加 Rust 1.92+、MSVC 和 Windows SDK | `scripts/install.cmd` 或 `scripts/install-local-skill.ps1` |

如需**手动安装**，请先安装程序包，再注册 MCP 服务器。

### 1. 安装程序包

从 [Releases 页面](https://github.com/Torinomii/codex-hosts/releases)下载 `codex-hosts-windows-x86_64.zip`，核对 `.sha256`（`(Get-FileHash .\codex-hosts-windows-x86_64.zip).Hash`），解压到固定目录后运行：

```powershell
pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage
```

双击 `install.cmd` 会启动同一个引导式安装程序。**请勿移动解压后的目录**，因为已安装的 Skill 是指向它的符号链接。

### 2. 注册 MCP 服务器

在 `%USERPROFILE%\.codex\config.toml`（或工作区的 `.codex\config.toml`）中加入以下内容，并将 `<user>` 替换为你的 Windows 账户名：

```toml
[mcp_servers.codex-hosts]
command = "C:\\Users\\<user>\\.codex\\skills\\codex-hosts\\bin\\codex-hosts.exe"
args = ["--mcp"]
startup_timeout_sec = 20
tool_timeout_sec = 86400
```

<details>
<summary><strong>从源码构建</strong></summary>

```powershell
git clone https://github.com/Torinomii/codex-hosts.git
cd codex-hosts
pwsh -NoProfile -File .\scripts\install-local-skill.ps1
```

脚本会检查 PowerShell、Rust、MSVC 和 Windows SDK，并在编译与创建链接前征求确认，被替换的路径保留为 `.codex-hosts.backup-*`。手动构建时可先运行 `cargo build --locked --release --target x86_64-pc-windows-msvc --target-dir target`，再加 `-SkipBuild` 安装。若无法创建符号链接，请开启 Windows 开发者模式或使用管理员 PowerShell。

| 参数 | 作用 |
| --- | --- |
| `-CodexHome <directory>` | 安装到另一个 Codex 目录，而非 `CODEX_HOME` / `%USERPROFILE%\.codex` |
| `-NonInteractive -Build -Install` | 无人值守构建并安装；替换旧安装需另加 `-ReplaceExisting` |
| `-SkipBuild` / `-SkipInstall` | 使用已有构建 / 只构建 |

</details>

## 快速上手

### 1. 选择主机存储位置

打开 `codex-hosts.exe`，本地存储开箱即用。如需使用 Bitwarden 或 1Password，请打开**凭据服务**并点击对应服务的**开始设置…**。

| 存储位置 | 所需环境 | 数据存放处 |
| --- | --- | --- |
| 本地（默认） | Windows 内置 | 主机配置存于 `hosts.json`，已保存登录密码由 Windows 凭据管理器保管 |
| Bitwarden | 官方 Bitwarden CLI（`bw.exe`）；bitwarden.com、bitwarden.eu 或自托管账户 | 指定文件夹中的登录项目 |
| 1Password | 开启「设置 › 开发者 › 与 1Password CLI 集成」的 1Password 桌面 App + `op.exe` | 指定保险库中的登录项目（建议使用专用保险库） |

<details>
<summary><strong>在存储位置之间转移或复制主机</strong></summary>

右键主机选择**转移到** / **复制到**，或通过**批量管理 › 转移/复制…**在本地、Bitwarden 与 1Password 之间批量迁移。密码、密钥口令、sudo/su 密码、主机指纹信任与高级设置会一并迁移；发生名称或目标冲突时可选择**跳过**（默认）、**覆盖**或**保留两者**。

删除或移出保管库主机时，Bitwarden 原项目会移至回收站、1Password 原项目会归档以便恢复；若保管库中同时存在外部改动会提示冲突而不会静默覆盖。

</details>

### 2. 添加主机

点击**新建主机**，如有保管库则选择目标位置，填写别名、地址、端口、用户名、协议和认证方式后保存。

| 认证方式 | 说明 |
| --- | --- |
| 密码 | 保存在 Windows 凭据管理器或 Bitwarden / 1Password 项目中的密码 |
| 密钥文件 / 硬件密钥 | OpenSSH 私钥文件或硬件密钥 `*_sk` FIDO Handle |
| SSH Agent / Pageant | 已加载到运行中的 Windows OpenSSH Agent 或 Pageant 的身份 |

### 3. 让 Codex 使用主机

直接告诉 Codex 已保存的主机别名和任务：

```text
连接 example 并执行 hostname。
检查 web-1 和 web-2 的磁盘使用情况。
把本地 ./dist 上传到 staging 的 /var/www/app。
把 dev-box 上的 3000 端口转发到本机，方便我在浏览器里访问。
```

Skill 会自动查找主机、验证指纹、完成认证并返回结构化结果。

## 安全边界

| 控制项 | 行为 |
| --- | --- |
| 登录凭据 | 保存在 Windows 凭据管理器或保管库项目中，绝不出现在配置、工具参数、命令行或结果中；FIDO PIN 从不保存。 |
| 密码管理器 | Bitwarden 主密码只在 `codex-hosts` 中输入；1Password 仅在 1Password 桌面 App 中解锁。 |
| 主机身份 | 未知或变更的 SSH 主机指纹需要用户确认，跳板链每一跳均独立验证。 |
| 调用审批 | 按主机可选开启**每次 Codex 调用前审批**，在连接前审阅 SSH 命令、SFTP 传输与端口转发（单次有效、绝不复用）。 |
| sudo / su | 每次调用显式指定执行用户；是否供给已保存密码由独立开关控制。 |
| 临时密码 | 仅存于进程内存，每个字段默认需审批，退出托盘应用后清空。 |
| 存储与日志 | MCP 会校验 `hosts.json` 所有者为当前账户或 `BUILTIN\Administrators`（不符时拒绝启动并给出 `icacls /setowner` 提示）；审计日志默认关闭，绝不记录任何密码、命令参数或输入输出。 |

> **Telnet 不提供加密。** 凭据、命令和输出以明文传输，仅在可信网络中使用，优先选择 SSH。

<details>
<summary><strong>凭据缓存与会话保持</strong></summary>

- **保管库缓存**：Bitwarden 与 1Password 的主机信息和登录密码默认在内存中缓存 60 分钟闲置时间（可在**凭据服务 › 登录信息缓存**按服务设置 `0–1440` 分钟或手动清除，设为 `0` 禁用）。Bitwarden 在“每次调取”策略下不缓存登录密码。
- **SSH 会话保持**：每台主机可在**每次操作重新认证**（旧版与导入主机默认）、**Codex 会话期间保持**（新建主机建议，退出/断线/`disconnect` 时关闭）或**空闲后断开**之间选择。普通 Telnet 主机每次重新认证。
- **网络设备**：在「连接」中开启**网络设备**后，主机切换为串行 SSH / Telnet 命令行模式（默认建议会话期间保持，跳板链仍遵循最严格策略，可用 `disconnect` 释放）。命令按顺序执行并自动处理常见分页，绝不自动提权、保存或重放；`exec_stdin`、`exec_sudo`、`exec_su` 仍仅支持普通 Shell 主机（详见 [`tool-protocol.md`](../../skill/codex-hosts/references/tool-protocol.md)）。

</details>

<details>
<summary><strong>临时密码</strong></summary>

`codex-hosts` 可在进程内存中保存与主机登录无关的 API Key、Token 等值，按字段名注入 Codex 运行的本地程序环境变量而不暴露给模型。所有字段默认需审批（可在窗口内按字段或全局开关调整）。重启 Codex 不会清除这些值，仅在退出托盘应用、注销或重启 Windows 时失效。

详见 [`temporary-secrets.md`](../../skill/codex-hosts/references/temporary-secrets.md)。

</details>

## 版本记录

<details>
<summary><strong>0.4.5 · 原生 SFTP、SSH 端口转发与可选审计日志</strong></summary>

- **原生 SFTP 文件与目录传输**：支持任意大小文件与递归目录流式传输，提供原子发布、断点校验续传、后台传输池管理与全文件 SHA-256 校验。
- **SSH 本地端口转发**：通过已保存 SSH 主机与跳板链将远端服务安全转发到本机回环地址，同时支持 MCP 工具与桌面端「端口转发」窗口。
- **统一历史与可选审计日志**：主界面新增统一「历史事件」面板集中查看主机调用与临时密码执行，并新增默认关闭的 JSONL 审计/调试日志（不记录任何凭据或命令输入输出）。

</details>

<details>
<summary><strong>0.4.4 · 多主机跨库迁移与可复用临时密码</strong></summary>

- 支持在 Windows 凭据管理器、Bitwarden 与 1Password 之间一次性移动或复制多台主机。
- Codex 可跨次复用已保存的 API Key 与 Token；只有用户可在临时密码窗口手动清除。

</details>

<details>
<summary><strong>0.4.0 · Bitwarden 与 1Password 主机</strong></summary>

- **Bitwarden 主机：** 一个文件夹中的登录项目即主机，备注和标签存于 `codex-hosts:` 自定义字段。每次使用前，官方 `bw` CLI 在不超过所选时限的同步之后重新读取项目；在文件夹中新建的主机可立即按别名找到。
- **Bitwarden 解锁：** 可选择保管库保持解锁的时长（每次调取、闲置时间、直到退出、直到锁定）。支持 bitwarden.com、bitwarden.eu、自托管服务器和新设备验证。
- **1Password 主机：** 一个保险库中的登录项目即主机，通过官方 `op` CLI 与 1Password 桌面 App 读取。设置时自动查找 `op.exe`，也可新建保险库。
- **编辑：** 保管库主机与本地主机使用同一个编辑器新建、编辑和删除；若保管库中同时有改动，会提示而不覆盖。
- **Codex：** `list_hosts` 返回 `credential_source`，新增的 `BITWARDEN_*` / `ONEPASSWORD_*` 错误码说明用户需要做什么。sudo 和 su 复用从项目读取的密码。

[查看版本差异](https://github.com/Torinomii/codex-hosts/compare/v0.3.3...v0.4.0)

</details>

<details>
<summary><strong>0.3.3 · sudo / su、调用审批与引导安装</strong></summary>

- **sudo / su：** `exec_sudo` 和 `exec_su` 以明确指定的用户运行绝对路径程序和原样参数。高级设置中的独立开关授权供给保存的密码；关闭时仍可免密执行。
- **调用审批：** 可选的按主机开关会在每次 SSH 调用（包括探测、切换用户和批量）连接前审阅。保持的连接也不会复用审批。
- **临时秘密：** 每个字段有自己的审批开关，默认开启；窗口级开关可一次设置全部字段。保存或清除字段会撤销等待中的执行。
- **凭据安全：** 保存的密码与账户绑定；更换登录账户绝不会把另一账户的密码交出。
- **安装：** Release 与源码安装都只使用符号链接，通过带环境检查和备份的分步脚本完成。

[查看版本差异](https://github.com/Torinomii/codex-hosts/compare/v0.3.2...v0.3.3)

</details>

<details>
<summary><strong>0.3.2 · 完整 Skill 目录链接</strong></summary>

- 已安装的 `codex-hosts` Skill 链接到整个源 Skill 目录，`SKILL.md`、`agents` 和 `references` 保持在一起。

[查看版本差异](https://github.com/Torinomii/codex-hosts/compare/v0.3.1...v0.3.2)

</details>

<details>
<summary><strong>0.3.1 · MCP 工具、认证保持与连接可靠性</strong></summary>

- **MCP 服务器：** `codex-hosts.exe --mcp` 通过 stdio 为 Codex 提供服务，所有工具都带风险注解。旧的基于文件的工具模式继续可用。
- **认证保持：** 每台主机可选择每次调用重新认证、在 Codex 会话期间保持，或空闲后断开。
- **编辑器：** 标记必填项；“高级”卡片提供按主机的调优（通道数、超时、keepalive、远端环境、对 Codex 隐藏、Telnet 提示符）。
- 取消 Codex 调用会关闭通道；长时间工作应放在远端主机的 `tmux` / `screen` 中。
- 改进 Telnet 登录、跳板清理和空闲计时的可靠性；Release 附带 SHA-256 校验和。

[查看版本差异](https://github.com/Torinomii/codex-hosts/compare/v0.3.0...v0.3.1)

</details>

<details>
<summary><strong>0.3.0 · 主机界面重设计、备注与标签</strong></summary>

- **备注与标签：** 按备注或标签搜索、筛选；`list_hosts` 返回这两项并支持 `tags` 筛选，`exec` 接受 `stdin`。
- **界面重设计：** 可调整大小的主机列表、分组的主机详情、状态栏与通知、批量选择，以及浅色和深色主题。

[查看版本差异](https://github.com/Torinomii/codex-hosts/compare/v0.2.3...v0.3.0)

</details>

## 技术参考

<details>
<summary><strong>MCP 工具（共 31 个）</strong></summary>

每个工具均以 `structuredContent` 与文本返回相同的 JSON，并带有区分只读、幂等与执行/写入类操作的 MCP 风险注解。

| 工具 | 用途 |
| --- | --- |
| `list_hosts` | 列出已保存主机的非敏感元数据、信任状态、`credential_source`、`auth_persistence`、`require_call_approval` 及 sudo/su 权限 |
| `agent_identities`、`fido_identities` | 查看已加载 SSH Agent 密钥及本机 FIDO `*_sk` Handle 的公开信息 |
| `probe`、`batch_probe` | 网络设备检查提示符，普通主机执行 `hostname`，同时检查 SSH 主机指纹 |
| `exec`、`exec_stdin`、`exec_many`、`batch_exec` | 执行单条、带精确 stdin、同连接多命令或显式多主机命令 |
| `exec_cli_config`、`ssh_cli_help`、`exec_cli_clear` | 默认离线预览 DCFOS NAT、VPN 帮助或单目标清理；执行时遵循主机和跳板的调用审批设置，不自动保存或重放 |
| `ssh_cli_trace_check` | 离线校验单一 IPv4 和 UDP 过滤条件；可选只读核验调试及过滤器状态，不抓包或更改跟踪设置 |
| `exec_sudo`、`exec_su` | 以每次调用显式指定的 `user` 运行绝对路径程序与原样参数 |
| `sftp_stat`、`sftp_list` | 只读查询远端 SFTP 文件元信息与目录列表 |
| `upload_file`、`download_file`、`upload_dir`、`download_dir` | 原生 SFTP 流式文件/目录传输，支持原子发布、续传、排除规则与 `background:true` |
| `transfer_status`、`transfer_cancel` | 查询、长轮询等待（`wait_ms`）或取消后台 SFTP 传输 |
| `tunnel_start`、`tunnel_list`、`tunnel_stop` | 管理仅监听回环地址（`127.0.0.1` / `::1`）的 SSH 本地端口转发 |
| `disconnect` | 断开保持的 SSH 与网络设备 Telnet 会话，并停止匹配的活动隧道（不取消后台 SFTP 传输） |
| `open_host_editor` | 打开预填非敏感字段的主机编辑器，或确认报告的主机指纹 |
| `temporary_secrets_open`、`_status`、`_run` | 声明、检查并使用内存级临时密码运行受信任的本地程序 |

完整参数协议、审批流程、sudo/su 要求、SFTP、端口转发及错误恢复见 [`SKILL.md`](../../skill/codex-hosts/SKILL.md) 及参考文档（[approvals.md](../../skill/codex-hosts/references/approvals.md)、[sudo.md](../../skill/codex-hosts/references/sudo.md)、[su.md](../../skill/codex-hosts/references/su.md)、[file-transfer.md](../../skill/codex-hosts/references/file-transfer.md)、[port-forwarding.md](../../skill/codex-hosts/references/port-forwarding.md)）。

</details>

<details>
<summary><strong>限制、超时与客户端确认</strong></summary>

- **命令输出**：单次 `exec`/`exec_stdin` 合计最多捕获 **1 MiB**；`exec_many` 或批量调用共享 **8 MiB**（批量单机上限 **2 MiB**、整包 JSON 上限 **8 MiB**），可通过 `output_truncated` 判断是否截断；普通 Telnet 达 **1 MiB** 返回 `OUTPUT_LIMIT`。
- **超时**：默认连接 **120 秒**、命令 **10 分钟**（或采用主机高级默认值），单次上限 24 小时；SFTP 空闲超时 **60 秒**。远程命令从不自动重试。
- **并发与容量**：单 MCP 进程最多 4 个前台并发调用、16 条活动隧道（每条最多 64 并发连接）、16 个后台 SFTP 传输。跳板链最多 8 跳且始终禁用 Agent 转发。
- **长时间任务**：数分钟以上的构建或迁移应放进远端 `tmux` / `screen`，见 [`long-running.md`](../../skill/codex-hosts/references/long-running.md)。
- **只读联网工具的客户端确认**：`probe`、`batch_probe`、`sftp_stat`、`sftp_list`、`ssh_cli_help` 与 `ssh_cli_trace_check` 仍会建立连接并认证（可能触发硬件密钥触碰），如需 Codex 端也弹确认：

```toml
[mcp_servers.codex-hosts.tools.probe]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.batch_probe]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.sftp_stat]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.sftp_list]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.ssh_cli_help]
approval_mode = "prompt"

[mcp_servers.codex-hosts.tools.ssh_cli_trace_check]
approval_mode = "prompt"
```

</details>

<details>
<summary><strong>FIDO / 安全密钥、SSH Agent 与 CSV</strong></summary>

- **FIDO**：支持现有 OpenSSH `id_ecdsa_sk` / `id_ed25519_sk` Handle 直连（无需 Agent），应用内新建凭据使用 ECDSA-SK，私钥永不离开硬件设备。
- **SSH Agent**：委托给已在运行的 Windows OpenSSH Agent 或 Pageant，从不自行启动或修改服务。
- **CSV**：导入导出支持可选 `description` 与 JSON 数组格式 `tags` 列（如 `["prod","web"]`）。

</details>

## License

本项目使用 [Apache License 2.0](../../LICENSE)。
