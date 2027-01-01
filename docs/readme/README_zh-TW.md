<h1 align="center">codex-hosts</h1>

<p align="center">儲存主機，掌握憑據，讓 Codex 完成遠端任務。</p>

<p align="center">
  <a href="../../Cargo.toml"><img src="https://img.shields.io/static/v1?label=version&message=0.4.6&color=2563eb" alt="v0.4.6" /></a>
  <a href="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml"><img src="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml/badge.svg" alt="Build release" /></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-D22128.svg" alt="Apache 2.0 授權條款" /></a>
  <img src="https://img.shields.io/badge/Windows-10%2B-0078D4?logo=windows&logoColor=white" alt="Windows 10 或更新版本" />
  <a href="https://linux.do/"><img src="https://img.shields.io/badge/LINUX-DO-FFB003" alt="LINUX DO Community" /></a>
</p>

<p align="center">
  <a href="../../README.md">English</a> · <a href="README_zh-CN.md">简体中文</a> · <a href="README_zh-TW.md">繁體中文</a> · <a href="README_ja.md">日本語</a>
</p>

<p align="center">
  <a href="https://github.com/Torinomii/codex-hosts/releases">下載</a> · <a href="#安裝">安裝</a> · <a href="#快速上手">快速上手</a> · <a href="#版本記錄">版本記錄</a> · <a href="#技術參考">技術參考</a>
</p>

供 Codex 使用的 Windows SSH / Telnet 主機管理工具與 MCP 伺服器。只需儲存一次主機（本機、Bitwarden 或 1Password），就能讓 Codex 執行遠端命令、透過 SFTP 傳輸檔案、將遠端連接埠轉發到本機，或使用記憶體層級的臨時密碼執行本機程式。密碼、私鑰密碼片語與 FIDO PIN 始終留在本機，從不進入對話或工具參數。

<p align="center">
  <img src="../../Main.png" alt="顯示本機、Bitwarden 與 1Password 主機的 Codex Hosts 主視窗" width="960" />
</p>

## 功能概覽

| 能力 | 可以做什麼 |
| --- | --- |
| 主機管理 | 儲存帶備註與標籤的 SSH / Telnet 主機（含網路裝置），支援搜尋、篩選、匯入匯出與批次管理。 |
| 憑據存放 | 登入憑據可儲存在 Windows 認證管理員、Bitwarden 資料夾或 1Password 保管庫。 |
| 多種驗證 | 密碼、OpenSSH 私鑰、FIDO / YubiKey、Windows OpenSSH Agent 與 Pageant。 |
| 遠端命令 | 執行命令、傳入精確 `stdin`、以明確指定的使用者執行 `sudo` / `su`，或並行/批次執行。 |
| 檔案傳輸（SFTP） | 原生 SFTP 串流傳輸任意大小檔案與目錄樹，支援原子上傳、斷點續傳、背景任務與 SHA-256 驗證。 |
| 連接埠轉發 | 透過已儲存主機與跳板鏈開啟僅監聽回送位址的 SSH 本機連接埠轉發，方便本機存取遠端服務。 |
| 連線與審批 | 主機指紋驗證、跳板鏈、選用舊演算法 SSH 相容、選用工作階段保持、依主機開啟呼叫前審批，以及預設關閉的稽核日誌。 |
| 臨時密碼 | 將 API Key、Token 僅保存在行程記憶體中，並依欄位名稱注入本機程式的環境變數。 |

## 0.4.6 更新亮點

- **網路裝置模式**：為交換器、路由器與防火牆新增選用的序列 SSH / Telnet 命令列模式，支援工作階段重複使用、自動分頁、受限日誌取樣，以及預設離線預覽的 DCFOS 診斷與設定輔助。
- **舊版 SSH 演算法開關**：在進階設定中新增依主機啟用的**舊版 SSH 演算法**選項；當遠端舊裝置拒絕現代預設演算法時，應用程式會彈窗提示風險並由使用者確認是否開啟。
- **MCP 自動熱重載與低資源佔用**：`--mcp` 在閒置時自動熱重載新編譯版本（桌面視窗同步提示一鍵重新啟動載入新版本），同時透過唯讀記憶體對應字型、較低 GPU 佔用與系統匣自動收縮記憶體大幅降低常駐佔用。

## 安裝

最快的方式是讓 Codex 安裝。把以下內容貼給 Codex：

```text
從 https://github.com/Torinomii/codex-hosts/releases/latest 安裝最新版 codex-hosts 並驗證 .sha256。先問我要安裝到哪個固定目錄，解壓縮後執行 pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage -NonInteractive -Install（取代舊安裝前先問我再加 -ReplaceExisting，失敗時不要改用複製），再依套件內 skill/codex-hosts/references/setup.md 註冊 MCP 伺服器。
```

Codex 會下載並驗證最新 Release、安裝到你選擇的位置並註冊 MCP 伺服器，全程無需編譯。

| 方式 | 所需環境 | 入口 |
| --- | --- | --- |
| 讓 Codex 安裝（建議） | Codex + GitHub Release 環境 | 上方提示詞 |
| GitHub Release | 64 位元 Windows 10+、PowerShell 7.2+ | `install.cmd` 或下方命令 |
| 原始碼建置 | 上述環境，加 Rust 1.92+、MSVC 與 Windows SDK | `scripts/install.cmd` 或 `scripts/install-local-skill.ps1` |

若要**手動安裝**，請先安裝程式套件，再註冊 MCP 伺服器。

### 1. 安裝程式套件

從 [Releases 頁面](https://github.com/Torinomii/codex-hosts/releases)下載 `codex-hosts-windows-x86_64.zip`，核對 `.sha256`（`(Get-FileHash .\codex-hosts-windows-x86_64.zip).Hash`），解壓縮到固定目錄後執行：

```powershell
pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage
```

按兩下 `install.cmd` 會啟動同一個引導式安裝程式。**請勿移動解壓縮後的目錄**，因為已安裝的 Skill 是指向它的符號連結。

### 2. 註冊 MCP 伺服器

在 `%USERPROFILE%\.codex\config.toml`（或工作區的 `.codex\config.toml`）中加入以下內容，並將 `<user>` 替換為你的 Windows 帳戶名稱：

```toml
[mcp_servers.codex-hosts]
command = "C:\\Users\\<user>\\.codex\\skills\\codex-hosts\\bin\\codex-hosts.exe"
args = ["--mcp"]
startup_timeout_sec = 20
tool_timeout_sec = 86400
```

<details>
<summary><strong>從原始碼建置</strong></summary>

```powershell
git clone https://github.com/Torinomii/codex-hosts.git
cd codex-hosts
pwsh -NoProfile -File .\scripts\install-local-skill.ps1
```

指令碼會檢查 PowerShell、Rust、MSVC 與 Windows SDK，並在編譯與建立連結前徵求確認，被取代的路徑保留為 `.codex-hosts.backup-*`。手動建置時可先執行 `cargo build --locked --release --target x86_64-pc-windows-msvc --target-dir target`，再加 `-SkipBuild` 安裝。若無法建立符號連結，請開啟 Windows 開發人員模式或使用系統管理員 PowerShell。

| 參數 | 作用 |
| --- | --- |
| `-CodexHome <directory>` | 安裝到另一個 Codex 目錄，而非 `CODEX_HOME` / `%USERPROFILE%\.codex` |
| `-NonInteractive -Build -Install` | 無人值守建置並安裝；取代舊安裝需另加 `-ReplaceExisting` |
| `-SkipBuild` / `-SkipInstall` | 使用既有建置 / 只建置 |

</details>

## 快速上手

### 1. 選擇主機儲存位置

開啟 `codex-hosts.exe`，本機儲存開箱即用。若要使用 Bitwarden 或 1Password，請開啟**憑據服務**並選擇對應服務的**開始設定…**。

| 儲存位置 | 所需環境 | 資料存放處 |
| --- | --- | --- |
| 本機（預設） | Windows 內建 | 主機設定存於 `hosts.json`，已儲存登入密碼由 Windows 認證管理員保管 |
| Bitwarden | 官方 Bitwarden CLI（`bw.exe`）；bitwarden.com、bitwarden.eu 或自架帳戶 | 指定資料夾中的登入項目 |
| 1Password | 開啟「設定 › 開發者 › 與 1Password CLI 整合」的 1Password 桌面 App + `op.exe` | 指定保管庫中的登入項目（建議使用專用保管庫） |

<details>
<summary><strong>在儲存位置之間轉移或複製主機</strong></summary>

在主機上按右鍵選擇**轉移到** / **複製到**，或透過**批次管理 › 轉移/複製…**在本機、Bitwarden 與 1Password 之間批次遷移。密碼、金鑰密碼片語、sudo/su 密碼、主機指紋信任與進階設定會一併帶過去；發生名稱或目標衝突時可選擇**略過**（預設）、**覆蓋**或**保留兩者**。

刪除或移出保管庫主機時，Bitwarden 原項目會移至垃圾桶、1Password 原項目會封存以便還原；若保管庫中同時存在外部改動會提示衝突而不會靜默覆寫。

</details>

### 2. 新增主機

選擇**新增主機**，若已設定保管庫則選擇目標儲存位置，填寫別名、位址、連接埠、使用者名稱、協定與驗證方式後儲存。

| 驗證方式 | 說明 |
| --- | --- |
| 密碼 | 儲存在 Windows 認證管理員或 Bitwarden / 1Password 項目中的密碼 |
| 金鑰檔案 / 硬體金鑰 | OpenSSH 私鑰檔案或硬體金鑰 `*_sk` FIDO Handle |
| SSH Agent / Pageant | 已載入執行中 Windows OpenSSH Agent 或 Pageant 的身分 |

### 3. 讓 Codex 使用主機

直接告訴 Codex 已儲存的主機別名與任務：

```text
連線到 example 並執行 hostname。
檢查 web-1 與 web-2 的磁碟使用量。
把本機 ./dist 上傳到 staging 的 /var/www/app。
把 dev-box 上的 3000 連接埠轉發到本機，方便我在瀏覽器開啟。
```

Skill 會自動查詢主機、驗證指紋、完成驗證並回傳結構化結果。

## 安全界線

| 控制項 | 行為 |
| --- | --- |
| 登入憑據 | 儲存在 Windows 認證管理員或保管庫項目中，絕不出現在設定、工具參數、命令列或結果中；FIDO PIN 從不儲存。 |
| 密碼管理器 | Bitwarden 主密碼只在 `codex-hosts` 中輸入；1Password 僅在 1Password 桌面 App 中解鎖。 |
| 主機身分 | 未知或變更的 SSH 主機指紋需要使用者確認，跳板鏈每一跳均獨立驗證。 |
| 呼叫審批 | 依主機選用開啟**每次 Codex 呼叫前審批**，在連線前審閱 SSH 命令、SFTP 傳輸與連接埠轉發（單次有效、絕不重用）。 |
| sudo / su | 每次呼叫明確指定執行使用者；是否供給已儲存密碼由獨立開關控制。 |
| 臨時密碼 | 僅存於行程記憶體，每個欄位預設需審批，退出系統匣程式後清空。 |
| 儲存與日誌 | MCP 會驗證 `hosts.json` 擁有者為目前帳戶或 `BUILTIN\Administrators`（不符時拒絕啟動並提供 `icacls /setowner` 提示）；稽核日誌預設關閉，絕不記錄任何密碼、命令參數或輸入輸出。 |

> **Telnet 不提供加密。** 憑據、命令與輸出以明文傳輸，僅在可信網路中使用，優先選擇 SSH。

<details>
<summary><strong>憑據快取與工作階段保持</strong></summary>

- **保管庫快取**：Bitwarden 與 1Password 的主機資訊與登入密碼預設在記憶體中快取 60 分鐘閒置時間（可在**憑據服務 › 登入資訊快取**依服務設定 `0–1440` 分鐘或手動清除，設為 `0` 停用）。Bitwarden 在「每次調取」策略下不快取登入密碼。
- **SSH 工作階段保持**：每台主機可在**每次操作重新認證**（舊版與匯入主機預設）、**Codex 工作階段期間保持**（新建主機建議，退出/斷線/`disconnect` 時關閉）或**閒置後斷開**之間選擇。一般 Telnet 主機每次重新認證。
- **網路裝置**：在「連線」中開啟**網路裝置**後，主機切換為序列 SSH / Telnet 命令列模式（預設建議工作階段期間保持，跳板鏈仍遵循最嚴格策略，可用 `disconnect` 釋放）。命令依序執行並自動處理常見分頁，絕不自動提升權限、儲存或重送；`exec_stdin`、`exec_sudo`、`exec_su` 仍僅支援一般 Shell 主機（詳見 [`tool-protocol.md`](../../skill/codex-hosts/references/tool-protocol.md)）。

</details>

<details>
<summary><strong>臨時密碼</strong></summary>

`codex-hosts` 可在行程記憶體中保存與主機登入無關的 API Key、Token 等值，依欄位名稱注入 Codex 執行的本機程式環境變數而不暴露給模型。所有欄位預設需審批（可在視窗內依欄位或全域開關調整）。重新啟動 Codex 不會清除這些值，僅在退出系統匣程式、登出或重新啟動 Windows 時失效。

請見 [`temporary-secrets.md`](../../skill/codex-hosts/references/temporary-secrets.md)。

</details>

## 版本記錄

<details>
<summary><strong>0.4.5 · 原生 SFTP、SSH 連接埠轉發與選用稽核日誌</strong></summary>

- **原生 SFTP 檔案與目錄傳輸**：支援任意大小檔案與遞迴目錄串流傳輸，提供原子發布、斷點驗證續傳、背景傳輸池管理與全檔 SHA-256 驗證。
- **SSH 本機連接埠轉發**：透過已儲存 SSH 主機與跳板鏈將遠端服務安全轉發到本機回送位址，同時支援 MCP 工具與桌面端「連接埠轉發」視窗。
- **統一歷史與選用稽核日誌**：主視窗新增統一「歷史事件」面板集中檢視主機呼叫與臨時密碼執行，並新增預設關閉的 JSONL 稽核/除錯日誌（不記錄任何憑據或命令輸入輸出）。

</details>

<details>
<summary><strong>0.4.4 · 多主機跨庫遷移與可重複使用的臨時密碼</strong></summary>

- 支援在 Windows 認證管理員、Bitwarden 與 1Password 之間一次移動或複製多台主機。
- Codex 可跨次重複使用已儲存的 API Key 與 Token；只有使用者可在臨時密碼視窗手動清除。

</details>

<details>
<summary><strong>0.4.0 · Bitwarden 與 1Password 主機</strong></summary>

- **Bitwarden 主機：** 一個資料夾中的登入項目即主機，備註與標籤存於 `codex-hosts:` 自訂欄位。每次使用前，官方 `bw` CLI 在不超過所選時限的同步之後重新讀取項目；在資料夾中新建的主機可立即依別名找到。
- **Bitwarden 解鎖：** 可選擇保管庫保持解鎖的時長（每次調取、閒置時間、直到退出、直到鎖定）。支援 bitwarden.com、bitwarden.eu、自架伺服器與新裝置驗證。
- **1Password 主機：** 一個保管庫中的登入項目即主機，透過官方 `op` CLI 與 1Password 桌面 App 讀取。設定時自動尋找 `op.exe`，也可新建保管庫。
- **編輯：** 保管庫主機與本地主機使用同一個編輯器新增、編輯與刪除；若保管庫中同時有改動，會提示而不覆寫。
- **Codex：** `list_hosts` 回傳 `credential_source`，新增的 `BITWARDEN_*` / `ONEPASSWORD_*` 錯誤碼說明使用者需要做什麼。sudo 與 su 重用從項目讀取的密碼。

[查看版本差異](https://github.com/Torinomii/codex-hosts/compare/v0.3.3...v0.4.0)

</details>

<details>
<summary><strong>0.3.3 · sudo / su、呼叫審批與引導安裝</strong></summary>

- **sudo / su：** `exec_sudo` 與 `exec_su` 以明確指定的使用者執行絕對路徑程式與原樣參數。進階設定中的獨立開關授權供給儲存的密碼；關閉時仍可免密執行。
- **呼叫審批：** 選用的依主機開關會在每次 SSH 呼叫（包括探測、切換使用者與批次）連線前審閱。保持的連線也不會重用審批。
- **臨時秘密：** 每個欄位有自己的審批開關，預設開啟；視窗層級開關可一次設定全部欄位。儲存或清除欄位會撤銷等待中的執行。
- **憑據安全：** 儲存的密碼與帳戶綁定；更換登入帳戶絕不會把另一帳戶的密碼交出。
- **安裝：** Release 與原始碼安裝都只使用符號連結，透過具環境檢查與備份的分步指令碼完成。

[查看版本差異](https://github.com/Torinomii/codex-hosts/compare/v0.3.2...v0.3.3)

</details>

<details>
<summary><strong>0.3.2 · 完整 Skill 目錄連結</strong></summary>

- 已安裝的 `codex-hosts` Skill 連結到整個來源 Skill 目錄，`SKILL.md`、`agents` 與 `references` 保持在一起。

[查看版本差異](https://github.com/Torinomii/codex-hosts/compare/v0.3.1...v0.3.2)

</details>

<details>
<summary><strong>0.3.1 · MCP 工具、認證保持與連線可靠性</strong></summary>

- **MCP 伺服器：** `codex-hosts.exe --mcp` 透過 stdio 為 Codex 提供服務，所有工具都帶風險註解。舊的檔案式工具模式繼續可用。
- **認證保持：** 每台主機可選擇每次呼叫重新認證、在 Codex 工作階段期間保持，或閒置後斷開。
- **編輯器：** 標示必填項；「進階」卡片提供依主機的調校（通道數、逾時、keepalive、遠端環境、對 Codex 隱藏、Telnet 提示字元）。
- 取消 Codex 呼叫會關閉通道；長時間工作應放在遠端主機的 `tmux` / `screen` 中。
- 改進 Telnet 登入、跳板清理與閒置計時的可靠性；Release 附帶 SHA-256 檢查碼。

[查看版本差異](https://github.com/Torinomii/codex-hosts/compare/v0.3.0...v0.3.1)

</details>

<details>
<summary><strong>0.3.0 · 主機介面重新設計、備註與標籤</strong></summary>

- **備註與標籤：** 依備註或標籤搜尋、篩選；`list_hosts` 回傳這兩項並支援 `tags` 篩選，`exec` 接受 `stdin`。
- **介面重新設計：** 可調整大小的主機清單、分組的主機詳情、狀態列與通知、批次選取，以及淺色與深色主題。

[查看版本差異](https://github.com/Torinomii/codex-hosts/compare/v0.2.3...v0.3.0)

</details>

## 技術參考

<details>
<summary><strong>MCP 工具（共 31 個）</strong></summary>

每個工具皆以 `structuredContent` 與文字回傳相同的 JSON，並帶有區分唯讀、冪等與執行/寫入操作的 MCP 風險註解。

| 工具 | 用途 |
| --- | --- |
| `list_hosts` | 列出已儲存主機的非敏感中繼資料、信任狀態、`credential_source`、`auth_persistence`、`require_call_approval` 及 sudo/su 權限 |
| `agent_identities`、`fido_identities` | 檢視已載入 SSH Agent 金鑰及本機 FIDO `*_sk` Handle 的公開資訊 |
| `probe`、`batch_probe` | 網路裝置檢查提示字元，一般主機執行 `hostname`，並檢查 SSH 主機指紋 |
| `exec`、`exec_stdin`、`exec_many`、`batch_exec` | 執行單條、帶精確 stdin、同連線多命令或明確多主機命令 |
| `exec_cli_config`、`ssh_cli_help`、`exec_cli_clear` | 預設離線預覽 DCFOS NAT、VPN 說明或單一目標清理；執行時遵循主機及跳板的呼叫審批設定，不會自動儲存或重送 |
| `ssh_cli_trace_check` | 離線檢查單一 IPv4 和 UDP 篩選條件；可選唯讀核對除錯及篩選器狀態，不擷取封包或更改追蹤設定 |
| `exec_sudo`、`exec_su` | 以每次呼叫明確指定的 `user` 執行絕對路徑程式與原樣參數 |
| `sftp_stat`、`sftp_list` | 唯讀查詢遠端 SFTP 檔案中繼資料與目錄清單 |
| `upload_file`、`download_file`、`upload_dir`、`download_dir` | 原生 SFTP 串流檔案/目錄傳輸，支援原子發布、續傳、排除規則與 `background:true` |
| `transfer_status`、`transfer_cancel` | 查詢、長輪詢等待（`wait_ms`）或取消背景 SFTP 傳輸 |
| `tunnel_start`、`tunnel_list`、`tunnel_stop` | 管理僅監聽回送位址（`127.0.0.1` / `::1`）的 SSH 本機連接埠轉發 |
| `disconnect` | 斷開保持的 SSH 與網路裝置 Telnet 工作階段，並停止符合的活動通道（不取消背景 SFTP 傳輸） |
| `open_host_editor` | 開啟預填非敏感欄位的主機編輯器，或確認回報的主機指紋 |
| `temporary_secrets_open`、`_status`、`_run` | 宣告、檢查並使用記憶體層級的臨時密碼執行受信任的本機程式 |

完整參數協定、審批流程、sudo/su 需求、SFTP、連接埠轉發與錯誤復原請見 [`SKILL.md`](../../skill/codex-hosts/SKILL.md) 與參考文件（[approvals.md](../../skill/codex-hosts/references/approvals.md)、[sudo.md](../../skill/codex-hosts/references/sudo.md)、[su.md](../../skill/codex-hosts/references/su.md)、[file-transfer.md](../../skill/codex-hosts/references/file-transfer.md)、[port-forwarding.md](../../skill/codex-hosts/references/port-forwarding.md)）。

</details>

<details>
<summary><strong>限制、逾時與用戶端確認</strong></summary>

- **命令輸出**：單次 `exec`/`exec_stdin` 合計最多擷取 **1 MiB**；`exec_many` 或批次呼叫共用 **8 MiB**（批次單機上限 **2 MiB**、整包 JSON 上限 **8 MiB**），可透過 `output_truncated` 判斷是否截斷；一般 Telnet 達 **1 MiB** 回傳 `OUTPUT_LIMIT`。
- **逾時**：預設連線 **120 秒**、命令 **10 分鐘**（或採用主機進階預設值），單次上限 24 小時；SFTP 閒置逾時 **60 秒**。遠端命令從不自動重試。
- **並行與容量**：單 MCP 行程最多 4 個前景並行呼叫、16 條活動通道（每條最多 64 並行連線）、16 個背景 SFTP 傳輸。跳板鏈最多 8 跳且始終停用 Agent 轉送。
- **長時間任務**：數分鐘以上的建置或遷移應放進遠端 `tmux` / `screen`，見 [`long-running.md`](../../skill/codex-hosts/references/long-running.md)。
- **唯讀連網工具的用戶端確認**：`probe`、`batch_probe`、`sftp_stat`、`sftp_list`、`ssh_cli_help` 與 `ssh_cli_trace_check` 仍會建立連線並驗證（可能觸發硬體金鑰觸碰），如需 Codex 端也彈出確認：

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
<summary><strong>FIDO / 安全金鑰、SSH Agent 與 CSV</strong></summary>

- **FIDO**：支援既有 OpenSSH `id_ecdsa_sk` / `id_ed25519_sk` Handle 直連（無需 Agent），應用程式內新建憑據使用 ECDSA-SK，私鑰永不離開硬體裝置。
- **SSH Agent**：委派給已在執行的 Windows OpenSSH Agent 或 Pageant，從不自行啟動或修改服務。
- **CSV**：匯入匯出支援選用 `description` 與 JSON 陣列格式 `tags` 欄位（如 `["prod","web"]`）。

</details>

## License

本專案使用 [Apache License 2.0](../../LICENSE)。
