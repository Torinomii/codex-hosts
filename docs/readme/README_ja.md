<h1 align="center">codex-hosts</h1>

<p align="center">保存したホストへ。資格情報は手元に。作業は Codex に。</p>

<p align="center">
  <a href="../../Cargo.toml"><img src="https://img.shields.io/static/v1?label=version&message=0.4.6&color=2563eb" alt="v0.4.6" /></a>
  <a href="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml"><img src="https://github.com/Torinomii/codex-hosts/actions/workflows/release.yml/badge.svg" alt="Build release" /></a>
  <a href="../../LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-D22128.svg" alt="Apache 2.0 ライセンス" /></a>
  <img src="https://img.shields.io/badge/Windows-10%2B-0078D4?logo=windows&logoColor=white" alt="Windows 10 以降" />
  <a href="https://linux.do/"><img src="https://img.shields.io/badge/LINUX-DO-FFB003" alt="LINUX DO Community" /></a>
</p>

<p align="center">
  <a href="../../README.md">English</a> · <a href="README_zh-CN.md">简体中文</a> · <a href="README_zh-TW.md">繁體中文</a> · <a href="README_ja.md">日本語</a>
</p>

<p align="center">
  <a href="https://github.com/Torinomii/codex-hosts/releases">ダウンロード</a> · <a href="#インストール">インストール</a> · <a href="#クイックスタート">クイックスタート</a> · <a href="#リリース履歴">リリース履歴</a> · <a href="#技術リファレンス">技術リファレンス</a>
</p>

Codex 向けの Windows SSH / Telnet ホスト管理ツール兼 MCP サーバーです。ホストをローカル、Bitwarden、1Password のいずれかに一度保存すれば、コマンド実行、SFTP ファイル転送、リモートポートのローカル転送、メモリ限定シークレットを使ったローカル実行を Codex に依頼できます。パスワード、鍵のパスフレーズ、FIDO PIN はローカルにとどまり、会話やツール引数には一切含まれません。

<p align="center">
  <img src="../../Main.png" alt="ローカル、Bitwarden、1Password のホストを表示した Codex Hosts メインウィンドウ" width="960" />
</p>

## 機能一覧

| 機能 | できること |
| --- | --- |
| ホスト管理 | 説明・タグ付きの SSH / Telnet ホスト（ネットワーク機器を含む）を保存し、検索、絞り込み、インポート／エクスポート、一括管理。 |
| 資格情報の保存先 | ログイン情報を Windows 資格情報マネージャー、Bitwarden のフォルダー、1Password の保管庫に保存。 |
| 認証方式 | パスワード、OpenSSH 秘密鍵、FIDO / YubiKey、Windows OpenSSH Agent、Pageant。 |
| リモートコマンド | コマンド実行、`stdin` の正確な送信、ユーザーを明示した `sudo` / `su`、並行・複数ホスト実行。 |
| ファイル転送（SFTP） | ネイティブ SFTP で任意サイズのファイル／ディレクトリツリーを転送。アトミック更新、再開、バックグラウンド実行、SHA-256 検証に対応。 |
| ポート転送 | 保存済みホストや踏み台チェーン経由でループバック専用の SSH ローカル転送を開始し、リモートサービスへローカルから接続。 |
| 接続と承認 | ホスト鍵検証、踏み台チェーン、任意の旧 SSH アルゴリズム対応、セッション保持設定、呼び出し前の任意 GUI 承認、既定オフの監査ログ。 |
| 一時シークレット | API Key や Token をプロセスメモリのみに保持し、ローカルプログラムの環境変数へ注入。 |

## 0.4.6 の主な変更点

- **ネットワーク機器モード**：スイッチ・ルーター・ファイアウォール向けに任意のシリアル SSH / Telnet CLI モードを追加。セッション再利用、自動ページ送り、行数上限付きログ取得、オフラインプレビュー対応の DCFOS 診断・設定補助に対応します。
- **旧 SSH アルゴリズムのオプトイン**：詳細設定にホスト単位の**旧 SSH アルゴリズム**スイッチを追加。古い機器が既定の最新アルゴリズムを拒否した際、アプリ内で確認ダイアログを表示します。
- **MCP 自動ホットリロードと省メモリ化**：`--mcp` がアイドル時に新しくビルドされたバイナリへ自動リロード（デスクトップ画面には再起動ボタンを表示）するほか、フォントのメモリマップ読み込み、GPU 負荷軽減、トレイ収納時のワーキングセット自動削減に対応しました。

## インストール

最も手早いのは Codex に依頼する方法です。次の内容を Codex に貼り付けてください。

```text
https://github.com/Torinomii/codex-hosts/releases/latest から最新版の codex-hosts をインストールし、.sha256 を検証してください。まず固定のインストール先フォルダーを私に尋ね、そこへ展開して pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage -NonInteractive -Install を実行し（既存の置き換え前に確認してから -ReplaceExisting を使用、シンボリックリンク失敗時はコピーにフォールバックしない）、パッケージ内の skill/codex-hosts/references/setup.md に従って MCP サーバーを登録してください。
```

Codex が最新 Release をダウンロード・検証して配置し、コンパイルなしで MCP サーバーを登録します。

| 方法 | 必要な環境 | 開始方法 |
| --- | --- | --- |
| Codex に依頼（推奨） | Codex + GitHub Release の環境 | 上のプロンプト |
| GitHub Release | 64 ビット Windows 10+、PowerShell 7.2+ | `install.cmd` または以下のコマンド |
| ソースからビルド | 上記 + Rust 1.92+、MSVC、Windows SDK | `scripts/install.cmd` または `scripts/install-local-skill.ps1` |

**手動でインストールする場合**は、まずパッケージをインストールし、次に MCP サーバーを登録します。

### 1. パッケージをインストール

[Releases ページ](https://github.com/Torinomii/codex-hosts/releases)から `codex-hosts-windows-x86_64.zip` をダウンロードし、`.sha256` と照合してから（`(Get-FileHash .\codex-hosts-windows-x86_64.zip).Hash`）、固定のディレクトリに展開して実行します。

```powershell
pwsh -NoProfile -File .\install-local-skill.ps1 -ReleasePackage
```

`install.cmd` のダブルクリックでも同じ対話式インストーラーが起動します。インストール済み Skill は展開先へのシンボリックリンクのため、**展開したディレクトリは移動しないでください**。

### 2. MCP サーバーを登録

`%USERPROFILE%\.codex\config.toml`（またはワークスペースの `.codex\config.toml`）に以下を追加し、`<user>` を Windows のアカウント名に置き換えます。

```toml
[mcp_servers.codex-hosts]
command = "C:\\Users\\<user>\\.codex\\skills\\codex-hosts\\bin\\codex-hosts.exe"
args = ["--mcp"]
startup_timeout_sec = 20
tool_timeout_sec = 86400
```

<details>
<summary><strong>ソースからビルド</strong></summary>

```powershell
git clone https://github.com/Torinomii/codex-hosts.git
cd codex-hosts
pwsh -NoProfile -File .\scripts\install-local-skill.ps1
```

スクリプトは PowerShell、Rust、MSVC、Windows SDK を確認し、ビルドやリンク作成の前に確認を求めます。置き換えられたパスは `.codex-hosts.backup-*` として残ります。手動ビルド時は `cargo build --locked --release --target x86_64-pc-windows-msvc --target-dir target` の後、`-SkipBuild` を付けてインストールしてください。シンボリックリンクを作成できない場合は開発者モードを有効にするか管理者権限の PowerShell を使います。

| オプション | 効果 |
| --- | --- |
| `-CodexHome <directory>` | `CODEX_HOME` / `%USERPROFILE%\.codex` の代わりに別の Codex ホームへインストール |
| `-NonInteractive -Build -Install` | 無人でビルドとインストール。以前のインストールを置き換えるには `-ReplaceExisting` を追加 |
| `-SkipBuild` / `-SkipInstall` | 既存のビルドを使用 / ビルドのみ |

</details>

## クイックスタート

### 1. ホストの保存先を選ぶ

`codex-hosts.exe` を開きます。ローカル保存はすぐに使えます。Bitwarden または 1Password を使う場合は、**資格情報サービス**から対象サービスの**設定を開始…**を選びます。

| 保存先 | 必要なもの | データの保存場所 |
| --- | --- | --- |
| ローカル（既定） | Windows 標準機能 | ホスト設定は `hosts.json`、保存したログインパスワードは Windows 資格情報マネージャー |
| Bitwarden | 公式 Bitwarden CLI（`bw.exe`）、bitwarden.com / bitwarden.eu / 独自サーバーのアカウント | 指定フォルダー内のログインアイテム |
| 1Password | 「設定 › 開発者 › 1Password CLI と連携」をオンにした 1Password デスクトップアプリ + `op.exe` | 指定保管庫内のログインアイテム（専用保管庫を推奨） |

<details>
<summary><strong>保存先の間でホストを移動・コピーする</strong></summary>

ホストを右クリックして**移動先**／**コピー先**を選ぶか、**一括管理 › 移動/コピー…**でローカル・Bitwarden・1Password 間に移行できます。パスワード、鍵パスフレーズ、sudo/su パスワード、ホスト鍵信頼、詳細設定も引き継がれ、名前や接続先の衝突時は**スキップ**（既定）・**上書き**・**両方残す**から選べます。

保管庫ホストの削除・移動時は Bitwarden のゴミ箱または 1Password のアーカイブへ移るため復元でき、保管庫側の同時変更は静かに上書きせず通知されます。

</details>

### 2. ホストを追加

**ホストを追加**を選び（保管庫設定済みなら保存先を選択）、エイリアス、アドレス、ポート、ユーザー名、プロトコル、認証方式を入力して保存します。

| 認証方式 | 内容 |
| --- | --- |
| パスワード | Windows 資格情報マネージャー、または Bitwarden / 1Password アイテムのパスワード |
| 鍵ファイル / ハードウェアキー | OpenSSH 秘密鍵ファイル、またはハードウェアキーの `*_sk` FIDO Handle |
| SSH Agent / Pageant | 起動中の Windows OpenSSH Agent または Pageant に読み込まれた ID |

### 3. Codex からホストを使う

保存したエイリアスと作業内容を伝えます。

```text
example に接続して hostname を実行して。
web-1 と web-2 のディスク使用量を確認して。
ローカルの ./dist を staging の /var/www/app にアップロードして。
dev-box の 3000 番ポートをローカルに転送して、ブラウザで開けるようにして。
```

Skill がホストを検索・検証・認証し、構造化された結果を返します。

## セキュリティ境界

| 制御 | 動作 |
| --- | --- |
| ログイン資格情報 | Windows 資格情報マネージャーまたは保管庫アイテムに保存し、設定・引数・コマンドライン・結果には含めません。FIDO PIN は保存しません。 |
| パスワードマネージャー | Bitwarden のマスターパスワードは `codex-hosts` でのみ入力し、1Password は 1Password アプリのみでロック解除します。 |
| ホストの身元 | 未知または変更された SSH ホスト鍵は、踏み台の各 Hop を含め毎回確認が必要です。 |
| 呼び出し承認 | ホストごとに任意の**Codex 呼び出しを毎回承認**を有効にすると、SSH コマンド・SFTP 転送・ポート転送を接続前に確認します（1 回限り、再利用不可）。 |
| sudo / su | 実行ユーザーは呼び出しごとに明示。保存パスワードの供給には個別の許可が必要です。 |
| 一時シークレット | プロセスメモリ限定・既定でフィールドごとの承認が必要。トレイアプリ終了時に消去されます。 |
| ローカル保存とログ | MCP は `hosts.json` の所有者が実行ユーザーまたは `BUILTIN\Administrators` であることを検証します（不一致時は `icacls /setowner` の修復手順を提示して拒否）。監査ログは既定オフで、秘密情報やコマンド入出力を一切記録しません。 |

> **Telnet は暗号化されません。** 資格情報・コマンド・出力が平文で送信されます。信頼できるネットワークのみで使用し、SSH を優先してください。

<details>
<summary><strong>資格情報キャッシュとセッション保持</strong></summary>

- **保管庫キャッシュ**：Bitwarden と 1Password のホスト情報およびログインパスワードは既定で 60 分間アイドルキャッシュされます（**資格情報サービス › ログイン情報のキャッシュ**で `0–1440` 分に設定または即時消去可能、`0` で無効）。Bitwarden が「毎回」設定の場合はログインパスワードをキャッシュしません。
- **SSH セッション保持**：ホストごとに**操作ごとに再認証する**（既存・インポート時の既定）、**Codex セッション中は保持する**（新規作成時の提案、終了・切断・`disconnect` で閉じる）、**アイドル後に切断する**から選べます。通常の Telnet ホストは毎回再認証します。
- **ネットワーク機器**：接続設定で**ネットワーク機器**を有効にすると、シリアル SSH / Telnet CLI モードに切り替わります（セッション保持を提案し、踏み台チェーンの最も厳しい設定が適用されます。解放は `disconnect` を使用）。コマンドは順次実行され既知のページ送りに対応し、自動昇格・保存・再送は行いません。`exec_stdin`、`exec_sudo`、`exec_su` は通常のシェルホスト専用です（詳細は [`tool-protocol.md`](../../skill/codex-hosts/references/tool-protocol.md)）。

</details>

<details>
<summary><strong>一時シークレット</strong></summary>

ホストのログインとは無関係な API Key や Token をプロセスメモリだけに保持し、Codex に値を返さずローカルプログラムの環境変数へ注入します。既定で全フィールドに承認が必要（アプリでフィールド単位／全体で切替可）で、Codex を再起動しても保持され、トレイアプリの終了・サインアウト・Windows 再起動でのみ消去されます。

詳細は [`temporary-secrets.md`](../../skill/codex-hosts/references/temporary-secrets.md) を参照してください。

</details>

## リリース履歴

<details>
<summary><strong>0.4.5 · ネイティブ SFTP、SSH ポート転送、任意監査ログ</strong></summary>

- **ネイティブ SFTP ファイル・ディレクトリ転送**：任意サイズのファイルおよび再帰ディレクトリ転送に対応。アトミックアップロード、再開（レジューム）、バックグラウンド転送管理、SHA-256 検証を備えます。
- **SSH ローカルポート転送**：保存済み SSH ホストと踏み台チェーン経由でループバック専用の TCP ポート転送を開始でき、MCP ツールとデスクトップの「ポート転送」ウィンドウの両方から操作できます。
- **統合履歴と任意監査ログ**：ホスト呼び出しと一時シークレット実行をまとめて確認できる「履歴イベント」パネル、および資格情報や入出力を一切記録しない既定オフの JSONL 監査／デバッグログを追加しました。

</details>

<details>
<summary><strong>0.4.4 · 複数ホストの保存先移行と再利用可能な一時シークレット</strong></summary>

- Windows 資格情報マネージャー、Bitwarden、1Password の間で複数ホストをまとめて移動・コピーできるようになりました。
- 保存した API Key や Token を Codex が複数回の実行で再利用でき、消去は一時シークレット画面からユーザー自身のみが行えます。

</details>

<details>
<summary><strong>0.4.0 · Bitwarden と 1Password のホスト</strong></summary>

- **Bitwarden ホスト：** 1 つのフォルダーのログインアイテムがホストになり、説明とタグは `codex-hosts:` カスタムフィールドに保存されます。使うたびに、指定した期間より古くない同期の後で公式 `bw` CLI がアイテムを読み直し、フォルダーで作成したホストはすぐにエイリアスで見つかります。
- **Bitwarden のロック解除：** 保管庫のロック解除を保つ期間を選択（毎回、アイドル時間、終了まで、ロックするまで）。bitwarden.com、bitwarden.eu、独自サーバー、新しいデバイスの確認に対応。
- **1Password ホスト：** 1 つの保管庫のログインアイテムがホストになり、公式 `op` CLI と 1Password デスクトップアプリ経由で読み取ります。設定時に `op.exe` を自動検索し、保管庫の作成もできます。
- **編集：** 保管庫ホストもローカルホストと同じエディターで作成、編集、削除できます。保管庫側で同時に変更された場合は上書きせずに知らせます。
- **Codex：** `list_hosts` が `credential_source` を返し、新しい `BITWARDEN_*` / `ONEPASSWORD_*` エラーコードでユーザーが行うべき操作を伝えます。sudo と su はアイテムから読んだパスワードを再利用します。

[変更を比較](https://github.com/Torinomii/codex-hosts/compare/v0.3.3...v0.4.0)

</details>

<details>
<summary><strong>0.3.3 · sudo / su、呼び出し承認、インストール手順</strong></summary>

- **sudo / su：** `exec_sudo` と `exec_su` が、明示したユーザーとして絶対パスのプログラムを正確な引数で実行。詳細設定の個別スイッチで保存パスワードの供給を許可し、オフでもパスワード不要の実行は可能です。
- **呼び出し承認：** ホストごとの任意スイッチで、疎通確認、ユーザー切り替え、バッチを含む各 SSH 呼び出しを接続前に確認。保持中の接続でも承認は再利用しません。
- **一時シークレット：** フィールドごとの承認スイッチ（初期状態でオン）と、すべてを切り替える全体スイッチ。保存や消去で待機中の実行を取り消します。
- **資格情報の安全性：** 保存パスワードはアカウントに紐づき、ログインを変更しても別アカウントのパスワードを引き継ぎません。
- **インストール：** Release とソースのどちらもシンボリックリンクのみでインストールし、環境確認とバックアップ付きの対話式スクリプトを使います。

[変更を比較](https://github.com/Torinomii/codex-hosts/compare/v0.3.2...v0.3.3)

</details>

<details>
<summary><strong>0.3.2 · Skill ディレクトリ全体のリンク</strong></summary>

- インストールされた `codex-hosts` Skill がソースの Skill ディレクトリ全体にリンクし、`SKILL.md`、`agents`、`references` をまとめて扱います。

[変更を比較](https://github.com/Torinomii/codex-hosts/compare/v0.3.1...v0.3.2)

</details>

<details>
<summary><strong>0.3.1 · MCP ツール、認証保持、接続の信頼性</strong></summary>

- **MCP サーバー：** `codex-hosts.exe --mcp` が stdio で Codex に応答し、すべてのツールにリスク注釈を付けます。従来のファイル経由のツールモードも引き続き動作します。
- **認証の保持：** ホストごとに、呼び出しごとの再認証、Codex セッション中の保持、アイドル後の切断を選択。
- **エディター：** 必須項目を表示し、「詳細」カードでホストごとの調整（チャネル数、タイムアウト、キープアライブ、リモート環境、Codex からの非表示、Telnet プロンプト）が可能に。
- Codex の呼び出しをキャンセルするとチャネルを閉じます。長時間の作業はリモートホストの `tmux` / `screen` で行います。
- Telnet ログイン、踏み台の後処理、アイドル計時の信頼性を改善。Release に SHA-256 チェックサムを同梱。

[変更を比較](https://github.com/Torinomii/codex-hosts/compare/v0.3.0...v0.3.1)

</details>

<details>
<summary><strong>0.3.0 · ホスト画面の再設計、説明とタグ</strong></summary>

- **説明とタグ：** メモやタグで検索・絞り込み。`list_hosts` が両方を返して `tags` で絞り込み、`exec` が `stdin` を受け付けます。
- **画面の再設計：** サイズ変更できるホスト一覧、グループ化されたホスト詳細、ステータスバーと通知、一括選択、ライト / ダークテーマ。

[変更を比較](https://github.com/Torinomii/codex-hosts/compare/v0.2.3...v0.3.0)

</details>

## 技術リファレンス

<details>
<summary><strong>MCP ツール（全 31 ツール）</strong></summary>

すべてのツールは `structuredContent` とテキストの両方で同一の JSON を返し、読み取り専用・冪等・コード実行／書き込みを区別する MCP リスク注釈を備えます。

| ツール | 用途 |
| --- | --- |
| `list_hosts` | 保存済みホストの非機密メタデータ、信頼状態、`credential_source`、`auth_persistence`、`require_call_approval`、sudo/su 権限の一覧 |
| `agent_identities`、`fido_identities` | 読み込み済み SSH Agent 鍵とローカル FIDO `*_sk` Handle の公開情報 |
| `probe`、`batch_probe` | ネットワーク機器はプロンプトを確認し、通常のホストは `hostname` を実行。SSH ホスト鍵も確認 |
| `exec`、`exec_stdin`、`exec_many`、`batch_exec` | 単一コマンド、標準入力付き実行、同一接続の複数コマンド、明示ホスト一覧への一括実行 |
| `exec_cli_config`、`ssh_cli_help`、`exec_cli_clear` | DCFOS NAT、VPN ヘルプ、単一対象のクリアをオフラインでプレビュー。実行時は接続先と踏み台の承認設定に従い、自動保存や再送は行わない |
| `ssh_cli_trace_check` | 単一の IPv4 と UDP のフィルターをオフラインで検証。任意の読み取りはデバッグとフィルター状態の確認のみで、パケット取得やトレース変更は行わない |
| `exec_sudo`、`exec_su` | 呼び出しごとに明示した `user` として絶対パスプログラムを正確な引数で実行 |
| `sftp_stat`、`sftp_list` | 読み取り専用のリモート SFTP メタデータ取得とディレクトリ一覧 |
| `upload_file`、`download_file`、`upload_dir`、`download_dir` | ネイティブ SFTP ストリーミング転送（アトミック更新、再開、除外パターン、`background:true` 対応） |
| `transfer_status`、`transfer_cancel` | バックグラウンド SFTP 転送の状態確認、完了待機（`wait_ms`）、キャンセル |
| `tunnel_start`、`tunnel_list`、`tunnel_stop` | ループバック専用（`127.0.0.1` / `::1`）の SSH ローカル TCP ポート転送を管理 |
| `disconnect` | 保持中の SSH およびネットワーク機器 Telnet セッションを切断し、関連するアクティブなトンネルを停止（バックグラウンド SFTP 転送は維持） |
| `open_host_editor` | 非機密情報を入力済みのエディターを開く、または報告されたホスト鍵を確認 |
| `temporary_secrets_open`、`_status`、`_run` | メモリ限定シークレットの宣言、準備状態の確認、信頼済みローカルプログラムの実行 |

詳細な仕様、承認、sudo/su 要件、SFTP、ポート転送、エラー復旧は [`SKILL.md`](../../skill/codex-hosts/SKILL.md) と各リファレンス（[approvals.md](../../skill/codex-hosts/references/approvals.md)、[sudo.md](../../skill/codex-hosts/references/sudo.md)、[su.md](../../skill/codex-hosts/references/su.md)、[file-transfer.md](../../skill/codex-hosts/references/file-transfer.md)、[port-forwarding.md](../../skill/codex-hosts/references/port-forwarding.md)）を参照してください。

</details>

<details>
<summary><strong>制限、タイムアウト、クライアント確認</strong></summary>

- **コマンド出力**：`exec`／`exec_stdin` 1 回あたり合計 **1 MiB**、`exec_many` およびバッチ全体で **8 MiB**（バッチは 1 台最大 **2 MiB**、JSON 全体 **8 MiB**）。切り捨ては `output_truncated` で確認でき、通常の Telnet は **1 MiB** で `OUTPUT_LIMIT` を返します。
- **タイムアウト**：既定は接続 **120 秒**・コマンド **10 分**（またはホスト詳細設定の値）、上限 24 時間。SFTP アイドルタイムアウトは **60 秒**。リモートコマンドは自動再試行しません。
- **並行数と上限**：MCP サーバー 1 インスタンスあたりフォアグラウンド同時実行 4 件、アクティブトンネル 16 本（各最大 64 ストリーム）、バックグラウンド SFTP 転送 16 件。踏み台は検証済み SSH 最大 8 Hop、Agent 転送は常に無効です。
- **長時間の作業**：数分を超えるジョブはリモート側の `tmux` / `screen` を使用してください（[`long-running.md`](../../skill/codex-hosts/references/long-running.md)）。
- **読み取り専用・外部接続ツールの確認設定**：`probe`、`batch_probe`、`sftp_stat`、`sftp_list`、`ssh_cli_help`、`ssh_cli_trace_check` も認証を行うためハードウェアキーのタッチが発生し得ます。Codex 側でも確認したい場合：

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
<summary><strong>FIDO / セキュリティキー、SSH Agent、CSV</strong></summary>

- **FIDO**：既存の OpenSSH `id_ecdsa_sk` / `id_ed25519_sk` Handle を Agent なしで直接利用でき、アプリで作成する資格情報は ECDSA-SK です。秘密鍵はハードウェアから出ません。
- **SSH Agent**：起動済みの Windows OpenSSH Agent または Pageant に委任し、サービスを起動・変更することはありません。
- **CSV**：インポート／エクスポートで任意の `description` 列と JSON 配列形式の `tags` 列（例：`["prod","web"]`）に対応します。

</details>

## License

本プロジェクトは [Apache License 2.0](../../LICENSE) の下で提供されます。
