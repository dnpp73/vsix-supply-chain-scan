[English](README.md) | 日本語

# vsix-supply-chain-scan

<p align="center">
  <a href="img/demo1_ja.png"><img src="img/demo1_ja.png" alt="拡張を監査して調査する様子" width="49%"></a>
  <a href="img/demo2_ja.png"><img src="img/demo2_ja.png" alt="拡張ごとの verdict が並ぶトリアージ結果" width="49%"></a>
</p>

インストール済みの VS Code 拡張をサプライチェーン改竄の観点でトリアージし、調査をする Claude Code skill です。

## なぜ

2024〜2026 年に VS Code 拡張と Open VSX を狙った攻撃が相次ぎました。**GlassWorm** (不可視 Unicode ペイロード、ネイティブバイナリのドロッパー、自己増殖ワーム)、**WhiteCobra**、**ETHcode** (PR 経由の悪性依存)、**Shai-Hulud** (`postinstall` ワーム)、Open VSX トークン漏洩、そして "verified" バッジは完全性の証明ではないという実証などです。

## 何をするか

各インストール拡張について、VS Code が提示する更新 (インストール元の stable/pre-release チャンネルで、かつインストール済み VS Code バージョンと互換なもの) を確認します。このとき、無効化された拡張はスキップします。更新のある拡張は候補パッケージを DL して展開し、調査資料を作ります。

- **整合性**：全ファイルの SHA-256 を署名マニフェストと再照合 (Marketplace と Open VSX)、公開チェックサムも確認。
- **素性**：publisher GUID 変更、リポジトリ変更、削除、取り下げられたバージョン、Open VSX にしかないバージョン、VS Code の悪性拡張ブロックリスト。
- **一貫性**：Marketplace 対 Open VSX 対 GitHub Release。
- **コード**：不可視 Unicode ペイロード、ネイティブバイナリ、install hook、難読化、依存追加、インストール済みとの差分。

少しでも怪しければフラグを立て、優先度の verdict (`CRITICAL` / `FLAGGED` / `CLEAR`) を、展開パス、変更ファイル、調査ヒント (そのバージョンの報告済み問題や最新の攻撃手法を Web 検索するよう促すものを含む) とともに報告します。報告された内容を Agent が精査することで、静的検査では判断できない部分を補完します。

## インストール

```sh
# 個人用 (全プロジェクト)
git clone https://github.com/dnpp73/vsix-supply-chain-scan ~/.claude/skills/vsix-supply-chain-scan

# または プロジェクトごと
git clone https://github.com/dnpp73/vsix-supply-chain-scan <project>/.claude/skills/vsix-supply-chain-scan
```

ディレクトリ名はリポジトリ名 `vsix-supply-chain-scan`、スラッシュコマンドは `/vsix-supply-chain-scan` (`SKILL.md` の `name`) です。

## 使い方

```
# 更新のある拡張を監査
/vsix-supply-chain-scan

# 指定した拡張を監査
/vsix-supply-chain-scan ms-python.python eamodio.gitlens

# 全インストール拡張を監査 (低速。ローカル改竄も検査)
/vsix-supply-chain-scan --all
```

`-v` で finding の detail と進捗。エンジンは `<work_dir>/report.json` を書き、DL したパッケージを `<work_dir>` に展開します (パスは最終行に表示)。

## 必要なもの

`uv` (Python 3.11 以上、標準ライブラリのみ、サードパーティ依存なし) と、任意で `openssl` (署名者名用)。HTTP は Python の `urllib` を使うので、Claude Code の sandbox 下でも `curl` プロンプトなしに動きます。

## 仕組み

チェック、verdict、出力スキーマ、署名検証のスコープは **[reference.ja.md](reference.ja.md)** / **[reference.md](reference.md)** を参照してください。

## 開発

```sh
./tests/run.sh    # オフライン単体テスト (ネットワーク不要)
```

レイアウト:

```
vsix-supply-chain-scan/
├── SKILL.md
├── vsix-supply-chain-scan.sh   # 事前チェック後にエンジンを起動
├── README.md / README.ja.md
├── reference.md / reference.ja.md
├── scripts/
│   ├── cli.py                # エントリ: argparse・モード・描画
│   ├── audit.py              # 拡張ごとの統括 + スイープ
│   ├── checks.py             # コンテンツ走査
│   ├── package.py            # VSIX 取得・展開・ハッシュ・署名
│   ├── registry.py           # Marketplace / Open VSX / GitHub
│   ├── inventory.py          # インストール済み拡張
│   └── models.py             # Finding / verdict / Result
└── tests/                    # オフライン単体テスト
```
