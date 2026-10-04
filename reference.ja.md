# vsix-supply-chain-scan リファレンス

[English](reference.md) | 日本語

## 目的

後段の Agent のためのトリアージツール。最終判定はしない。少しでも怪しければフラグを立て (高 recall)、監査した拡張ごとに調査資料 (展開済みパッケージ本体、インストール済みに対する変更ファイル、GitHub URL、`hints`) を出し、静的検査では判断できない部分を Agent が調査できるようにする。verdict は優先度を示す。証明ではない。

## モード

- (デフォルト) インストール元チャンネルで更新のある拡張を監査。
- `<publisher.name> [...]` 指定した拡張を更新有無に関わらず監査。
- `--all` 全インストール拡張を監査し、ディスク上のファイルをレジストリ版と比較 (ローカル改竄や既設汚染の検出)。低速。
- `-v` finding の detail と進捗。

更新検出は VS Code が提示するものに合わせるので、**Marketplace** だけを見る。インストール元の**チャンネル**を尊重し (stable に pre-release を更新扱いしない)、インストール済みの **VS Code バージョン**も見る (`engines.vscode` がそれを超える版は更新としない)。Marketplace の取得に失敗したときは更新の有無を不明 (`"update": null`) とし、`fetch_failed` の warn で再実行を促す。更新なしとは報告しない。**無効化**された拡張 (VS Code の state DB から取得) はスイープでスキップする。名前で指定すれば監査する。

ダウンロードはインストール済みの**ターゲットプラットフォーム** (例: `darwin-arm64`。VS Code のインストールメタデータから取得) に従う。プラットフォーム別拡張は同一バージョンでプラットフォームごとに別パッケージを公開しているので、別プラットフォーム版と比較すると偽の整合性 finding が出る。Marketplace の version エントリと Open VSX のビルドではそのプラットフォーム向けを選択し、該当がなければ同じバージョンのプラットフォーム非依存のパッケージにフォールバックする。別のプラットフォームのビルドは使わず、該当するものがなければ `version_unlisted` (info) を出して比較はしない。GitHub release のアセットは、自身の manifest に書かれた拡張、バージョン、プラットフォームがすべて一致するものだけを使う。別のバージョンで代用することはない。

## 取得元

- **Marketplace**：VS Code がインストールするパッケージ。更新差分とローカル改竄の検査はこれと比較する。
- **Open VSX**：独立したパッケージとして監査する。盗まれたパブリッシャートークンで Open VSX だけに Release を公開した侵害の事例があり、乗っ取りの初期兆候になるため。Marketplace の監査対象と同じバージョンを Open VSX が公開していればその版をバイト単位で比較し (`cross_source`)、公開していなければインストール元チャンネルでの Open VSX 自身の最新版を監査する (`version_unlisted` info)。payload が Marketplace 版と異なるときは内容もスキャンし、その finding には `source: "openvsx"` と title 先頭の `Open VSX:` が付く。Marketplace に載っておらず、その最新版より新しいバージョンが Open VSX だけにあればフラグを立て (`openvsx_only_version`)、更新がなくても監査する。
- **GitHub**：そのバージョンの Release の `.vsix`、なければ tag (Release を作らず tag だけを打つリポジトリが多い) を照合に使う。1 つのリポジトリが複数の拡張を公開することがあり、アセット名のプラットフォームの書き方もまちまち (`macOS-arm64`、`osx-arm64`、`darwin-arm64`) なので、各 `.vsix` の `extension.vsixmanifest` の `<Identity>` を HTTP Range で読み、拡張 ID、バージョン、ターゲットプラットフォームがすべて一致するアセットだけを比較する。

比較の対象は VS Code が実際にインストールするファイルである。アーカイブ内で `^extension` に一致するエントリ (末尾にスラッシュがないので、`extension.vsixmanifest` は `.vsixmanifest` として置かれる) を、バイナリを含む全種類のファイルについて比較する。ルートの `package.json` は、VS Code がインストール時に加える `__metadata` を除いて JSON として比較する。

## verdict (安全判定ではなく優先度)

- `CRITICAL`：確証あり。整合性不一致 (署名マニフェスト ≠ バイト列、または公開 SHA-256 ≠ DL)、または隠蔽ペイロード (不可視 Unicode 連続ラン ≥ 8)。
- `FLAGGED`：疑わしい。要調査。
- `CLEAR`：フラグなし。低優先度。安全とは言えない (静的検査は限界)。`verified` バッジやレジストリ存在は加点しない。

## 脅威モデルとチェック

| 事例 (2024-2026) | 手口 | チェック |
| --- | --- | --- |
| GlassWorm | 不可視 Unicode ペイロード、ネイティブバイナリのドロッパー | `hidden_payload`, `native_binary` |
| GlassWASM | WebAssembly モジュールに隠したペイロード | `native_binary` |
| GlassWorm の Release すり替え | レジストリ VSIX ≠ ソース Release | `release_mismatch` |
| Open VSX トークン悪用 / 再公開 | バイト改変・再公開・Open VSX だけへの Release 公開 | `integrity_mismatch`, `publisher_changed`, `openvsx_only_version` |
| Release の取り下げ | マルウェア報告を受けて取り下げられたバージョン | `version_unlisted` |
| ETHcode | PR 経由の悪性依存 | `dependency_added`, `credential_access` |
| Shai-Hulud | `postinstall` が任意コード実行 | `install_hook` |
| WhiteCobra | 同一性偽装、難読化スティーラー | `publisher_changed`, `obfuscated_code` |
| ローカル改竄 | インストール後にディスク上を改変、または実行可能ファイルを追加 | `local_modified`, `local_extra` |
| 既知の悪性 | VS Code の同期ブロックリストが該当 | `flagged_malicious` |

## チェック

| check | severity | 契機 |
| --- | --- | --- |
| `flagged_malicious` | critical | VS Code が同期する悪性拡張ブロックリストに載っている |
| `integrity_mismatch` | critical | 署名マニフェストのダイジェスト ≠ VSIX バイト列、または Open VSX 公開 SHA-256 ≠ DL |
| `hidden_payload` | critical (ラン ≥ 8) / warn (≥ 4) | 不可視コードポイントの連続ラン (偶発的な絵文字はラン 1 で無視) |
| `obfuscated_code` | warn | 変更ファイルで `eval`/`Function` が `atob`/`fromCharCode`/`codePointAt` の近傍 |
| `native_binary` | warn (新規追加) / info (変更、または既存) | 同梱の `.node/.dll/.dylib/.so/.exe/.wasm`、または Mach-O / ELF / PE / WebAssembly のヘッダを持つファイル |
| `install_hook` | warn / info | npm `preinstall`/`install`/`postinstall` (危険な本体・新規追加・危険な依存フック → warn) |
| `publisher_changed` | warn | installed publisher GUID ≠ Marketplace |
| `repository_changed` | warn | repo URL がインストール時と相違 |
| `dependency_added` | warn | `package.json` 依存の新規追加 |
| `release_mismatch` | warn | GitHub release のうち、この拡張のビルドである `.vsix` が、レジストリ payload といずれかのファイルで相違。asset は `extension.vsixmanifest` の拡張 ID、バージョン、ターゲットプラットフォームで選ぶ (HTTP Range で manifest だけを読む) |
| `local_modified` | warn / info | ディスク上 installed が同じバージョンのレジストリ版と相違 / 一致。全ファイルが対象 (`--all`・id 指定)。detail に変更と欠落の件数 |
| `local_extra` | warn / info | ディスクにだけあるファイル。レジストリ版にないディレクトリ単位でまとめて示す。実行可能な形式 (コード、`.pyc` を含むスクリプト、バイナリ、shebang 付き) のものはレジストリの署名の対象外で、拡張が実行時にダウンロードして展開したランタイムや投下されたペイロードがこれに当たる (warn)。それ以外は拡張が自分のディレクトリに書くキャッシュなど (info) |
| `credential_access` | warn | 変更ファイルが `.npmrc`/`id_rsa`/`*_TOKEN` を読む |
| `removed_from_registry` | warn | Marketplace/Open VSX に無い |
| `version_unlisted` | warn (Marketplace) / info (Open VSX、またはプラットフォームのビルドがない) | インストール済みのバージョンが Marketplace から消えている (マルウェア報告の後に取り下げられることが多い) / Open VSX がそのバージョンを公開しておらず、代わりに Open VSX 自身の最新版を監査した / Marketplace はそのバージョンを載せているが、インストール済みのプラットフォーム向けのビルドもプラットフォーム非依存のビルドもないので、比較しなかった |
| `openvsx_only_version` | warn | Marketplace に載っていないバージョンが Open VSX にあり、Marketplace の最新版より新しい |
| `fetch_failed` | warn | Marketplace/Open VSX の照会または取得の失敗 (メタデータ・VSIX・署名・チェックサム)。失敗を資産の欠落としては報告しない。`hint` に再試行の方法 |
| `github_unchecked` | info | GitHub との照合を完了できなかった (API の上限、通信の失敗、release asset を読めない)。repository のない拡張と同じく verdict は上げない。`hint` に照合を済ませる `gh` コマンド |
| `unsigned` | warn | 署名が無い |
| `signature_ok` / `checksum_ok` / `cross_source` / `diff_clean` / `network_or_process` / `bidi_control` / `size_jump` / `update_available` / `github_release` / `signature_unverified` / `disabled` | info | 証跡・文脈 (`disabled` は無効化拡張を名前指定した時のみ) |

## 署名検証のスコープ

全ファイルの SHA-256 (とパッケージ封印) を再計算して署名済み `.signature.manifest` と照合する (= 改竄検出)。Open VSX の公開 SHA-256 も照合し、CMS の署名者名を `openssl` で抽出する。Microsoft / Open VSX のルートまでの完全な X.509 チェーン検証は範囲外なので、`signature_ok` は「バイト列が署名対象と一致」を意味し「署名者が Microsoft であると証明できた」ではない。(Marketplace のマニフェストキーは、アーカイブに格納されたままのエントリ名を base64 にしたもので、デコードしたバイト列のまま照合する。ダイジェストは `digests.sha256` の下。)

## 出力

`<work_dir>/report.json` に、展開済み本体と同じ場所へ書き出す:

```jsonc
{
  "generated": "ISO-8601", "count": N, "disabled_skipped": N, "work_dir": "/.../vsix-supply-chain-scan-<ts>",
  "results": [{
    "id", "installed", "channel": "stable|pre-release", "latest",
    "update": bool | null,  // null: Marketplace の取得に失敗し、更新の有無が不明
    "audited": bool, "verdict": "CRITICAL|FLAGGED|CLEAR",
    "marketplace": {available,latest,verified,publisher_id,error},
    "openvsx":     {available,latest,verified,publisher_id,error},
    "findings": [{check,severity,title,detail?,path?,source?}],
    "artifacts": {installed_dir, marketplace{vsix,extracted},
                  openvsx{vsix,extracted,changed_files[]?},  // changed_files: Open VSX 版と installed の差分
                  github_repo, github_release_url, github_release{vsix,extracted},
                  github_tag{tag,sha,url},  // Release のない tag
                  changed_files[]},  // バイナリを含む全種類のファイル。レジストリ版との比較では、
                                     // 変更されたファイルとディスクにだけある実行可能ファイル
    "hints": ["..."]
  }]
}
```

results は CRITICAL → FLAGGED → CLEAR の順に、findings は重大度の高い順に並ぶ。`artifacts`/`hints` は監査した拡張に付く。`hints` には、そのバージョンに問題が報告されていないか、最新のサプライチェーン攻撃手法は何かを Web 検索するよう促すものを含む。判断前に最新の外部情報を取り込むこと。

## ネットワークと sandbox

HTTP はすべて Python `urllib` なので OS sandbox 下で `curl` 権限ゲートに触れず動く。TLS は OpenSSL の CA バンドル。urllib はすべての要求に `Connection: close` を付けるので、サーバは応答の直後に接続を閉じる。経路によっては (sandbox の proxy など)、このとき応答の末尾が捨てられて `IncompleteRead` になる。エンジンはこのヘッダを送らずに HTTP/1.1 の持続接続を使い、応答の終わりを Content-Length か chunked の区切りで判断する。一時的な失敗は上限付きの backoff でリトライし、パッケージのダウンロードは HTTP Range で受信済みの位置から再開する (Marketplace CDN、Open VSX、GitHub release のホストはいずれも Range に応答する)。

GitHub は未認証 (API は 1 時間に 60 回まで)。Release が 1 ページ目にあれば 1 バージョンにつき 1 回、tag 一覧にフォールバックすると最大 3 回使う。release asset の manifest を読む要求は asset のホストに行くので、API の回数には数えられない。上限に達すると、照合できなかった拡張にリセット時刻つきの `github_unchecked` を付け、その数を集計行に出す。`hints` の `gh` コマンドは gh のログイン情報を使うので、エンジンの未認証の上限とは別に数えられる。

DL したパッケージは `<work_dir>` に保存して展開 (sandbox 書込可。`zipfile` が zip-slip を防ぐ)。`~/.vscode/extensions` は読み取り専用。
