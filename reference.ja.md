# vsix-supply-chain-scan リファレンス

[English](reference.md) | 日本語

## 目的

後段の Agent のためのトリアージツール。最終判定はしない。少しでも怪しければフラグを立て (高 recall)、監査した拡張ごとに調査資料 (展開済みパッケージ本体、インストール済みに対する変更ファイル、GitHub URL、`hints`) を出し、静的検査では判断できない部分を Agent が調査できるようにする。verdict は優先度を示す。証明ではない。

## モード

- (デフォルト) インストール元チャンネルで更新のある拡張を監査。
- `<publisher.name> [...]` 指定した拡張を更新有無に関わらず監査。
- `--all` 全インストール拡張を監査し、ディスク上のファイルをレジストリ版と比較 (ローカル改竄や既設汚染の検出)。低速。
- `-v` finding の detail と進捗。

更新検出は VS Code が提示するものに合わせる。インストール元の**チャンネル**を尊重し (stable に pre-release を更新扱いしない)、インストール済みの **VS Code バージョン**も見る (`engines.vscode` がそれを超える版は更新としない)。**無効化**された拡張 (VS Code の state DB から取得) はスイープでスキップする。名前で指定すれば監査する。

ダウンロードはインストール済みの**ターゲットプラットフォーム** (例: `darwin-arm64`。VS Code のインストールメタデータから取得) に従う。プラットフォーム別拡張は同一バージョンでプラットフォームごとに別パッケージを公開しているので、別プラットフォーム版と比較すると偽の整合性 finding が出る。Marketplace の version エントリ、Open VSX のエンドポイント、GitHub release のアセットのいずれでもそのプラットフォーム向けを選択し、該当がなければプラットフォーム非依存のパッケージにフォールバックする。

## verdict (安全判定ではなく優先度)

- `CRITICAL`：確証あり。整合性不一致 (署名マニフェスト ≠ バイト列、または公開 SHA-256 ≠ DL)、または隠蔽ペイロード (不可視 Unicode 連続ラン ≥ 8)。
- `FLAGGED`：疑わしい。要調査。
- `CLEAR`：フラグなし。低優先度。安全とは言えない (静的検査は限界)。`verified` バッジやレジストリ存在は加点しない。

## 脅威モデルとチェック

| 事例 (2024-2026) | 手口 | チェック |
| --- | --- | --- |
| GlassWorm | 不可視 Unicode ペイロード、ネイティブバイナリのドロッパー | `hidden_payload`, `native_binary` |
| GlassWorm の Release すり替え | レジストリ VSIX ≠ ソース Release | `release_mismatch` |
| Open VSX トークン悪用 / 再公開 | バイト改変・再公開 | `integrity_mismatch`, `publisher_changed` |
| ETHcode | PR 経由の悪性依存 | `dependency_added`, `credential_access` |
| Shai-Hulud | `postinstall` が任意コード実行 | `install_hook` |
| WhiteCobra | 同一性偽装、難読化スティーラー | `publisher_changed`, `obfuscated_code` |
| ローカル改竄 | インストール後にディスク上を改変 | `local_modified` |
| 既知の悪性 | VS Code の同期ブロックリストが該当 | `flagged_malicious` |

## チェック

| check | severity | 契機 |
| --- | --- | --- |
| `flagged_malicious` | critical | VS Code が同期する悪性拡張ブロックリストに載っている |
| `integrity_mismatch` | critical | 署名マニフェストのダイジェスト ≠ VSIX バイト列、または Open VSX 公開 SHA-256 ≠ DL |
| `hidden_payload` | critical (ラン ≥ 8) / warn (≥ 4) | 不可視コードポイントの連続ラン (偶発的な絵文字はラン 1 で無視) |
| `obfuscated_code` | warn | 変更ファイルで `eval`/`Function` が `atob`/`fromCharCode`/`codePointAt` の近傍 |
| `native_binary` | warn (新規追加) / info (既存) | 同梱の `.node/.dll/.dylib/.so/.exe` |
| `install_hook` | warn / info | npm `preinstall`/`install`/`postinstall` (危険な本体・新規追加・危険な依存フック → warn) |
| `publisher_changed` | warn | installed publisher GUID ≠ Marketplace |
| `repository_changed` | warn | repo URL がインストール時と相違 |
| `dependency_added` | warn | `package.json` 依存の新規追加 |
| `release_mismatch` | warn | GitHub release の `.vsix` ≠ レジストリ payload |
| `local_modified` | warn / info | ディスク上 installed がレジストリ版と相違 / 一致 (`--all`・id 指定) |
| `credential_access` | warn | 変更ファイルが `.npmrc`/`id_rsa`/`*_TOKEN` を読む |
| `removed_from_registry` | warn | Marketplace/Open VSX に無い |
| `fetch_failed` | warn | レジストリ/GitHub の取得失敗 (`hint` に取得方法、多くは `gh`) |
| `unsigned` | warn | 署名が無い |
| `signature_ok` / `checksum_ok` / `cross_source` / `diff_clean` / `network_or_process` / `bidi_control` / `size_jump` / `update_available` / `github_release` / `not_in_registries` / `signature_unverified` / `disabled` | info | 証跡・文脈 (`disabled` は無効化拡張を名前指定した時のみ) |

## 署名検証のスコープ

全ファイルの SHA-256 (とパッケージ封印) を再計算して署名済み `.signature.manifest` と照合する (= 改竄検出)。Open VSX の公開 SHA-256 も照合し、CMS の署名者名を `openssl` で抽出する。Microsoft / Open VSX のルートまでの完全な X.509 チェーン検証は範囲外なので、`signature_ok` は「バイト列が署名対象と一致」を意味し「署名者が Microsoft であると証明できた」ではない。(Marketplace のマニフェストキーは base64 パス、ダイジェストは `digests.sha256` の下。)

## 出力

`<work_dir>/report.json` に、展開済み本体と同じ場所へ書き出す:

```jsonc
{
  "generated": "ISO-8601", "count": N, "disabled_skipped": N, "work_dir": "/.../vsix-supply-chain-scan-<ts>",
  "results": [{
    "id", "installed", "channel": "stable|pre-release", "latest", "update": bool,
    "audited": bool, "verdict": "CRITICAL|FLAGGED|CLEAR",
    "marketplace": {available,latest,verified,publisher_id,error},
    "openvsx":     {available,latest,verified,publisher_id,error},
    "findings": [{check,severity,title,detail?,path?,source?}],
    "artifacts": {installed_dir, marketplace{vsix,extracted}, openvsx{vsix,extracted},
                  github_repo, github_release_url, github_release{vsix,extracted}, changed_files[]},
    "hints": ["..."]
  }]
}
```

results は CRITICAL → FLAGGED → CLEAR の順に、findings は重大度の高い順に並ぶ。`artifacts`/`hints` は監査した拡張に付く。`hints` には、そのバージョンに問題が報告されていないか、最新のサプライチェーン攻撃手法は何かを Web 検索するよう促すものを含む。判断前に最新の外部情報を取り込むこと。

## ネットワークと sandbox

HTTP はすべて Python `urllib` なので OS sandbox 下で `curl` 権限ゲートに触れず動く。TLS は OpenSSL の CA バンドル。GitHub は未認証 (レート制限時は失敗ではなく `gh` ヒント)。DL したパッケージは `<work_dir>` に保存して展開 (sandbox 書込可。`zipfile` が zip-slip を防ぐ)。`~/.vscode/extensions` は読み取り専用。
