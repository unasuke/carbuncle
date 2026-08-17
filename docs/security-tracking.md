# Carbuncle セキュリティアドバイザリ追跡

Phase 0 spec §10 (G5) / design doc §9.3.8 の方針に対応する運用文書。
本プロジェクトの本質的な攻撃面は (a) 純粋層の DNS パース/状態機械、
(b) 純粋層が使う Ruby 標準添付ライブラリ (`resolv`, `openssl`, `socket`)、
(c) Phase 2 以降の `sqlite3` C 拡張、(d) Phase 5 以降の DoT/DoH/DoQ 関連
スタックに集中する。本書は (b)〜(d) の依存に対するセキュリティアドバイザリ
監視運用を定義する。

## 対象

| 依存 | 種別 | 最初に登場する Phase | 監視優先度 |
|------|------|---------------------|------------|
| Ruby 本体 (MRI) | language runtime | Phase 0 | 最高 |
| `resolv` (標準添付) | stdlib | Phase 0 (`Pure::Wire` 互換性目的、自前 codec の参考) | 高 |
| `openssl` (標準添付) | stdlib | Phase 0 (JSON ログのため不可。Phase 4 で DNSSEC 本格利用) | 高 |
| `sqlite3` (gem + libsqlite3) | gem + native | Phase 2 (telemetry) | 中 |
| `async-http` / `protocol-http2` / `protocol-hpack` | gem (純 Ruby) | Phase 5 (DoH リスナ、ADR-055) | **高** |
| `nghttp3` / QUIC 系 | gem + native | Phase 5 (DoQ) | 高 (採用時に上げる) |

## 監視ソース

### Ruby 本体

- 公式アナウンス: <https://www.ruby-lang.org/en/security/>
- メーリングリスト: `ruby-talk` および `ruby-security-ann@ruby-lang.org`
- GitHub Security Advisories: <https://github.com/ruby/ruby/security/advisories>
- CVE: NVD/MITRE で `ruby` キーワード

### 標準添付ライブラリ (resolv / openssl)

Ruby 本体側の advisory に含まれることが多いので Ruby 本体と同じソースを見る。
個別リポジトリ:
- `ruby/openssl`: <https://github.com/ruby/openssl/security/advisories>
- `ruby/resolv`: <https://github.com/ruby/resolv/security/advisories>

### `sqlite3` (gem) と libsqlite3

- gem: <https://github.com/sparklemotion/sqlite3-ruby/security/advisories>
- libsqlite3 本体: <https://www.sqlite.org/cves.html>
  - libsqlite3 はディストリパッケージ経由で更新されるので、Ubuntu / Debian の
    USN / DSA も併せて見る:
    - <https://ubuntu.com/security/notices?package=sqlite3>
    - <https://security-tracker.debian.org/tracker/source-package/sqlite3>

### rubygems.org の汎用アドバイザリ

- [bundler-audit](https://github.com/rubysec/bundler-audit) を CI に統合
  (Gemfile.lock の依存全部を ruby-advisory-db に照らす)
- `bundle exec bundler-audit check --update` を Phase 0 中に CI に追加する
  (本書時点では未統合、Phase 0 完了基準には含めない optional)

### Phase 5 以降の QUIC 系

採用時に本表に追記する。`nghttp3`, `quiche` 等は C 拡張のため Ubuntu/Debian の
セキュリティ通知も併せて追う。

## 取り込み手順

### 影響度 High 以上 (CVSS v3 7.0+ または Ruby 本体の "high" 表記)

1. 検知から **1 営業日以内** に GitHub issue を立てる
   - issue タイトル例: `[security] CVE-YYYY-NNNN: <component> — <one-line summary>`
   - 必須ラベル: `security`, `priority/high`
2. パッチ版がある:
   - patch のみ → 即 PR 出して merge / リリース
   - patch + 設定変更 → 影響評価ノートを issue に書いてから PR
3. パッチ版がない:
   - 一時的な mitigation (設定で機能を切る等) を検討 / 適用
   - upstream の修正待ち状況を issue にメモする
4. 修正リリース後、`carbuncle` の `CHANGELOG.md` に CVE 番号と修正内容を記載

### 影響度 Medium 以下

- **月次レビュー** で issue を起こすかどうか判断
- bundler-audit の出力を月初の作業として目視確認

### Phase 5 の DoT/DoH/DoQ 採用時

C 拡張の CVE は影響が大きいので priority/high の閾値を CVSS 5.0 に下げる
(設計判断は採用時の ADR で確定)。

**DoT (RFC 7858) 採用済み (ADR-044〜048)。** 攻撃面と緩和 (design doc §9.3.5 の再評価):

- **OpenSSL の TLS スタック (C)**: CVE 履歴が長い。TLS≥1.2・renegotiation 無効化。
  DoT は HTTP/2/3・QUIC 状態機械を持たず Phase 5 transport 中もっとも攻撃面が小さい。
  Ruby 同梱 `openssl` gem と libssl の advisory を上記「標準添付ライブラリ」枠で追跡。
- **peer 証明書パース (上り)**: 上流は operator 設定のみ (攻撃者が選べない)。Strict は
  チェーン+ホスト名検証、SPKI ピンで信頼を絞る。
- **リスナ slow-handshake DoS (下り)**: `dot_listener_handshake_timeout_ms` で
  ハンドシェイクを打ち切り、Fiber は per-connection fiber で accept ループを止めない。
  `dot_max_concurrent_handshakes` / `dot_max_connections` で同時接続を上限。
- **接続枯渇 (上り pool)**: `dot_max_conns_per_upstream` + `dot_idle_timeout_ms`。
- **平文ダウングレード**: フォワーディングは TLS 失敗時に平文へ落とさず次の上流→
  全滅で SERVFAIL。

DoQ (QUIC) は未採用。採用時に本節を再評価し priority 閾値を下げる。

**DoH は Phase 5 で採用済み (ADR-055)。** 攻撃面の評価:

- **memory-unsafe surface は増えていない**。`async-http` / `protocol-http2` /
  `protocol-hpack` はすべて純 Ruby で C 拡張ではない。当初 §9.3.5 が警戒していた
  `nghttp3` (C) とは質が違う。
- **HTTP/2 固有の DoS は継承する**。Rapid Reset (CVE-2023-44487)、HPACK bomb、
  CONTINUATION flood 等は `protocol-http2` の実装品質に依存する。carbuncle 側の
  緩和は `doh_max_connections` まで (接続数は fd を守るが、1 接続あたりの
  ストリーム数は async-http の既定に任せている)。
- **`async-http` は pre-1.0 (0.99)**。API 変更とセキュリティ修正の両方で更新頻度が
  高いと想定し、監視優先度を **高**、更新時は E2E (`test_doh_listener_e2e.rb`) で
  確認する。
- **露出範囲が主要な緩和策**。v1 は tailnet 限定 bind を運用前提としており、
  公開する場合は別 spec で本節を再評価する。

## CI 連携 (任意 / Phase 0 完了基準外)

`.github/workflows/main.yml` に以下のステップを追加できる:

```yaml
- name: Audit gems
  run: bundle exec bundler-audit check --update
```

このステップを fail として CI を落とすかは:
- High 以上 → fail
- Medium 以下 → warn のみ
で運用する。実際の Rake task / 閾値分けは Phase 0 中の TODO とし、本書時点では
推奨レベルに留める。

## レビュー周期

- 月次: bundler-audit 出力 + Ruby 本体 advisory ページの差分確認
- Phase 着手時: 本書の対象表に追加すべき新規依存があるか確認

## 関連

- design doc §9.3.5 (依存コードの攻撃面)
- design doc §9.3.8 (更新ポリシー)
- Phase 0 spec §10 (G5)
