# DNS-over-HTTPS (DoH, RFC 8484)

Phase 5 で追加された下り DoH リスナの運用ガイド。設計判断と代替案は
`dns-resolver-design.md` の ADR-055〜058 と `dns-resolver-phase5-doh-spec.md`
にあり、本書は運用に必要なことだけを書く。

**上り (DoH forwarder) は無い。** 上流へ転送するなら DoT (`docs/dot.md`) を使う。

## いつ使うか

DoT (853) を喋れないクライアントのためにある。具体的には:

- **Windows 11** — DoH には対応しているが **DoT には対応していない**
- ブラウザ (Firefox の TRR、Chrome のセキュア DNS)

すでに DoT が使える環境なら DoH を足す利益はほぼ無い。とくに tailnet の中は
WireGuard で暗号化済みなので、DoH は暗号化された経路をもう一度暗号化するだけになる。

## 設定

```yaml
engine: fiber                    # 必須。下記参照

listen:
  udp: ["0.0.0.0:53"]
  tcp: ["0.0.0.0:53"]
  doh: ["100.107.241.80:443"]    # tailnet アドレスに限定するのを強く推奨
  doh_path: /dns-query           # 任意、既定 /dns-query
  tls:                           # DoT と共有 (フルチェーン、ADR-050)
    cert_path: /etc/carbuncle/cert.pem
    key_path: /etc/carbuncle/key.pem
    chain_path: /etc/carbuncle/chain.pem   # 任意
```

- **`engine: fiber` が必須**。DoH は FiberEngine にしか実装していない (ADR-056)。
  `engine` を省略すると既定の `fiber` になる (ADR-073)。`engine: ractor` を明示すると
  **起動時に設定エラーで落ちる** (`listen.doh requires engine: fiber`)。黙ってリスナが
  立たないことはない。
- `listen.doh` があれば `listen.tls` は必須。DoT と同じ証明書・同じ検証を使う。
- `doh_path` は**完全一致・大文字小文字を区別**して照合する。`/dns-query/` は
  別のパスとして 404 になる。書式は先頭 `/`、2〜128 文字、印字可能 ASCII、
  `?` `#` 空白 `//` を含まないこと。
- 複数エントリを書けば、それぞれが独立したリスナになる。`doh_path` は全体で 1 つ。
- **`listen` の変更は hot-reload できない**。`set_config` は `restart_required` を返す。

### bind 先について

Config は `0.0.0.0` も公開 IP も拒否しない。「公開してよい」という意味ではなく、
**保守できない拒否リストを持たない**という判断で、露出範囲は運用で縛る。

v1 は **tailnet インタフェースへの bind を前提に設計してある**。インターネットへ
公開する場合に必要なもの (オープンリゾルバ対策、アクセス制御、abuse 対策) は
**何も実装していない**。公開したくなったら別 spec を起こすこと。

## 証明書と bootstrap 問題

証明書は DoT と共通で、フルチェーンを提示する必要がある (ADR-050)。詳細は
`docs/dot.md` の該当節を参照。

DoH に固有の落とし穴が **bootstrap 問題**。クライアントは DoH の URL に含まれる
ホスト名を、**DoH を使う前に**解決できなければならない。解決手段が carbuncle 自身
だと鶏と卵になる。回避策:

- URL に **IP リテラル**を使う (`https://100.107.241.80/dns-query`)。証明書の SAN に
  その IP が入っている必要がある
- Tailscale の MagicDNS 名を使う。`*.ts.net` は公開 DNS にあるので carbuncle 以外でも
  解決でき、`tailscale cert` の証明書 SAN とも一致する

## クライアント設定

### curl (動作確認用)

```sh
curl --doh-url https://<host>/dns-query https://example.com
```

### Windows 11

設定 → ネットワークとインターネット → アダプタのプロパティ → DNS サーバーの割り当てを
編集 → 「暗号化のみ (DNS over HTTPS)」。DoH テンプレートとして上記 URL を指定する。
Windows は既知のパブリックリゾルバ以外の URL を受け付けない場合があるため、
`netsh dns add encryption server=<IP> dohtemplate=https://<host>/dns-query` で
先に登録する。

### Firefox

`about:config` で:

- `network.trr.mode` = `3` (DoH のみ) または `2` (DoH 優先)
- `network.trr.uri` = `https://<host>/dns-query`

## チューニング (limits)

| キー | 既定 | 用途 |
|------|------|------|
| `doh_max_body_bytes` | 65535 | POST ボディ / GET デコード後の上限 |
| `doh_max_connections` | 256 | listener 毎の同時 HTTP 接続上限 |
| `doh_idle_timeout_ms` | 30000 | 予約。現状 async-http の既定に任せている (ADR-057) |

**`doh_max_connections` が数えるのは「TLS ハンドシェイク成立後・未クローズ」の接続**。
DoT の `dot_max_connections` (accept 済み、ハンドシェイク中を含む) とは意味が少し違う。
async-http がハンドシェイクを内部で完了させてから接続を渡してくるためで、
ハンドシェイク途中の接続はこちらから数えられない。

上限に達している間の新規接続は即座に閉じ、`listener.doh_conn_refused` (`warn`) を
出す。HTTP/2 は 1 接続で多数のストリームを張るので、**接続数の上限は fd を守るが
CPU は守らない**ことに注意。

## 観測

### JSON ログイベント

| event | level | 発火条件 | 主要 payload |
|-------|-------|----------|--------------|
| `listener.doh_handshake_ok` | debug | 接続を受け入れた (TLS 成立後) | `client_addr` `tls_version` `cipher` |
| `listener.doh_conn_refused` | warn | `doh_max_connections` 到達で切断 | `client_addr` `limit` |
| `listener.doh_internal_error` | error | `iterator.handle` / encode が例外 | `error_class` `message` |
| `query.received` / `query.resolved` / `query.blocked` / `query.rate_limited` | 既存どおり | | `transport: "doh"` |

**`listener.doh_handshake_fail` は出ない。** TLS ハンドシェイクは async-http の内部で
完了するため、失敗を carbuncle 側から観測できない。対応する
`doh_listener_handshake_fail` 列も常に 0 になる (ADR-057)。

**HTTP のパス・クエリ文字列・`dns` パラメータ・ボディはどのイベントにも出さない。**
GET の `?dns=` は base64 を戻せば qname が復元できるため。qname は既存どおり
`query_log: full` のときだけ `query.received` に出る。access log は書かない。

### 時間別カウンタ

`stats_hourly` / `stats_hourly_by_engine` の `doh_*` 4 列。読み方は
`docs/telemetry-schema.md` を参照。`carbuncle-telemetry` の `DoH in:` 行に
`queries_per_conn` (= `doh_listener_queries / doh_listener_handshake_ok`) が出る。

## 動作確認

`curl --doh-url` は手軽だが、**証明書チェーンの検証を確かめるには不十分**。
ADR-050 の教訓どおり、検証ありで確認すること:

```sh
# ALPN で h2 が選ばれ、チェーンが検証できること
echo | openssl s_client -connect <host>:443 -alpn h2 -servername <name> \
  -verify_return_error 2>&1 | grep -E "ALPN|^ *[0-9]+ s:|Verify return code"

# 実際のクエリ
curl -sS --doh-url https://<host>/dns-query https://example.com -o /dev/null -w '%{http_code}\n'
```

`Verify return code: 0 (ok)` と `ALPN protocol: h2` の両方が出れば、Windows や
Firefox からも繋がる状態になっている。

## トラブルシュート

- **起動しない / DoH だけ立たない**: `engine: ractor` を指定していないか。その場合は
  設定エラーで**起動自体が失敗**する (`journalctl` に出る)。既定は `fiber`。
- **404 が返る**: `doh_path` の完全一致。末尾スラッシュ、大文字小文字に注意。
- **クライアントが繋がらないが `curl --doh-url` は通る**: 証明書チェーンか ALPN を疑う。
  上の `openssl s_client` で確認する。
- **`listener.doh_conn_refused` が出る**: `doh_max_connections` に達している。
  上げるか、接続を掴んでいる相手を特定する。fd 予算は `docs/operations.md` §3.3.1。
- **ページ内 `fetch` から使えない**: CORS ヘッダは出していない。対象外 (別 spec)。
