# 権威サーバへの DoT (ADoT, RFC 9539)

Phase 5 で追加した、iterative 解決の **carbuncle → 権威サーバ** の区間を DoT で暗号化する
機能の運用ガイド。設計判断と代替案は `dns-resolver-design.md` の ADR-061〜064 と
`dns-resolver-phase5-adot-spec.md` にあり、本書は運用に必要なことだけを書く。

- クライアント → carbuncle の DoT (リスナ) と、設定した上流への DoT (forwarding) は
  `docs/dot.md`。本書はそのどちらでもない、**権威サーバとの間**の話。
- RFC 9539 の unilateral / opportunistic 方式。権威側との事前の取り決めも証明書の検証も
  なく、NS の IP の 853 に DoT で繋いでみて、使えれば使う。

## 何が守られて、何が守られないか

- 守られる: 経路上の**受動的な盗聴者**から、権威サーバへ送るクエリの中身。
- 守られない:
  - **能動的な攻撃者**。853 を遮断すれば Do53 に戻るし、証明書を検証しないので MITM
    できる (RFC 9539 §7)。
  - **平文で送られる分**。853 に対応していない権威サーバ (大多数) と、次の場合は Do53:
    - 状態の無いサーバへの最初のクエリ (probe の結果を待たないため)
    - 失敗してから damping (1 日) の間
    - 接続数の上限に達していて空きが無いとき
  - どれだけ平文で出たかは `adot_*` 列の暗号化率でそのまま見える (§観測)。

## 有効化

```yaml
engine: fiber                    # 必須。ractor では起動エラー

upstream:
  mode: iterative                # 必須。forwarding では起動エラー
  adot:
    enabled: true
    state_path: /var/lib/carbuncle/adot-state.json   # 任意 (§状態ファイル)
```

- **FiberEngine 専用** (ADR-062)。`engine` が `fiber` 以外 (省略時の `ractor` を含む) か
  `upstream.mode: forwarding` で `enabled: true` にすると、起動時に設定エラーになる。
  黙って平文で動くことはない。
- 設定の変更は再起動で反映する (`set_config` の hot-reload 対象ではない)。
- **外向き 853/tcp を通すこと**。ファイアウォールで塞がれていると、全サーバが fail に
  なって Do53 のままになる (害は無いが効果も無い)。同梱の systemd unit は
  `RestrictAddressFamilies` だけで、宛先の制限はしていない。

## 動作

権威サーバの **IP アドレスごと**に状態を持ち、クエリを送るたびに次のどれかを選ぶ。

| 状態 | 送り方 |
|------|--------|
| 状態が無い / 前回の成功から persistence (3 日) を過ぎた | Do53 で送り、**並行して probe** (同じクエリを DoT でも送る)。解決は probe を待たない |
| probe が成功した (persistence 内) か、DoT 接続が開いている | **DoT のみ**。Do53 は送らない |
| 失敗・timeout から damping (1 日) の間 | Do53 のみ。853 には接続しない |

- **probe の成功**は、ハンドシェイクが通ったうえで、送ったクエリと TxID・question が
  一致する応答が返ったとき。853 で TLS は話すが DNS を返さないサーバは成功にならない。
- DoT のみのサーバで失敗したら (接続できない、応答が無い、応答がおかしい)、そのクエリは
  **同じ解決の中で Do53 に送り直す**。解決自体は失敗しない。サーバは fail になる。
- 権威サーバがアイドル接続を閉じるのは失敗ではない。次のクエリで張り直す。
- SNI は送らない。証明書は何でも受け入れる (自己署名も)。ALPN は `dot`。

## limits

`limits:` ブロックで上書きできる。既定値は `lib/carbuncle/resolver/shared/limits.rb` が正。

| キー | 既定 | 意味 |
|------|------|------|
| `adot_persistence_ms` | 259200000 (3 日) | 成功を覚えておく期間 (RFC 9539 Table 1) |
| `adot_damping_ms` | 86400000 (1 日) | 失敗を覚えておき、probe しない期間 (同) |
| `adot_probe_timeout_ms` | 4000 | probe の connect + ハンドシェイク (同) |
| `adot_connect_timeout_ms` | 1500 | DoT のみのサーバへ新しく張る接続の connect + ハンドシェイク。解決を待たせるので短い |
| `adot_idle_timeout_ms` | 15000 | アイドル接続を保持する時間 |
| `adot_max_conns_per_server` | 2 | サーバあたりの接続数。全部使用中なら**空くまで待つ** (平文に落とさない) |
| `adot_max_sessions` | 256 | ADoT 接続の総数。上限ではアイドルの最古を閉じ、閉じられなければそのクエリは Do53 |
| `adot_max_concurrent_probes` | 16 | 同時に走る probe の数 |
| `adot_probe_queue_max` | 256 | 順番待ちの probe の数。溢れた probe は捨てる (次の問い合わせでまた積まれる) |
| `adot_max_servers` | 10000 | 状態を覚えるサーバの数 (LRU)。referral の glue で埋められるメモリの上限 |

クエリの読み書きの上限は Do53 と同じ `upstream_timeout_ms`。

**調整の目安** (control plane の `stats` を見る):

- `adot_probes_dropped` が増える → `adot_max_concurrent_probes` か `adot_probe_queue_max`
  を上げる。
- `adot_sessions_exhausted` が増える → `adot_max_sessions` を上げる。fd を使うので
  `docs/operations.md` §3.3.1 も見ること。

## 観測

### JSON イベント

component はすべて `iterator`。**qname はどのイベントにも入らない**。

| event | level | payload | いつ |
|-------|-------|---------|------|
| `iterator.adot_probe_ok` | info | `ns_addr`, `handshake_ms`, `tls_version` | 新しく DoT 対応のサーバを見つけた |
| `iterator.adot_probe_fail` | debug | `ns_addr`, `reason` | probe が失敗した (大多数のサーバでこうなるので debug) |
| `iterator.adot_query_fail` | info | `ns_addr`, `reason` | DoT のみのサーバで失敗し、Do53 に送り直した |
| `iterator.adot_session_evicted` | debug | `ns_addr`, `idle_ms` | `adot_max_sessions` のためアイドル接続を閉じた |
| `iterator.adot_state_load_failed` | warn | `path`, `reason` | 状態ファイルが読めなかった (空から始める) |
| `iterator.adot_state_save_failed` | warn | `path`, `reason` | 状態ファイルが書けなかった |
| `iterator.adot_state_ephemeral` | info | — | 状態ファイルの置き場所が無く、メモリだけで動く (起動時) |

`reason` は `connect_refused` / `connect_timeout` / `handshake` / `handshake_timeout` /
`timeout` (応答なし) / `eof` (切断) / `bad_response` (TxID や question が不一致)。

```sh
# どのサーバが暗号化できるようになったか
journalctl -u carbuncle-resolver --since "-1d" -o cat \
  | jq -r -R 'fromjson? | select(.event? == "iterator.adot_probe_ok") | .payload.ns_addr' | sort -u

# DoT に失敗して平文に戻ったもの
journalctl -u carbuncle-resolver --since "-1d" -o cat \
  | jq -c -R 'fromjson? | select(.event? == "iterator.adot_query_fail") | .payload'
```

### 時間別カウンタ (`adot_*`)

`stats_hourly` / `stats_hourly_by_engine` の 6 列。`logging.level` に関係なく数える。
無効時は全部 0。意味は `docs/telemetry-schema.md` の「ADoT カウンタの読み方」。
`carbuncle-telemetry` はどれかが 0 でなければ次の行を出す:

```
ADoT:        encrypted 1234 / cleartext 5678 (17.9%)  handshakes 40 ok / 812 fail  new 12  fallback 3  30.9 q/conn
```

- **括弧内が暗号化率** — 権威サーバへ送ったクエリのうち DoT で送った割合。
- `handshakes ... fail` は大きくて正常 (853 を開けていないサーバへの probe)。
- `new` は新しく見つかった DoT 対応サーバの数、`fallback` は DoT から平文に戻った数。

### control plane

`stats` に次の 7 項目が出る (有効時のみ):

| キー | 意味 |
|------|------|
| `adot_servers_success` / `_fail` / `_timeout` | 状態表の内訳 |
| `adot_sessions_open` | 開いている ADoT 接続 |
| `adot_probes_queued` | 順番待ちの probe |
| `adot_probes_dropped` | 待ち行列が溢れて捨てた probe の累計 |
| `adot_sessions_exhausted` | 接続の空きが無く Do53 で送った累計 |

## 状態ファイル

RFC 9539 §4.5 に従い、サーバごとの状態を再起動越しに保持する。無いと再起動のたびに
全サーバを probe し直す。

- 場所は `upstream.adot.state_path`。省略時は `telemetry.db_path` と同じディレクトリの
  `adot-state.json` (本番なら `/var/lib/carbuncle/adot-state.json`)。どちらも無ければ
  メモリだけで動く (`iterator.adot_state_ephemeral`)。
- 5 分ごと (変わったときだけ) と停止時に書く。一時ファイルに書いてから置き換える。
- 壊れていたら warn を出して空から始める。起動は止めない。
- **全サーバの状態をリセットする**には、停止してファイルを消し、起動する。

```json
{"version": 1,
 "servers": {"192.0.2.53": {"dot": {"status": "success", "initiated": 1758600000000,
                                    "completed": 1758600000120, "last_response": 1758600300000}}}}
```

時刻は Unix epoch のミリ秒。`status` は `success` / `fail` / `timeout`。

## 確認方法

```sh
# 853 へ出ている ClientHello の宛先と SNI。2 列目が空なら SNI は送っていない
sudo tshark -i any -Y 'tls.handshake.type == 1 && tcp.dstport == 853' \
  -T fields -e ip.dst -e tls.handshake.extensions_server_name

# 暗号化率
bundle exec exe/carbuncle-telemetry --db /var/lib/carbuncle/stats.db --hours 24 | grep ADoT
```

**`kdig +tls` / `dig +tls` では確認できない。** carbuncle が権威へ送る DoT は外からは
クライアントとして観測できないし、そもそもこの 2 つは証明書も接続の再利用も確かめない
(`docs/dot.md`)。
