# DNS-over-TLS (DoT, RFC 7858)

Phase 5 で追加された双方向 DoT の運用ガイド。設定スキーマの詳細は
`lib/carbuncle/resolver/shared/config.rb`、内部設計は `dns-resolver-design.md`
の ADR-044〜048 を参照。

> iterative 解決で**権威サーバ**へのクエリを DoT にする (RFC 9539) のは別機能。
> `docs/adot.md` を参照。

carbuncle の DoT は 2 方向ある:

1. **上り（フォワーディング）**: carbuncle が未キャッシュ・未ブロックのクエリを
   設定済みの DoT 上流リゾルバへ TLS で転送する。反復解決の代わりに使う
   opt-in モード。
2. **下り（DoT リスナ）**: スタブクライアントから 853/TLS でクエリを受け付ける。

両方は独立に有効化でき、両エンジン（Ractor / Fiber）で動く。

## 上り: フォワーディングモード

```yaml
upstream:
  mode: forwarding              # iterative(既定) | forwarding
  forwarders:
    - address: 1.1.1.1          # 必須・IP リテラルのみ（ホスト名不可）
      port: 853                 # 既定 853
      auth_name: cloudflare-dns.com
      profile: strict           # strict(既定) | opportunistic
      spki_pins: []             # 任意・base64(SHA-256 of SubjectPublicKeyInfo)
    - address: 9.9.9.9
      auth_name: dns.quad9.net
      profile: strict
      ca_file: /etc/ssl/quad9.pem  # 任意・この forwarder の CA バンドル
```

- `mode: forwarding` なら `forwarders` は非空必須。空 or 全上流が障害 →
  クライアントには **SERVFAIL**（平文へのフォールバックはしない）。
- forwarders は **設定順にステートレスに試行**（死活記憶なし）。接続/TLS/timeout
  障害のときだけ次へフォールオーバー。上流が返した SERVFAIL/REFUSED/NXDOMAIN は
  有効応答としてそのまま返す。
- フォワーディング中も DNSSEC ローカル検証は継続する（後述）。
- 反復解決用の root hints はフォワーディングモードでは無視される。

### 認証プロファイル（RFC 7858 §4.2）

| 指定 | 検証内容 |
|------|----------|
| `strict` + `auth_name` のみ | PKIX チェーン（システム CA か `ca_file`）+ ホスト名一致 |
| `strict` + `spki_pins` のみ | SPKI pin 一致のみ（self-signed 上流可、PKIX 不要） |
| `strict` + 両方 | 上記 **両方**（AND） |
| `opportunistic` | 暗号化のみ・検証なし |

**Strict が既定**。`strict` の forwarder には `auth_name` か `spki_pins` の
いずれかが必須。TLS は最低 1.2（1.3 優先）。

### SPKI pin の取得

`spki_pins` は上流証明書の SubjectPublicKeyInfo の SHA-256 を base64 した値:

```sh
echo | openssl s_client -connect 1.1.1.1:853 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -binary | openssl enc -base64
```

### DNSSEC との関係

`dnssec.trust_anchor` を設定している（検証 ON）場合、フォワーディングは:

- 上流へ `DO=1, CD=1` で問い合わせ（上流の検証を抑止し RRSIG を受領）、
  carbuncle 側で Phase 4 validator により**ローカル検証**する。
- 検証失敗（bogus）→ SERVFAIL（fail-closed）。DS/DNSKEY サブ解決も上流へ転送。

検証 OFF（trust anchor 未設定）の場合は client の DO/CD を passthrough し、
上流（検証済みリゾルバ）に検証を委ねる。carbuncle 側では AD をクリアする。

## 下り: DoT リスナ

```yaml
listen:
  udp: ["0.0.0.0:53"]
  tcp: ["0.0.0.0:53"]
  dot: ["0.0.0.0:853"]          # 追加
  tls:                          # 全 dot リスナ共通の単一ブロック
    cert_path: /etc/carbuncle/dot.crt
    key_path: /etc/carbuncle/dot.key
```

- `listen.dot` が 1 つでもあれば `listen.tls.cert_path`/`key_path` は必須。
- **中間証明書は必ずサーバから提示する必要がある**（クライアントに探す義務はない /
  RFC 8446 §4.4.2）。指定方法は 2 通りあり、併用もできる:

  | 配置 | 設定 |
  |------|------|
  | フルチェーン 1 ファイル（`tailscale cert`、certbot の `fullchain.pem`） | `cert_path` だけでよい。2 枚目以降が中間として使われる |
  | リーフと中間が別ファイル（certbot の `cert.pem` + `chain.pem` 等） | `cert_path` にリーフ、`chain_path` に中間 |

  ```yaml
  listen:
    tls:
      cert_path: /etc/carbuncle/cert.pem
      key_path: /etc/carbuncle/key.pem
      chain_path: /etc/carbuncle/chain.pem   # 任意
  ```

  両方に中間が含まれていても重複は取り除かれるので、`cert_path` と `chain_path` に
  同じフルチェーンを指しても二重送信にはならない。中間が欠けるとその中間を持たない
  クライアント（systemd-resolved、Android など）が
  `unable to verify the first certificate` で接続できない。検証しないクライアント
  （`kdig +tls`）では気づけないので、確認は必ず検証ありで行うこと:

  ```sh
  echo | openssl s_client -connect <host>:853 -servername <auth_name> \
    -verify_return_error 2>&1 | grep -E "^ *[0-9]+ s:|Verify return code"
  ```

- 証明書は**起動時に一度ロード**する。Let's Encrypt 等で更新したらサービスを
  再起動して反映する（hot-reload は将来課題）。
- ALPN `"dot"` を広告するが必須にしない。クライアント証明書（mTLS）は非対応。
- per-client レートリミットはハンドシェイク後に適用される。

cert/key の権限と 853 番ポートの開放については `docs/operations.md` を参照。

## チューニング（limits）

すべて `limits:` ブロックで上書き可（既定値）:

| キー | 既定 | 用途 |
|------|------|------|
| `dot_handshake_timeout_ms` | 3000 | 上流 TLS ハンドシェイクの上限 |
| `dot_idle_timeout_ms` | 15000 | プール接続の idle 失効（Fiber） |
| `dot_max_conns_per_upstream` | 2 | (address,port) 毎のプール上限（Fiber） |
| `dot_listener_handshake_timeout_ms` | 3000 | inbound ハンドシェイク deadline（1 メッセージの読み取り上限も兼ねる） |
| `dot_listener_idle_timeout_ms` | 30000 | inbound DoT 接続を無通信で保持する上限（延ばしても効かない。下記参照） |
| `tcp_listener_idle_timeout_ms` | 10000 | 平文 TCP 接続を無通信で保持する上限 |
| `tcp_listener_read_timeout_ms` | 3000 | 平文 TCP で 1 フレームを読み切る (と応答を書き切る) 上限。最初の 1 バイトから数える（FiberEngine） |
| `tcp_max_connections` | 256 | listener 毎の同時 **平文 TCP** 接続上限（FiberEngine で強制） |
| `dot_max_concurrent_handshakes` | 64 | listener 毎の同時進行 TLS ハンドシェイク（超過分は待つ） |
| `dot_max_connections` | 512 | listener 毎の同時 DoT 接続上限（FiberEngine で強制） |

### 接続の持続（RFC 7858 §3.4 / RFC 7766 §6.2.3）

DoT リスナも平文 TCP リスナも、**1 接続で任意個のクエリ**を処理する。応答ごとに
接続を閉じることはしない。閉じるのは以下のいずれかのとき:

- クライアントが閉じた / EOF
- 無通信が `dot_listener_idle_timeout_ms`（DoT）/ `tcp_listener_idle_timeout_ms`
  （平文 TCP）を超えた
- フレームの途中で止まった: 読み始めてから `dot_listener_handshake_timeout_ms`（DoT）/
  `tcp_listener_read_timeout_ms`（平文 TCP）以内にフレームが揃わない、または応答を
  書き切れない
- 不正なフレーム、デコード不能なクエリ、レートリミット超過

DoT の idle が長いのは、TLS ハンドシェイクの再実行コストが高く、RFC 7858 §3.4 が
「TLS ハンドシェイクの成立自体が双方の接続維持の意思表示」と規定しているため。

> **注意**: `kdig` / `dig` は 1 クエリごとに接続を閉じるため、この挙動の確認には
> 使えない。接続を再利用する実クライアント（systemd-resolved、stubby、Android の
> プライベート DNS など）か、E2E テスト
> (`test/engines/*/test_dot_listener_e2e.rb` の
> `test_dot_listener_serves_multiple_queries_on_one_connection`) で確認すること。

#### 接続数の上限

`dot_max_connections` は **listener あたりの同時 DoT 接続数**の上限。上限に達している
間の新規接続は **TLS ハンドシェイク前に切断**する（capacity 一杯でハンドシェイクに
CPU を使うのは無駄で、早く断るほうが flood に対して有効なため）。したがって数えている
のは「accept 済みでまだ閉じていない接続」で、ハンドシェイク進行中のものも含む。

断ったときは `listener.dot_conn_refused`（**`warn`**）を出し、層 2 の
`dot_listener_conn_refused` カウンタを進める。`carbuncle-telemetry` の `DoT in:` 行にも
**0 でないときだけ** `REFUSED n` が付く。ハンドシェイク失敗（スキャナ由来のノイズが
混ざる `info`）と違い、これは**正当なクライアントを拒否している**ので `warn` にしてある。
出たら上限を上げるか、接続を掴んでいる相手を特定すること。

> **RactorEngine では強制していない**。こちらは listener ワーカー 1 つが同時に 1 接続
> しか持たず、保持中は accept しない構造なので、listener の同時接続数は
> `workers_per_listener`（既定 `nprocessors * 4`）で構造的に頭打ちになる。
> `dot_max_connections` の 512 が効くのは FiberEngine だけ。

平文 TCP にも同じ形の `tcp_max_connections`（既定 256）がある。53/TCP は UDP の
truncation フォールバックでネットワーク上の全クライアントが通る経路なので、露出
という意味ではこちらのほうが広い。断ったときは `listener.tcp_conn_refused`（`warn`）を
出す。ただし**時間別カウンタは無い** — `stats_hourly` の `dot_*` 列は DoT 専用なので、
平文 TCP 側は control plane の `stats` に出る `tcp_conns_refused` カウンタで見る。

> **fd の総量に注意**: 上限は listener 単位なので、DoT 512 + 平文 TCP 256 に上流ソケットと
> SQLite を足した数がプロセスの fd 上限を超え得る。fd が尽きると accept が `EMFILE` で
> 失敗し、上限に達する前に頭打ちになる（＝上限が上限として機能しない）。同梱の unit は
> `LimitNOFILE=8192` を明示しているが、**既存デプロイでは unit の再配置 +
> `daemon-reload` が必要**で `restart` だけでは反映されない。接続上限を大きく引き上げる
> ときはこの値も併せて見直すこと。詳細は `docs/operations.md` §3.3.1。

#### 同時ハンドシェイク数の制限

`dot_max_concurrent_handshakes` は**上限ではなくスロットル**。TLS ハンドシェイクは
この listener がやる唯一の高コストな処理（単一リアクタスレッド上の非対称暗号）なので、
一斉に走ると `dot_max_connections` に余裕があっても**確立済み接続のクエリが待たされる**。
そこで超過分は拒否せずに**順番待ち**させる。待ち行列の長さは `dot_max_connections` が
抑えるので、待ち時間は最悪でも
`dot_max_connections / dot_max_concurrent_handshakes × dot_listener_handshake_timeout_ms`
（既定値なら 512 / 64 × 3 秒 = 24 秒）に収まる。セマフォはハンドシェイクの間だけ保持し、
接続の生存期間中は持たない。

待たされた回数は control plane の `stats` の `dot_handshakes_throttled` カウンタで見る。
正常時は 0 のままで、増え続けるならハンドシェイクが供給に追いついていない。

#### idle timeout は延ばしても効かない（2026-08 実測）

`dot_listener_idle_timeout_ms` を上げれば接続あたりのクエリ数が増える、というのは
**この構成では成り立たない**。systemd-resolved を相手にした本番実測:

| idle timeout | 実測 | 期間 |
|--------------|------|------|
| 30000 (既定) | 364 queries / 101 conns = **3.6 per conn** | 約 6 時間 |
| 120000 | 1335 queries / 436 conns = **3.1 per conn** | 24 時間 |

4 倍に延ばしても改善しない（むしろ誤差の範囲で微減）。**先に接続を閉じているのは
クライアント側**で、carbuncle の idle 上限は律速要因ではない。よって既定は 30000 の
まま据え置く。効果が無いのに保持時間だけ延ばすと `dot_max_connections` の枯渇を
早めるだけになる。

3〜4 という値は「resolved がクエリのバーストごとに接続を張り直し、1 バーストあたり
平均 3 クエリ程度」を意味する。ADR-049 以前は定義上 1.0 だったので、再ハンドシェイクは
3 分の 1 に減っている。ここから先を詰めるにはクライアント側の設定が必要。

計測は `carbuncle-telemetry` の `queries/conn`（`dot_listener_queries` /
`dot_listener_handshake_ok`）で行う。**進行中 (`provisional = 1`) の時間は再起動で
タリーが消える**ため、設定変更の前後を比べるときは確定済みの時間だけを使うこと。

## 動作確認

```sh
# 上り（フォワーディング）
dig @127.0.0.1 example.com           # 応答が返る
dig @127.0.0.1 +dnssec internetsociety.org   # 署名ゾーンは AD

# 下り（DoT リスナ）
kdig +tls @127.0.0.1 example.com     # または dig +tls
```

## 観測（構造化ログイベント）

DoT のハンドシェイク／転送は失敗しても平文フォールバックせず、`send_recv` が
`nil` を返して次の forwarder に進む（下りは接続をそのまま切る）。素の実装では
この失敗が完全に握り潰され、本番で「なぜ forwarding が劣化したか」が見えない。
そこで両エンジン共通で、失敗の瞬間に JSON ログイベントを出す。両エンジンとも
`logging.level` でフィルタされる（`ok` 系は `debug`、失敗系は `warn`/`info`）。

### 上り（フォワーディング）

| event | level | 発火条件 | 主要 payload |
|-------|-------|----------|--------------|
| `iterator.dot_handshake_ok` | debug | TLS ハンドシェイク＋peer 検証成功 | `forwarder_addr` `port` `tls_version` `cipher` `profile` |
| `iterator.dot_handshake_fail` | warn | 接続/ハンドシェイク/検証の失敗 | `forwarder_addr` `port` `profile` `reason` `error_class` `message` |
| `iterator.dot_query_fail` | warn | ハンドシェイク後の read/write 失敗（接続断・短絡・timeout） | `forwarder_addr` `port` `reason` `error_class` |
| `iterator.dot_all_failed` | warn | 全 forwarder が transport 失敗 → クライアントに SERVFAIL | `forwarders_tried` |

`reason` の値: `connect`（TCP 接続失敗）/ `handshake_timeout` / `handshake`（TLS
ハンドシェイク例外）/ `verify`（ホスト名・SPKI pin 検証失敗）。pin/auth_name の
設定ミスは `reason=verify` として出るので、`iterator.dot_handshake_fail` を見れば
到達性の問題（`connect`/`handshake_timeout`）と検証の問題（`verify`）を切り分けられる。
`dot_query_fail` / `dot_all_failed` に qname は含めない（上流視点のイベント・PII なし）。

### 下り（DoT リスナ）

| event | level | 発火条件 | 主要 payload |
|-------|-------|----------|--------------|
| `listener.dot_handshake_ok` | debug | inbound TLS ハンドシェイク成功 | `client_addr` `tls_version` `cipher` |
| `listener.dot_handshake_fail` | info | inbound ハンドシェイク timeout / TLS エラー | `client_addr` `reason` `error_class` `message` |
| `listener.dot_conn_refused` | warn | `dot_max_connections` 到達で accept 直後に切断 | `client_addr` `limit` |
| `listener.tcp_conn_refused` | warn | `tcp_max_connections` 到達で accept 直後に切断（平文 TCP） | `client_addr` `limit` |

`reason`: `timeout`（`dot_listener_handshake_timeout_ms` 超過）/ `tls_error`
（証明書ロールアウトの不整合・非対応クライアントバージョン・平文スキャナ等）。
`info` なのはスキャナ由来のノイズを `warn` に混ぜないため。

### tail の例

`-o cat` のストリームには systemd 自身のメッセージ（`Started ...`）など JSON でない行が
混ざるため、素の `jq` はそこで `parse error` を起こして止まる。`-R` + `fromjson?` で
非 JSON 行を捨てる。

```sh
# 上流 DoT の失敗だけ追う（reason で切り分け）
journalctl -u carbuncle-resolver -f -o cat \
  | jq -c -R 'fromjson? | select((.event? // "") | startswith("iterator.dot_"))'

# inbound ハンドシェイク失敗のクライアント別集計（証明書更新直後の切り分け）
journalctl -u carbuncle-resolver --since "-1h" -o cat \
  | jq -r -R 'fromjson? | select(.event? == "listener.dot_handshake_fail") | .payload.client_addr' \
  | sort | uniq -c | sort -rn
```

`debug` の `*_handshake_ok` はネゴった `tls_version`/`cipher` を含むので、
`logging.level: debug` に一時的に上げれば「実際にどの TLS バージョンで繋がって
いるか」を確認できる。長期トレンドはこのイベント層と 1 対 1 の時間別カウンタ
（`stats_hourly` の `dot_*` 列、ADR-051）で見る。読み方は `docs/telemetry-schema.md`
の「DoT カウンタの読み方」を参照。

## トラブルシュート

- **全クエリ SERVFAIL**: 上流到達性・`auth_name`/`spki_pins`/`ca_file` の検証失敗を疑う。
  `iterator.dot_handshake_fail`（`warn`、常時出力）の `reason` で到達性（`connect`/
  `handshake_timeout`）と検証（`verify`）を切り分ける。全滅時は `iterator.dot_all_failed`。
  上記「観測」節を参照。
- **DoT リスナに繋がらない**: cert/key のパス・権限、853 番の listen/開放を確認。
  クライアント側の TLS 失敗は `listener.dot_handshake_fail`（`info`）に出る。
- **`kdig +tls` は通るのに実クライアントが繋がらない**: `kdig` は証明書を検証しない
  ので、検証まわりの問題は素通りする。`listener.dot_handshake_fail` の
  `error_class` が `Errno::ECONNRESET`（`SSL_accept` 中）なら、クライアントが
  検証に失敗して自分から切っている。上の `openssl s_client -verify_return_error` で
  チェーンを確認する（`Verify return code: 21` ならフルチェーン未設定）。
- **証明書更新が反映されない**: サービス再起動が必要（起動時ロードのため）。
