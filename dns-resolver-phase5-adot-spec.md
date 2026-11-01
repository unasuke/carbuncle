# dns-resolver Phase 5 spec — 権威サーバへの opportunistic DoT (ADoT / RFC 9539)

> 状態: **`/sorah-spec:review` 完了・実装着手可能。** RFC 9539 (`docs/rfc9539.txt`) と
> design doc ADR-044〜046 / ADR-051 / ADR-056 / ADR-058 / ADR-059 を上位参照点として起案し、
> 10 バッチのインタビューで全設計を確定した。`/sorah-spec:implement` で実装する。
> 下調べで見つかった既存の不具合 2 件 (EOF と timeout の混同、`dot_handshake_timeout_ms`
> の未配線) もこの spec で直す (§4.2)。

## 1. ゴール

iterative 解決で**権威サーバへ送るクエリを、相手が対応していれば DoT で暗号化する**。
RFC 9539 の unilateral / opportunistic 方式 — 事前の合意も証明書検証もなく、NS の IP の
853/TCP を叩いてみて、繋がれば使う。

- 経路上の**受動的な盗聴者**から、carbuncle → 権威の区間のクエリを隠す。能動的攻撃者
  (ダウングレード・MITM) は防げない (RFC 9539 §7)。
- **解決結果は一切変えない。** 暗号化できるかどうかは応答内容に影響せず、失敗時は
  必ず Do53 に落ちる。遅延の増加も初回の probe では発生させない (§6.3)。
- 導入効果を**数字で見られる**ようにする — 上流クエリのうち何 % が暗号化されたか
  (RFC 9539 §6.2 が実装者に報告を求めている値)。

### 非ゴール

- ADoQ (DoQ, RFC 9250)。Ruby に実用的な QUIC スタックが無い (DoH spec と同じ判断)。
  RFC 9539 §4.4 は DoT か DoQ の**どちらか一方**で MUST を満たす。
- 権威サーバの認証 (DANE / DELEG / SVCB による transport signaling)。draft 段階。
- forwarding モードへの適用。forwarding は既に設定済み forwarder への DoT がある (ADR-044)。
- 権威サーバ側の実装 (carbuncle は権威サーバではない)。

## 2. 完了基準

### 2.1 プロトコル適合 (RFC 9539 §4)

1. `upstream.adot.enabled: true` のとき、状態が null の NS IP X へのクエリは
   **Do53 で即送信**し、並行して X:853 へ DoT 接続を試みる (probe。きっかけのクエリを
   DoT でも送り、応答が返ることまで確かめる — §6.3)。Do53 の応答で解決は進み、probe の
   完了を待たない。
2. probe が成功した後、`persistence` 以内の X へのクエリは **Do53 を送らず DoT のみ**で
   送る (§4.6.1)。stub の UDP/TCP 受信カウントが増えないことで検証する。
3. probe が失敗 (接続拒否・timeout・ハンドシェイク失敗・応答なし) した X には、
   `damping` の間 853 への接続を**試みない** (§4.6.3)。
4. 確立済みの DoT が失敗したら、そのクエリは**同じ解決の中で Do53 に再送**され、
   解決は成功する (§4.6.5 / §4.6.6)。X の状態は fail (connect / ハンドシェイクの
   timeout なら timeout) になる (§6.2.1)。
5. サーバがアイドル接続を正常 close しても status は success のまま。次のクエリで
   即座に再接続する (§4.6.7)。
6. ClientHello に **SNI を載せない** (§4.6.3.3)。ALPN は `"dot"` (§4.4)。
7. **どんな証明書でも受け入れる** (§4.6.3.4)。検証失敗を理由に切断しない。
8. 状態表は NS の **IP アドレス単位** (§4.2)。同じ NS 名の別 IP は独立に扱う。

### 2.2 既存機能の非退行

1. `adot.enabled: false` (既定) のとき、iterative の上流への挙動は現状とバイト単位で
   同一。853 への接続は 1 本も発生しない。(forwarder の DoT は §4.2 の不具合修正で
   変わる — EOF で 1 回張り直す、ハンドシェイクを `dot_handshake_timeout_ms` で縛る。)
2. `test/engines/conformance/` の iterative 系が、adot 有効の Fiber と無効の
   SyncDriver で Pass/Fail 一致する (応答内容が変わらないことの確認)。
3. DNSSEC 検証結果 (AD / SERVFAIL) は transport に依存しない。
4. TC=1 → TCP fallback (ADR-042) は Do53 経路で従来どおり動く。DoT 経路では
   TC=1 は来ない前提だが、来た場合も `:tcp` の再送は DoT に載せる (§6.2)。

### 2.3 観測性

1. `adot_*` 6 列が `stats_hourly` / `stats_hourly_by_engine` に additive に追加され、
   既存 DB でも起動時に migrate される (contract v1 のまま)。
2. `carbuncle-telemetry` が暗号化率を表示する。列の無い古い DB でも落ちない。
3. control plane の `stats` に §6.6 の 7 項目が出る。
4. `logging.level: info` で `iterator.adot_probe_ok` が見え、probe の失敗は見えない。

### 2.4 エンジン等価性

**FiberEngine 限定**。DoH (ADR-056) に続く 2 例目の明示的な例外とする。

- Ractor に入れるには、状態表を共有する専用 Ractor (FetchLimiter 型) と上流 DoT の
  接続プールが要る。後者は ADR-045 で fast-follow のまま未着手で、Ractor の上流 DoT は
  毎クエリ新規接続になっている。ADoT のために両方を作る価値は、本番が Fiber である
  現状では無い。
- SyncDriver にも入れない。conformance の oracle であり、ADoT は応答内容を変えない
  (§2.2) ので、oracle 側に持つ意味がない。
- `engine: ractor` (省略時を含む) + `adot.enabled: true` は、起動時に設定エラーで
  fail fast する。DoH と同じく、黙って Do53 で動かすと「有効にしたつもりで平文」に
  なるため。

## 3. スコープ

### 含む

- 純粋層の状態表と判定ロジック `Pure::Adot` (時刻を注入、IO なし)
- FiberEngine の上流 DoT 接続プールの共通化 (forwarder 用と ADoT 用で共有)
- FiberEngine の `:query_ns` への bolt-on (RFC 9539 §4.3 の「既存の Do53 処理へのフック」)
- 設定 `upstream.adot.*` と limits `adot_*`
- 状態表の JSON ファイルへの永続化 (RFC 9539 §4.5)
- 観測性: JSON イベント (層 1) + `adot_*` 時間別カウンタ (層 2) + control plane の 7 項目
- `StubAuthoritative` の DoT 対応と Knot fixture の DoT (テスト)
- 既存不具合 2 件の修正 (§4.2)

### 含まない (v1)

| 項目 | RFC | 理由 |
|------|-----|------|
| ADoQ | §4.4 SHOULD | QUIC スタックなし |
| EDNS padding (RFC 7830 / 8467) | §4.6.8.1 SHOULD | `Pure::Wire` に EDNS option の書き込みが無い。fast-follow |
| TLS 1.3 early data | §4.6.3.1 SHOULD | Ruby OpenSSL の 0-RTT API が不十分 |
| セッション再開チケットの保持 | §4.6.3.2 SHOULD | fast-follow。in-memory の `SSL::Session` 保持なら小さい |
| pipelining / out-of-order 受信 | §4.6.8.2 SHOULD/MUST | 1 接続 1 in-flight (ADR-045 と同じ)。MUST は「複数を多重化するなら」の条件付きで、多重化しないので非該当 |
| 送信元 IP ごとの状態表 | §4.5 MAY | 送信元は 1 つ |
| keepalive 用の合成クエリ | §4.6.11 MAY | 不要 |

## 4. 成果物一覧

### 4.1 純粋層 — `Pure::Adot`

RFC 9539 Table 2 のうち **再起動越えで保持される 4 フィールド**だけを純粋な値として
持つ。`session` / `queries` / `last-activity` は IO の実体なので engine 側 (§4.2)。
`resumptions` は v1 では持たない (§3)。

時刻はすべて **wall-clock の Unix epoch ミリ秒** (`Integer`)。状態ファイル (§4.3) に
書いて再起動後も意味を保つため。monotonic は再起動で起点が変わるので使えない。
時計が巻き戻った場合、経過時間 `now - t` が負になるが、「まだ期限内」として扱われる
だけで安全側に倒れる (persistence 内なら DoT のまま、damping 内なら probe しない)。
persistence 3 日 / damping 1 日の粒度では NTP の調整は無視できる。

RFC §4.6.3 冒頭の「pending のまま `timeout` を超えたら status = timeout」は純粋層では
判定しない。接続の打ち切りは engine が自前の monotonic deadline
(`adot_probe_timeout_ms` / `adot_connect_timeout_ms`) で行い、打ち切ったときに
`timed_out` 遷移を呼ぶ。wall-clock で 4 秒を測ると時計の調整に弱いため。
「X の接続が進行中か」も engine が持つ (§4.2)。

```ruby
module Carbuncle::Resolver::Pure::Adot
  # status: nil | :success | :fail | :timeout。時刻はすべて epoch ms (Integer) か nil。
  Record = Data.define(:status, :initiated, :completed, :last_response)
  EMPTY = Record.new(status: nil, initiated: nil, completed: nil, last_response: nil)
  Params = Data.define(:persistence_ms, :damping_ms)

  # engine が X へのクエリをどう送るか。
  #   :encrypted_only — DoT のみ (§4.6.1: established か、success かつ persistence 内)
  #   :do53_and_probe — Do53 で送り、probe を積む (§4.6.3 の開始条件を満たす)
  #   :do53_only      — Do53 のみ (fail / timeout で damping 内)
  # established: X への DoT 接続がプールに 1 本以上ある (使用中を含む)。
  # probe が進行中・待機中かどうかは engine が別に見て、:do53_and_probe を
  # :do53_only に読み替える (§6.2)。
  def self.decide(record, now:, params:, established:) -> Symbol

  # 状態遷移 (すべて新しい Record を返す)
  def self.initiated(record, now:)          # §4.6.3
  def self.handshake_ok(record, now:)       # §4.6.4
  def self.handshake_failed(record, now:)   # §4.6.5
  def self.timed_out(record, now:)          # §4.6.3 pending 超過 (engine の deadline)
  def self.transport_failed(record, now:)   # §4.6.6
  def self.response_received(record, now:) # §4.6.9 last_response 更新

  # DoT で返った bytes が、送ったクエリへの整形式の応答か。decode でき、QR=1、
  # TxID 一致、question (qname の大文字小文字 = 0x20 を含む / qtype / qclass) 一致。
  # probe の success 判定 (§6.3) と前景の不正応答判定 (§6.2) で共用する。
  def self.response_matches?(query_packet, response_bytes) -> bool
end
```

RFC の 2 つの条件 (§4.6.1 の Do53 を送らない条件、§4.6.3 の接続を始めてよい条件) は
`decide` の中の private な述語にし、テストは `decide` を表駆動で叩く。engine の分岐が
3 択になり、RFC の条件の組み合わせを engine 側で再実装しないで済む。

`decide` の判定順:
1. `established` → `:encrypted_only`
2. `status == :success` かつ `now - last_response < persistence_ms` → `:encrypted_only`
3. `status == :success` (persistence 切れ) → `:do53_and_probe`
4. `status` が `:fail` / `:timeout` かつ `now - completed > damping_ms` → `:do53_and_probe`
5. `status` が nil かつ `initiated` が nil → `:do53_and_probe`
6. それ以外 → `:do53_only`

5 の「`status` が nil で `initiated` がある」は「接続を始めたが結果が出ていない」状態で、
停止時に打ち切られた probe (§6.3.1) の後などに起きる。RFC どおり 6 に落ちて Do53 のみに
なるが、それだと永久に probe されない。**`initiated` から `damping_ms` を過ぎていれば
4 と同じく `:do53_and_probe`** にする (RFC は pending timeout で timeout に落ちる前提で、
この状態が残り続けることを想定していない)。

RBS: `sig/carbuncle/resolver/pure/adot.rbs`。

### 4.2 FiberEngine

- **`Engines::Fiber::DotPool`** (新規、リファクタ): 現 `fiber/iterator.rb` の
  `@dot_sems` / `@dot_idle` / `@dot_contexts` / `take_idle` / `stash_idle` /
  `dot_open` / `dot_query` / `ssl_read_n` を切り出す。キーは `(address, port)`、
  SNI は `auth_name` が nil なら送らない (現状どおり)。イベント名・カウンタキーは
  呼び出し側がコールバックで渡す (forwarder は `iterator.dot_*`、ADoT は
  `iterator.adot_*`)。切り出しと同時に、既存の不具合を 2 つ直す (forwarder にも効く):
  1. **EOF と timeout を区別する。** 現 `ssl_read_n` はどちらも `nil` を返すため、
     プールに残っていたアイドル接続を相手が閉じていると、次のクエリはその接続で
     EOF を読み、クエリ失敗として次の forwarder に移ってしまう。切り出し後は読み取り
     結果を `bytes` / `:eof` / `:timeout` で返し、**プールから取った接続で最初の読み取りが
     `:eof` なら、新しい接続で 1 回だけやり直す**。新しい接続での `:eof` は失敗扱い。
     ADoT ではこの区別が RFC 9539 §4.6.7 (正常 close は失敗にしない) の前提になる。
     ADR-045 に訂正ノートを付ける。
  2. **`dot_handshake_timeout_ms` を配線する。** limits に定義されているが `lib` 内で
     参照が無く、forwarder のハンドシェイクは実際には `upstream_timeout_ms` (1500) で
     打ち切られていた。`DotPool#open` は connect + ハンドシェイクを呼び出し側が渡す
     `handshake_timeout_ms` で縛り (forwarder は `dot_handshake_timeout_ms`、ADoT は
     `adot_probe_timeout_ms` / `adot_connect_timeout_ms` — §6.2)、クエリの読み書きは
     `upstream_timeout_ms` で縛る。

  **境界: 結果を値で返し、ログとカウンタは呼び出し側が出す。** `DotPool` はイベント名を
  知らない。forwarder の現在の発火点 (`fiber/iterator.rb:347-379`) は呼び出し側に移し、
  出すイベント・payload は変えない。

  ```ruby
  # DotPool#query(forwarder, packet, handshake_timeout_ms:, query_timeout_ms:,
  #               may_open: -> { true }) -> Result
  Result = Data.define(:kind, :bytes, :error, :new_connection, :handshake_ms, :tls_version)
  # kind:
  #   :ok                — bytes に応答 (照合はしない。呼び出し側の責務)
  #   :connect_refused   — TCP RST / ECONNREFUSED
  #   :connect_timeout   — connect が handshake_timeout_ms 内に終わらない / その他の connect 失敗
  #   :handshake_timeout — TLS ハンドシェイクが deadline 内に終わらない
  #   :handshake         — TLS ハンドシェイク失敗 (alert 等)
  #   :verify            — verify_peer! 失敗 (strict の forwarder のみ。ADoT では起きない)
  #   :timeout           — クエリの書き込み / 応答の読み取りが query_timeout_ms 内に終わらない
  #   :eof               — 相手が閉じた (プール接続での 1 回目は内部で張り直すので、
  #                        返るのは張り直した接続でも EOF だった場合だけ)
  #   :bad_response      — 応答は来たが validate が拒否した (接続は閉じ、プールに戻さない)
  #   :no_capacity       — may_open が false を返し、新しい接続を始めなかった
  # new_connection: この呼び出しで新しいハンドシェイクをしたか (カウンタ用)
  ```

  `may_open` は ADoT が `adot_max_sessions` の判定 (§4.2 の総接続数) を差し込むための
  フック。forwarder は既定 (常に true) のまま。
- **`Engines::Fiber::Adot`** (新規): engine 単位で 1 つ。`@engine.adot` で参照し、
  `adot.enabled: false` なら生成しない (nil)。
  - 状態表 `{ip_string => Pure::Adot::Record}`。キーは `IPAddr#to_s` (IPv6 は圧縮形式)。**`adot_max_servers` で LRU 上限**
    (referral の glue は攻撃者が選べる値なので、上限なしだとメモリを食われる)。
    LRU は Ruby の Hash の挿入順で実装する: 参照・更新のたびに `delete` して再挿入し、
    上限を超えたら先頭 (最も古く参照されたもの) を消す。status による優先度は付けない。
    追い出したエントリの接続はプールに残り、アイドル失効で閉じる。
  - `DotPool` インスタンス (ADoT 専用。forwarder とはプールを分ける)。
    `profile: :opportunistic, auth_name: nil, spki_pins: []` の合成 `Config::Forwarder` で
    接続する。`Shared::Tls.build_client_context` は変更不要 (VERIFY_NONE + ALPN `dot` に
    なることを調査済み)。
  - 同時 probe 数の `Async::Semaphore` (`adot_max_concurrent_probes`)。**満杯なら
    probe は待ち行列に入り、空きが出たら実行する** (§6.3)。
  - サーバごとの接続は `adot_max_conns_per_server` 本まで。全部使用中なら、forwarder
    と同じ `Async::Semaphore` で**空くまで待つ** (Do53 に落とさない)。RFC §4.6.1 は
    success のサーバに Do53 を送らないよう求めており、混雑時だけ平文に漏れるのを
    避けるため。待ち時間の上限は解決全体の `total_resolve_timeout_ms`。
  - 総接続数の上限 `adot_max_sessions`。新しい接続が要るときに上限に達していたら、
    `last_activity` が最古の**アイドル**接続を閉じて空ける (§4.6.10、
    `iterator.adot_session_evicted`)。閉じられるアイドル接続が 1 本も無い (全部使用中)
    なら**新しい接続を始めない**: 前景のクエリは Do53 で送り、status は変えない。
    probe は待ち行列に残す。回数は control plane の `adot_sessions_exhausted`。
  - `send_recv(addr, packet, transport) -> bytes | nil` を公開。iterator の
    `:query_ns` はこれを呼ぶだけにする。
  - コンストラクタで `port_for:` を注入できる。既定は `->(addr) { addr.is_a?(IPAddr) ? 853 : nil }`。
    `nil` を返した宛先には ADoT を適用せず、従来の Do53 経路だけを使う。テストは
    `{ip_or_AddrPort => dot_port}` を引く lambda を渡す (SyncDriver の
    `upstream_port_map` と同じ発想)。limits や設定には出さない — 本番で 853 以外に
    向ける理由が無く、サーバごとに違うポートは設定では表せないため。
- `fiber/iterator.rb` の `:query_ns` 分岐: `@engine.adot` があれば委譲、無ければ現状の
  `udp_send_recv` / `tcp_send_recv`。
- `AddrPort` (テストの root hint) は既定の `port_for` で `nil` になるので ADoT の対象外。
  テストで AddrPort 宛てに ADoT を試すときは、`port_for` で明示的に対応付ける。

### 4.3 状態ファイル — `Engines::Fiber::AdotStateStore`

RFC 9539 §4.5 は `status` / `initiated` / `completed` / `last-response` を再起動越しに
保持するよう求めている。これに従い JSON ファイルに保存する。保存しないと再起動の
たびに全サーバを probe し直し、damping 中だった 853 非対応サーバにも再び接続する。

- **場所**: `upstream.adot.state_path`。省略時は `telemetry.db_path` と同じディレクトリの
  `adot-state.json` (本番なら `/var/lib/carbuncle/adot-state.json`)。
  `telemetry.db_path` も無いときは永続化しない (in-memory のみ、起動時に
  `iterator.adot_state_ephemeral` を info で 1 行)。
- **形式**:
  ```json
  {"version": 1,
   "servers": {"192.0.2.53": {"dot": {"status": "success", "initiated": 1758600000000,
                                      "completed": 1758600000120, "last_response": 1758600300000}}}}
  ```
  トランスポートでネストするのは、将来 ADoQ を足すときに形式を変えずに済ませるため
  (RFC の「IP × トランスポート」の表そのもの)。`status` が null のエントリは書かない。
  書き出す順は LRU 順 (古い順) にし、読み込み時にその順で挿入して LRU を復元する。
  `adot_max_servers` を超える分は読み込み時に古い側から捨てる。
- **書き込み**: 5 分ごと (変更があったときだけ) + engine の shutdown 時。
  `<path>.tmp` に書いて `File.rename` で置き換える (原子的)。書き込み失敗は
  `iterator.adot_state_save_failed` (warn) を出して続行する。定期タスクは telemetry の
  rollup ループと同じく engine の `Async` task 配下に置く。
- **起動時の検査はしない**: `state_path` の親ディレクトリが無い・書けない場合も起動は
  止めない。状態はキャッシュなので、書き込みのたびに出る warn で気づければ十分。
- **読み込み**: engine 起動時に 1 回。ファイルが無い → 空から始める (ログなし)。
  読めない・JSON として壊れている・`version` が 1 でない → `iterator.adot_state_load_failed`
  (warn、payload は `path` と `reason`) を出して空から始め、次の書き込みで上書きする。
  状態は最適化のためのキャッシュに過ぎないので、起動は止めない。個々のエントリが
  不正 (未知の status、整数でない時刻、IP として解釈できないキー) ならそのエントリだけ
  捨てる。
- **破棄の手段**: 管理者がファイルを消して再起動すれば全サーバが初期状態に戻る
  (RFC の "explicitly cleared by administrative action")。control plane の操作は足さない。

参考: RFC 5011 の管理状態 (`managed_keys.rb:153`) は `File.write` で直接上書きしており、
書き込み途中のクラッシュでファイルが壊れうる。こちらは tmp + rename にする。

### 4.4 設定

```yaml
upstream:
  mode: iterative
  adot:
    enabled: false
    state_path: /var/lib/carbuncle/adot-state.json   # 任意。§4.3
```

設定エラー (起動時に fail fast):
- `mode: forwarding` + `adot.enabled: true` — forwarding では権威に問い合わせないので、
  指定されていたら設定ミスとみなす。
- `engine` が `fiber` 以外 + `adot.enabled: true` — §2.4。DoH の検査
  (`config.rb:325`) と同じ位置・同じ形で行う。

restart-only (`HOT_RELOADABLE` に入れない)。`Config::Upstream` に `adot` を追加
(`Data.define` → `sig/` も更新)。

### 4.5 limits

| キー | 既定 | 出典 / 用途 |
|------|------|------------|
| `adot_persistence_ms` | 259_200_000 (3 日) | RFC 9539 Table 1 |
| `adot_damping_ms` | 86_400_000 (1 日) | RFC 9539 Table 1 |
| `adot_probe_timeout_ms` | 4000 | RFC 9539 Table 1 の `timeout`。probe の connect + ハンドシェイク |
| `adot_connect_timeout_ms` | 1500 | success のサーバへ前景で張る新規接続の connect + ハンドシェイク |
| `adot_idle_timeout_ms` | 15000 | プール接続のアイドル失効 (`dot_idle_timeout_ms` と同値) |
| `adot_max_conns_per_server` | 2 | `dot_max_conns_per_upstream` と同値 |
| `adot_max_sessions` | 256 | 同時に開いている ADoT 接続の総数 |
| `adot_max_concurrent_probes` | 16 | 同時進行する probe の数 |
| `adot_probe_queue_max` | 256 | probe 待ち行列の長さ。溢れた probe は捨てる (§6.3) |
| `adot_max_servers` | 10_000 | 状態表のエントリ数 (LRU) |

クエリの読み書きの上限は、probe・前景とも既存の `upstream_timeout_ms` (1500) を使う。

`timeout` を 2 つに分けた理由: RFC の 4 秒は裏で走る probe を想定した値で、解決を
待たせない。一方 success のサーバへの前景の接続は解決を直接待たせるので、4 秒待つと
「相手が黙ったとき 4 秒 + Do53」の遅延が出る。前景は Do53 の `upstream_timeout_ms` と
揃えて、最悪でも Do53 を 2 回待つ程度に抑える。

**fd の予算**: `adot_max_sessions` 256 が DoT リスナ 512 + TCP 256 に加わる。
`LimitNOFILE=8192` の範囲内だが `docs/operations.md` §3.3.1 の内訳に追記する。

## 5. design doc の依存先

- ADR-042 (TC → TCP fallback)、ADR-044 (forwarding。ADoT を退けた根拠の訂正が必要 — §8)、
  ADR-045 (DoT 接続再利用)、ADR-046 (Opportunistic プロファイル)、
  ADR-051 / ADR-058 (層 2 カウンタの配線と「transport 列を足さない」判断)、
  ADR-056 (Fiber 限定の先例)、ADR-059 (connected UDP)
- §9.3 (攻撃面 — 853 への外向き接続が増える)、§9.5 Limits v0 (キー追加)

## 6. 実装ガイド

### 6.1 bolt-on の位置 — pure の状態機械は変えない

RFC 9539 §4.3 は「Do53 の既存処理にいくつかのフックを足す bolt-on」として書かれている。
それに合わせて、**`Pure::Iterative` の effect は `[:query_ns, addr, packet, transport]`
のまま**にし、transport の選択は engine の `:query_ns` 処理の内側で行う。

- state machine から見ると「応答 bytes が返ってきた / nil だった」だけで、DoT で来たか
  Do53 で来たかは区別しない。TxID / 0x20 / question の照合は従来どおり効く。
- ADoT の失敗 → Do53 再送は `Adot#send_recv` の内側で完結させ、`nil` を返すのは
  **Do53 も失敗したときだけ**にする。こうすれば `retry_or_fallback` (次の NS へ) の
  意味が変わらない。
- 代替案 (pure 層に `:query_ns_dot` effect を足す) は、3 engine と conformance の
  すべてに波及するので取らない。

### 6.2 `Adot#send_recv` の分岐

```
port = port_for.(addr); return do53(addr, packet, transport) if port.nil?
record = table.fetch(ip, EMPTY)                  # LRU を更新
case decide(record, now: wall_ms, params:, established: pool.established?(ip, port))
when :encrypted_only
  result = pool.query(..., handshake_timeout_ms: adot_connect_timeout_ms,
                           query_timeout_ms: upstream_timeout_ms, may_open: sessions_available?)
  if result.kind == :ok && response_matches?(packet, result.bytes)
    table[ip] = response_received(record); return result.bytes
  end
  table[ip] = 遷移 (§6.2.1)                       # :no_capacity なら変えない
  return do53(addr, packet, transport)           # 同じ解決の中で再送
when :do53_and_probe
  enqueue_probe(ip, port, packet) unless probe_pending?(ip)   # 解決は待たない
end
do53(addr, packet, transport)
```

`do53` は現行の `udp_send_recv` / `tcp_send_recv` (transport で選ぶ)。

probe は待ち行列から取り出して**実行する直前にもう一度 `decide` を呼び**、
`:do53_and_probe` 以外なら何もせず捨てる。待っている間に前景の接続で success に
なっている場合や、別の経路で fail が記録された場合に、無駄な接続をしないため。

- DoT で返った bytes が `response_matches?` を満たさない (decode 不能・TxID 不一致・
  question 不一致) ときは、**transport failure として扱う** (status = fail、接続を閉じ、
  同じサーバへ Do53 で再送)。state machine に渡して `retry_or_fallback` させると、
  次の NS へ移るだけで DoT の status は success のまま残り、壊れた DoT 実装に
  persistence の 3 日間クエリを送り続けることになるため。照合は state machine 側でも
  もう一度行われるが、二重に見ても害は無い。
- `transport == :tcp` (TC fallback) でも DoT 経路が使えるなら DoT に載せる。DoT は
  TCP なので TC fallback の目的を満たす。
- 正常 close (EOF を読んだ) は `transport_failed` にしない — status はそのまま、
  そのクエリだけ新しい接続でもう一度 DoT を試し、それも駄目なら Do53 (§4.6.7)。
  「新しい接続でもう一度」は `DotPool` の EOF 再試行 (§4.2) そのもの。
- 宛先アドレスの種別 (RFC 1918 / loopback / link-local / ULA) では区別しない。
  Do53 が既に届いている宛先に 853 を叩くだけで、失敗しても damping で 1 日 1 回に
  抑えられる。分岐を増やすほどの害が無い。
- 前景の新規接続は `adot_connect_timeout_ms` (1500) で縛る。相手が黙ったときの
  最悪遅延は connect 1.5 秒 + Do53 の `upstream_timeout_ms` になる。

### 6.2.1 失敗の種類と状態遷移

| `Result#kind` / 照合 | probe | 前景 (`:encrypted_only`) |
|------|-------|------|
| `:ok` + `response_matches?` | `handshake_ok` (+ `response_received`)、`adot_probe_ok` | `response_received` |
| `:ok` + 照合失敗 (`bad_response`) | `handshake_ok` の後 `transport_failed` → fail | `transport_failed` → fail、Do53 再送 |
| `:connect_refused` / `:handshake` | `handshake_failed` → fail | `handshake_failed` → fail、Do53 再送 |
| `:connect_timeout` / `:handshake_timeout` | `timed_out` → timeout | `timed_out` → timeout、Do53 再送 |
| `:timeout` (ハンドシェイク後に応答なし) | `transport_failed` → fail | `transport_failed` → fail、Do53 再送 |
| `:eof` (張り直しても EOF) | `transport_failed` → fail | `transport_failed` → fail、Do53 再送 |
| `:no_capacity` | 待ち行列に戻す (状態は変えない) | 状態は変えず Do53 (`adot_sessions_exhausted`) |

- 前景の失敗はすべて `iterator.adot_query_fail` (info) と `adot_fallback` を出す。
  `:no_capacity` は失敗ではないので出さない。
- probe の失敗は `iterator.adot_probe_fail` (debug)。
- `:eof` が fail になるのは「張り直した直後の接続でも EOF」の場合だけで、これは
  ハンドシェイク直後に閉じる実装なので §4.6.7 の正常 close ではない。

### 6.3 probe の中身 — 起動したクエリを DoT でも送る

probe はハンドシェイクだけでなく、**それを引き起こしたクエリを DoT で送り、整形式の
応答が返ることまで**確認する。応答は捨てる (Do53 側が既に処理済み = RFC の
"already processed")。

success の条件: ハンドシェイク完了 **かつ** 応答が DNS メッセージとして decode でき、
TxID と question (qname の大文字小文字を含む) が送ったクエリと一致する。rcode は
見ない — REFUSED も SERVFAIL も「853 で DNS を話している」証拠としては十分で、
中身の妥当性は Do53 と同じく state machine 側の問題になる。

- 853 でハンドシェイクは通るが DNS を返さないサーバ (§4.6.12 の例、§8 の「公開
  リゾルバが NS の IP を兼ねている」ケース) を success と誤認しないため。
- RFC の status はハンドシェイク完了で success になるが、直後のクエリ失敗は §4.6.6 の
  transport failure として fail に落ちるので、結果は同じになる。先に確かめるだけ。
- probe fiber は engine の `Async` task 配下で起動する。

**待ち行列**: 同時 probe 数が `adot_max_concurrent_probes` に達しているとき、新しい
probe は待ち行列に入り、空きが出た順に実行する。

- 同じ X の probe は 1 つしか持たない (進行中・待機中なら積まない)。
- `initiated` は**実際に接続を始めた時刻**で立てる (待ち行列に入れた時刻ではない)。
  待ち時間が RFC の pending timeout (§4.6.3 冒頭) に数えられて、接続も試していない
  サーバが timeout 扱いになるのを避けるため。
- 待ち行列の長さは `adot_probe_queue_max` (256) まで。溢れたら**新しい方を捨てる**。
  捨てた probe は状態を一切変えない (`initiated` も立てない) ので、次に X へ問い合わせる
  ときにまた積まれる。捨てた累計は control plane の `adot_probes_dropped`。


### 6.3.1 停止時の後始末

engine の `stop` は `@stopped` を立てるだけで、各 fiber が自分で閉じる方式 (現状の
`engine.rb:89`)。ADoT はこれに合わせて次の順で片付ける:

1. probe の待ち行列を捨てる。進行中の probe は打ち切り、**結果を状態に反映しない**。
   打ち切りを fail / timeout と記録すると、再起動後 damping の 1 日間そのサーバを
   試さなくなるため。
2. `run` の `ensure` (`@telemetry&.stop` と同じ位置) で状態ファイルを書く (§4.3)。
3. ADoT の `DotPool` の接続をすべて閉じる。

### 6.3.2 DoT 応答の TC=1

特別扱いしない。state machine は TC=1 を見ると同じサーバに `:tcp` で再送し、`Adot` は
`:tcp` も DoT に載せるので、同じ DoT 接続に 2 回目が飛ぶ。2 回目も TC=1 なら state
machine は `transport == :tcp` として受理する (ループしない)。RFC 9539 §3 は応答内容が
transport で変わらないことを求めており、64 KiB まで載る DoT で TC=1 は実際には
起きない。無駄な 1 往復を許容して分岐を増やさない。

### 6.4 JSON イベント (層 1)

component は `iterator`。`ns_addr` は `IPAddr#to_s` の文字列 (IPv6 は圧縮形式、状態表の
キーと同じ)。**qname はどのイベントにも入れない** (NS の IP だけで、
どのゾーンを引いたかは十分推測できるため)。

| event | level | payload | 発火点 |
|-------|-------|---------|--------|
| `iterator.adot_probe_ok` | info | `ns_addr`, `handshake_ms`, `tls_version` | probe 成功 |
| `iterator.adot_probe_fail` | debug | `ns_addr`, `reason` | probe 失敗 |
| `iterator.adot_query_fail` | info | `ns_addr`, `reason` | success だった X で失敗し Do53 に落ちた |
| `iterator.adot_session_evicted` | debug | `ns_addr`, `idle_ms` | `adot_max_sessions` による close |
| `iterator.adot_state_load_failed` | warn | `path`, `reason` | 状態ファイルが読めない (§4.3) |
| `iterator.adot_state_save_failed` | warn | `path`, `reason` | 状態ファイルが書けない (§4.3) |
| `iterator.adot_state_ephemeral` | info | — | `state_path` も `telemetry.db_path` も無く、永続化しない (起動時 1 回) |

`iterator.adot_state_*` の `reason` は例外クラス名とメッセージ (`"Errno::EACCES: ..."`)。

- `adot_probe_ok` を info にするのは、対応サーバが少数で、persistence があるため
  1 サーバあたり数日に 1 回程度しか出ないから。本番 (`logging.level: info`) で
  「どのサーバが暗号化できたか」をログから拾える。
- `adot_probe_fail` を debug にするのは、**大多数の権威は 853 を開けていないので
  失敗が正常系**だから。info 以上だと毎日数千行になる。件数は層 2 で見る。
- `reason` の値は `DotPool::Result#kind` をそのまま使う (`connect_refused` /
  `connect_timeout` / `handshake_timeout` / `handshake` / `timeout` / `eof`) に、
  `bad_response` (`response_matches?` が偽) を足したもの。`:ok` / `:verify` /
  `:no_capacity` は ADoT の失敗イベントには現れない。
- `handshake_ms` はハンドシェイクにかかった時間 (整数ミリ秒)、`tls_version` は
  `SSLSocket#ssl_version` の文字列 (`"TLSv1.3"` など)。

### 6.5 時間別カウンタ (層 2) — `adot_*` 6 列

ADR-051 / ADR-058 と同じ配線: `@engine.observe_adot(key)` → Fiber telemetry の
`@adot_by_hour` → `rollup_hour(extra_adot:)` → `stats_hourly` /
`stats_hourly_by_engine` の `adot_<key>` 列。`migrate_adot_columns!` で additive
追加 (**contract v1 のまま**)。logger を通さないので `logging.level` に依存しない。

| 列 | 数えるもの |
|----|-----------|
| `adot_sent_encrypted` | DoT で権威にクエリを書き込んだ回数 (probe を含む) |
| `adot_sent_cleartext` | Do53 (UDP/TCP) で権威にクエリを送信した回数 |
| `adot_handshake_ok` | 成立した DoT ハンドシェイク (probe + 既知サーバへの再接続) |
| `adot_handshake_fail` | 失敗したハンドシェイク (connect 失敗を含む) |
| `adot_probe_ok` | status が success でなかったサーバで probe が成功した数 (= 新規発見) |
| `adot_fallback` | DoT で送ろうとして失敗し、Do53 に再送したクエリ数 |

- **主指標は暗号化率** `adot_sent_encrypted / (adot_sent_encrypted + adot_sent_cleartext)`
  で、reader が導出する (列にしない)。「送った」で数えるのは、平文で送った時点で漏れて
  いるので、応答が返ったかどうかは関係ないため。単位は**ワイヤに書いた回数**: EOF で
  張り直して 2 回書けば 2、TC fallback の TCP 再送も 1、probe で両方に送れば両方に 1。
  「平文で何回漏れたか」に忠実な数え方にする。
- `queries_per_adot_conn = adot_sent_encrypted / adot_handshake_ok` も reader で導出。
  **`total` を分子にしない** (ADR-051 の訂正と同じ理由)。
- 既存の `dot_iterator_*` 列は**流用しない**。あれは forwarding の意味で定義されており、
  混ぜると forwarding を使い始めたときに読めなくなる。
- `reason` では分割しない (ADR-051 と同じ判断。理由はログで見る)。
- `adot.enabled: false` のときは 6 列とも 0 (Do53 の送信数も数えない)。列名の `adot_` と
  意味を一致させるため。有効化前のベースラインは取れないが、有効化直後の暗号化率は
  ほぼ 0 から始まるので、そこからの推移で効果は読める。
- `queries_*` に transport 列は足さない (ADR-051 / ADR-058 と同じ。本番は
  `blocked_only` なので allow 行がそもそも残らない)。

### 6.6 control plane の gauge

状態表の「今」の姿は時間別カウンタでは表せないので、`stats` に gauge を足す
(`additionalProperties` なので openapi は追記のみ):

- `adot_servers_success` / `adot_servers_fail` / `adot_servers_timeout` — 状態表の内訳
- `adot_sessions_open` — 開いている接続数
- `adot_probes_queued` — 現在待ち行列にある probe の数
- 累計カウンタ (gauge ではないが、hourly にするほどではない運用上の警報):
  - `adot_probes_dropped` — 待ち行列が溢れて捨てた probe の数 (0 でなければ
    `adot_max_concurrent_probes` か `adot_probe_queue_max` を上げる材料)
  - `adot_sessions_exhausted` — `adot_max_sessions` が全部使用中で、前景のクエリを
    Do53 に回した数 (0 でなければ `adot_max_sessions` を上げる材料)

### 6.7 `carbuncle-telemetry`

`DoT out:` の次に `ADoT:` 行を足す (`adot_*` のどれかが 0 でないときだけ表示):

```
ADoT:     encrypted 1234 / cleartext 5678 (17.9%) · handshakes 40 ok / 812 fail · new 12 · fallback 3 · 30.9 q/conn
```

読み取り側は read-only なので `adot_columns?` で列の有無を見る (既存パターン)。

## 7. テスト計画

### 7.1 純粋層 (`test/pure/adot/test_adot.rb`)

`decide` を §4.1 の判定順の各行について表駆動で:
- established (status に関係なく `:encrypted_only`)
- success かつ persistence 内 / ちょうど境界 / 超過
- fail・timeout で damping 内 / ちょうど境界 / 超過
- 空の Record
- `initiated` だけあって status が nil (damping 内 → `:do53_only`、超過 → `:do53_and_probe`)
- 時計の巻き戻り (`now` が `last_response` / `completed` より前)
- 各遷移関数の後のフィールド値

`response_matches?`: 一致 / TxID 不一致 / qname の大文字小文字違い / qtype 違い /
QR=0 / decode 不能 / 空 bytes。

状態ファイル (`test/engines/fiber/test_adot_state_store.rb`、ファイル IO のみ):
往復で LRU 順が保たれる / 無いファイル / 壊れた JSON / version 違い / 不正エントリだけ
捨てる / `adot_max_servers` 超過分を古い側から捨てる / tmp + rename (途中で例外を起こしても
元ファイルが残る)。

### 7.2 fixture — `StubAuthoritative` に DoT を足す

`StubAuthoritative.new(zones:, dot: nil | :serve | :handshake_only | :reset | :stall)`。
`nil` (既定) は現状どおり DoT なし。それ以外はゾーンごとに DoT 用ポートを追加で開き、
`ports[zone][:dot]` で公開する。モードは実行中に `stub.dot_mode = ...` で切り替えられる
(確立済みの接続が壊れるケースを作るため)。

| モード | 挙動 | 対応する `Result#kind` |
|--------|------|------|
| `:serve` | 正常に応答。1 接続で複数クエリ | `:ok` |
| `:handshake_only` | ハンドシェイク後、読むが応答しない | `:timeout` |
| `:reset` | ハンドシェイク後、最初のクエリで接続を RST | `:eof` |
| `:stall` | TCP は accept するが ClientHello に応答しない | `:handshake_timeout` |
| (ポートを閉じる) | `stub.close_dot` | `:connect_refused` |

`:connect_timeout` は localhost では作れない (SYN は必ず RST か accept になる) ので、
`DotPool` の単体テストで `Socket.tcp` を差し替えて確認する。

アイドル接続の正常 close は `stub.close_idle_dot_connections` で起こす。
**CLAUDE.md の教訓どおり、fixture が前提を隠さないこと**:

- 1 接続で複数クエリを処理する (毎回接続し直す fixture では再利用のバグが見えない)
- `servername` (SNI) を記録して、送られていないことを assert できる
- 自己署名 1 枚 (RFC 9539 §3.2 の想定そのもの。検証しないことの確認になる)
- UDP / TCP / DoT それぞれの受信数カウンタと、DoT の接続数カウンタ

### 7.3 E2E (`test/engines/fiber/test_adot_e2e.rb`)

1. 初回: Do53 で応答が返り、probe が 1 回発生する (UDP 受信 1、DoT 受信 1)。
   解決は probe の完了を待たない (`:stall` の DoT でも初回の解決時間が Do53 と同程度)
2. 2 回目 (キャッシュを外した別名): **UDP 受信が増えず** DoT だけで解決
3. DoT ポートを閉じたサーバ: probe 1 回の後、damping 内は DoT の接続数が増えない
4. 確立済みで `:reset` に切り替え → 同じ解決で Do53 に落ちて成功、状態が fail、
   `adot_fallback` が 1
5. `close_idle_dot_connections` → 次のクエリで再接続、status は success のまま、
   Do53 は送られない
6. SNI が送られていない (stub が記録した `servername` が nil)
7. `:handshake_only` サーバは success にならない
8. 前景で `bad_response` (stub が TxID を変えて返すモードを `:serve` の派生で用意) →
   fail + Do53 で成功
9. `adot_max_sessions` = 1 で 2 つ目のサーバ: アイドルなら最古を閉じて接続、使用中なら
   Do53 + `adot_sessions_exhausted`
10. `adot_max_conns_per_server` = 1 で同時 2 クエリ: 2 つ目は待って DoT で送られる
11. `adot_max_concurrent_probes` = 1 / `adot_probe_queue_max` = 1 で 3 サーバ:
    1 つ実行・1 つ待機・1 つ捨てる (`adot_probes_dropped`)
12. `adot_max_servers` 超過で状態表が LRU で削られる
13. probe 中に engine を stop → hang しない、打ち切った probe は状態に残らない、
    状態ファイルが書かれる
14. 状態ファイルから起動 → success のサーバには初回から DoT だけで送る
15. `adot_*` カウンタが rollup され、暗号化率が期待値になる
16. `adot.enabled: false` で DoT の接続数が 0

### 7.4 conformance

`test_upstream_differential.rb` に「Fiber (adot 有効、stub は `dot: :serve`)」を 1 系統
足し、SyncDriver と Pass/Fail 一致を確認する。1 回目 (probe 中) と 2 回目 (DoT のみ) の
両方で比べる。

**Knot fixture** (`test/engines/conformance/test_knot_adot.rb`): 自作 stub ではない実装で
SNI なし・自己署名・接続再利用が通ることを確かめる (fixture が前提を隠す問題への対策)。
既存の Knot テストと同じく fixture が無ければ skip する。

- `test/support/knot/knot.conf` に DoT の listen と自己署名の鍵・証明書を足し、
  `compose.yml` で 853 をホストの 53853 に出す。テストは `port_for` で 53853 に向ける。
- **cznic/knot:3.4 が権威の DoT (`listen-tls` 相当) を提供しているかを最初に確認する。**
  無ければ、DoT を持つ最小の minor にイメージを上げる (ADR-019 どおり手動で)。
  上げられない事情があればこのテストを落とし、Current Status に理由を書く。

### 7.5 回帰

- forwarder の DoT (`test_forwarding_conformance.rb`、`test_dot_events.rb`) — `DotPool`
  切り出しで壊れていないこと
- `DotPool` の単体テスト (`test/engines/fiber/test_dot_pool.rb`): プール接続の EOF で
  1 回だけ張り直す / 張り直した接続でも EOF なら `:eof` / `dot_handshake_timeout_ms` で
  ハンドシェイクが打ち切られる / `may_open` が偽なら `:no_capacity` / `connect_timeout`
  (`Socket.tcp` を差し替え)

### 7.6 手動 (本番確認)

本番 (vanadium) での操作はユーザーが行う。実装者は貼り付けられるコマンドを用意する。

1. `upstream.adot.enabled: true` にして再起動。
2. `journalctl -u carbuncle-resolver -o cat | jq 'select(.event == "iterator.adot_probe_ok")'`
   で対応サーバが見つかっていくことを見る。b-root / h-root (実験的 DoT) や Google /
   Facebook / Wikimedia 系の NS が入ることを期待する。
3. `sudo tcpdump -n -A 'tcp port 853'` で ClientHello に SNI が無いことを見る。
4. 1 日後に `carbuncle-telemetry` の `ADoT:` 行と control plane の gauge を見て、暗号化率を
   spec の Updates に記録する。
5. 再起動して、`adot-state.json` が読まれ、success のサーバに初回から DoT で送ることを
   確認する。

**`kdig +tls` / `dig +tls` では確認しない** (CLAUDE.md。証明書も接続再利用も見ない)。

### 7.7 ドキュメント

**`docs/adot.md` (新規)** — 運用者向け。`docs/doh.md` と同じ粒度。

- 有効化手順と設定: `upstream.adot.*`、fail fast の条件、外向き 853/tcp の許可
  (ファイアウォール・systemd unit の `IPAddressDeny` 等を使っている場合)
- limits の表と調整の指針 (どの control plane カウンタが 0 でなくなったら何を上げるか)
- 動作: probe → success → DoT のみ、damping、暗号化されないケース (初回・失敗時・
  枯渇時)、能動的攻撃を防げないこと
- 観測: イベント表、`adot_*` の読み方と暗号化率、control plane の項目、jq の例、
  `carbuncle-telemetry` の `ADoT:` 行
- 状態ファイル: 形式、消し方 (全サーバの状態をリセットする手順)
- 確認方法: `tcpdump` で SNI が無いこと、`kdig +tls` では確認できない理由

設計判断の理由は書かず ADR-061〜064 へリンクする。limits の既定値は `limits.rb` が
正で、docs の表はそれを写す。

**更新するもの**

- `docs/dot.md` — 冒頭に「権威への DoT は `docs/adot.md`」とリンクだけ
- `docs/telemetry-schema.md` と `control/schema/README.md` — `adot_*` 6 列の意味と
  導出値 (§6.5)、`control/schema/v1.sql` — `adot_*` 列 (stale の解消は先行コミット)
- `control/openapi.yaml` と `docs/control-plane.md` — §6.6 の 7 項目
- `docs/resolver.example.yaml` — `upstream.adot` をコメントアウトで
- `docs/operations.md` — fd 内訳に `adot_max_sessions`、状態ファイルのパス
- design doc — ADR-061〜064、ADR-044 / 045 の訂正ノート、§8.1 (設定)、§9.3 (§10 の
  リスク)、§9.5 (limits 10 キー)

## 8. ADR 候補 (design doc に追記、ADR-061 から採番)

DoH (ADR-055〜058) と同じ粒度で 4 本起こし、既存 ADR 2 本に訂正ノートを付ける。

- **ADR-061: 権威への opportunistic DoT (RFC 9539)** — engine 側の bolt-on (§6.1)、
  probe でクエリまで確認する判断 (§6.3)、timeout の分離 (§4.5)、混雑時も Do53 に
  落とさない判断 (§4.2)、ADoQ / padding / early data / 再開チケットを外した理由、
  受容したリスク (§10)
- **ADR-062: ADoT は FiberEngine 限定** — ADR-056 に続く例外。Ractor と SyncDriver に
  入れない理由 (§2.4) と fail fast
- **ADR-063: ADoT 観測性 — `adot_*` 6 列 + control plane** — 暗号化率を主指標にし
  「ワイヤに書いた回数」で数える判断、`dot_iterator_*` を流用しない理由、無効時は
  数えない判断、`reason` で分割しない (ADR-051 と同じ)
- **ADR-064: ADoT の状態ファイル** — RFC §4.5 の永続化、wall-clock 時刻、tmp + rename、
  破損時は空から、LRU の復元
- **ADR-044 の訂正ノート**: 「権威への ADoT (実デプロイ皆無)」は起案時点 (2026-06) で
  既に誤り。RFC 9539 は 2024-02 に出ている。Google Public DNS などの採用時期は訂正ノートを
  書く前に一次情報で確認する。forwarding を選んだ結論は変えず、根拠の記述だけ直す
  (訂正ノートのパターンを踏襲)。
- **ADR-045 の訂正ノート**: `ssl_read_n` が EOF と timeout を区別しておらず、相手が
  閉じたプール接続で forwarder を失敗扱いにしていたこと、`dot_handshake_timeout_ms` が
  未配線で handshake が `upstream_timeout_ms` で縛られていたこと。`DotPool` で直した (§4.2)。

## 9. 実装順 (コミット単位)

DoH と同じ切り方にする。各コミットで `bundle exec rake` を green にする。

0. stale docs の修正 — `control/schema/v1.sql` に `dot_*` / `doh_*`、`docs/dot.md:289` の
   「時間別カウンタは未実装」を直す (この spec とは独立した docs コミット)
1. `DotPool` 切り出し + EOF 区別 + `dot_handshake_timeout_ms` 配線 + ADR-045 訂正ノート
2. `Pure::Adot` + RBS + テスト
3. `upstream.adot` 設定と limits 10 キー + `sig/` + fail fast
4. `Engines::Fiber::Adot` + `AdotStateStore` + `StubAuthoritative` の DoT + E2E +
   conformance (Knot 含む)
5. 観測性: JSON イベント、`adot_*` 6 列、control plane、`carbuncle-telemetry`
6. `docs/adot.md` ほかドキュメント + ADR-061〜064 + ADR-044 訂正ノート

## 10. 受容したリスク

design doc §9.3 (攻撃面) に追記する。

- **能動的攻撃者**: ダウングレード (853 を落とせば Do53 に戻る) と MITM (証明書を
  検証しない) を防げない。RFC 9539 §7 のとおり、受動的な盗聴者への対策に限る。
- **初回と失敗時の平文**: 状態が無いサーバへの初回、damping 中、`adot_max_sessions`
  枯渇時は Do53 で送る。暗号化率 (§6.5) はこの漏れの割合をそのまま示す。
- **853 への外向き接続の誘導**: referral の glue は攻撃者が選べるので、任意の IP:853 へ
  接続させられる。状態表 (`adot_max_servers`) を 1 万件以上の IP で溢れさせれば fail の
  記録を追い出し、同じ IP へ再 probe させることもできる。ただし probe の頻度は
  `adot_max_concurrent_probes` (16) と `adot_probe_queue_max` (256) で頭打ちで、同じ IP には
  既に Do53 のクエリが飛んでいる。増えるのは 853 への SYN と ClientHello だけで、
  増幅にはならない。fail の記録を別枠で守る仕組みは入れない。
- **証明書を検証しない接続**: 相手が返すのは Do53 と同じく state machine と DNSSEC で
  検証される応答なので、暗号化しない場合より悪くはならない。


## Current Status

**Implementation complete.** 残りは本番での有効化と暗号化率の記録 (ユーザー作業)。 実装者は作業しながらこの節を必ず更新すること
(Implementors MUST keep this section updated as they work)。

### Checklist

- [x] 0. stale docs: `control/schema/v1.sql` に `dot_*` / `doh_*`、`docs/dot.md:289` を修正
- [x] 1. `Engines::Fiber::DotPool` 切り出し (`Result` を返す、イベントは呼び出し側)
- [x] 1. EOF / timeout の区別とプール接続の EOF 再試行 + `dot_handshake_timeout_ms` 配線
- [x] 1. `test/engines/fiber/test_dot_pool.rb` + forwarder 回帰 + ADR-045 訂正ノート
- [x] 2. `Pure::Adot` (`decide` + 遷移 + `response_matches?`) + RBS + `test/pure/adot/`
- [x] 3. `upstream.adot.{enabled,state_path}` + limits 10 キー + `sig/` + fail fast 2 種
- [x] 4. `Engines::Fiber::Adot` + `:query_ns` 配線 + probe 待ち行列 + 接続上限
- [x] 4. `Engines::Fiber::AdotStateStore` + `test_adot_state_store.rb`
- [x] 4. `StubAuthoritative` の DoT モード (§7.2)
- [x] 4. E2E `test/engines/fiber/test_adot_e2e.rb` (§7.3 の 16 項目)
- [x] 4. conformance 1 系統 + `test_knot_adot.rb` (cznic/knot:3.4 の DoT 対応を最初に確認)
- [x] 5. JSON イベント (§6.4)
- [x] 5. `adot_*` 6 列 (`ADOT_EVENTS`、`migrate_adot_columns!`、`rollup_hour(extra_adot:)`、
      `observe_adot`)
- [x] 5. control plane 7 項目 + `control/openapi.yaml`
- [x] 5. `carbuncle-telemetry` の `ADoT:` 行 (`adot_columns?`)
- [x] 6. `docs/adot.md` + §7.7 の更新対象
- [x] 6. design doc: ADR-061〜064、ADR-044 訂正ノート、§8.1 / §9.3 / §9.5
- [x] `bundle exec rake` green (各コミットで)
- [ ] 本番で有効化し、1 日後の暗号化率を Updates に記録

### Updates

- 2026-09-23: 起草。RFC 9539 本文と上流経路・telemetry 配線の調査結果をもとに作成。
- 2026-09-23: batch 1。Fiber 限定、forwarding との併用は設定エラー、`DotPool` で
  EOF 区別と `dot_handshake_timeout_ms` 配線を直すことを確定。
- 2026-09-23: batch 2。timeout を前景 1500 / probe 4000 に分離、probe は待ち行列、
  success 条件 (ハンドシェイク + 応答の照合)、プライベート IP を区別しないことを確定。
- 2026-09-23: batch 3〜4。待ち行列の上限 256、状態ファイルでの永続化 (場所・形式・
  書き込み時期・破損時)、wall-clock の epoch ms、純粋な LRU、無効時は数えないことを確定。
- 2026-09-23: batch 5。前景の不正応答は transport failure、`adot_probe_ok` は info、
  計数はワイヤに書いた回数、`port_for:` 注入を確定。
- 2026-09-24: batch 6。停止時の後始末、DoT の TC=1 は特別扱いしない、`docs/adot.md`、
  stale docs は先に別コミットで直すことを確定。
- 2026-09-24: batch 7。サーバごとの接続は待つ、総接続数の枯渇時は Do53、`state_path`
  の起動時検査なし、ログは `iterator.adot_*` に揃えることを確定。
- 2026-09-24: batch 8〜9。`DotPool` の境界 (`Result`)、ADR-061〜064、コミット順、
  `docs/adot.md` の範囲、`decide` API、Knot テスト、LRU 攻撃の受容を確定。
- 2026-09-24: batch 10。`decide` の判定 5 の補正、limits 既定値、control plane 7 項目を
  確定。インタビュー完了。
- 2026-09-25: step 0 完了 (25b6f4e)。`v1.sql` に `dot_*` / `doh_*` 12 列、`docs/dot.md` の
  「未実装」を訂正。
- 2026-09-25: step 1 完了。`Engines::Fiber::DotPool` を切り出し、`Result` に spec の 6 欄に
  加えて `cipher` を持たせた (forwarder の `iterator.dot_handshake_ok` の payload を
  変えないため)。書き込み時の `EPIPE` / `ECONNRESET` / `IOError` / `SSLError` も
  `:eof` として扱う (相手が閉じた接続への書き込みは読み取りより先に失敗するため)。
  `StubDotServer#close_connections` を追加。Ractor / SyncDriver の `dot_handshake_timeout_ms`
  未配線は spec の範囲外なので残した (ADR-045 の訂正ノートに記載)。
- 2026-09-25: step 1 コミット (a606049)。step 2 完了。`Pure::Adot` を §4.1 どおり実装
  (`decide` の判定 2〜6 は private の `fresh_success?` / `may_initiate?`)。
  `transport_failed` は `completed` も更新する — damping を「最後の失敗」から数えるため
  (§4.6.6 は `completed` に触れないが、触れないと元のハンドシェイク時刻から数えることになる)。
- 2026-09-25: step 2 コミット (1b3eaed)。step 3 完了。`Config::Adot(enabled, state_path)` を
  `Config::Upstream#adot` に追加 (既定 `Adot::DISABLED`、既存の `Upstream.new` 呼び出しは
  変更不要)。`enabled: false` や未指定なら engine / mode に関係なく通る。limits 10 キー。
  `test/shared/test_config_adot.rb`。
- 2026-09-25: step 3 コミット (b7f2ea8)。step 4 完了。実装中の判断と発見:
  - §6.4 の JSON イベントは `Fiber::Adot` と切り離せないので step 4 に含めた (step 5 は
    `adot_*` 列・`observe_adot` の配線・control plane・summary)。`Adot` は
    `@engine.observe_adot` を呼ぶが、engine 側の実装は step 5。
  - `DotPool::Result` に `writes` (ワイヤに書いた回数) を追加。`adot_sent_encrypted` を
    §6.5 の定義どおりに数えるため。
  - `DotPool#established?` をセマフォ保持数からハンドシェイク済みの生きた接続数に変更。
    保持数で見ると、probe がハンドシェイク中の時点で「確立済み」になり、前景が DoT のみに
    切り替わっていた (E2E で 2 本目の接続として発覚)。
  - connect 時の `ECONNRESET` も `:connect_refused` にした。待ち受けが SYN と accept の
    間に閉じると RST が返る (component テストの flake で発覚)。
  - probe のハンドシェイク完了後、応答の照合前に来た前景クエリは `established` として
    DoT のみで送られる (§4.1 の判定 1 どおり)。`:handshake_only` のサーバではその前景
    クエリが `adot_connect_timeout_ms` ではなく `upstream_timeout_ms` 待って Do53 に落ちる。
  - テストで ADoT の宛先ポートを差し替えるため `Engine.new(config, adot_port_for:)` を追加。
  - `AddrPort#to_s` は IP だけを返すので、状態表のキーが 127.0.0.1 で衝突する。テストは
    `StubAuthoritative.new(host: "127.0.0.N")` でサーバごとに別のループバックアドレスを
    使う。§7.3 の項目は engine 経由の `test_adot_e2e.rb` (3 本: probe → DoT のみ、状態
    ファイルで再起動、無効時) と、`Fiber::Adot` を直接叩く `test_adot.rb` (13 本) に分けた。
    stub には §7.2 の 4 モードに加えて `:bad_txid` を足した。
  - Knot fixture に `listen-tls: 0.0.0.0@853` (ホスト 53853) を追加。Knot 3.4.10 は鍵・
    証明書を指定しなければ自己署名を生成するので、イメージの更新は不要だった。
    **既存の問題**: rootless podman ではこの fixture の署名付きゾーン (`.` / `com.` /
    `example.com.`) が「DNSSEC, failed to initialize signing context (operation not
    permitted)」で読み込めず、既存の `test_knot.rb` も失敗する。`test_knot_adot.rb` は
    読み込める `unsigned.` ゾーンを引く。Knot DoT 相手に通過を確認済み。
  - **既存の問題**: `bundle exec rake` をバックグラウンドで走らせると、テストがハングする
    ことがある。原因は `test/fuzz/test_fuzz_{wire,iterative}.rb` で、標準入力が TTY で
    なければ読み込み時に `$stdin.read` するため、閉じない標準入力 (エージェントの
    バックグラウンド実行など) では永久に待つ。CLAUDE.md は「rake はバックグラウンドで」と
    勧めているので、`bundle exec rake < /dev/null` で回避した。コードは直していない。
- 2026-09-25: step 4 コミット (2739f58)。step 5 完了。`TelemetryDB::ADOT_EVENTS` (6 キー)、
  `migrate_adot_columns!`、`rollup_hour(extra_adot:)`、Fiber telemetry の `@adot_by_hour`、
  `Engine#observe_adot`。reader は `adot_encrypted_pct` と `queries_per_adot_conn` を導出し、
  `carbuncle-telemetry` に `ADoT:` 行 (どれかが 0 でないときだけ)。control plane の 7 項目は
  step 4 で `Engine#stats` にマージ済みで、ここで `control/openapi.yaml` に追記した。
  Ractor の writer は `extra_adot` を渡さない (既定の `{}` で 0)。
- 2026-09-26: step 5 コミット (10b3712)。step 6 完了。`docs/adot.md` を新設し、`docs/dot.md`・
  `docs/telemetry-schema.md`・`control/schema/README.md`・`v1.sql`・`docs/control-plane.md`・
  `docs/resolver.example.yaml`・`docs/operations.md` を更新。design doc に ADR-061〜064、
  ADR-044 の訂正ノート (Google Public DNS の ADoT 公表は 2024-03 の Google Online Security
  Blog で確認)、§8.1 / §9.3.9 / §9.5 / §14 (RFC 9539) を追記。
- 2026-09-26: 実装完了。残る本番確認 (§7.6) はユーザーが行う。
- 2026-11-01: grok による敵対的レビューで見つかった 5 件を修正 (いずれも再現テストで確認済み)。
  - probe が yield せずに終わる (`:no_capacity` や再判定での打ち切り) と、`ensure` が
    `@running` から消したあとに完了済みタスクが書き戻され、probe の枠を占有し続けていた。
    枠が埋まると以後の probe が永久に走らない。`dispatch` はタスク生成の前に枠を予約し、
    1 回の呼び出しで取り出すのはその時点の待ち行列の長さまでにした (`:no_capacity` の
    probe は末尾に戻るので、上限が無いと同じ呼び出しで拾い続ける)。
  - probe は接続を試す前に `initiated` を記録していたため、`:no_capacity` で戻された
    サーバが「試行済み・結果なし」に見え、damping の 1 日 probe されなかった (§6.2.1 の
    「`:no_capacity` は状態を変えない」に反する)。`initiated` は `may_open` が接続を
    許したときに記録する。戻された probe は、前景のクエリが終わった時点でも `dispatch`
    する (それまでは別の probe の完了か新しい enqueue を待つしかなかった)。
  - `response_matches?` に失敗した接続を `DotPool` がプールに戻していたため、
    `established?` が真のまま、失敗したサーバに毎回 DoT を試してから Do53 に落ちていた
    (§6.2 の「接続を閉じる」に反する)。`DotPool#query(validate:)` を追加し、拒否された
    応答の接続は閉じて `:bad_response` を返す。失敗時はそのサーバのアイドル接続も
    `DotPool#close_idle` で閉じる。
  - `DotPool` のセマフォとアイドル一覧が、状態表 (`adot_max_servers`) から追い出された
    サーバの分も残り続けていた (glue で新しいアドレスを引かせるたびに増える)。状態表から
    追い出すときに `DotPool#forget` で消す。`SSLContext` は IP ごとではなく TLS 設定
    ごとにキャッシュし、ADoT では 1 個を共有する。
  - `adot_max_sessions` の判定と `@open` の加算の間に connect の yield があり、同時に
    始まった接続が上限を超えられた。`@open` は connect の前に加算し (予約)、connect に
    失敗したら戻す。
  レビューの残り (Low: `touch` が状態表の上限を超えて挿入する、状態ファイルの無い構成で
  停止が実行中の probe を待つ、アイドル接続の期限切れが次の利用まで処理されない、
  カウンタを送信前に数える、待ち行列へ戻すときに上限を見ない、rename 前の fsync なし、
  サーバあたりの接続待ちが `total_resolve_timeout_ms` で打ち切られない) は未対応。
