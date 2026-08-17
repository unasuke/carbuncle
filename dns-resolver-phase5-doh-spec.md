# dns-resolver Phase 5 spec — DoH リスナ (RFC 8484)

> 状態: **`/sorah-spec:review` 完了・実装着手可能。** design doc §9.3.5 / §16 /
> ADR-047 (DoT リスナ) を上位参照点として起案し、8 バッチのインタビューで全設計を
> 確定。`/sorah-spec:implement` で実装する。DoT (ADR-044〜050) の下り実装を土台に
> するが、**HTTP/2 を挟むぶん判断点が多く、エンジン等価性を初めて明示的に破る**。

## 1. ゴール

スタブクライアントから **HTTPS でクエリを受け付ける** DoH リスナ (RFC 8484) を
FiberEngine に実装する。DoT (853) が届かないクライアント — 具体的には **Windows 11
(DoH のみ対応、DoT 非対応)** とブラウザ — に暗号化経路を提供する。

- 既存の `Iterator#handle` に渡すだけの薄い transport として実装する。**ブロッキング・
  キャッシュ・coalescing・DNSSEC 検証・レートリミット・テレメトリはすべて現状のまま
  効く**。DoH 固有の実装は「HTTP リクエスト ⇄ DNS wire メッセージ」の変換に限る。
- v1 は **tailnet インタフェース限定 bind**。公開 443 への露出はスコープ外 (§3)。
- HTTP/2 の実装は持たない。`async-http` に委譲する (§6.1)。

### 非ゴール

- 上り (DoH forwarder)。DoT forwarding が実装済みで未使用のため、同じ役割の経路を
  増やす価値がない。
- DoQ (RFC 9250)。QUIC スタックは Ruby では現実的でなく、攻撃面も別評価が要る。
- RactorEngine 対応 (§2.3 で明示的に放棄)。

## 2. 完了基準

テストで観測可能な条件に落とす。

### 2.1 プロトコル適合

1. `POST /dns-query` に `content-type: application/dns-message` で wire フォーマットの
   クエリを送ると、`200` + `content-type: application/dns-message` +
   `cache-control` + wire フォーマットの応答が返る。200 が carbuncle 自身で付ける
   ヘッダはこの 2 つだけ (`content-length` / `date` は async-http に任せる)。
2. `GET /dns-query?dns=<base64url(padding なし)>` で同じ応答が返る。
3. **DNS レベルの失敗は HTTP 200**。NXDOMAIN・SERVFAIL・ブロック応答はすべて `200` で
   DNS メッセージとして返る (HTTP のエラーではない)。
4. 応答の DNS message ID が**リクエストの ID と一致**する (クライアントが 0 を送れば 0)。
5. HTTP レベルのエラー。**ボディは空**。`Server` ヘッダは出さない。エラー応答に
   `content-type` / `cache-control` は付けない (405 の `allow` 以外の付加ヘッダなし)。

   | 条件 | ステータス |
   |------|-----------|
   | 設定パス以外 (完全一致しない。`/dns-query/` 含む) | `404` |
   | GET/POST 以外のメソッド (`OPTIONS` / `HEAD` / `PUT` 含む) | `405` (`allow: GET, POST`) |
   | POST で `Content-Type` の type/subtype が `application/dns-message` でない
     (欠落含む。パラメータは無視、大小無視) | `415` |
   | GET で `dns` 以外のクエリキーがある / `dns` が 2 つ以上 / `?dns=` 欠落・空 /
     base64url として不正 (padding 付き含む) / 空 POST ボディ / DNS として
     decode 不能 | `400` |
   | POST ボディ、または GET のデコード後バイト数が `doh_max_body_bytes` 超過 | `413` |
   | `iterator.handle` / encode が例外 | `500` (空ボディ。§6.10) |

   `Accept` は見ない (RFC 8484 §4.1.1 の SHOULD は要求しない)。欠けていても、
   `*/*` でも、別 media type でも 406 にしない。

6. 成功応答 (HTTP 200) の `cache-control`:
   - 既定は `max-age=N`。N は **answer + authority セクションの RR.ttl の最小**
     (RFC 8484 §5.1)。`additional` (glue / OPT) は見ない。RRSIG は answer/authority
     にあれば含める
   - 次はすべて `no-store`: 対象 RR が無い / 最小 TTL が 0 / `meta[:decision]` が
     `block_*` / RCODE が SERVFAIL または REFUSED (rate_limited 含む)
   - HTTP エラー応答には `cache-control` を付けない (§2.1-5)
7. ALPN で `h2` と `http/1.1` を広告し、どちらでも応答できる。

### 2.2 既存機能の非退行

8. ブロック対象の名前は DoH 経由でも `block_mode` どおりの応答になる。
9. 同一クエリの同時到達が coalescing される (`cache: "coalesced"`)。
10. DNSSEC 検証済みの応答で AD ビットが立つ (DO=1 のとき RRSIG も含む)。
11. per-client レートリミットが効き、超過時は DNS の REFUSED を **HTTP 200 で**返す
    (HTTP 429 ではない — DNS レベルの拒否として表現する。§6.4 の判断)。
12. テレメトリ:
    - JSON ログの `query.received` の `transport` が `"doh"` になる (既存の
      `:udp` / `:tcp` / `:dot` と同じく symbol を JSON 化した文字列)
    - `queries_*` に行が入る (既存列のみ。**`transport` 列は足さない** — ADR-051
      と同じ理由)
    - `stats_hourly` / `stats_hourly_by_engine` に `doh_listener_*` 4 列が加算される
      (§6.8)

### 2.3 エンジン等価性の明示的な放棄

13. `engine: ractor` (省略時の既定を含む) で `listen.doh` が設定されている場合、
    **起動時に `Config::ValidationError` で落ちる** (黙って無視しない、engine を
    勝手に fiber へ切り替えない)。メッセージは `listen.doh requires engine: fiber`
    を含む。Config の engine 既定 (`"ractor"`) は本 Phase では変えない。
14. 3-way conformance (`test/engines/conformance/`) の対象に DoH を**含めない**。これは
    design doc §5.1「Engine 等価性は conformance Pass/Fail 一致」への初の明示的な例外
    であり、ADR で記録する (§8)。

## 3. スコープ

### 含む

- `listen.doh` (host:port 配列) と `listen.doh_path` (既定 `/dns-query`) の設定キー
- FiberEngine の DoH リスナ (`engines/fiber/doh_listener.rb`)
- RFC 8484 のリクエスト/レスポンス変換 (`pure/` に置ける純粋関数として切り出す)
- `Tls.build_server_context` の ALPN 引数化と、DoH 用 SSLContext の別メモ化
- `async-http ~> 0.99` の runtime 依存追加と、`docs/security-tracking.md` への追跡対象追加
- `docs/doh.md` (運用ガイド、§7.6) と `docs/resolver.example.yaml` の DoH 例
- `docs/operations.md` §3.3.1 の fd 内訳に `doh_max_connections` (既定 256) を加算。
  `LimitNOFILE=8192` は据え置き (512+256+256=1024 で余裕あり)
- `ListenerSupport` (`engines/fiber/listener_support.rb`) への切り出し
- `doh_*` 時間別カウンタ (telemetry schema + schema README + `carbuncle-telemetry`
  の `DoH in:` 行)

### 含まない

- **公開 443 への露出**。v1 は tailnet インタフェースにのみ bind する**運用前提**
  で設計する。Config は `0.0.0.0` / `::` / 公開 IP を拒否しない (既存の host:port
  と同じ検証だけ)。拒否リストは保守できないので文書で縛る。公開に必要なもの
  (オープンリゾルバ対策、アクセス制御、abuse 対策) は扱わない。公開したくなった
  時点で別 spec を起こす。§9.3.5 の攻撃面評価もその時に再実施する。
- **RFC 8467 padding**。プライバシー強化だが v1 では省く。追加は additive。
- **HTTP/1.1 のみのクライアント最適化**。ALPN で受け付けはするが最適化はしない。
- **CORS / ページ内 `fetch`**。`Access-Control-*` は出さない。`OPTIONS` は 405。
  Firefox TRR と Windows 11 は JS ではないので CORS 不要。公開時の別 spec で再評価。
- **上り DoH、DoQ**。
- **per-client policy** (Phase 4 spec が Phase 5 に残した項目)。本 spec ではやらない。
- **application/dns-json** (RFC 8427)。RFC 8484 の `application/dns-message` のみ。

## 4. 成果物一覧

### 4.1 純粋層 — `Pure::Doh`

HTTP に依存しない変換のみを持つ。`async-http` の型に触れない (テスト可能性のため)。

```ruby
module Carbuncle::Resolver::Pure::Doh
  MEDIA_TYPE = "application/dns-message"

  # RFC 8484 §4.1. GET の ?dns= を wire バイト列へ。
  # padding 付き (`=` が末尾にある)・不正文字・空・前後空白・改行は nil。
  # strip しない (空白は不正)。
  # @return [String, nil]
  def self.decode_dns_param(value)

  # answer + authority の RR.ttl の最小。空または最小 0 なら 0 (no-store)。
  # additional は見ない。block/SERVFAIL/REFUSED の判定は engine 側 (§6.9)。
  # @param response [Pure::Wire::Message]
  # @return [Integer]
  def self.max_age(response)

  # Content-Type から type/subtype を取り、downcase + trim する。
  # `application/dns-message; charset=utf-8` → `"application/dns-message"`。
  # nil / 空は nil。
  # @return [String, nil]
  def self.normalize_media_type(content_type)

  # HTTP レベルの検証。判定順は固定 (§6.9)。Accept は引数に取らない。
  # method は大文字化して比較。path は生のまま完全一致。
  # query_pairs: GET/POST のクエリを [[name, value], ...] の出現順。
  #   GET はちょうど 1 組で name == "dns" のみ :ok 候補。それ以外は :bad_request。
  #   POST の query_pairs は見ない (ボディだけが入力)。
  # @return [Symbol] :ok | :bad_request | :not_found | :method_not_allowed
  #                  | :unsupported_media_type | :payload_too_large
  def self.classify(method:, path:, expected_path:, content_type:, body_size:, query_pairs:, max_body_bytes:)
end
```

`dns_param` は引数から外す。GET の値は `query_pairs` から取る。

`classify` → HTTP ステータスの対応は engine 側の定数で持つ
(`:not_found => 404` 等)。純粋層は symbol だけ返す。

RBS は `sig/carbuncle/resolver/pure/doh.rbs` に。

### 4.2 FiberEngine — `Engines::Fiber::DohListener`

`async-http` の server を駆動し、`@engine.iterator.handle(query)` に橋渡しする。

```ruby
class Carbuncle::Resolver::Engines::Fiber::DohListener
  def initialize(engine:, id:, host:, port:, path:, tls:, bucket_capacity: 10_000)
  def run(task)   # 既存 Listener#run と同じ契約 (task を受けてブロックする)
end
```

**bind は async-http が行う。** Engine は `:doh` spec に `TCPServer` を作らない
(`build_listen_sockets` は `:doh` をスキップし、`:doh` 用に spec だけ渡す)。
`run` の中で `Endpoint.parse("https://#{host}:#{port}", ssl_context:)` して
`Server.for` する。`EADDRINUSE` 等の bind 失敗は例外のまま `#start` を落とす
(他 transport と同じ fail-fast)。Endpoint オブジェクトは `initialize` に渡さない。

既存 `Listener` を継承しない。accept ループを持たない (async-http が持つ) ため構造が
違い、共通化するとかえって読みにくい。`rate_ok?` / `after_send` / `decode` は
`ListenerSupport` に切り出して共有する (§6.7)。

### 4.3 設定

```yaml
listen:
  udp: ["0.0.0.0:53"]
  tcp: ["0.0.0.0:53"]
  doh: ["100.107.241.80:443"]      # 追加。tailnet アドレスに限定するのが v1 の想定
  doh_path: /dns-query             # 任意、既定 /dns-query
  tls:                             # DoT と共有
    cert_path: /etc/carbuncle/cert.pem
    key_path: /etc/carbuncle/key.pem
    chain_path: /etc/carbuncle/chain.pem
```

- `listen.doh` があれば `listen.tls` は必須。`listen.dot` が無くても同じ
  `build_tls` 検証を使う (エラー path は `listen.tls.cert_path` のまま。メッセージ
  は既存の "required when listen.dot is set" を **「required when listen.dot or
  listen.doh is set」** に直す)。
- `doh_path` は**設定可能**、既定 `/dns-query`。検証:
  - 先頭 `/`、長さ 2〜128、印字可能 ASCII (0x21–0x7E) のみ
  - `?` / `#` / 空白 / `//` を含まない
  - `/` 単体、空、非 ASCII、制御文字は `ValidationError`
  - 設定値はパーセントデコードしない (書いた文字列のまま照合)
  照合は **完全一致・大文字小文字区別**。`/dns-query/` は `/dns-query` とは別で 404。
  v1 は tailnet 限定なので、可変パスを「推測されにくい防御」とはみなさない
  (公開時の別 spec で再評価)。
- `engine: ractor` (キー省略 = 既定 `"ractor"` を含む) + `listen.doh` は
  `ValidationError`、メッセージに `listen.doh requires engine: fiber` を含む
  (§2.3-13)。既定 engine 自体は変えない。
- `listen.doh` は host:port 配列。複数エントリ可で、各々が DohListener。IPv6 は
  既存どおり `[::1]:443` (`parse_listen_entry`)。**ポート省略は不可** (既存と同じ)。
  全部 HTTPS。平文 HTTP は TLS が成立せず届かない。空配列 `doh: []` は「未設定」と
  同じ (tls 必須にしない、リスナを立てない)。
- `doh_path` は全 doh エントリ共通の単一キー。`Config` に `attr_reader :doh_path`
  を足し、各 listen spec は
  `{transport: :doh, host:, port:, tls:, path:}`。
  `tls` は dot と同じ検証関数 (名前は `build_listen_tls` に改名してよい。
  エラーメッセージは §4.3 のとおり doh も言及)。
- Engine#start は transport で分岐する。`:doh` → `DohListener`、それ以外 → 既存
  `Listener`。`driver.started` の `listener_count` は doh を含む。
- `set_config` の `listen` は既存どおり `restart_required` (HOT_RELOADABLE に入れない)。

### 4.4 limits

| キー | 既定 | 用途 |
|------|------|------|
| `doh_max_body_bytes` | 65535 | POST ボディ / GET デコード後の上限 (DNS メッセージの理論上限) |
| `doh_max_connections` | 256 | 同時 HTTP コネクション上限 (§6.5) |
| `doh_idle_timeout_ms` | 30000 | HTTP 接続の無通信上限。DoT と同じ 30s。async-http に渡せるなら渡す |

`Limits` への追加は additive で contract v1 のまま。**追加の数値検証はしない**
(既存 DoT limits と同じ。`Limits.new(**merge)`。未知キーは `Data.define` が
ArgumentError。0 / 負は受け、上限 0 なら全接続拒否になる)。docs に正の整数と書く。

`doh_idle_timeout_ms` を async-http に渡せない場合は async-http の既定に任せ、
ADR-057 に「渡せなかった」と書く。独自の読みループは持たない。

## 5. design doc の依存先

- **ADR-047** (DoT リスナ) — `listen.tls` の共有、証明書の起動時ロード、`Shared::Tls`
- **ADR-050** — フルチェーン提示。証明書ロードは同じ関数を使うが、**ALPN は
  引数化して DoT と DoH で分ける** (§6.0)。SSLContext は transport ごとに別メモ化
- **ADR-049** — 持続接続。HTTP/2 は本質的に多重化されるので概念は引き継ぐが、
  接続管理は async-http 側
- **ADR-052/053/054** — 接続上限とスロットル。**DoH には適用されない** (§6.5)
- **§9.3.5** — 攻撃面評価。DoH 採用時に再評価する、と本書が明記している (§6.6)
- **§5.1** — Engine 等価性。§2.3 で初めて例外を作る
- **Limits v0** — §4.4 の 3 キーを追加

## 6. 実装ガイド

### 6.0 TLS コンテキスト — ALPN を引数化する

既存の `Shared::Tls.build_server_context` は ALPN を `"dot"` 固定で、
FiberEngine は `@dot_server_context ||=` で **1 個だけ** メモ化している。DoH は
ALPN で `h2` と `http/1.1` を広告する (§2.1-7) ので、同じ SSLContext を流用すると
DoT か DoH のどちらかの ALPN が壊れる。証明書ファイルは共有できるが、
**SSLContext は transport ごとに分ける**。

```ruby
def build_server_context(cert_path:, key_path:, chain_path: nil, alpn_protocols: ["dot"])
  # ... 既存の証明書ロード (ADR-050) はそのまま ...
  ctx.alpn_select_cb = lambda do |protocols|
    (alpn_protocols & protocols).first || protocols.first
  end
  ctx
end
```

- DoT: `alpn_protocols: ["dot"]` (既定。既存呼び出しは無変更)
- DoH: `alpn_protocols: ["h2", "http/1.1"]`
- FiberEngine は `@dot_server_context` と `@doh_server_context` を別々にメモ化する
- `alpn_select_cb` はクライアント提示のうち、こちらが広告した一覧との交差の先頭を返す。
  交差が空なら従来どおり `protocols.first` (接続は落とさない — DoT と同じ「ALPN 任意」)
- 証明書のフルチェーン提示 (ADR-050)・TLS≥1.2・renegotiation 無効は両方に効く

### 6.1 async-http への委譲

`async-http` 0.99.0 (pre-1.0) を使う。**pre-1.0 なので API 変更のリスクがある**。
gemspec の **runtime 依存** に `async-http ~> 0.99` を追加する (`async` と同じ扱い)。
DoH 未設定でも `bundle install` は入る。更新時は E2E テストで確認する。
`lib/carbuncle.rb` での一括 require はしない — `DohListener` が自分で require する
(未設定時に HTTP スタックをロードしない)。

```ruby
# IPv6 はブラケット必須。host に ":" が含まれるとき https://[::1]:443
authority = host.include?(":") ? "[#{host}]:#{port}" : "#{host}:#{port}"
endpoint = Async::HTTP::Endpoint.parse("https://#{authority}", ssl_context: tls_ctx)
server = Async::HTTP::Server.for(endpoint) { |request| handle_request(request) }
```

carbuncle が書くのは `handle_request` のみ。フレーミング・HPACK・フロー制御・
ストリーム状態は一切触らない。

### 6.2 リクエスト処理の骨子

1. path / method / POST Content-Type を先に見る (§6.9 の 1–3)。ここで落ちたら
   ボディを読まない (巨大 POST を間違った path に投げても 404/405/415)
2. POST ならボディを読む (§6.11)。GET なら読まない
3. サイズと dns を `classify` の段 4–5 で判定。エラーなら該当ステータス、**空ボディ**
4. GET なら `decode_dns_param` (ここまで来たら nil にはならない)
5. `Pure::Wire.decode` → 失敗は `400` (空ボディ)
6. `rate_ok?` (既存の TokenBucket、キーは remote address。nil は `""`)
7. `@engine.iterator.handle(query)` → `[bytes, meta]`
8. `200` + `content-type: application/dns-message` + `cache-control` で返す
9. `after_send(query, meta, client_addr, recv_at, :doh)`

実装では `classify` を 2 回呼んでも、path/method/type を先に見てから
`body_size` 付きでもう一度呼んでもよい。判定順 §6.9 が守られていればよい。

### 6.3 client_addr の決定

HTTP コネクションの remote address を使う。**`X-Forwarded-For` は読まない** —
信頼するとクライアントがレートリミットの識別子を詐称できる。前段にプロキシを置く
構成は v1 のスコープ外なので、その時点で明示的に設計する。

取り方は実装時に async-http の request / peer を見て決める (ADR-057 に 1 行)。
IPv6 は圧縮しない生の文字列でよい。**取れなければ `nil`** とし、`rate_ok?` の
キーは `""` に落とす (不明クライアントで 1 バケツ。取得バグで制限が消えない)。
既存 `peer_addr` の rescue nil に近い。

### 6.4 レートリミット超過の表現

DNS の **REFUSED を HTTP 200 で**返す。HTTP 429 ではない。理由: DoH クライアントは
HTTP エラーを「リゾルバが壊れている」と解釈してフォールバックする実装があり、
「このクエリを拒否した」という DNS レベルの意味が伝わらない。既存の UDP/TCP/DoT の
挙動 (REFUSED を返す) とも揃う。

### 6.5 接続上限 — 接続数を優先し、だめなら Semaphore

ADR-052/053/054 で入れた接続上限とハンドシェイクのスロットルは、**accept を自分で
持っていること**が前提だった。DoH では async-http が accept を持つため、そのままでは
適用されない。**上限なしで出してはいけない** (せっかく塞いだ枯渇余地を DoH で開け直す
ことになる)。

実装時にこの順で当て、**最初にできたものを採用**する。結論 (どれが通ったか、
上限の意味) は **ADR-057** に書く。

1. `Async::HTTP::Server` / `Endpoint` が同時接続数の上限を公開しているか。
   公開していれば `doh_max_connections` をそこに渡す。
2. 無ければ endpoint の accept を自前でラップし、`doh_max_connections` を
   ADR-052 と同じ意味 (**accepted-and-not-yet-closed**、ハンドシェイク中も含む)
   で強制する。超過は accept 直後に close + `doh_listener_conn_refused`。
3. どちらも困難なら、`Async::Semaphore` をリクエストハンドラ側に置いて
   **同時処理リクエスト数**の上限に読み替える。この場合は接続数ではないので
   `docs/doh.md` に明記し、limits キー名は `doh_max_connections` のまま残す
   (後から接続数に戻したときに設定を壊さない)。

既定は **256** (平文 TCP と同じ。DoT の 512 より低くする。HTTP/2 は 1 接続で
多数ストリームを張るので、接続数上限だけだと fd は守れるが CPU は守らない。
(3) になった場合はその点が緩和になる)。

`dot_max_concurrent_handshakes` 相当の TLS スロットルは v1 では置かない。
async-http が handshake を持つため ADR-054 を移植できない。接続上限 (または
同時リクエスト上限) で代替し、公開時の別 spec で再評価する。

### 6.6 攻撃面の再評価 (§9.3.5)

design doc は「DoH/DoQ は HTTP/2/3 状態機械という CVE 履歴の長いコンポーネントを
攻撃面に加える」として採用時の再評価を求めている。spec 段階での整理:

- **memory-unsafe surface は増えない**。`async-http` / `protocol-http2` / `protocol-hpack`
  はすべて純 Ruby で、C 拡張ではない。design doc が想定していた nghttp3 とは質が違う。
- **HTTP/2 固有の DoS は継承する**。Rapid Reset (CVE-2023-44487)、HPACK bomb、
  CONTINUATION flood 等は protocol-http2 側の実装品質に依存する。carbuncle 側で緩和
  できるのは同時接続/同時リクエストの上限 (§6.5) まで。SETTINGS / max header /
  max concurrent streams は **async-http の既定のまま** (limits キーを足さない)。
  弄れることを確認したら ADR-057 に「既定のままにした」と書く。
- **追跡対象**: `docs/security-tracking.md` に `async-http` / `protocol-http2` /
  `protocol-hpack` を priority 高で追加する。同ファイルは既に「DoH/DoQ 採用時に本節を
  再評価」と書いており、その約束を果たす形になる。
- **露出範囲で緩和する**。v1 が tailnet 限定 bind なのは攻撃面の主要な緩和策そのもの。

### 6.7 `ListenerSupport` — UDP/TCP/DoT と DoH の共有

`Engines::Fiber::ListenerSupport` を `engines/fiber/listener_support.rb` に新設し、
既存 `Listener` と `DohListener` の両方が `include` する。

移すもの:

| メソッド / 定数 | 役割 |
|-----------------|------|
| `Reply` | `TelemetryWriter.build_query_row` が期待する Data |
| `rate_ok?(client_addr, packet)` | per-client TokenBucket。拒否時は REFUSED wire を yield |
| `build_refused(packet)` | decode 失敗なら nil (呼び出し側は何も返さない) |
| `decode(packet)` | `Wire.decode`、`DecodeError` は nil |
| `after_send(query, meta, client_addr, recv_at, transport)` | JSON ログ + queries_* 行 + (DoT/DoH の) 層 2 カウンタ |
| `monotonic` | `CLOCK_MONOTONIC` |

残すもの (`Listener` 固有): accept ループ、UDP/TCP/DoT の framing、
`dot_max_connections` / `tcp_max_connections`、handshake throttle、
`ssl_read_n` / `peer_addr`。

`after_send` の層 2 カウンタは `transport` で分岐する:

- `:dot` → 既存 `observe_dot("listener_queries")`
- `:doh` → `observe_doh("listener_queries")` (新設、§6.8)
- それ以外 → 何もしない

`rate_ok?` が false のとき、DoH は yield された REFUSED バイトを **HTTP 200 +
`application/dns-message`** で返す (§6.4)。`after_send` は呼ばない
(既存 UDP/TCP/DoT と同じ: rate_limited はカウンタと `query.rate_limited` だけで、
queries_* 行は `decision=rate_limited` では入らない — 既存挙動を変えない)。

RBS は `sig/carbuncle/resolver/engines/fiber/listener_support.rbs`。

### 6.8 観測性 — JSON ログ + additive な `doh_*` 時間別カウンタ

`queries_*` に `transport` 列は**足さない** (ADR-051 と同じ判断。既存列からは
DoH 分を切り出せない)。代わりに DoT の ADR-051 と同じ層 2 を足す。

`TelemetryDB::DOH_EVENTS` (新設):

```
listener_handshake_ok
listener_handshake_fail
listener_queries
listener_conn_refused
```

`stats_hourly` / `stats_hourly_by_engine` に `doh_<key>` 4 列を additive 追加
(contract v1 のまま。`migrate_doh_columns!` を `migrate_dot_columns!` と同型で足す)。
上り DoH は無いので `iterator_*` は置かない。

| 列 | 動くとき |
|----|----------|
| `doh_listener_handshake_ok` | TLS 接続が成立した (async-http が接続を受け入れた時点。HTTP リクエストが来る前) |
| `doh_listener_handshake_fail` | TLS ハンドシェイク失敗を観測できたときだけ。async-http が失敗を隠すなら **0 のまま** でよく、その場合は ADR-057 に「観測できない」と書く |
| `doh_listener_queries` | `after_send` した HTTP 200 の回数。iterator が返した REFUSED
  (policy / opcode) は含む。**rate_limited の REFUSED 200 は含まない**
  (DoT の `dot_listener_queries` と同じ。rate_limited は `queries_rate_limited` +
  `query.rate_limited` だけ)。404/405/413/500 等の HTTP エラーは含まない |
| `doh_listener_conn_refused` | `doh_max_connections` (または Semaphore 上限) で断った回数 |

`queries_per_doh_conn` は列にせず reader で導出する
(`doh_listener_queries / doh_listener_handshake_ok`)。`carbuncle-telemetry` に
`DoH in:` 行を足す (既存 `DoT in:` の隣)。

JSON イベント (層 1):

| イベント | レベル | payload |
|----------|--------|---------|
| `query.received` | debug | 既存どおり + `transport: "doh"` |
| `query.resolved` / `query.blocked` | info | 既存どおり (ListenerSupport) |
| `query.rate_limited` | info | 既存どおり `client_addr` |
| `listener.doh_handshake_ok` | debug | `client_addr`, `tls_version`, `cipher` (取れる範囲) |
| `listener.doh_handshake_fail` | info | `client_addr`, `reason`, `error_class`, `message` |
| `listener.doh_conn_refused` | warn | `client_addr`, `limit` |
| `listener.doh_internal_error` | error | `error_class`, `message` |

HTTP の path / query string / `dns` パラメータ / ボディは**どのイベントにも出さない**
(GET の `?dns=` は wire の base64 で qname を復元できる。qname は既存どおり
`query.received` が `query_log=full` のときだけ出す)。access log は書かない。

`Engine#observe_doh(key)` を `observe_dot` と同型で新設する。

### 6.9 `classify` の判定順と `cache-control` 組み立て

`Pure::Doh.classify` は次の順で最初に当たったものを返す (後段は見ない):

1. `path != expected_path` → `:not_found` (メソッド不問。`DELETE /wrong` も 404)
2. method (upcase) が `GET` / `POST` 以外 → `:method_not_allowed`
   (`OPTIONS` / `HEAD` / `PUT` を含む)
3. POST かつ `normalize_media_type(content_type) != "application/dns-message"`
   → `:unsupported_media_type` (欠落・空含む)
4. サイズ超過 → `:payload_too_large`
   - POST: `body_size > max_body_bytes`
   - GET: `query_pairs == [["dns", v]]` かつ `decode_dns_param(v)` が String で
     `bytesize > max_body_bytes`
5. `:bad_request`
   - POST: `body_size == 0` (クエリ文字列はここでは見ない)
   - GET: `query_pairs` がちょうど `[["dns", value]]` でない
     (`dns` 欠落、空値、2 つ以上、`dns` 以外のキー、`DNS=` など大小違い)
   - GET: 上を満たしても `decode_dns_param(value)` が nil
6. `:ok`

GET の Content-Type とボディは見ない (ボディがあっても読まない)。
POST のクエリ文字列は無視する (空でも `?dns=` が付いていてもボディだけが入力)。
async-http が重複キーを潰して Hash しかくれない場合は、検出できる範囲で複数
`dns` を 400 にし、潰されて検出できないならその制限を ADR-057 に書く。

engine 側の `cache_control(response, meta)`:

```
return "no-store" if meta[:decision].to_s.start_with?("block")
return "no-store" if rcode_of(response) is servfail or refused
age = Pure::Doh.max_age(response)  # answers+authority の最小 TTL、空/0 なら 0
age.zero? ? "no-store" : "max-age=#{age}"
```

ブロックの null 応答は A/AAAA の TTL 60 なので、decision を見ないと
`max-age=60` になってしまう。だから TTL 関数とは別に decision を見る。

### 6.10 例外とシャットダウン

`iterator.handle` および応答 encode が例外を投げたら:

- HTTP **500**、空ボディ、`cache-control` なし
- `listener.doh_internal_error` を **error** レベルで出す。payload は
  `error_class` / `message` のみ (qname / URL / ボディなし)
- `queries_*` には行を入れない (`after_send` しない)
- 接続は切らない (他ストリームを生かす)。そのリクエストだけ 500

`Engine#stop` は async-http の server を止める。GOAWAY を出せるなら出す。
進行中のリクエストは完了を待たず切ってよい (既存 Listener が socket を閉じるのと
同じ)。`stopped?` をポーリングする自前ループは持たない。

### 6.11 POST ボディの読み方

全部メモリに載せる (ストリーミング decode しない)。

1. `Content-Length` が整数として読めて `max_body_bytes` 超 → **読まずに** 413
2. `Content-Length` が 0 → 400
3. `Content-Length` が無い (HTTP/2 / chunked) → 最大 `max_body_bytes + 1` バイト
   まで読む。超えたら 413、0 バイトなら 400
4. 読めたバイト列のサイズを `classify` の `body_size` に渡す
   (1. の早期 413 は、path/method/type が既に通ったあとでのみ行う)

`Expect: 100-continue` は無視する (100 を自分では返さない。ライブラリに任せる)。

## 7. テスト計画

### 7.1 純粋層 (`test/pure/doh/`)

- `decode_dns_param`: 正常・padding 付き (拒否)・不正文字・空・前後空白・改行
- `normalize_media_type`: パラメータ付き・大小混在・nil/空
- `max_age`: answer+authority の最小 / additional は無視 / TTL 0 / 空
- `classify`: §6.9 の判定順。`DELETE /wrong` は `:not_found`、`OPTIONS /dns-query`
  は `:method_not_allowed`、巨大 + 不正 type は `:unsupported_media_type`、
  空 POST、GET デコード後 413、GET `?dns=a&dns=b` / `?dns=a&foo=1` は 400、
  Accept を見ない、`get` → GET

### 7.2 E2E (`test/engines/fiber/test_doh_listener_e2e.rb`)

実エンジンをランダムポートに起動する。**主クライアントは async-http** (HTTP/2)。
**副クライアントは別実装** (`Net::HTTP` または生 SSL + HTTP/1.1、ALPN `http/1.1`)
を 1 本以上。DoT で同じ実装・自己署名 1 枚だけ見て本番を逃した (ADR-049/050) ので
繰り返さない。

TLS fixture は `TlsFixtures` の **root → intermediate → leaf** を使う。クライアント
は `VERIFY_PEER` + その root。自己署名だけのケースは補助。

- POST / GET の往復 (§2.1-1,2) — HTTP/2 (主) と HTTP/1.1 (副) の両方
- NXDOMAIN・ブロック応答が HTTP 200 (§2.1-3)
- message ID の一致 (§2.1-4)
- 404 / 405 / 415 / 400 / 413 (§2.1-5)。エラーは空ボディ。405 は `allow: GET, POST`
- `Content-Type: application/dns-message; charset=utf-8` の POST は通る
- `Accept` 欠落の GET は通る
- `cache-control` の max-age が answer+authority の最小 TTL。ブロック / SERVFAIL
  / REFUSED は `no-store`。additional だけの TTL では動かない
- 同一接続で複数クエリ (HTTP/2 多重化)。**繋ぎ直さずに 2 クエリ**
- レートリミット超過が REFUSED + 200 (§2.1-11)
- `doh_max_connections` 到達で拒否 + `listener.doh_conn_refused` (実装が (1)(2) の
  とき。Semaphore フォールバックなら同時リクエスト超過で同等を確認)
- 中間証明書を提示していること (VERIFY_PEER する副クライアントが通る)

### 7.3 設定 (`test/shared/test_config_doh.rb`)

- `listen.doh` + `tls` 欠落 → ValidationError
- `doh_path` の形式検証 (`/` 単体・空白・非 ASCII・`//`・129 文字はエラー) と
  照合 (trailing slash は 404)
- `0.0.0.0:443` は ValidationError にしない (bind 制限は文書のみ)
- `engine: ractor` + `listen.doh` → ValidationError、メッセージに
  `listen.doh requires engine: fiber`

### 7.4 conformance

**追加しない。** §2.3-14 の決定により DoH は 3-way conformance の対象外。

### 7.5 手動 (本番確認)

- `curl --doh-url https://<host>/dns-query https://example.com`
- Windows 11 の「暗号化された DNS」設定
- Firefox の `network.trr` でカスタム URL

### 7.6 `docs/doh.md` の範囲

`docs/dot.md` に揃えた運用ガイド。設計判断・代替案は書かない (ADR / 本 spec 側)。

含める:

- 設定例 (`listen.doh` / `doh_path` / `listen.tls` / limits 3 キー)
- `engine: fiber` が必須であること、省略時は ractor 既定で起動しない
- tailnet アドレスへの bind を強く推奨。`0.0.0.0` は受け付けるが公開は別 spec
- クライアント手順: `curl --doh-url`、Windows 11「暗号化された DNS」、
  Firefox `network.trr.mode` / `network.trr.uri`
- **bootstrap 問題**: DoH URL のホスト名を解決できないとクライアントが届かない。
  URL は tailnet の **IP リテラル** (`https://100.x.x.x/dns-query`) か
  Tailscale MagicDNS 名を使う。証明書の SAN はそのホスト (または IP) と一致させる
- 証明書は DoT と同じ `listen.tls` (フルチェーン、ADR-050)
- `doh_*` 時間別カウンタの読み方 (`queries_per_doh_conn` は導出)
- 接続上限の意味 (ADR-057 確定後に「接続数」か「同時リクエスト」かを追記)
- CORS なし、ページ内 `fetch` は対象外
- 手動確認コマンド (`openssl s_client -alpn h2 -verify_return_error`。
  `kdig` / `dig +https` は証明書を検証しないのでそれだけでは不十分 — ADR-050 の教訓)

### 7.7 その他のドキュメント更新

- `docs/resolver.example.yaml` — コメントアウトの `doh:` 例 + `engine: fiber` 注記
- `docs/operations.md` §3.3.1 — fd 内訳に DoH 256 を加算
- `docs/telemetry-schema.md` / `control/schema/README.md` — `doh_*` 4 列
- `docs/security-tracking.md` — `async-http` / `protocol-http2` / `protocol-hpack`
  を priority 高。`nghttp3` 行は「DoQ 採用時」に格下げ
- design doc §9.3.5 再評価結果と ADR-055〜058

## 8. ADR 候補 (design doc に追記、ADR-055 から採番)

- **ADR-055: DoH リスナ (RFC 8484) と HTTP/2 の外部委譲** — async-http 採用の判断、
  純粋層に変換を切り出す構造、§9.3.5 の再評価結果、ALPN 引数化
- **ADR-056: DoH は FiberEngine 限定 — Engine 等価性の初の例外** — §5.1 への例外を
  明示的に記録し、conformance の対象外とする理由と、設定エラーで fail fast する決定
- **ADR-057: DoH の接続上限** — §6.5 の実装時優先順の結論 (どの形で上限を持たせたか、
  handshake_fail が観測できるか)
- **ADR-058: DoH 観測性** — `doh_*` 4 列、`queries_*` に transport を足さない判断
  (ADR-051 の平行)

## Current Status

**Implementation complete.** チェックリストは全項目完了、`bundle exec rake` green。

インタビューは 8 バッチで完了。起案時の未確定 4 項目と、準備で見つかった
TLS/ALPN・テレメトリ・プロトコル細部はすべて inline 済み。

### Checklist
- [x] `Pure::Doh` + RBS (`sig/carbuncle/resolver/pure/doh.rbs`) + `test/pure/doh/`
- [x] `listen.doh` / `doh_path` / limits 3 キーの Config 対応 + `test/shared/test_config_doh.rb`
- [x] `engine: ractor` (省略含む) + `listen.doh` で fail fast
- [x] `Tls.build_server_context(alpn_protocols:)` + DoT 回帰 (`test/shared/test_tls_context.rb`)
- [x] `ListenerSupport` 切り出し + 既存 Listener / DoT E2E の回帰
- [x] `Engines::Fiber::DohListener` + Engine 配線 (async-http が bind、別 SSLContext)
- [x] 接続上限 (§6.5 の優先順) + 結論を ADR-057 に記録 (ADR 本文は後段)
- [x] `doh_*` 4 列 + `observe_doh` + `carbuncle-telemetry` の `DoH in:`
- [x] gemspec に `async-http ~> 0.99` (require は DohListener 内)
- [x] E2E (`test/engines/fiber/test_doh_listener_e2e.rb`) — HTTP/2 主 + HTTP/1.1 副、
      チェーン fixture + VERIFY_PEER
- [x] `docs/doh.md` + `docs/resolver.example.yaml` + `docs/operations.md` fd 内訳
- [x] `docs/telemetry-schema.md` / `control/schema/README.md` に `doh_*`
- [x] `docs/security-tracking.md` に `async-http` / `protocol-http2` / `protocol-hpack`
- [x] design doc に ADR-055〜058 と §9.3.5 再評価
- [x] `bundle exec rake` green (585 runs / 2136 assertions / 0 failures / 7 skips)

### Updates

- 2026-08-16: 起草。async-http 採用と spec 先行という 2 点をユーザー確認済み。
  tailnet 限定 bind / Ractor 等価性の放棄も同時に合意。
- 2026-08-16: インタビュー batch 1。ALPN 引数化、`doh_path` 可変、runtime 依存、
  engine fail-fast を確定。
- 2026-08-16: インタビュー batch 2。接続上限の優先順、path 完全一致、
  `ListenerSupport`、`doh_*` 4 列 (transport 列は足さない) を確定。
- 2026-08-16: インタビュー batch 3。HTTP エラーは空ボディ、Accept 無視、
  GET デコード後も `doh_max_body_bytes`、Content-Type は type/subtype のみ。
- 2026-08-16: インタビュー batch 4。classify 順、CORS なし、max_age 対象、
  `doh_idle_timeout_ms` を確定。
- 2026-08-16: インタビュー batch 5。GET は `dns` 単一、POST はボディのみ、
  bind は文書制限、HTTP/2 設定は既定、URL はログに出さない。
- 2026-08-16: インタビュー batch 6。docs 範囲、500/stop、複数リスナ、
  dns-json / per-client policy 除外、fd budget 更新を確定。
- 2026-08-16: インタビュー batch 7。async-http が bind、E2E は二系統 + チェーン
  fixture、空白は 400、listen spec の形を確定。
- 2026-08-16: インタビュー batch 8 (最終)。200 ヘッダは content-type +
  cache-control、POST は Content-Length 優先で読み切り、`doh_path` は印字可能
  ASCII 2–128 文字、limits は追加検証なし、`doh_listener_queries` は DoT と同じく
  rate_limited を数えない。インタビュー完了。
- 2026-08-17: `Pure::Doh` 実装完了 (`lib/carbuncle/resolver/pure/doh.rb`、RBS、
  `test/pure/doh/test_doh.rb` 25 runs green)。`decode_dns_param` は base64url の
  文字クラス検査で padding・空白・改行・標準 base64 の `+` `/` をまとめて弾き、
  長さ % 4 == 1 の ArgumentError も nil に落とす。`classify` は §6.9 の順を
  そのままの構造で書いた (path → method → media type → size → bad_request)。
  実装上の注意: テストヘルパを `message` と名付けると Minitest::Assertions#message
  と衝突するので `wire_message` にした。
- 2026-08-17: Config 対応完了 (`test/shared/test_config_doh.rb` 14 runs green、
  既存 `test_config` / `test_config_dot` も回帰なし)。`build_dot_tls` を
  `build_listen_tls` に改名しエラーメッセージを doh 込みに変更。engine 判定を
  `build` の先頭に引き上げ、`build_listen_specs(hash, overrides, engine)` に渡して
  ADR-056 の fail fast をそこで行う (listen spec を組む場所と同じ場所で判定できる)。
  `doh_path` は `build` でも常に検証する — `listen.doh` 未設定でも書式ミスは
  エラーにしたほうが親切なため (新規キーなので既存 config は壊れない)。
- 2026-08-17: `Tls.build_server_context` に `alpn_protocols:` (既定 `["dot"]`) を追加。
  `alpn_select_cb` を「自分の広告順とクライアント提示の交差の先頭、無ければ
  `protocols.first`」に変更 (§6.0)。既定引数なので既存の DoT 呼び出しは無変更。
  `test_tls_context.rb` に ALPN 3 ケース追加 (21 runs green)、DoT E2E も
  fiber 6 / ractor 3 で回帰なし。
- 2026-08-17: `ListenerSupport` 切り出し完了 (`Reply` / `rate_ok?` / `build_refused` /
  `decode` / `after_send` / `monotonic` + `TW` 定数を移動、`Listener` は include)。
  `after_send` の層 2 分岐を `case transport` で `:dot` / `:doh` に。回帰なし
  (fiber smoke 7 / DoT E2E 6 / TCP E2E 4 / telemetry 3)。
  **順序変更**: `after_send` が `@engine.observe_doh` を呼ぶので、チェックリストの
  「`doh_*` 4 列 + `observe_doh`」を `DohListener` より先に実装する。
- 2026-08-17: 層 2 (`doh_*` 4 列) 完了。`DOH_EVENTS` / `migrate_doh_columns!` /
  `rollup_hour(extra_doh:)` を DoT と同型で追加、Fiber telemetry に `@doh_by_hour`
  タリーと `observe_doh`、`carbuncle-telemetry` に `DoH in:` 行と
  `queries_per_doh_conn` (導出) を追加。telemetry_db 35 runs / summary 16 runs green。
  **実装上の落とし穴**: `stats_hourly_rows` と `by_engine_rows` の
  `**dnssec_fields(...)` + `**dot_fields(dot)` は文字列として完全に同一で、
  一括置換すると両方に当たる。`SELECT` の末尾に doh 列を足したので destructuring は
  `*tail` にして `dot_width` で分割する形に統一した。
- 2026-08-17: `DohListener` + Engine 配線 + 接続上限 + E2E 完了 (13 runs green)。
  async-http 0.99.0 の実 API を probe して確定した事項:
  - **§6.5 は案 (2) を採用**。`endpoint.accept { |peer, address| ... }` を自前で回し、
    `server.accept(peer, address)` に渡す。これで per-connection のフックが持てるので
    `doh_max_connections` を強制できる。ただし **TLS ハンドシェイクは io-endpoint の
    wrapper 内で accept ブロックより前に完了している**ため、数えているのは
    「ハンドシェイク成立後・未クローズ」の接続で、ADR-052 の
    「accept 済み (ハンドシェイク中を含む)」とは意味が違う。ADR-057 に明記する。
  - **`doh_listener_handshake_fail` は観測できない**。平文で 853 相当に繋いでも accept
    ブロックには届かず、例外は async 側で処理される。spec の想定どおり 0 のままとし、
    ADR-057 に書く。
  - **client_addr は `Fiber[]` (fiber storage) で渡す**。accept ブロックで設定すると
    HTTP/2 のストリームごとの fiber にも継承されることを probe で確認した。
    `endpoint.accept` は `Addrinfo` を渡してくれるので `ip_address` を使う。
  - **`request.path` はクエリ文字列を含む**。`request.query` は存在しないので
    `partition("?")` で分割し、`URI.decode_www_form` で `[[k,v],...]` にする
    (順序と重複が保たれるので `classify` の要件を満たす)。
  - **body は `body.length` (無ければ chunk 読み) で §6.11 のとおり**。`body.read` は
    チャンク単位、`join` が全体。
  - `Engine#doh_server_context` は listener から呼ぶので public にした。
  - E2E の注意 2 点: `Endpoint.parse(..., hostname:)` は**接続先の解決に使われる**ので
    SNI 目的で渡してはいけない (`verify_hostname = false` で代替)。protocol-http は
    `allow` / `cache-control` を配列で返すので比較前に join が要る。
- 2026-08-17: ドキュメント (`docs/doh.md` 新規、`resolver.example.yaml`、
  `operations.md` §3.3.1 の fd 内訳、`telemetry-schema.md`、
  `control/schema/README.md` §4.8、`security-tracking.md`) と ADR-055〜058 を追加。
  §9.3.5 の再評価結果は ADR-055 と `security-tracking.md` の両方に書いた。
- 2026-08-17: **実装完了。** `bundle exec rake` green
  (585 runs / 2136 assertions / 0 failures / 7 skips、standard・steep 通過)。

  最後の rake で **`standardrb` が `Lint/DuplicateMethods` を検出**した —
  `TelemetrySummary#doh_fields` が 2 箇所に定義されていた。一括置換が意図しない
  箇所にも当たったもので、2 つの実装が同一だったため**テストは全件通っていた**。
  `dot_fields` / `doh_fields` と `stats_hourly_rows` / `by_engine_rows` は構造が
  そっくりで置換パターンが衝突しやすい (同じ形の事故がこの実装中に 2 回起きた)。
  この 2 組を編集するときは置換ではなく箇所を特定して手で直すこと。

### 実装後に見つかった spec 外の問題 (未対応)

- **`control/schema/v1.sql` が `dot_*` / `doh_*` 列を含んでいない。** `telemetry_db.rb`
  が「DDL canonical source」と位置づけているファイルだが、ADR-051 の `dot_*` 8 列が
  既に反映されておらず、今回の `doh_*` 4 列も同様。実害は限定的 (列は起動時の
  マイグレーションで追加され、外部コンシューマ向けの契約文書は
  `control/schema/README.md` §4.8 が担っている) が、canonical を名乗るファイルが
  実スキーマと乖離している。本 spec のスコープ外のため未対応。別タスクで直すこと。
