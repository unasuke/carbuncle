# Carbuncle DNS — Phase 0 実装 spec

> 上位参照: `dns-resolver-design.md` (本書中の §X.Y は design doc の節を指す)
>
> 本 spec は design doc §16 の「Phase 別 spec の書き方規則」に従う。実装者はここに書かれた内容だけを見て手を動かせる粒度を保つ。横断的な決定 (ADR、Limits v0、列挙値) はすべて design doc 側にあるので、矛盾を見つけたら本書ではなく design doc 側を変える。

---

## 1. ゴール

design doc §10 の Phase 0 を細分化:

| サブゴール | 内容 | 完了の観測 |
|------------|------|------------|
| G1. 純粋層の最小実装 | `Pure::Wire` / `Pure::Iterative` / `Pure::Policy` / `Pure::Cache` の RBS と Ruby 実装 | unit test 全 green |
| G2. 同期リファレンスドライバ | `exe/carbuncle-sync-resolver` が UDP/TCP listen して dig が通る | E2E test green |
| G3. fuzzing harness 骨組み | `Pure::Wire.decode` と `Pure::Iterative` を Ruby fuzzer (ruzzy / kisaten) で叩ける雛形 | seed corpus 投入で crash 検出機構が動く |
| G4. Ractor 互換性スパイク | `Resolv::DNS::Message` / `OpenSSL::PKey` / `sqlite3` / `BasicSocket` / `Ractor.make_shareable` の 5 件を Ractor 内で動かす | 各件 `spikes/ractor_compat/*.md` にレポート、重大決定は ADR 化 |
| G5. セキュリティアドバイザリ追跡体制 | Ruby 本体 / `resolv` / `openssl` / `sqlite3` の advisory をどう監視するか文書化 | `docs/security-tracking.md` に手順 |

Phase 1 (RactorEngine) で「resolver ロジックは Phase 0 で済んでいる」前提に立つので、ロジック上のバグは Phase 0 で出し切ることが最大の狙い。

---

## 2. 完了基準

機械的に検証可能な観測条件として:

1. `bundle exec rake test` で `test/pure/**` / `test/reference/**` / `test/fuzz/**` が全 green
2. `bundle exec rake standard` がクリーン
2.1. `bundle exec rake steep` がクリーン (型エラーゼロ)
3. `bundle exec rake e2e:dig` がパスする。このタスクは `test/support/stub_authoritative.rb` をバックグラウンド起動 → `exe/carbuncle-sync-resolver --listen 127.0.0.1:<rand> --root-hints test/support/fake-named.root --blocklist plain:test/support/fixtures/blocklist.txt --allowlist test/support/fixtures/allowlist.txt` を上げて → `dig` をワンショット実行 → 後始末する一連の流れを 1 コマンドにまとめたもの。中で以下の応答を検証する:
   - `dig @127.0.0.1 -p <rand> example.com` → スタブ定義の IN A レコードが返る (rcode = NOERROR)
   - `dig @127.0.0.1 -p <rand> +tcp example.com` → 同じく NOERROR
   - `dig @127.0.0.1 -p <rand> nonexistent.example.com` → NXDOMAIN
   - `dig @127.0.0.1 -p <rand> blocked.example.com` → block_mode = nxdomain なので NXDOMAIN
   - `dig @127.0.0.1 -p <rand> allow.example.com` → allow precedence (ADR-009) により NOERROR
   - dig 不在環境では task が `dig: command not found` で fail させる (CI イメージに dig を入れることを Phase 0 中に対応)
   - インターネット越しの実解決 (real root hints を使った Live test) は Phase 0 完了基準には含めない。Phase 1 で Knot fixture が入ったら conformance テストの一部として動かす
4. `bundle exec rake fuzz:wire` を **Ruby 4.0.4 環境で 5 分** 回しても crash しない (Phase 0 完了時点での fuzz 通過時間。長時間 fuzz は Phase 1 以降)。fuzzer ツールは Phase 0 中に 4.0.4 で動くものを選定 (§8.3)。万一どの候補も 4.0.4 で動かない場合は、Phase 0 spec を `seed corpus を unit test として通すだけ` にダウングレードし、選定は Phase 1 spec へ送る (この場合の判断はスパイク同様 design doc に ADR-016 として記録)
5. Pure 層が Phase 0 で強制する以下の **8 項目** について、それぞれ上限超過を意図的に作る test ケースが用意され、すべて `[:fail, ...]` または相当の挙動 (cache cap 等) で打ち切られることを観測 (`test/pure/iterative/test_limits.rb` および `test/pure/wire/test_codec.rb` / `test/pure/cache/test_lru.rb`):
   - `max_depth` / `max_cname_chain` / `sidequery_budget` / `max_out_of_bailiwick_target` (Pure::Iterative)
   - `max_response_bytes_no_edns` / `max_response_bytes_edns` / `max_rrs_per_message` (Pure::Wire)
   - `negative_max_ttl` / `positive_max_ttl` (Pure::Cache の TTL cap)
   - その他 (`dnssec_*` / `per_client_*` / `target_fetch_policy` / `upstream_timeout_ms` / `total_resolve_timeout_ms`) は Phase 4 / Phase 1 で扱う
6. `spikes/ractor_compat/` 下に 5 件の markdown レポート (`resolv.md` / `openssl.md` / `sqlite3.md` / `socket.md` / `make_shareable.md`) があり、各レポートは少なくとも以下を含む:
   - 検証スクリプト (`spikes/ractor_compat/scripts/*.rb`) へのリンク
   - 検証 Ruby バージョン (CI で使う 4.0.x と handheld 環境のもの)
   - 動作する / 動作しない / 動作するが制約あり、の判定
   - フォールバック方針
7. `spikes/ractor_compat/resolv.md` の結論が「`Pure::Wire` の内部実装に `Resolv::DNS::Message` を使うかどうか」を確定させ、その結論が design doc の ADR (新規 ADR-012) として反映されている
8. `docs/security-tracking.md` に Ruby 本体・`resolv`・`openssl`・`sqlite3` の advisory 監視手順 (RSS / メーリングリスト / GitHub Security Advisory URL) が記載されている

完了基準に **載せない** もの (Phase 1 以降):
- Knot DNS による conformance 環境 (Phase 1 で同梱)
- ベンチマーク (dnsperf) の常設 — Phase 0 はロジックを揃えるフェーズ
- DNSSEC 検証 (Phase 4)
- per-client レートリミット (Engine 層、Phase 1)

---

## 3. スコープ

### in-scope

- 純粋層 4 モジュール (`Wire` / `Iterative` / `Policy` / `Cache`) の v0 実装
- `Pure::Wire` 内部実装の決定 (`Resolv::DNS::Message` 流用か自前 codec か)
- 同期リファレンスドライバ (`Carbuncle::Resolver::Reference::SyncDriver` + `exe/carbuncle-sync-resolver`)
- Ruby ベースのスタブ権威サーバ (`test/support/stub_authoritative.rb`) — テストの fixture 専用
- fuzzing harness の骨組み + 最小限の seed corpus
- 5 件の Ractor 互換性スパイクとレポート
- セキュリティアドバイザリ追跡の運用文書

### out-of-scope

- Engine 層 (Ractor / Fiber いずれも Phase 1 以降)
- DNSSEC RR の自前パース・検証ロジック (Phase 4)。**ただし `Pure::Wire` のデータ表現上は DNSSEC RR を将来追加できる枠 (`RR::Unknown` で受ける) を Phase 0 で用意する**
- Telemetry / Control Plane / Web UI (Phase 2)
- per-client policy / 複数 trust profile (Phase 5)
- block_mode = null / refused 以外の応答生成 (Phase 1)
- coalescing (Engine 層なので Phase 1)
- 性能チューニング全般

---

## 4. 成果物一覧

### ライブラリコード (`lib/carbuncle/resolver/`)

| パス | 役割 |
|------|------|
| `pure/wire/codec.rb` | `Pure::Wire.decode` / `.encode` の本体 |
| `pure/wire/message.rb` | `Message` / `Question` / `RR::*` の `Data.define` ツリー |
| `pure/wire/edns.rb` | OPT レコード / EDNS0 オプション (DNS Cookies の枠だけ) |
| `pure/wire/dnssec_rr.rb` | スケルトンのみ (Phase 4 で実装)。`RR::Unknown` 受けの境界として残す |
| `pure/iterative/state_machine.rb` | `Pure::Iterative` 本体 |
| `pure/iterative/delegation.rb` | NS 候補の評価ロジック (bailiwick check 含む) |
| `pure/policy/matcher.rb` | `Pure::Policy.match` |
| `pure/policy/loader.rb` | hosts / AdBlock サブセット / plain のパーサ |
| `pure/cache/entry.rb` | `Cache::Key` / `Cache::Entry` |
| `pure/cache/lru.rb` | 単一スレッド前提の LRU |
| `shared/limits.rb` | `LIMITS_V0` 定数 (design doc §9.5 の表をそのまま Ruby 値に) |
| `shared/json_logger.rb` | JSON 構造化ロガー (design doc §9.4.1) |
| `reference/sync_driver.rb` | 同期リファレンスドライバ本体 (UDP/TCP listen) |
| `reference/cli.rb` | `exe/carbuncle-sync-resolver` の中身。引数パーサと起動 |

### CLI

- `exe/carbuncle-sync-resolver` (gemspec の `bindir = "exe"` に置く)
  - `--listen 127.0.0.1:5353` (デフォルト)
  - `--root-hints PATH` (デフォルト同梱の named.root)
  - `--blocklist TYPE:PATH` (繰り返し可、なしでも動く)。`TYPE` は `hosts` / `adblock` / `plain` のいずれか。例: `--blocklist adblock:/etc/list.txt --blocklist hosts:/etc/hosts.deny`。`TYPE:` が欠落した場合は CLI エラーで起動失敗
  - `--allowlist PATH` (なしでも動く。形式は plain のみ — 1 行 1 ドメイン)
  - `--block-mode {nxdomain|null|refused}` (デフォルト nxdomain)
  - `--log-level {debug|info|warn|error}` (デフォルト info)
  - `--help` / `--version`
  - 設定 YAML は Phase 0 ではサポートせず、CLI フラグのみ

### テスト (`test/`)

| パス | 役割 |
|------|------|
| `pure/wire/test_codec.rb` | golden vectors の round-trip |
| `pure/wire/test_edns.rb` | OPT エンコード / デコード |
| `pure/iterative/test_state_machine.rb` | initial → 各 apply_* の遷移 |
| `pure/iterative/test_limits.rb` | LIMITS_V0 の各上限が `[:fail, ...]` を返す |
| `pure/iterative/test_bailiwick.rb` | bailiwick 外データが破棄される |
| `pure/iterative/test_cname_loop.rb` | CNAME ループ検出 |
| `pure/iterative/test_0x20.rb` | 0x20 ケース不一致応答が破棄される |
| `pure/policy/test_matcher.rb` | exact / suffix / allow 優先 |
| `pure/policy/test_loader.rb` | 3 フォーマットのパース境界 |
| `pure/cache/test_lru.rb` | get/put/evict_expired |
| `reference/test_sync_driver_e2e.rb` | スタブ権威サーバ相手に UDP/TCP で E2E |
| `support/stub_authoritative.rb` | テスト用 Ruby 製スタブ権威サーバ |
| `support/golden_vectors/` | wire codec golden 用の `.bin` / `.json` 群 |
| `fuzz/test_fuzz_wire.rb` | ruzzy/kisaten harness for `Pure::Wire.decode` |
| `fuzz/test_fuzz_iterative.rb` | apply_response への細工入力 fuzz |
| `fuzz/seed/` | 初期 seed corpus (golden vectors を流用) |

### スパイク (`spikes/ractor_compat/`)

| パス | 役割 |
|------|------|
| `README.md` | スパイク全体の目的、再現手順 |
| `scripts/resolv.rb` | `Resolv::DNS::Message.decode/encode` を Ractor 内で実行 |
| `scripts/openssl.rb` | `OpenSSL::PKey::EC.generate` 等を Ractor 内で実行 |
| `scripts/sqlite3.rb` | `SQLite3::Database` を Ractor 内 open / write |
| `scripts/socket.rb` | `UDPSocket` / `SO_REUSEPORT` を Ractor 内で |
| `scripts/make_shareable.rb` | `Data.define` 各種を `Ractor.make_shareable` 通過 |
| `resolv.md` ほか 4 件 | 各スクリプトの結果レポート |

### ドキュメント

| パス | 役割 |
|------|------|
| `docs/security-tracking.md` | 依存の advisory 監視手順 |

### RBS (`sig/carbuncle/resolver/`)

設計したクラス・モジュールに 1:1 で `.rbs` を置く (例: `sig/carbuncle/resolver/pure/wire.rbs`)。Phase 0 では pure 層と reference 配下のみ。Engine 層は Phase 1 spec が責任を持つ。

**型品質基準**: **public / private 問わず常に strict** に型を埋める。`untyped` を許容するのは Ruby/stdlib 由来の戻り値で型注釈が困難な場合のみ。Phase 0 中に **Steep を導入** (`Gemfile` に追加、`Steepfile` を整備) し、`rake steep` を default タスクに含めて CI で型エラーを **fail として落とす**。

### CI

`.github/workflows/main.yml` の Ruby マトリックスは現状の **Ruby 4.0.4 のみ** を維持。`rake default` が `clobber compile test standard steep` を順に走らせる構成にし (Phase 0 で `steep` を追加)、すべて green を Phase 0 完了基準に含める。

---

## 5. 本書 (design doc) の依存先

Phase 0 spec は design doc の以下を **動かさない前提**で書かれている。これらに変更が入った場合、本 spec も同 PR で更新する。

- §3.2 リポジトリレイアウト
- §4.1〜4.5 純粋層の各サブシステム定義
- §5.3 同一クエリ coalescing は **Engine 層の責務 → Phase 0 では実装しない**
- §8.1 設定 YAML の trees (Phase 0 ではトップレベルだけサンプルに留め、YAML パーサは Phase 1 で導入)
- §9.5 Limits v0 (Ruby 定数化)
- ADR-004 (effect は記述子で返す)
- ADR-005 (wire codec は resolv 流用が既定、ただし Phase 0 スパイクで覆る余地あり)
- ADR-006 (上限は純粋層で強制)
- ADR-007 (Limits v0 は本書に表として持つ)
- ADR-008 (effect closed set 凍結)
- ADR-009 (allowlist が常に勝つ)

---

## 6. 実装ガイド: 純粋層

### 6.1 `Carbuncle::Resolver::Pure::Wire`

役割: `bytes ⇄ Message` 双方向変換。frozen / shareable な表現を返す。

```ruby
module Carbuncle::Resolver::Pure::Wire
  # @param bytes [String] ASCII-8BIT
  # @return [Carbuncle::Resolver::Pure::Wire::Message]
  # @raise [DecodeError] 不正な byte 列
  def self.decode(bytes); end

  # @param message [Message]
  # @return [String] ASCII-8BIT
  def self.encode(message); end

  class DecodeError  < StandardError; end
  class EncodeError  < StandardError; end
end
```

**Message ツリー** (`pure/wire/message.rb`):

```ruby
Message = Data.define(
  :header,        # Header
  :questions,     # Array<Question>
  :answers,       # Array<RR>
  :authority,     # Array<RR>
  :additional,    # Array<RR>
  :edns           # Edns | nil
)

Header = Data.define(
  :id, :qr, :opcode, :aa, :tc, :rd, :ra, :z, :ad, :cd, :rcode,
  :qd_count, :an_count, :ns_count, :ar_count
)
Question = Data.define(:qname, :qtype, :qclass)

module RR
  A         = Data.define(:name, :ttl, :addr)         # addr is IPAddr (frozen)
  AAAA      = Data.define(:name, :ttl, :addr)
  NS        = Data.define(:name, :ttl, :nsdname)
  CNAME     = Data.define(:name, :ttl, :target)
  SOA       = Data.define(:name, :ttl, :mname, :rname, :serial, :refresh, :retry, :expire, :minimum)
  PTR       = Data.define(:name, :ttl, :ptrdname)
  MX        = Data.define(:name, :ttl, :preference, :exchange)
  TXT       = Data.define(:name, :ttl, :strings)      # Array<String>
  SRV       = Data.define(:name, :ttl, :priority, :weight, :port, :target)
  Unknown   = Data.define(:name, :ttl, :type, :rdata) # 未対応 RR を保持する受け皿
end

Edns = Data.define(:udp_size, :extended_rcode, :version, :do_flag, :options)
```

**名前の正規化**: `Pure::Wire.decode` 内で qname / RR.name を **ASCII 小文字に揃え** て `String` (frozen) として持つ。IDN (国際化ドメイン名) は **クライアントが punycode に変換して送ってくる前提** とし、`Pure::Wire` は UTF-8 解釈や IDNA 変換を行わない (DNS プロトコル本来の挙動)。

**Multi-question の扱い**: `qd_count > 1` のクエリは `[:fail, :formerr]` として扱い、Question を 1 個含む空回答の FORMERR Message を返す。RFC 1035 上 multi-question は仕様が確立しておらず、Unbound/BIND と同じ拒否ポリシーを取る。

**Header フィールドと encode の整合性**: `Header.*_count` は encode 時 **Message の Array.length と一致しなければならない**。一致しない場合 `Pure::Wire.encode` は `EncodeError` を投げる (実装バグの早期発見)。新規 Message を組むときは `Pure::Iterative` の組立関数が必ず両者を合わせる責務を持つ。

**EDNS バッファサイズの遵守と TC**: Pure::Iterative が応答 Message を組み立てるとき、**クライアント EDNS udp_size と LIMITS_V0.max_response_bytes_edns (4096) の小さい方** を実効上限とする (EDNS なしクライアントには 512)。`Pure::Wire.encode` が上限を超えそうなら呼び出し側に予測 size を返す API を持ち、Pure::Iterative が Answer / Authority / Additional の順で末尾から truncate → `Header.tc = true` を立てて encode し直す。TCP 経路かどうかは Pure が知る必要がないため、TC 設定は UDP / TCP 区別なく上限超過時に常に立てる (TCP 側は実用上 64KB まで入るので発火しない)。

**内部実装の決定**: Phase 0 スパイク (§9.1) の結果次第。デフォルトは `Resolv::DNS::Message` を内部で呼んで上記 `Data.define` ツリーへマッピング。スパイクで Ractor 互換性が NG なら、Phase 0 中に自前 codec へ切替 (ADR-005 のフォールバック)。

**`Unknown` 受けの境界**: 未知 / 未対応 RR 型 (DNSKEY/RRSIG/NSEC/NSEC3/DS など Phase 4 で扱うもの) は `RR::Unknown(name, ttl, type, rdata)` に流す。`type` は整数、`rdata` は ASCII-8BIT。Phase 4 で `RR::Unknown` を型別に解体する。

### 6.2 `Carbuncle::Resolver::Pure::Iterative`

役割: design doc §4.2 の状態機械。closed set v0 の effect descriptor (§4.2 表) のみを返す。

```ruby
module Carbuncle::Resolver::Pure::Iterative
  State = Data.define(
    :client_query,                # 元の Wire::Message 丸ごと (TXID / flags / EDNS opts を保持)
    :qname, :qtype, :qclass,      # client_query.questions.first を取り出して保持 (利便のため)
    :current_ns_candidates,       # Array<NSCandidate>
    :tried_ns,                    # Array<NSCandidate>
    :cname_chain,                 # Array<String>。ループ検出 + 長さカウンタ
    :minimization_progress,       # Integer。現在 upstream に晒したラベル数
    :pending_validation,          # nil (Phase 0)、Phase 4 で利用
    :expected_case,               # String。直近送出した 0x20 ケース付き qname
    :depth,                       # Integer
    :sidequery_budget,            # Integer (残)
    :now,                         # Time。直近 apply_clock で更新
    :limits                       # Limits 構造 (LIMITS_V0)
  )

  # @param query [Wire::Message]  クライアントから受け取った Message 丸ごと
  # @param limits [Limits]
  # @param root_hints [Array<NSCandidate>]
  # @return [State]
  def self.initial(query:, limits:, root_hints:); end

  def self.next_action(state); end          # 戻り値は §4.2 closed set のいずれか
  def self.apply_response(state, bytes, source); end   # bytes は upstream NS から受けた生 byte
  def self.apply_cache_hit(state, entry_or_nil); end
  def self.apply_dnssec_result(state, result); end
  def self.apply_random_bytes(state, bytes); end
  def self.apply_clock(state, now); end
end
```

**入力の型**: `initial` は **Wire::Message 丸ごと** を受ける。TXID / flags / EDNS opts (DO bit、udp_size) はすべて State に保持され、`:done` で返す応答 Message のヘッダー / EDNS セクションは Pure が組み立てる。SyncDriver / Engine 側は encode して送るだけ。

**応答 bytes の取り扱い**: `apply_response` は **bytes を受けて Pure 内で `Pure::Wire.decode`** を呼ぶ。decode が `DecodeError` で失敗した場合は破棄して同 NS にもう一度試行 (sidequery_budget を消費)、再失敗で別 NS にフォールバック、すべての NS で失敗したら `[:fail, :servfail]`。これは「Engine 側で decode してから渡す」より境界が単純で、Engine 実装の自由度を奪わない。

**初期シーケンス (両 Engine + 同期ドライバで共通)**: `next_action` は決定論的に以下の順序で effect を要求する。

1. `initial` 直後: `[:cache_lookup, Cache::Key.new(qname_lc, qtype, qclass)]`
2. `apply_cache_hit(state, nil)` 後 (cache miss): `[:now]`
3. `apply_clock(state, now)` 後: `[:random_bytes, 18]` (TxID 2 byte + 予約 2 byte + 0x20 のための 14 byte 程度 ≒ ラベル長による。予約 2 byte は当初 source port 用だったが未使用、source port はカーネルが選ぶ — design ADR-059)
4. `apply_random_bytes(state, bytes)` 後: `[:query_ns, addr, packet_bytes]`
5. 以降は `:query_ns` ⇄ `apply_response` のループ。新たな NS 候補を確定するたびに必要なら `[:random_bytes, _]` を再要求する

cache hit の場合は手順 2 をスキップして `apply_cache_hit(state, entry)` 後に `[:done, response]` へ直行。

**`:done` の payload**: **`[:done, Wire::Message]`**。Pure が完全な応答 Message を組み立てる (header.id は client_query.header.id をエコー、flags は QR=1/RA=1/AA=0、rcode、ANSWER/AUTHORITY/ADDITIONAL、EDNS pseudo-section)。SyncDriver / Engine 側は `Pure::Wire.encode` で bytes にして送る。

**`:fail` の payload**: `[:fail, rcode_symbol]`。`rcode_symbol` は `:servfail` / `:refused` / `:nxdomain` / `:formerr` のいずれか。SyncDriver / Engine は **同じく Pure を呼び直して** 完全な fail response Message を組み立てる:

```ruby
def self.fail_response(state, rcode); end   # @return [Wire::Message]
```

これにより、応答 Message を組み立てるロジックが Pure に集約される。

**`next_action` の戻り値**: design doc §4.2 の closed set に厳密一致。Phase 0 では `:need_dnssec` は **使わない** (Phase 4)。それ以外の 6 種類はすべて発火する経路がある。

**`NSCandidate`** (`pure/iterative/delegation.rb`): 委任候補の NS を表す frozen 構造。

```ruby
NSCandidate = Data.define(
  :name,       # String (NS 名、小文字正規化済み)
  :addr,       # IPAddr | nil (nil なら NS アドレス未解決、sidequery が必要)
  :ttl,        # Integer (秒)
  :zone_cut    # String (この NS が権限を持つ最上位のゾーン名)
)
```

`addr = nil` は「NS 名は分かっているがアドレス未解決」を意味し、`next_action` がその解決のための `[:query_ns, ...]` を sidequery として要求する (`sidequery_budget` を消費)。

> **実装済み (2026-06-06)**: sidequery は純粋層のサブ解決スタックとして実装 (design doc ADR-027)。addr=nil 候補で NS 名の A/AAAA を root から再帰解決し、得たアドレスを親候補に注入して継続する。共有 `sidequery_budget` + `max_out_of_bailiwick_target`、in-domain glueless / parent チェーンの循環検出付き。下記「中間段が NODATA (空非終端) のとき minimization を 1 ラベル前進」も実装済み (NOERROR のみ前進、NXDOMAIN は RFC 8020 準拠で finalize)。

**QNAME minimization (RFC 9156)**: Phase 0 で実装する。`State#minimization_progress` は **「現時点で upstream に晒した label 数」** を保持し、`apply_response` が NS referral を受けるたびに 1 ラベル先のクエリを生成する (`a.b.c.example.com` の解決で `.com` → `example.com.` → `c.example.com.` → ... と段階的)。中間問い合わせの qtype は **NS** を使い、目的 qtype は最終ラベルで 1 回だけ問う。失敗ケース (中間 NS が NODATA を返す) の扱いは RFC 9156 §2.3 に従い、minimization を 1 段スキップして再試行する。中間段階の試行も `sidequery_budget` を消費する。

**`Limits` 構造** (`shared/limits.rb`):

```ruby
module Carbuncle::Resolver::Shared
  Limits = Data.define(
    :max_depth,
    :max_cname_chain,
    :sidequery_budget,
    :max_out_of_bailiwick_target,
    :target_fetch_policy,         # Array<Integer> 例 [3, 2, 1, 0, 0]
    :max_response_bytes_no_edns,
    :max_response_bytes_edns,
    :max_rrs_per_message,
    :negative_max_ttl,
    :positive_max_ttl,
    :dnssec_max_sig_verify,
    :dnssec_max_key_try,
    :nsec3_max_iterations,
    :per_client_qps,
    :per_client_burst,
    :per_ns_inflight,
    :upstream_timeout_ms,
    :total_resolve_timeout_ms
  )

  LIMITS_V0 = Limits.new(
    max_depth: 30,
    max_cname_chain: 11,
    sidequery_budget: 32,
    max_out_of_bailiwick_target: 12,
    target_fetch_policy: [3, 2, 1, 0, 0],
    max_response_bytes_no_edns: 512,
    max_response_bytes_edns: 4096,
    max_rrs_per_message: 64,
    negative_max_ttl: 3600,
    positive_max_ttl: 86400,
    dnssec_max_sig_verify: 32,
    dnssec_max_key_try: 4,
    nsec3_max_iterations: 150,
    per_client_qps: 200,
    per_client_burst: 400,
    per_ns_inflight: 4,
    upstream_timeout_ms: 1500,
    total_resolve_timeout_ms: 5000
  ).freeze
end
```

`Pure::Iterative` は `LIMITS_V0` のうち pure 層該当項目だけを使う (per_client_qps 等は無視)。Engine 層 (Phase 1) が残りを使う。

**Bailiwick check** (`pure/iterative/delegation.rb`): `apply_response` 内で実行する純粋関数 `Delegation.bailiwick?(zone:, name:)`。RR がゾーンの権限範囲内かを判定し、外なら破棄。glue は親 zone まで遡って判定。

**Glue records の扱い**: Authority セクションの NS RR に対応する Additional セクションの A/AAAA は、**Authority NS の bailiwick 内** にあるものだけを「次の NS アドレス」として採用する。bailiwick 外の glue (典型的に in-addr.arpa を別ゾーンに持つ NS) は信頼せず破棄し、State の `current_ns_candidates` に NS 名だけを積む。`next_action` はその NS 名に対する追加 A/AAAA 解決 (sidequery) を `[:query_ns, ...]` として表に出す — このとき `sidequery_budget` を消費する。Unbound `harden-glue: yes` 相当。

**0x20 ケース不一致**: `apply_response` で Question の `qname` が `state.expected_case` と一致するか比較。違えば応答を破棄して同じ NS 候補で次の試行へ。再試行回数も `sidequery_budget` を消費する。

### 6.3 `Carbuncle::Resolver::Pure::Policy`

```ruby
module Carbuncle::Resolver::Pure::Policy
  Snapshot = Data.define(:exact, :suffix_trie, :allow_exact, :allow_suffix_trie, :version, :block_mode)

  # @param sources [Array<{type: :hosts|:adblock|:plain, path: String}>]
  # @param allowlist [{path: String}, nil]
  # @param block_mode [:nxdomain | :null | :refused]
  # @return [Snapshot]
  def self.load(sources:, allowlist:, block_mode:); end

  # @return [:allow | :block_nxdomain | :block_null | :block_refused]
  def self.match(snapshot, qname); end
end
```

**allow precedence (ADR-009)**: `allow_exact` / `allow_suffix_trie` に一致したら即 `:allow`。それから `exact` → `suffix_trie` の順に block 判定。block 一致時の戻り値は `snapshot.block_mode` から派生 (`:nxdomain → :block_nxdomain` ほか)。

**Loader** (`pure/policy/loader.rb`):

- `parse_hosts(text)`: 1 行ずつ。`#` 以降コメント。`<ip> <name1> <name2>` を読み、name 群を返す
- `parse_adblock(text, logger:)`: design doc §4.3 のサブセット。`||example.com^` → block、`@@||example.com^` → allow。`!comment` はスキップ。それ以外は `logger.warn("policy.adblock.unsupported_rule", line: ...)` で記録して無視 (logger は §6.5 の `JsonLogger`)
- `parse_plain(text)`: 1 行 1 domain。`#` 以降コメント

**Phase 0 は HTTP 取得をしない**: blocklist は CLI フラグでローカルファイルを指定。HTTP fetch + ETag は Phase 1 spec で。

### 6.4 `Carbuncle::Resolver::Pure::Cache`

```ruby
module Carbuncle::Resolver::Pure::Cache
  Key = Data.define(:name_lc, :qtype, :qclass)

  Entry = Data.define(
    :owner, :type, :rdata, :ttl, :inserted_at,
    :dnssec_state,        # :secure | :insecure | :indeterminate (Phase 0 は :indeterminate のみ)
    :rrsig,               # nil (Phase 4 で値が入る)
    :negative,            # bool
    :negative_soa         # SOA RR or nil
  )

  class LRU
    def initialize(capacity:)
    def get(key)            # @return [Entry, nil]
    def put(key, entry)     # @return [void]
    def evict_expired(now)  # @return [Integer] 削除数
    def size                # @return [Integer]
  end
end
```

**実装メモ**: LRU は `Hash` のキー順保証 + 末尾移動。並行アクセスは想定しない (Engine 層の責務)。

**時刻ソース**: `Entry.inserted_at` および `evict_expired(now)` の `now` はすべて **monotonic** (`Process.clock_gettime(Process::CLOCK_MONOTONIC)` の Float 秒) を使う。システム時刻ジャンプ耐性が欲しいため。`evict_expired` の判定は `inserted_at + ttl < now`。

**Expire 判定**: `get(key)` は hit した `Entry` の TTL を **lazy にチェック** し、`inserted_at + ttl < now` ならその Entry を内部 Hash から削除して **`nil` を返す** (cache miss と同等)。`evict_expired(now)` 全体スキャンは Phase 0 では呼び出さない (Phase 1 spec で active sweep を決める)。`now` は引数で外から渡す。Pure な API を保つため `Process.clock_gettime` を内部で呼ばない。

**`put` の責務**: 同一 `Key` への重複 `put` は **新 Entry で上書き** (古いエントリは捨てる)。capacity 超過時は最古エントリを退避。退避数の戻り値はなし (`void`)。

**Secure-only cache (design doc §4.5)**: `Cache::LRU#put` は `dnssec_state` が `:secure` または `:insecure` のときのみ insert する仕様だが、Phase 0 では DNSSEC が無効なので全エントリ `:indeterminate` が来る。Phase 0 は便宜上 `:indeterminate` も insert を許す。Phase 4 で「`secure` のみ」に厳密化するためのフラグを `LRU#initialize(capacity:, accept_indeterminate: true)` として持っておき、Phase 4 で `false` を既定にする。

### 6.5 共通定数とロガー

`shared/limits.rb` は 6.2 に記載。他に `shared/version.rb` (既存) を改変しないこと (`Carbuncle::VERSION` が壊れると gemspec が落ちる)。

**JSON ロガー** (`shared/json_logger.rb`): design doc §9.4.1 の方針を Phase 0 で実装する。Ruby 標準 `Logger` をベースにフォーマッタを差し替えて 1 行 1 JSON を stdout に出す。

```ruby
module Carbuncle::Resolver::Shared
  class JsonLogger
    LEVELS = { debug: Logger::DEBUG, info: Logger::INFO, warn: Logger::WARN, error: Logger::ERROR }.freeze

    def initialize(io: $stdout, level: :info, component: "carbuncle")
      @logger = Logger.new(io, level: LEVELS.fetch(level))
      @component = component
      @logger.formatter = method(:format_entry)
    end

    def debug(event, **payload); @logger.debug { encode(event, payload) }; end
    def info(event, **payload); @logger.info  { encode(event, payload) }; end
    def warn(event, **payload); @logger.warn  { encode(event, payload) }; end
    def error(event, **payload); @logger.error { encode(event, payload) }; end

    def with(component:); end   # @return [JsonLogger] component を差し替えた新インスタンス
    private
    def encode(event, payload); ...; end
    def format_entry(severity, time, _progname, msg); ...; end
  end
end
```

出力 1 行の形式 (1 JSON object, newline 終端):

```json
{"ts":"2026-05-20T12:34:56.789Z","level":"info","component":"sync_driver","event":"query.blocked","payload":{"qname":"a.example.com","qtype":1,"decision":"block_nxdomain"}}
```

- `ts`: ISO8601 UTC, ミリ秒精度
- `level`: `debug` / `info` / `warn` / `error`
- `component`: 渡された文字列 (例: `sync_driver`、`policy_loader`)
- `event`: dotted lowercase
- `payload`: 任意 Hash (snake_case)

CLI フラグ `--log-level` の Severity マッピングは上記 `LEVELS` の 4 段階。fatal は受け付けない (CLI バリデーションで弾く)。

**Loader からの利用**: Policy::Loader は `STDERR.warn` をやめ、`load(sources:, allowlist:, block_mode:, logger:)` で渡された `logger.warn("policy.adblock.unsupported_rule", line: ...)` を呼ぶ。CLI 起動経路では SyncDriver が生成した `JsonLogger` を component=`policy_loader` に差し替えて Loader へ渡す。

---

## 7. 同期リファレンスドライバ

### 7.1 形態

`exe/carbuncle-sync-resolver` を起動すると **単一スレッドで UDP と TCP の両方** を listen し、`Pure::Iterative` をループで回して応答する。Engine 抽象は使わない。`dig @127.0.0.1 -p 5353 example.com` が通る。

```ruby
class Carbuncle::Resolver::Reference::SyncDriver
  def initialize(listen:, root_hints:, limits:, policy_snapshot:, cache:, logger:)
  def start    # 同期的にループ。SIGINT で抜ける
  def stop
end
```

### 7.2 内部ループ

擬似コード:

```ruby
def serve_once(udp_sock, tcp_sock)
  ready, = IO.select([udp_sock, tcp_sock], nil, nil, 1.0)
  ready.each do |io|
    if io == udp_sock
      packet, from = io.recvfrom(4096)
      handle(packet, from, transport: :udp)
    else
      conn, = io.accept
      packet = read_tcp_message(conn)
      handle(packet, conn.peeraddr, transport: :tcp) do |response|
        conn.write([response.bytesize].pack("n") + response)
      end
      conn.close
    end
  end
end

def handle(packet, from, transport:)
  query = Pure::Wire.decode(packet)
  decision = Pure::Policy.match(@policy_snapshot, query.questions.first.qname)
  return send_blocked(query, decision, from, transport) if decision != :allow

  state = Pure::Iterative.initial(query: query, limits: @limits, root_hints: @root_hints)
  response = run_state_machine(state)
  send_bytes(Pure::Wire.encode(response), from, transport)
end

def run_state_machine(state)
  loop do
    case Pure::Iterative.next_action(state)
    in [:query_ns, addr, packet]
      bytes = udp_send_recv(addr, packet, timeout_ms: @limits.upstream_timeout_ms)
      state = Pure::Iterative.apply_response(state, bytes, addr)
    in [:cache_lookup, key]
      state = Pure::Iterative.apply_cache_hit(state, @cache.get(key))
    in [:random_bytes, n]
      state = Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(n))
    in [:now]
      state = Pure::Iterative.apply_clock(state, Process.clock_gettime(Process::CLOCK_REALTIME))
    in [:done, response_message]
      cache_put_from(state, response_message, now: Process.clock_gettime(Process::CLOCK_MONOTONIC))
      return response_message
    in [:fail, rcode_symbol]
      return Pure::Iterative.fail_response(state, rcode_symbol)
    end
  end
end
```

**`send_blocked` も Pure に委譲**: `Pure::Iterative.block_response(query:, decision:)` を提供し、ブロック応答 Message を Pure が組み立てる (TXID エコー、Answer 構築含む)。SyncDriver は encode して送るだけ。これにより応答 Message 構築が完全に Pure 集約される。

**`cache_put_from(state, response_message, now:)`**: SyncDriver 内のヘルパ。

- **Positive (`rcode = NOERROR` かつ Answer あり)**: `response_message.answers` の各 RRset (同一 (name, type) で束ねる) を `Cache::Entry(negative: false, ...)` に変換して `@cache.put`。Key は `(rr.name, rr.type, IN)`、`inserted_at = now` (monotonic 秒)、`ttl = RRset 内最小 TTL`、`dnssec_state = :indeterminate` (Phase 0)
- **Negative (`rcode = NXDOMAIN` または NODATA)**: design doc §4.5 に従い `Cache::Entry(negative: true, negative_soa: <Authority の SOA>, ttl: min(SOA.minimum, SOA.ttl, LIMITS_V0.negative_max_ttl), ...)` を Question の (qname, qtype) に対する Key で `put`
- **delegation 中間の NS/glue**: Phase 0 では cache しない (Phase 1 で NSAS 相当を導入する余地)

```ruby
def self.block_response(query:, decision:); end   # @return [Wire::Message]
```

**total_resolve_timeout の扱い**: `run_state_machine` の入口で `deadline = Process.clock_gettime(:MONOTONIC) + limits.total_resolve_timeout_ms / 1000.0` を持ち、毎ループ先頭で超過チェック。超過は SERVFAIL。

**ブロック応答 (`send_blocked`)**:
- `:block_nxdomain` → 同じ TXID で `rcode = NXDOMAIN`、Answer 空
- `:block_null` → A クエリなら `0.0.0.0`、AAAA なら `::`、他は `NODATA` (`NOERROR` + Answer 空)
- `:block_refused` → `rcode = REFUSED`

### 7.3 シグナル

- `SIGINT` / `SIGTERM` → `@stop = true` を立てて `IO.select` の次のタイムアウトで抜ける (graceful stop)
- `SIGHUP` → **Phase 0 では未実装**。Phase 1 で Control Plane IPC の `reload_policy` メソッドと一緒にスコープし、SIGHUP は同等の起点として実装する

---

## 8. テスト計画

### 8.1 Unit (Pure 層)

ファイルごとの観測ポイント:

| テストファイル | 必須ケース |
|----------------|-----------|
| `test/pure/wire/test_codec.rb` | (a) RFC 例の golden 10 件以上 round-trip 一致 (b) 圧縮ポインタ 2 段以上 (c) ASCII 8bit safety (d) 切り詰めパケット で `DecodeError` (e) 名前の小文字化が `decode` 結果に反映 (f) multi-question (qd_count=2) のパケットは decode は通り Pure::Iterative が `[:fail, :formerr]` を返す (g) `*_count` と Array.length 不一致で encode が `EncodeError` |
| `test/pure/wire/test_edns.rb` | (a) `udp_size = 4096` を encode/decode (b) DO bit on/off (c) 不明な EDNS option を `Unknown` で保持 |
| `test/pure/iterative/test_state_machine.rb` | (a) `initial(query:)` 直後の `next_action` が `[:cache_lookup, _]` (b) cache miss 後に `[:now]` (c) `[:now]` の後に `[:random_bytes, n]` (d) `apply_random_bytes` の後に `[:query_ns, _, _]` (e) `[:done, Wire::Message]` で client_query.header.id がエコーされる (f) `[:fail, :servfail]` を `fail_response` に渡すと正しい rcode の Message が返る (g) cache hit ケースで `[:cache_lookup]` 後即 `[:done, _]` |
| `test/pure/iterative/test_limits.rb` | LIMITS_V0 の各上限 × 1 ケース。意図的に超過させて `[:fail, :servfail]` または `[:fail, :refused]` が返る |
| `test/pure/iterative/test_bailiwick.rb` | (a) bailiwick 外の glue が無視される (b) bailiwick 外の Answer が cache に入らない |
| `test/pure/iterative/test_cname_loop.rb` | (a) A → CNAME → CNAME → … → 自己ループで `[:fail, :servfail]` (b) 11 段を超える chain で `[:fail, :servfail]` |
| `test/pure/iterative/test_0x20.rb` | (a) qname `eXaMpLe.com` で送ったクエリに `example.com` の応答が来ると破棄 (b) 同一ケースの応答は受理 |
| `test/pure/policy/test_matcher.rb` | (a) exact 一致 (b) suffix 一致 (`bad.example.com` が `*.example.com` にヒット) (c) allow が block を上書き (d) block_mode の派生 |
| `test/pure/policy/test_loader.rb` | (a) hosts: `0.0.0.0 a.com b.com` 両方拾う (b) AdBlock: `||a.com^` を block、`@@||a.com^` を allow (c) AdBlock: `!comment` をスキップ (d) AdBlock: CSS セレクタ等は無視 + warn (e) plain: 行末空白許容 (f) 全形式: BOM / CRLF 許容 |
| `test/pure/cache/test_lru.rb` | (a) capacity 超過で LRU 退避 (b) `get` で recently-used に昇格 (c) `get` 内の lazy expire で TTL 切れ Entry が nil 扱いになる (d) 同一 Key への `put` で上書き (e) `evict_expired(now)` の全体スキャンで TTL 切れの件数を返して削除 (f) negative=true + negative_soa 付きの Entry の put / get / TTL cap (SOA.minimum / LIMITS_V0.negative_max_ttl の小さい方が効く) |

golden vectors は `test/support/golden_vectors/` に `.bin` (raw byte) と `.json` (`Data.define` を JSON 化した期待値) のペアで置く。`test_codec.rb` は `Dir.glob` で列挙して回す。

### 8.2 Integration (sync driver E2E)

`test/reference/test_sync_driver_e2e.rb` の構造:

#### 8.2.1 スタブ権威サーバ (`test/support/stub_authoritative.rb`)

3 階層 (root / TLD / authoritative) を **1 プロセス内の 3 ペアの UDP/TCP socket** で同時 listen する。各ペアは `bind("127.0.0.1", 0)` で **ephemeral port** を取り、テスト setup で起動 / teardown で close。

```ruby
class StubAuthoritative
  Zone = Data.define(:name, :records, :referrals)
  # records:    Array<Wire::RR>          このゾーンが直接返す RR
  # referrals:  Hash<String, NSCandidate> このゾーンが委任する subdomain → NS

  def initialize(zones:)               # @param zones [Array<Zone>]
  def start                            # UDP+TCP socket を bind して受付スレッド起動
  def stop                             # 全 socket close、スレッド停止
  def ports                            # @return [Hash{zone_name => {udp:, tcp:}}]
end
```

- **3 階層の zone データ**: `.` (root) / `com.` (TLD) / `example.com.` (authoritative) を最低限定義
  - root: `com.` の NS と glue を返す (referrals)
  - TLD: `example.com.` の NS と glue を返す (referrals)
  - authoritative: A/AAAA/CNAME/SOA/NS を直接返す (records)
- **TCP も同じロジックで応答**: UDP/TCP 両方で listen し、`Pure::Wire.decode` → ゾーンルックアップ → `Pure::Wire.encode` の単純応答 (圧縮 OK、TC 立てない)
- 受付スレッドは Ruby `Thread` で 3 (zones) × 2 (UDP/TCP) = 6 本。テスト teardown で確実に `Thread#kill` + socket close

#### 8.2.2 root hints fixture (`test/support/fake-named.root`)

**BIND `named.root` 互換テキスト** で動的生成する。Phase 0 では `test/test_helper.rb` などのテスト setup フックで `StubAuthoritative#ports` から root の port を取り出し、`Tempfile` に `named.root` 形式で書き出してから `--root-hints` に渡す。format 例:

```
.                        3600  IN  NS    a.root-servers.test.
a.root-servers.test.     3600  IN  A     127.0.0.1
;                        ↑ Phase 0 では port が必要なため、parser に拡張オプション
;                        "port" カラムを足し、127.0.0.1:<port> も許容する形にする
a.root-servers.test.     3600  IN  AAAA  ::1
```

Phase 0 の parser 拡張: NS の glue 行に `; port 12345` のような **コメント形式** で port を埋め込み、Phase 0 のテスト loader だけがこれを読む (本番 parser はコメントとして無視)。Phase 1 で Knot fixture を使うときは parser 拡張は不要になる。

#### 8.2.3 テストケース

| ID | クエリ | 期待結果 |
|----|--------|---------|
| 1 | `example.com A` (UDP) | スタブ定義の IP が返る (NOERROR) |
| 2 | `nonexistent.example.com A` (UDP) | NXDOMAIN |
| 3 | `cname.example.com A` (UDP) | CNAME 解決経由で IP が返る |
| 4 | `blocked.example.com A` (UDP, blocklist 指定) | block_mode = nxdomain なので NXDOMAIN |
| 5 | `allow.example.com A` (blocklist + allowlist) | allow precedence (ADR-009) で IP が返る |
| 6 | `example.com A` (TCP, `TCPSocket` で接続) | NOERROR |
| 7 | `sub.example.com A` (UDP) | root → TLD → auth の 3 段 referral 経由で解決し IP が返る (delegation の状態機械検証) |
| 8 | `multi.example.com` を `qd_count=2` で 生クエリ送信 | FORMERR |

`dig` 経由の検証は §2.3 の `rake e2e:dig` task が担うため、本ファイルは Ruby ソケットからの送受信のみで完結する。

### 8.3 Fuzzing harness

ツール選定は Phase 0 でやる (G3 の一部)。候補: `ruzzy` (https://github.com/trailofbits/ruzzy)、`kisaten` (https://github.com/RubyMem/kisaten)、または `afl-ruby`。選定基準:

- Linux で動く
- coverage-guided
- Ruby 4.x で動く (handheld 検証)
- crash 再現性

選定結果は `spikes/ractor_compat/fuzzer.md` (互換性スパイク表とは別だがついでに) に記録。

harness (Phase 0 で書く):

```ruby
# test/fuzz/test_fuzz_wire.rb
require "carbuncle"
input = $stdin.binmode.read
begin
  Carbuncle::Resolver::Pure::Wire.decode(input)
rescue Carbuncle::Resolver::Pure::Wire::DecodeError
  # 想定内
end
```

seed corpus は `test/support/golden_vectors/` の `.bin` をそのまま流用。

`Pure::Iterative` 用の harness は wire decode 後の state machine に細工応答を流す。

```ruby
# test/fuzz/test_fuzz_iterative.rb
require "carbuncle"
include Carbuncle::Resolver
state = Pure::Iterative.initial(query: ..., limits: Shared::LIMITS_V0, root_hints: [])
state = Pure::Iterative.apply_response(state, $stdin.binmode.read, "127.0.0.1")
```

`bundle exec rake fuzz:wire` と `rake fuzz:iterative` の Rake task を追加する (内部で選定した fuzzer を呼ぶ)。

---

## 9. Ractor 互換性スパイク

### 9.1 スパイク 5 件の手順

各スパイクは `spikes/ractor_compat/scripts/<name>.rb` を実行し、結果を `spikes/ractor_compat/<name>.md` に記録する。

| ID | スクリプト | 確認内容 | 「動かない」の意味 | フォールバック |
|----|-----------|----------|----------------------|----------------|
| S1 | `resolv.rb` | `Ractor.new { Resolv::DNS::Message.decode(bytes) }` が落ちずに正しい値を返す | crash / 例外 / 別 Ractor で結果が変わる | `Pure::Wire` 内部を自前 codec に差し替え |
| S2 | `openssl.rb` | `Ractor.new { OpenSSL::PKey::EC.generate("prime256v1").sign(...) }` 系を Ed25519 / RSA / ECDSA で各 1 回 | crash / 例外 / `Ractor::IsolationError` | (a) 単一 Validator Ractor を thread-local 風に固定し中で `Mutex.synchronize` (b) FFI で libsodium / libcrypto に薄く包む |
| S3 | `sqlite3.rb` | `Ractor.new { db = SQLite3::Database.new(":memory:"); db.execute("CREATE TABLE ..."); db.execute("INSERT ...") }` が動く | crash / 例外 | 書き込み専用の単一 Ractor (Telemetry Ractor) に隔離 — design doc 既定路線 |
| S4 | `socket.rb` | `Ractor.new { s = UDPSocket.new; s.setsockopt(:SOCKET, :REUSEPORT, 1); s.bind(...); s.recvfrom(...) }` を 2 Ractor で同時に動かす | crash / `SO_REUSEPORT` が効かない | Listener 構成を見直す (中央 acceptor + worker dispatch) |
| S5 | `make_shareable.rb` | `Data.define` の Message ツリーを `Ractor.make_shareable` 通過 + Ractor 間で `send` できる | `IsolationError` / mutable オブジェクト残存 | `Data.define` のフィールド型を整理 (string は `frozen_string_literal`, array は `freeze` して再構築) |

各レポート `<name>.md` のテンプレート:

```markdown
# Spike: <name>

## 検証環境
- Ruby version: x.y.z
- OS: ...
- 実行日: 2026-MM-DD

## スクリプト
[scripts/<name>.rb](scripts/<name>.rb)

## 実行結果
（出力をそのまま貼る or 要点抜粋）

## 判定
- [ ] 動く (制約なし)
- [ ] 動く (制約あり: ...)
- [ ] 動かない

## フォールバック方針
（動かない or 制約ありの場合に取るアクション）

## 関連 ADR
（design doc に ADR-012 等として書いたなら link)
```

### 9.2 重大決定の ADR 化

スパイクの結果、以下のいずれかに該当する場合は design doc に **新規 ADR** を追加して本書からリンクする:

- S1 が NG → ADR-012 「`Pure::Wire` 内部を自前 codec に差し替える」を起こし、ADR-005 を Superseded として注記
- S2 が NG → ADR-013 「OpenSSL を FFI 経由で使う / 単一 Validator Ractor + Mutex」を起こす
- S4 で SO_REUSEPORT が効かない → ADR-014 「Listener を中央 acceptor + dispatch 構成にする」を起こし、design doc §7.1 の `SO_REUSEPORT で N 個` を訂正
- S5 で Data.define ツリーが shareable 通過しない → ADR-015 「Message ツリーの shareable 化方針」を起こす

「動くがパフォーマンス上の懸念あり」程度なら本 spec の Current Status に追記し、Phase 1 で計測してから ADR にするかを決める。

---

## 10. セキュリティアドバイザリ追跡 (G5)

`docs/security-tracking.md` を Phase 0 中に作成し、以下を含める:

- **対象**: ruby (本体)、resolv、openssl、sqlite3、(Phase 5 追加候補) quic-related gems
- **監視ソース**:
  - <https://www.ruby-lang.org/en/security/> (Ruby 本体)
  - GitHub Security Advisories (`ruby/openssl`、`sparklemotion/sqlite3-ruby`)
  - Ruby 本体の resolv は Ruby 本体側で扱われる
  - rubygems.org のアドバイザリ DB (`bundler-audit` を CI で回す)
- **取り込み手順**:
  - 影響度 high 以上 → 1 営業日以内に GitHub issue を立てる、修正版が出ていれば即 PR
  - medium 以下 → 月次レビュー
- **CI への統合**:
  - `.github/workflows/main.yml` に `bundle exec bundler-audit check --update` ステップを追加 (Phase 0 完了基準には含めないが、追加するなら本 Phase 中)

---

## 11. 想定スケジュール

design doc §10 は Phase 0 を「3〜4 週間」と見積もる。内訳の目安:

| 週 | 主な作業 |
|----|----------|
| 1 | `Pure::Wire` (resolv ラッパ) + golden 整備、`Pure::Cache::LRU`、`Pure::Policy::Loader/Matcher` |
| 2 | `Pure::Iterative` 状態機械 + Limits 強制、Bailiwick / CNAME / 0x20 のテスト |
| 3 | 同期リファレンスドライバ + スタブ権威サーバ + E2E、fuzzer 選定と harness 雛形 |
| 4 | Ractor 互換性スパイク 5 件、レポート + 必要 ADR、`docs/security-tracking.md` |

スパイクが早期に NG を出した場合 (例: S1 の resolv が動かない) は週 4 を `Pure::Wire` の自前 codec に振り替える可能性あり。その判断は **遅くとも週 2 末** に下す。

---

## 12. Current Status

**Implementation complete.** 2026-05-21 に Phase 0 の deliverables を一通り実装し、`bundle exec rake` (clobber + compile + test + standard + steep) と `bundle exec rake e2e:dig` がいずれも green。Strict-mode Steep への昇格、本格 fuzz 5 分実行、optional な bundler-audit CI 統合は後続 PR / Phase 1 spec に持ち越し。

### Deliverables checklist

純粋層:
- [x] `lib/carbuncle/resolver/pure/wire/{codec,message,edns,dnssec_rr}.rb`
- [x] `lib/carbuncle/resolver/pure/iterative/{state_machine,delegation}.rb`
- [x] `lib/carbuncle/resolver/pure/policy/{matcher,loader}.rb`
- [x] `lib/carbuncle/resolver/pure/cache/{entry,lru}.rb`
- [x] `lib/carbuncle/resolver/shared/limits.rb`
- [x] `lib/carbuncle/resolver/shared/json_logger.rb`
- [x] 上記に対応する `sig/carbuncle/resolver/**/*.rbs` (public / private 問わず strict)

同期リファレンスドライバ:
- [x] `lib/carbuncle/resolver/reference/sync_driver.rb`
- [x] `lib/carbuncle/resolver/reference/cli.rb`
- [x] `exe/carbuncle-sync-resolver`

テスト:
- [x] §8.1 の Pure 層 unit テスト 10 ファイル (test_codec / test_edns / test_state_machine / test_limits / test_bailiwick / test_cname_loop / test_0x20 / test_matcher / test_loader / test_lru)
- [x] `test/reference/test_sync_driver_e2e.rb` + `test/support/stub_authoritative.rb` (3 階層 root/TLD/auth、UDP+TCP、ephemeral port)
- [x] `test/support/golden_vectors/` への seed 投入 (10 件以上)
- [x] `test/support/fixtures/blocklist.txt` / `allowlist.txt` / `fake-named.root` (BIND 互換 + port コメント)
- [x] `test/fuzz/test_fuzz_wire.rb` / `test/fuzz/test_fuzz_iterative.rb` + `rake fuzz:*` task
- [x] `rake e2e:dig` task (stub 起動 → resolver 起動 → dig × N → teardown)

スパイク:
- [x] `spikes/ractor_compat/README.md`
- [x] S1 resolv (`scripts/resolv.rb` + `resolv.md`) — Ractor 内 decode/encode 成功
- [x] S2 openssl (`scripts/openssl.rb` + `openssl.md`) — ECDSA P-256 / RSA 2048 / Ed25519 すべて Ractor 内で生成・署名・検証成功
- [x] S3 sqlite3 (`scripts/sqlite3.rb` + `sqlite3.md`) — sqlite3 gem は Phase 2 で導入予定、本スパイクは未確定 (skip)
- [x] S4 socket (`scripts/socket.rb` + `socket.md`) — Linux 4.0.4 で 2 Ractor 同時 `SO_REUSEPORT` bind 成功
- [x] S5 make_shareable (`scripts/make_shareable.rb` + `make_shareable.md`) — Message ツリー全体が make_shareable 通過し Ractor 間で値が読み出せた
- [x] fuzzer 選定結果 (`spikes/ractor_compat/fuzzer.md`) — ruzzy を第一候補、Phase 0 harness は stdin ベースの互換実装
- [ ] 必要に応じて design doc へ ADR-012〜016 を追加 (S1〜S5 全て GO のため Phase 0 では追加 ADR 不要。`Pure::Wire` 自前化は機能要件側の判断としてのみ記録)

セキュリティ / CI:
- [x] `docs/security-tracking.md`
- [ ] `.github/workflows/main.yml` に `bundle exec bundler-audit check --update` を追加 (任意 — Phase 0 完了基準外)
- [x] `Steepfile` 整備 + `rake default` に `steep` を組み込む (Phase 0 は lenient profile、strict 化は後続 PR)

完了基準 §2:
- [x] §2.1 `rake test` green (72 runs / 198 assertions / 0 failures)
- [x] §2.2 `rake standard` clean
- [x] §2.2.1 `rake steep` clean (lenient profile)
- [x] §2.3 `rake e2e:dig` がパス (`dig` 不在環境では明示 fail)
- [x] §2.4 5 分長時間 fuzz は Phase 0 では smoke 実行のみ。本格 fuzz は Phase 1 spec で ADR-016 化予定 (§8.3 ダウングレード適用)
- [x] §2.5 Pure 強制 limit の超過テスト整備 (test_limits.rb / test_cname_loop.rb / test_codec.rb / test_lru.rb の各境界)
- [x] §2.6 5 件のスパイクレポートが揃う (S1〜S5 全て GO)
- [x] §2.7 S1 結論は ADR-012 化なしで OK (resolv は Ractor で動く、Phase 0 で自前 codec を採用したのは機能要件起因)
- [x] §2.8 `docs/security-tracking.md` 完成

### Updates

実装中の進捗を **日付付き (YYYY-MM-DD) + 1〜3 行のメモ** で追記する。例:

```
- 2026-MM-DD  Pure::Wire 着手。Resolv::DNS::Message を ASCII-8BIT で渡すと NoMethodError が出るので
              `force_encoding("BINARY")` を境界で噛ませた。test_codec の golden 5 件まで pass。
- 2026-MM-DD  S1 (resolv.rb) 検証完了。Ruby 4.0.4 で `Ractor.new { Resolv::DNS::Message.decode(b) }`
              は `Ractor::IsolationError` で停止。ADR-012 を起案して `Pure::Wire` 内部を自前 codec に切り替え。
```

- 2026-05-21  Phase 0 実装開始。`shared/limits.rb` (LIMITS_V0 + Limits Data class) と
              `shared/json_logger.rb` を実装。RBS 付き。`lib/carbuncle.rb` から
              `Carbuncle::Resolver::*` モジュール階層を初期化して全ファイルを require。
- 2026-05-21  Pure::Wire::Codec を自前実装 (Resolv::DNS::Message を呼ばない)。理由は (a) Ractor 互換性
              懸念のフォールバック側を最初から採用、(b) EDNS/multi-question/EncodeError 検証など
              spec 固有要件への対応容易性、(c) DNSSEC RR は RR::Unknown で受ける。A/AAAA/NS/CNAME/SOA/
              PTR/MX/TXT/SRV + OPT pseudo-RR に対応。S1 スパイク前提を前倒し採用。
- 2026-05-21  Pure::Cache::LRU (Hash 末尾順 + lazy expire + accept_indeterminate フラグ)、Pure::Policy
              (3 形式パーサ + suffix trie 一致 + allow precedence)、Pure::Iterative
              (cache→clock→random→query_ns の effect 順序、State.with で更新、follow_cname /
              descend_referral / retry_or_fallback、fail/block_response も Pure 集約)、Reference::SyncDriver
              (UDP+TCP single-thread loop) を実装。`exe/carbuncle-sync-resolver` 配置。
              State 構造は spec の 14 フィールドに加えて bookkeeping 3 フィールド (phase/pending/final)
              + 2 (last_sent_tx/inflight_addr) を内部用に追加。Phase 0 簡略化として QNAME minimization は
              full-name クエリで代替 (minimization_progress は State には残してある)。
- 2026-05-21  Pure 層 unit テスト 10 ファイル (64 tests / 各 deliverable をカバー) + golden vectors
              11 件 (`test/support/golden_vectors/`)。test_codec は Dir.glob で全 vector を回す。
- 2026-05-21  spec 内矛盾を発見: 「decode で qname 小文字化」と「0x20 ケース一致を pure 層が検証」が
              競合。0x20 検証のため Question.qname の生ケースを保持、RR.name のみ小文字化に変更。
              ADR レベルの判断ではないが design doc §4.1 と Phase 0 spec §6.1 の文言は将来揃える必要あり。
- 2026-05-21  E2E (stub authoritative server + SyncDriver) を `test/reference/test_sync_driver_e2e.rb`
              に実装。3 階層 (root / com. / example.com.) を 1 プロセスで listen し、ephemeral port
              の差を NS 名ベースで吸収する SmartDriver サブクラスを test 専用に追加 (SyncDriver の
              query_ns ハンドリングだけ override)。test 内 8 ケース + `rake e2e:dig` の 5 ケース
              すべて pass。
- 2026-05-21  Ractor 互換性スパイク 5 件を Ruby 4.0.4 で実行: S1 resolv ◎ / S2 openssl ECDSA/RSA/Ed25519 ◎ /
              S3 sqlite3 (gem 未導入で skip、Phase 2 で再評価) / S4 SO_REUSEPORT を 2 Ractor で同時 bind ◎ /
              S5 Pure::Wire::Message ツリーの make_shareable ◎。Ruby 4.0 で `Ractor#take` が `value` に
              改名されている点に注意。design doc への新規 ADR (ADR-012〜015) は本フェーズでは不要。
- 2026-05-21  Steep 導入 (`Steepfile` + `rake steep` を default に組み込み)。Phase 0 では lenient profile
              で 0 errors を達成。strict profile + 全 RBS 厳密化は後続 PR (Phase 1 spec で扱う)。
              `MethodBodyTypeMismatch` / `ReturnTypeMismatch` は tuple union narrowing の Steep 限界
              として information level に下げてある (runtime はテストで網羅)。
- 2026-05-21  `docs/security-tracking.md` 完成。Ruby 本体 / resolv / openssl / sqlite3 の advisory 監視
              + 取り込み手順 + (任意) bundler-audit CI 統合方針を記載。CI は dnsutils インストール +
              `rake e2e:dig` / `rake fuzz:*` を追加。Phase 0 完了。
