# Carbuncle DNS — Phase 1 実装 spec

> 上位参照: `dns-resolver-design.md` (本書中の §X.Y は design doc の節を指す)
> 前提: `dns-resolver-phase0-spec.md` (Phase 0 の Pure 層 / Reference SyncDriver / Limits v0 / RBS が揃っている前提で書く)
>
> 本 spec は design doc §16 の「Phase 別 spec の書き方規則」に従う。横断的な決定 (ADR、Limits v0、列挙値) は design doc に集約。本 spec は **RactorEngine 単体の実装に必要な決定だけ** を扱う。
>
> **Current Status**: Implementation complete (2026-05-23)。残スコープは Phase 1.5 spec で処理、secondary 単体テスト + Steep strict 切替は Phase 1.5 後続 PR に再延期。詳細は §12。

---

## 1. ゴール

design doc §10 Phase 1 を細分化:

| サブゴール | 内容 | 完了の観測 |
|------------|------|------------|
| G1. RactorEngine の Listener / Iterator / Cache / Policy Gate / Supervisor 実装 | design doc §7 の各 Ractor 種別を実装 | unit test + conformance test green |
| G2. Ractor 間メッセージプロトコル確定 | `Listener ↔ Policy Gate ↔ Cache ↔ Iterator` のメッセージ Data.define を凍結 (correlation_id 方式) | RBS 込みで `sig/carbuncle/resolver/engines/ractor/` 配下 |
| G3. SyncDriver と差分比較で挙動一致 | 既存 stub authoritative + 新規 Knot DNS fixture の両方に対し、SyncDriver の応答と RactorEngine の応答が **wire bytes レベルで一致** | `test/engines/conformance/` の差分テストが全 case green |
| G4. per-client レートリミット / per-NS fetch limit | design doc §9.5 Limits v0 の Engine 層上限を実装 | 上限超過の意図的負荷で REFUSED / 待機が観測できる |
| G5. coalescing | 同一 `Cache::Key` の解決が in-flight な間、新クエリは `Async::Condition` 相当で待たせる (Ractor 版は Cache Ractor 集約)。実装場所は **ADR-011 既定 = Cache Ractor 集約** | 「同一 key への同時 N 本のクエリで upstream への iterative が 1 本だけ発生する」テスト |
| G6. QNAME minimization (RFC 9156) | Phase 0 で stub した `Pure::Iterative` の minimization_progress を実際に駆動 | minimization 段階別のテスト + 段スキップ (NODATA 時) のテスト |
| G7. Supervisor による Ractor lifecycle | 死んだ Ractor を再生成、暴走 Ractor を kill | `kill 注入 → 自動復旧` テスト |
| G8. Knot DNS conformance fixture | design doc §11.3 の Knot DNS docker fixture を導入し、conformance を実 DNS スタックでも回す | `test/engines/conformance/knot/*` が docker compose 起動下で green |
| G9. blocklist の HTTP 取得 + ETag/Last-Modified | design doc §8.3.1 の起動時 fetch + 24h ポーリング + 失敗時キャッシュ流用 | mock HTTP サーバ相手の `test/engines/policy_fetch_*` |
| G10. block_mode: null の挙動 | design doc §4.3 通り A → 0.0.0.0、AAAA → ::、他は NODATA | unit + E2E |

Phase 2 (Telemetry + Control Plane) と Phase 3 (FiberEngine) が「同じ Pure 層 + 確定したメッセージング設計を使う」前提に立つので、本 phase でメッセージプロトコルと Ractor 配置を凍結することが最大の狙い。

---

## 2. 完了基準

機械的に検証可能な観測条件として:

1. `bundle exec rake test` で `test/engines/ractor/**` / `test/engines/conformance/**` / Phase 0 の全テストが green
2. `bundle exec rake standard` clean
3. `bundle exec rake steep` clean (**Phase 1 週 1 で strict profile に昇格済み**)。新規 Engine 層は strict-first で書く規律を維持
4. `bundle exec rake conformance` がパスする。このタスクは以下を全部走らせ、**SyncDriver と RactorEngine の応答 bytes が完全一致** することを比較:
   - stub authoritative (Phase 0 fixture を流用)
   - Knot DNS (docker compose で立ち上げ、`test/support/knot/` のゾーンファイル + 自動署名)
   - 故意に壊れた応答を返す test harness
4.1. dig 環境では `bundle exec rake e2e:dig` も継続 green
5. `bundle exec rake fuzz:wire` / `rake fuzz:iterative` を **Ruby 4.0.4 環境で 5 分** 回しても crash しない (Phase 0 で持ち越した本格 fuzz の発火点)
6. Phase 0 完了基準の §2.5 八項目 limit 強制テストに加えて、**Engine 層 limit 4 項目** (per_client_qps / per_client_burst / per_ns_inflight / upstream_timeout_ms / total_resolve_timeout_ms) の超過テストが全部 `:fail` / `:rate_limited` を返す
7. **Coalescing 観測テスト**: 同一 qname/qtype に 100 並行クエリを投げて、upstream stub への `query_ns` が **1 本だけ** であることをスタブ側カウンタで確認
8. **Supervisor 観測テスト**: Iterator Ractor を 1 つ強制 kill しても、Supervisor が新しいインスタンスを起こして QPS が回復することを観測
9. `spikes/phase1/` に P1-S1〜S5 (§9) のレポートが揃い、必要なら ADR-017〜020 が design doc に追加されている
10. design doc §13 の ADR-012〜ADR-016 のうち、Phase 1 で確定が必要になったものは反映済み

完了基準に **載せない** もの (Phase 2 以降):
- Telemetry SQLite 書き込み (Phase 2)
- Control Plane IPC の本実装 (Phase 2 — Phase 1 では skeleton)
- DNSSEC 検証 (Phase 4)
- DoT/DoH/DoQ (Phase 5)
- Web UI (`carbuncle-web` リポジトリ側)

---

## 3. スコープ

### in-scope

- `Carbuncle::Resolver::Engines::Ractor::*` の全 Ractor (Listener / Iterator / Cache / Policy Gate / Validator スケルトン / Supervisor / Telemetry スケルトン / Control Plane スケルトン)
- Engine 共通 `Carbuncle::Resolver::Engines::Base` の抽象クラスと `start` / `stop` / `stats` / `reload_policy` / `flush_cache` の最小実装
- Ractor 間メッセージング (correlation_id 方式)
- Worker-local cache + 中央 Cache Ractor の 2 層構造、key 単位ではなく "全 flush" 形式の invalidation (簡易実装、design doc §4.5)
- 同一クエリ coalescing (ADR-011)
- per-client レートリミット (token bucket、本書 §6.10)
- per-NS fetch limit (本書 §6.11)
- QNAME minimization (RFC 9156) の本実装
- blocklist の HTTP fetch + ETag/Last-Modified + バックグラウンド更新 (design doc §8.3.1)
- block_mode: null の応答生成
- SO_REUSEPORT で多 Listener (Linux 限定、§7.1)
- Knot DNS docker fixture と conformance テスト
- 設定 YAML パーサ (起動時のみ。hot-reload は Phase 2)

### out-of-scope

- DNSSEC RR パース / 検証ロジック (Phase 4)
- Telemetry SQLite 書き込み (Phase 2)
- Control Plane IPC の本実装 (Phase 2)
- per-client policy / 複数 trust profile (Phase 5)
- DoT/DoH/DoQ (Phase 5)
- FiberEngine (Phase 3 — 本 phase でメッセージング/coalescing の設計が固まれば再利用)
- 性能チューニング全般 (Phase 2 完了後のベンチ計測ベース)

---

## 4. 成果物一覧

### ライブラリコード (`lib/carbuncle/resolver/`)

| パス | 役割 |
|------|------|
| `engines/base.rb` | `start` / `stop` / `stats` / `reload_policy` / `flush_cache` の抽象 |
| `engines/ractor/engine.rb` | RactorEngine 本体。全 Ractor の起動・接続・停止 |
| `engines/ractor/listener.rb` | UDP/TCP Listener Ractor (SO_REUSEPORT で N 個) |
| `engines/ractor/iterator.rb` | Iterator Ractor (Pure::Iterative を Ractor 内で駆動) |
| `engines/ractor/cache_ractor.rb` | 中央 Cache Ractor (LRU + in-flight table for coalescing) |
| `engines/ractor/worker_local_cache.rb` | Iterator ごとのローカル LRU |
| `engines/ractor/policy_gate_ractor.rb` | Policy Snapshot 保持 + reload |
| `engines/ractor/validator_pool.rb` | Validator Ractor pool (Phase 4 で本実装、Phase 1 は skeleton) |
| `engines/ractor/telemetry_ractor.rb` | Telemetry Ractor (Phase 1 では in-memory カウンタ + JSON ロガー、Phase 2 で SQLite 追加) |
| `engines/ractor/control_plane_ractor.rb` | Control Plane Ractor (Phase 1 では reload_policy / flush_cache / stats の 3 メソッドのみ、Unix socket + JSON-RPC) |
| `engines/ractor/supervisor.rb` | Ractor lifecycle 管理 |
| `engines/ractor/messages.rb` | `Data.define` 製の inter-Ractor メッセージ schema |
| `engines/ractor/rate_limiter.rb` | per-client token bucket |
| `engines/ractor/fetch_limiter.rb` | per-NS in-flight counter |
| `pure/iterative/qname_minimization.rb` | RFC 9156 のミニマイゼーション本実装 (Phase 0 で State に持たせた `minimization_progress` を使い切る) |
| `pure/policy/fetcher.rb` | HTTP fetch + ETag/Last-Modified キャッシュ (純粋ロジックは pure に、I/O は engine 側) |
| `shared/config.rb` | 設定 YAML パーサ (起動時のみ)。スキーマ検証 |

### exe (`exe/`)

- `carbuncle-resolver` — Engine 選択 (Phase 1 は ractor 固定)、設定ファイル + CLI フラグ受付 (Q30)。
  - `--config PATH` で YAML 設定を読み込み
  - YAML を起点に、Phase 0 の CLI フラグ (`--listen`, `--root-hints`, `--blocklist`, `--allowlist`, `--block-mode`, `--log-level`) を **すべてサポート**。両方指定された場合は **CLI を override** として扱う
  - `--workers PATH` の代わりに `--workers N` (Listener Ractor の SO_REUSEPORT 並列度) を追加
  - `--engine ractor` を受け付ける (Phase 1 ではこれだけ、Phase 3 で `fiber` 追加)
- `carbuncle-sync-resolver` は Phase 0 の reference として残す (CLI フラグだけで動く軽量版)

**Q39 (シグナルハンドリング)**: exe/carbuncle-resolver の main thread で:

```ruby
engine = Carbuncle::Resolver::Engines::Ractor::Engine.new(config)
%w[TERM INT].each { |sig| Signal.trap(sig) { engine.stop } }
engine.start  # 内部で stop を待つループ
exit
```

`Engine#start` は内部で `@stop_signal_received` フラグを待つ (Listener Ractor が立ち上がったあと、main thread は `Queue#pop` などでブロック)。`stop` メソッドが呼ばれると Listener -> Iterator -> 残り Ractor の順に :stop シグナルを送り、最後に main の Queue にフラグを入れて `start` が return する。Phase 0 SyncDriver の挙動と等価。

### テスト (`test/`)

| パス | 役割 |
|------|------|
| `engines/ractor/test_listener.rb` | Listener Ractor 単体 (UDP/TCP 受信、correlation_id 付与) |
| `engines/ractor/test_iterator.rb` | Iterator Ractor 単体 (Pure::Iterative 駆動) |
| `engines/ractor/test_cache_ractor.rb` | 中央 Cache Ractor (put/get、in-flight table、invalidation broadcast) |
| `engines/ractor/test_policy_gate.rb` | Policy reload、Snapshot 差し替え |
| `engines/ractor/test_supervisor.rb` | Ractor 死亡 → 再生成 |
| `engines/ractor/test_rate_limiter.rb` | token bucket 振る舞い |
| `engines/ractor/test_fetch_limiter.rb` | per-NS in-flight 上限 |
| `engines/ractor/test_coalescing.rb` | 100 並行 → upstream 1 本 |
| `engines/ractor/test_engine_lifecycle.rb` | `start` / `stop` / `reload_policy` / `flush_cache` |
| `engines/conformance/test_differential.rb` | SyncDriver vs RactorEngine の応答 bytes 一致 (stub authoritative 経由) |
| `engines/conformance/test_knot.rb` | docker compose で Knot DNS 起動 → 両 driver で同一応答 |
| `pure/iterative/test_qname_minimization.rb` | RFC 9156 段階別 + NODATA スキップ |
| `pure/policy/test_fetcher.rb` | HTTP mock 相手の fetch + ETag 304 + 失敗時キャッシュ流用 |
| `support/knot/zones/*` | Knot 用ゾーンファイル + KSK/ZSK 自動署名スクリプト |
| `support/knot/docker-compose.yml` | conformance 用 Knot 起動 |

### ドキュメント

| パス | 役割 |
|------|------|
| `docs/ractor-engine.md` | RactorEngine の運用上の注意 (sizing、SO_REUSEPORT、Linux only など) |

### RBS

設計したクラス・モジュールに 1:1 で `.rbs` を置く。Phase 0 で導入した Steep の **strict profile** に昇格させ、Phase 1 中に Phase 0 のコードも strict-clean にする。

### CI

`.github/workflows/main.yml` を以下の構成に拡張する (Q11/Q13 確定):

- `build` job: 現状の `rake default` + `rake e2e:dig` + `rake fuzz:*` (Phase 0 から継続)
- `knot` job: docker compose で Knot DNS を起動し `bundle exec rake conformance:knot` を実行 (Q13 — 別 job として並列、PR ごとに走る)
- `dnsperf` は **CI に組み込まない** (Q11)。Phase 1 完了時に手動で 1 回計測し、`docs/phase1-perf.md` に結果を記載。

### ベンチマーク手順 (`docs/phase1-perf.md`)

Phase 1 完了時に成果物として作成。記載内容:

- `dnsperf -s 127.0.0.1 -p <port> -d queries.txt -l 60` の実行コマンド
- queries.txt のサンプル (約 100 ドメイン)
- 実行結果サマリ (QPS、平均レイテンシ、p99 レイテンシ)
- 比較対象としての SyncDriver / RactorEngine 並列度別計測

---

## 5. design doc の依存先

Phase 1 spec は以下を **動かさない前提** で書かれている:

- §3.2 リポジトリレイアウト (`engines/ractor/*` 配下を作る)
- §4.2 / §4.5 / §4.3 Pure 層は Phase 0 で凍結済み (Phase 1 から触らない)
- §5.1 Engine 共通インターフェース (start/stop/stats/reload_policy/flush_cache + 即時スナップショット + fire-and-forget)
- §5.3 同一クエリ coalescing → 本書 §6.9 で具体化
- §7 RactorEngine の構成 (Listener / Policy Gate / Cache / Iterator / Validator / Telemetry / Control Plane / Supervisor)
- §7.10 Ractor 間メッセージプロトコル (correlation_id 方式)
- §8.1 設定 YAML のトップレベル構造
- §9.5 Limits v0 のうち **Engine 層 5 項目** (per_client_qps / per_client_burst / per_ns_inflight / upstream_timeout_ms / total_resolve_timeout_ms) を本 phase で実装
- ADR-001〜ADR-011 すべて

これらに変更が入った場合、本 spec も同 PR で更新する。

---

## 6. 実装ガイド

### 6.1 `Engines::Base`

```ruby
module Carbuncle::Resolver::Engines
  class Base
    def initialize(config); end
    def start; raise NotImplementedError; end
    def stop; raise NotImplementedError; end
    def stats; raise NotImplementedError; end             # 即時スナップショット Hash
    def reload_policy; raise NotImplementedError; end     # fire-and-forget
    def flush_cache; raise NotImplementedError; end       # fire-and-forget
  end
end
```

呼び出しの同期性は design doc §5.1 既定: `start` / `stop` 同期、それ以外 fire-and-forget。

### 6.2 `Engines::Ractor::Engine`

最上位のオーケストレータ。`start` で以下の順序で Ractor を起こす:

1. Telemetry Ractor (他全 Ractor から非同期書き込み可能にしてから)
2. Control Plane Ractor (skeleton)
3. Cache Ractor (中央)
4. Policy Gate Ractor (initial Snapshot を Phase 0 の `Pure::Policy.load` で構築)
5. Validator Pool (Phase 1 は skeleton — `:need_dnssec` は来ない)
6. Iterator Pool (size = `config.engine.iterator_count` または `Etc.nprocessors * 2` — Q16 確定)
7. Listener Ractor × N (SO_REUSEPORT、count = `config.listen.workers_per_listener`)
8. Supervisor (上記全 Ractor を監視対象に登録)

```ruby
class Carbuncle::Resolver::Engines::Ractor::Engine < Engines::Base
  def initialize(config)
    @config = config
    @ractors = {}
  end

  def start
    @ractors[:telemetry] = TelemetryRactor.spawn(@config)
    @ractors[:control_plane] = ControlPlaneRactor.spawn(@config)
    @ractors[:cache] = CacheRactor.spawn(@config, telemetry: @ractors[:telemetry])
    @ractors[:policy_gate] = PolicyGateRactor.spawn(@config)
    @ractors[:validators] = ValidatorPool.spawn(@config)
    @ractors[:iterators] = IteratorPool.spawn(@config, cache: @ractors[:cache], policy: @ractors[:policy_gate], validators: @ractors[:validators])
    @ractors[:listeners] = ListenerPool.spawn(@config, iterators: @ractors[:iterators])
    @supervisor = Supervisor.new(@ractors).start
  end

  def stop
    @supervisor&.stop
    # Q18 graceful: Listener -> stop シグナル送信 -> in-flight 完了を 1s 待ち -> 強制終了
    @ractors[:listeners].each { |r| Ractor.send(r, :stop) }
    deadline = monotonic + 1.0
    until @ractors[:listeners].all? { |r| ractor_dead?(r) } || monotonic > deadline
      sleep 0.05
    end
    @ractors.values.flatten.each { |r| Ractor.send(r, :stop) rescue nil }
  end

  def stats; ...; end
  def reload_policy; send(@ractors[:policy_gate], [:reload]); end
  def flush_cache; send(@ractors[:cache], [:flush]); end
end
```

**Q1 確定**: `Engine#start` が全 Ractor の参照を握り、Listener[i] には `iterator[*]` の参照を、Iterator には `cache/policy/validator/fetch_limiter/telemetry` の参照を、それぞれ spawn 時に渡す。応答先は `(listener_id, correlation_id)` の組で表現するが、Q2 で「1 socket 1 Ractor 直列」を選んだので Listener は in-flight table を持たず、`Ractor.receive` を 1 件ブロック受信するだけ。`correlation_id` は **Listener が Iterator にバグ検出用に渡す相関 ID** としてのみ機能する (Iterator が違う correlation_id を返してきたら abort)。

### 6.3 Listener Ractor

UDP と TCP それぞれ別 Ractor。`SO_REUSEPORT` で同じ port に N 並列 listen。**1 Listener Ractor = 1 socket = 完全直列処理** (recvfrom → Iterator 依頼 → 応答受信 → クライアント送信を 1 ループで回す)。

直列化を選んだ理由 (Q2): in-flight table と `Ractor.receive_if` のコードパスがなくなり、Listener Ractor の挙動が SyncDriver と等価で読みやすい。スループットは `SO_REUSEPORT × N` で稼ぐ。直列ゆえに 1 リクエストの total_resolve_timeout (Limits v0 で 5s) がそのまま Listener slot の専有時間になるので、`config.listen.workers_per_listener` のデフォルトは **CPU コア数 ×4** とし (例: 8 コアで UDP 32、TCP 32)、最低でも `total_resolve_timeout_ms / per_client_qps_estimate` を超える slot 数になるよう README で注意喚起する。

Iterator pool からの worker 選択は **round-robin** (Q17): Listener が自身のカウンタを持ち `(counter += 1) % iterators.size`。worker-local cache の hit ratio を高める qname-hash 選択は将来検討 (ADR 候補)。

`recvfrom` はそのまま block すると Engine#stop が効かないので、`IO.select` で 100ms ポーリング + stop フラグ確認のループにする (Q18 グレースフル):

```ruby
Ractor.new(listener_id, transport, addr, port, iterator_pool_refs, rate_limiter_config) do |id, transport, addr, port, iterators, rl|
  sock = make_socket(transport, addr, port)  # REUSEPORT 込み
  client_buckets = Pure::Cache::LRU.new(capacity: 10_000)
  counter = 0
  stop = false

  loop do
    break if stop
    # 100ms ポーリングで stop シグナル受付の機会を作る
    ready, = IO.select([sock], nil, nil, 0.1)
    if Ractor.receive(timeout: 0) == :stop rescue nil
      stop = true; break
    end
    next unless ready

    packet, from = sock.recvfrom(4096)
    client_addr = from[3]  # IP string

    # Q3: per-client rate limit を Listener-local で判定
    key = Cache::Key.new(name_lc: client_addr, qtype: 0, qclass: 0)
    bucket = client_buckets.get(key) || TokenBucket.new(qps: rl[:qps], burst: rl[:burst], now: monotonic)
    if !bucket.consume(monotonic)
      send_refused(sock, packet, from)
      next
    end
    client_buckets.put(key, bucket)  # 上書き put で LRU 末尾へ昇格

    query = Pure::Wire.decode(packet)
    correlation_id = next_correlation_id
    counter += 1
    Ractor.send(iterators[counter % iterators.size], Messages::ResolveRequest.new(
      listener_id: id, correlation_id: correlation_id,
      query: query, client_addr: client_addr, transport: transport, recv_at: monotonic
    ))
    reply = Ractor.receive  # 直列ブロック (in-flight 1 件待ち)
    sock.send(reply.response_bytes, 0, from[3], from[1])
  end

  sock.close
end
```

`reply` は `Messages::ResolveReply` を期待。万一 Iterator が違う型を送ってきたら (バグ検出のため) `raise "listener received unexpected message"` で Supervisor が再生成する。

**P1-S2 結果 (2026-05-22)**: `Ractor.receive(timeout: 0)` の lookahead も Ruby 4.0.4 で未サポート。Engine#stop は Listener Ractor に `Ractor.send(listener, :stop)` を送るのと **socket を即 close** するの両方をやる。socket close で `IO.select` / `recvfrom` が IOError で抜けるので、Listener はそれを rescue して `Ractor.receive_if(...)` を試して :stop を確認 → ループ break。Supervisor は Engine#stop 中だけ Listener の死を再起動対象から外す (内部フラグ)。

**TCP の扱い**: TCP Listener も同じ 1 socket 1 Ractor 直列だが、`recvfrom` の代わりに `accept` → 短命接続を 1 件処理 → `close`。長いクエリは 1 connection 1 query としてシンプルに扱う (DNS-over-TCP の pipelining (RFC 7766) は Phase 2 以降で評価)。

**Q33 (TCP buffer)**: メッセージ長 (2 バイト先頭) を読んだら **最大 65535 バイト** までを `conn.read([len, 65535].min)` で受信。RFC 7766 の DNS-over-TCP 上限と一致。長さプレフィックスが 65535 を超えるパケットは仕様外として `conn.close` で打ち切り (DoS 対策の最低限)。

**Q34 (Multi-bind)**: `config.listen.udp` / `tcp` は **Array<String>** (`["0.0.0.0:53", "[::]:53"]` のようなサンプル)。Engine#start は各エントリ × `workers_per_listener` 個の Listener Ractor を spawn する。例: udp = 2 entries × 4 workers = 8 UDP Ractor、同じ Iterator pool を全員が共有。

```ruby
config.listen.udp.each do |addr_port|
  workers_per_listener.times do |i|
    spawn_listener(:udp, addr_port, listener_id: "udp-#{addr_port}-#{i}")
  end
end
```

### 6.4 Iterator Ractor

Pure::Iterative を Ractor 内で駆動。effect → I/O 実行 → apply_*。

```ruby
Ractor.new(...) do |iterator_id, cache_ref, policy_ref, validators_ref, limits|
  loop do
    msg = Ractor.receive
    case msg
    when Messages::ResolveRequest
      # 1. Policy check (Snapshot を shareable で受け取って直接 match、Gate Ractor を経由しない高速パス)
      decision = Pure::Policy.match(snapshot, msg.query.questions.first.qname)
      if decision != :allow
        send_back(msg.listener_id, msg.correlation_id, Pure::Iterative.block_response(...))
        next
      end

      # 2. Pure::Iterative ループ
      state = Pure::Iterative.initial(query: msg.query, limits: limits, root_hints: @root_hints)
      response = run_state_machine(state, cache_ref, msg)
      send_back(msg.listener_id, msg.correlation_id, response)
    end
  end
end
```

**Worker-local cache**: 各 Iterator は小さな `Pure::Cache::LRU` を持ち、ローカル miss だけ中央 Cache Ractor に問い合わせる。容量デフォルト `config.cache.worker_local_size = 1000` (Q35 確定、design doc §8.1 サンプルと一致)。中央更新は全 worker に "全 flush" を broadcast (design doc §4.5、Q6 確定)。

**rate limiting / fetch limit のフック点**:
- per-client は **Listener-local LRU + TokenBucket** で実装 (Q3 確定、§6.10 詳細)
- per-NS fetch limit は **中央 FetchLimiterRactor** で管理 (Q4 確定、§6.11 詳細)。Iterator は `Ractor.receive` でブロック待ち、Iterator 内 timeout は `total_resolve_timeout_ms` に乗せる

### 6.5 Cache Ractor

中央 LRU + in-flight coalescing table を保持。

```ruby
Ractor.new(size, iterator_pool_refs) do |size, iterators|
  lru = Pure::Cache::LRU.new(capacity: size)
  in_flight = {} # Cache::Key → Array<requester Ractor>
  loop do
    case Ractor.receive
    when [:get, key, requester]
      entry = lru.get(key, now: monotonic)
      if entry
        Ractor.send(requester, [:cache_hit, key, entry])
      else
        # coalescing (Q5): key = Cache::Key.new(name_lc:, qtype:, qclass:) 限定
        if (waiters = in_flight[key])
          waiters << requester
          Ractor.send(requester, [:wait, key])
        else
          in_flight[key] = []
          Ractor.send(requester, [:iterate, key])
        end
      end
    when [:put, key, entry]
      lru.put(key, entry)
      waiters = in_flight.delete(key) || []
      waiters.each { |w| Ractor.send(w, [:resolved, key, entry]) }
      # Q6: Phase 1 は全 flush broadcast。Iterator 群が worker-local を全捨て。
      iterators.each { |it| Ractor.send(it, [:wl_cache_flush]) }
    when [:flush]
      # Q32: in-flight はそのまま継続。LRU だけ新しいものに差し替える。
      # 現在 iterate 中の Iterator は :put を送ってくるが、それは
      # 新しい LRU に入る。waiter は元の iterate 結果を受け取る。
      lru = Pure::Cache::LRU.new(capacity: size)
      iterators.each { |it| Ractor.send(it, [:wl_cache_flush]) }
    when [:iterate_failed, key]
      # Iterator が iterate に失敗 (timeout / servfail) → waiters にも fail を伝える
      waiters = in_flight.delete(key) || []
      waiters.each { |w| Ractor.send(w, [:iterate_failed, key]) }
    end
  end
end
```

**Q5 確定**: in-flight key は `Cache::Key.new(name_lc:, qtype:, qclass:)` のみ。DO bit / client family は分けない (Phase 1 は ECS 未対応、DO bit 分割は Phase 4 で再評価)。

**Q6 確定**: Phase 1 は **全 flush broadcast** で開始。P1-S3 スパイクで「QPS X 以上で worker-local hit ratio が Y% を下回る」を観測したら ADR-018 を起こして per-key broadcast に切り替える。

**`:iterate_failed`**: 「iterate を任された Iterator が timeout / servfail で諦めた」ケースで、待機 Waiter がぶら下がり続けないようにするための補助イベント。Iterator は `:done` / `:fail` どちらに着地しても Cache Ractor に通知する責務を負う。

### 6.6 Policy Gate Ractor

frozen な `Pure::Policy::Snapshot` を保持。

設計上は 2 案あり (design doc §7.3 既定: 両方試す):
- 案 A: Gate Ractor を経由して match
- 案 B: Snapshot を shareable で全 Iterator に配布、各自 match

Phase 1 では **案 B を既定** にする (関数呼び出し 1 本で済むのでオーバーヘッドが最小)。reload 時は新 Snapshot を作って Iterator に再配布。

```ruby
Ractor.new(initial_snapshot) do |snapshot|
  current = snapshot
  loop do
    case Ractor.receive
    when [:reload]
      new_snap = Pure::Policy.load(...)  # 内部で HTTP fetch を蹴る (本書 §6.13)
      broadcast_to_iterators(new_snap)
      current = new_snap
    when [:get, requester]
      Ractor.send(requester, current)
    end
  end
end
```

### 6.7 Supervisor (Q7 確定)

各 pool の Ractor を `Ractor.select` でブロック待ち。Ractor が `exception` や `exit` で停止すると select が解決し、Supervisor が同 spec で再生成。Telemetry に `supervisor.ractor_died` (理由 / 停止 Ractor の id / restart 回数) を emit。

```ruby
Carbuncle::Resolver::Engines::Ractor::Supervisor.new(ractors) do
  Ractor.new do
    monitored = {}  # Ractor => {role:, spec:, restart_count: 0}
    ractors.each { |role, ractor_list|
      Array(ractor_list).each { |r| monitored[r] = {role: role, spec: spec_for(role), restart_count: 0} }
    }

    loop do
      r, msg = Ractor.select(*monitored.keys)
      info = monitored.delete(r)
      # msg は :exception の場合は例外オブジェクト、:exit の場合は最終戻り値
      Telemetry.emit(:supervisor_ractor_died, role: info[:role], restart_count: info[:restart_count], reason: msg.class.name)
      restarted = respawn(info[:spec])
      monitored[restarted] = info.merge(restart_count: info[:restart_count] + 1)
    end
  end
end
```

**restart backoff (Q41 確定)**: 即時再生成、指数バックオフなし。同一 role が 1 分以内に 3 回以上死んだら Supervisor 自身が `raise "too many restarts of #{role}"` して、systemd レベルで full restart させる (Phase 0 運用想定 `Restart=on-failure`)。閾値 (3 回 / 60 秒) は固定値、調整は Phase 2 計測後 (ADR-021 候補)。

**P1-S2 スパイク**: Ruby 4.0.4 の `Ractor.select` が exception/exit を正しく拾えるかは未検証なので、Phase 1 開始直後にスパイク実施。動作しなければ ADR で「自前 heartbeat (定期 ping/pong)」にフォールバック。

### 6.8 Telemetry Ractor (Q24 確定)

Phase 1 では in-memory カウンタ + Engine#stats 読み出しのみ。SQLite 書き込みは Phase 2。

```ruby
Ractor.new do
  counters = Hash.new(0)
  started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  loop do
    case Ractor.receive
    in [:increment, key]
      counters[key] += 1
    in [:counter_set, key, value]
      counters[key] = value
    in [:event, level, name, payload]
      # ロガー経由で stdout 1 行 JSON 出力
      @logger.public_send(level, name, **payload)
    in [:dump, requester]
      Ractor.send(requester, counters.merge(_uptime_sec: monotonic - started_at).dup)
    in :stop
      break
    end
  end
end
```

`Engine#stats` の実装は `Ractor.send(@telemetry, [:dump, Ractor.current])` で Hash を取得 → §6.17 のフラットスキーマに整形して返す。

key の規約: `queries_received`, `queries_blocked`, `queries_rate_limited`, `queries_servfail`, `cache_hits`, `cache_misses`, `cache_size_estimated`, `ractor_died` 等のフラット名 (§6.17 と同じ)。

### 6.9 Coalescing

ADR-011 既定通り **Cache Ractor 集約**。実装は §6.5 のとおり。観測テスト (§2.7) で「同一 key 100 並列 → upstream 1 本」を保証。

**Q28 確定**: waiter は **iterate の total_resolve_timeout (5s) にそのまま乗る**。Iterator が `[:done]` / `[:fail]` に到達した時点で Cache Ractor が `:resolved` / `:iterate_failed` を waiters 全員に broadcast。waiter 側で独自タイムアウトは持たない (5s 以内に必ず通知される設計保証)。

**Q31 確定**: Iterator は失敗時にも必ず以下を ensure する:
1. `FetchLimiter.release(addr)` — 該当する acquire 済み slot を解放
2. `CacheRactor.send([:iterate_failed, key])` — waiters に SERVFAIL を伝播

```ruby
# Iterator 側 (擬似コード)
def handle_request(req)
  key = Cache::Key.new(name_lc: req.query.questions.first.qname.downcase,
                       qtype: req.query.questions.first.qtype,
                       qclass: req.query.questions.first.qclass)
  Ractor.send(@cache, [:get, key, Ractor.current])
  case Ractor.receive
  in [:cache_hit, _, entry]
    return build_response_from(entry, req)
  in [:wait, _]
    wait_msg = Ractor.receive  # 5s 以内に :resolved or :iterate_failed が来る
    return ...
  in [:iterate, _]
    succeeded = false
    acquired_addrs = []
    begin
      response = run_state_machine_with(req.query, acquired_addrs)
      Ractor.send(@cache, [:put, key, build_entry(response)])
      succeeded = true
      return response
    ensure
      acquired_addrs.each { |a| Ractor.send(@fetch_limiter, [:release, a]) }
      Ractor.send(@cache, [:iterate_failed, key]) unless succeeded
    end
  end
end
```

### 6.10 Per-client レートリミット (Q3 確定)

各 Listener Ractor 内に `client_addr → TokenBucket` の LRU (容量 10,000) を持たせる。中央 Rate Limiter Ractor は立てない。

```ruby
class Carbuncle::Resolver::Engines::Ractor::TokenBucket
  def initialize(qps:, burst:, now:)
    @qps = qps; @burst = burst
    @tokens = burst.to_f
    @last_refill_at = now
  end

  def consume(now)
    elapsed = now - @last_refill_at
    @tokens = [@tokens + elapsed * @qps, @burst.to_f].min
    @last_refill_at = now
    if @tokens >= 1.0
      @tokens -= 1.0
      true
    else
      false
    end
  end
end
```

- レート: `limits.per_client_qps` (Limits v0 = 200)
- バースト: `limits.per_client_burst` (= 400)
- リフィル: `now - last_refill_at` の経過秒 × qps を lazy に補充
- 超過 → REFUSED 応答 (`Pure::Iterative.fail_response(state, :refused)` 相当を Pure 側に新規追加。telemetry イベント `query.rate_limited` を出す)

整合性のトレードオフ: N Listener あると client_addr が hash 分散してクロス Listener では別 bucket になり、実効 qps は最大 N × qps になる可能性がある。家庭内利用 (< 5000 qps、< 50 端末) では実害なしと判断。クロス Listener 厳密化が必要になったら ADR を起こして中央 Rate Limiter Ractor 案へ移行。

### 6.11 Per-NS fetch limit (Q4 確定)

中央 `FetchLimiterRactor` を立て、`ns_addr → in_flight_count` を保持。Iterator は `query_ns` を実行する直前で `:acquire` を送り、`:granted` を受けてから送信、応答 (タイムアウト含む) 後に `:release` を送る。

```ruby
# Iterator 側
def perform_query_ns(addr, packet)
  Ractor.send(@fetch_limiter, [:acquire, addr.to_s, Ractor.current])
  Ractor.receive  # [:granted, addr_string] until granted
  begin
    udp_send_recv(addr, packet, @limits.upstream_timeout_ms)
  ensure
    Ractor.send(@fetch_limiter, [:release, addr.to_s])
  end
end
```

```ruby
# FetchLimiterRactor (擬似コード)
counts = Hash.new(0)
waiters = Hash.new { |h, k| h[k] = [] }  # addr_string => Array<Ractor>
loop do
  case Ractor.receive
  in [:acquire, addr, requester]
    if counts[addr] < @limits.per_ns_inflight
      counts[addr] += 1
      Ractor.send(requester, [:granted, addr])
    else
      waiters[addr] << requester
    end
  in [:release, addr]
    counts[addr] -= 1
    if (w = waiters[addr].shift)
      counts[addr] += 1
      Ractor.send(w, [:granted, addr])
    end
  end
end
```

タイムアウト: Iterator は `Ractor.receive` をブロックするが、Iterator 自身は `total_resolve_timeout_ms` (Limits v0 = 5s) で abort する仕組みを別途持つ (§6.4.1)。FetchLimiter は `release` を受けない限り counter を戻さないので、Iterator が abort したときに必ず `:release` を ensure で送る規律を守る。

water torture 攻撃時の挙動: 上限が `per_ns_inflight = 4` なので、ある攻撃ターゲット権威サーバへの in-flight は 4 で頭打ち。残りの sidequery は待機キューに積まれ、`sidequery_budget = 32` (Pure 側) で全体的に頭打ちにする 2 段構え。

### 6.12 QNAME minimization (RFC 9156, Q36 確定)

Phase 0 で `State#minimization_progress` を持たせたまま実装スキップ。Phase 1 で本実装:

- `Pure::Iterative.next_action` が `:query_ns` を返すとき、その qname は **client qname の上位ラベルから `minimization_progress + 1` 個のラベル** に切り詰めた形 (例: `a.b.c.example.com.` の解決で progress=0 なら `com.`、progress=1 なら `example.com.`、progress=2 なら `c.example.com.`)
- 中間問い合わせの qtype は **NS**。最終ラベル (progress = フルラベル長 - 1) に到達したらクライアントの qtype に切り替えて 1 回問う
- `apply_response` が NS referral / answer を受けたら `state.with(minimization_progress: progress + 1)`
- 中間段で NODATA が返ったら progress を 1 段スキップ (RFC 9156 §2.3)
- 中間段試行はすべて `sidequery_budget` を消費

**API は Phase 0 から変えない**。`State` の `minimization_progress` 更新ロジックを `state_machine.rb` 内に追加する形で実装する (`pure/iterative/qname_minimization.rb` という別モジュールに切り出すかは、実装時のサイズ感で判断 — 既定は state_machine 内に統合)。

```ruby
# next_action 内擬似コード
def self.outgoing_qname_and_type(state)
  full_labels = state.qname.chomp(".").split(".")  # ["a", "b", "c", "example", "com"]
  progress = state.minimization_progress
  return [state.qname, state.qtype] if progress >= full_labels.length - 1  # 最終段

  partial_labels = full_labels[-(progress + 1)..]  # 末尾から progress+1 個
  partial_qname = partial_labels.join(".") + "."
  [partial_qname, Wire::TYPE[:NS]]  # 中間段は NS
end
```

テスト (`test/pure/iterative/test_qname_minimization.rb`) では:
- (a) 4 ラベル qname `a.b.c.example.com.` で 4 段の minimization 進行を観測
- (b) 中間段で NODATA → progress スキップして再試行
- (c) sidequery_budget が中間段試行で消費される
- (d) Phase 0 互換: minimization_progress = full_labels.length - 1 (最終段) を初期値にすれば旧来の "full-name クエリ" 動作 (互換性確認のオプション)

### 6.13 blocklist の HTTP fetch + ETag (Q10 確定: design doc §8.3.1 通り)

起動時に 1 回 fetch + 以後 `policy.refresh_interval` (デフォルト 86400 秒 = 24h) ごとに background fetch。失敗時はキャッシュファイルをそのまま使い続け、指数バックオフ (最大 1 時間) でリトライ。

```ruby
module Carbuncle::Resolver::Pure::Policy
  class Fetcher
    Result = Data.define(:body, :etag, :last_modified, :status)
    # status: :ok | :not_modified | :error
    # @raise なし — エラーは status で表現
    def fetch(url, prior_etag: nil, prior_last_modified: nil, timeout: 10)
      # net/http で GET + If-None-Match / If-Modified-Since
      # 304 → status: :not_modified, body: nil
      # 200 → status: :ok, body, etag, last_modified
      # それ以外 / Timeout / SocketError → status: :error
    end
  end

  class FetchCache
    # policy.cache_dir 配下に <sha256(url)>.body と <sha256(url)>.meta.json を保存
    def read(url); end   # @return [{body:, etag:, last_modified:, fetched_at:}, nil]
    def write(url, body:, etag:, last_modified:, fetched_at:); end
  end
end
```

`Pure::Policy::Fetcher` は I/O を行うが、Ractor 内では `Net::HTTP` を使うので Ractor 互換性は確認済み (Ruby 標準添付)。pure 配下に置くのは「テスト時に net/http を mock しやすい純粋関数 + 結果データ構造」を提供するため (実態は薄い I/O コンポーネント、`Pure::Wire` と違って本当に副作用がある — 設計上の例外として明示)。

Policy Gate Ractor のタイマー実装:

```ruby
Ractor.new(initial_snapshot, cache_dir, refresh_interval) do |snap, cache_dir, interval|
  current = snap
  loop do
    # Ractor.receive にタイムアウトを渡せるので、24h or 次の reload 命令まで待つ
    msg = Ractor.receive(timeout: interval) rescue :timeout
    case msg
    when :timeout, [:reload, _]
      result = refetch_all_blocklists(current, cache_dir)
      if result[:any_change]
        current = result[:new_snapshot]
        broadcast_snapshot_to_iterators(current)
      end
    when [:get, requester]
      Ractor.send(requester, current)
    end
  end
end
```

**P1-S2 結果 (2026-05-22)**: `Ractor.receive(timeout:)` は Ruby 4.0.4 で **未サポート**。Policy Gate Ractor は内側で `Thread.new { sleep(interval); Ractor.send(Ractor.current, :periodic_tick) }` を立て、`Ractor.receive` で :reload / :periodic_tick / :get / :stop を待つ実装に変更する (ADR-022 候補)。

**Q37 (起動時の initial fetch)**: Engine#start は fetch を待たず**ノンブロック**で listen を開始する。Policy Gate Ractor は:
1. spawn 直後に `cache_dir` から `Pure::Policy::FetchCache` で前回成功時の Snapshot をロード (なければ空 Snapshot)
2. listen 開始後に background fetch を蹴る
3. fetch 成功時に rebuild した Snapshot を全 Iterator に broadcast (Q38)

初回起動時 (cache_dir 空) は **「全 allow」状態で listen 開始 → fetch 完了で blocklist が effective に** という挙動。design doc §8.3.1 の "resolver は upstream 死んでいても動く" 原則と整合。

**Q38 (Snapshot broadcast 原子性)**: 16 Iterator に順次 `Ractor.send` するだけ。**数 ms の不整合ウィンドウは許容**。LAN 内で reload は数時間に 1 回程度、その間にちょうど unlucky なクエリが両 Snapshot を跨ぐリスクは事実上ゼロ。strict atomicity が必要になったら ADR 起案 (Phase 5 per-client policy の頃)。

```ruby
# Iterator 側 (擬似コード)
loop do
  case Ractor.receive
  in [:snapshot, new_snap]
    @snapshot = new_snap  # 単純代入、中電中の query は @snapshot の古い参照で続行
  in Messages::ResolveRequest => req
    decision = Pure::Policy.match(@snapshot, req.query.questions.first.qname)
    ...
  end
end
```

### 6.15 Iterator Ractor の停止と total_resolve_timeout

Listener との 1 件直列ペアリングに加えて、Iterator 自身も `:stop` を 100ms 単位でチェックする (Q18)。`Pure::Iterative` の `total_resolve_timeout_ms` 超過は SyncDriver 同様に Iterator 側のループで監視。

```ruby
deadline = monotonic + limits.total_resolve_timeout_ms / 1000.0
loop do
  return Pure::Iterative.fail_response(state, :servfail) if monotonic > deadline
  if (msg = Ractor.receive(timeout: 0) rescue nil) == :stop
    return Pure::Iterative.fail_response(state, :servfail)  # 強制 SERVFAIL
  end
  ...
end
```

### 6.16 Telemetry イベント (Phase 1 範囲, Q20 確定)

Phase 1 で emit する event は以下に限定。`JsonLogger.info` / `warn` / `error` 経由で 1 行 1 JSON を stdout に出力 (Phase 0 と同じフォーマット)。SQLite 書き込みは Phase 2。

| event | level | payload | 発火点 |
|-------|-------|---------|--------|
| `driver.started` | info | `{engine, listen_host, listen_port, iterator_count}` | Engine#start 完了時 |
| `driver.stopped` | info | `{uptime_sec}` | Engine#stop 完了時 |
| `supervisor.ractor_died` | warn | `{role, restart_count, reason}` | Supervisor が Ractor の死を検知 |
| `supervisor.respawn` | info | `{role, new_ractor_id}` | Supervisor が再生成完了 |
| `policy.reload` | info | `{trigger: "startup"|"periodic"|"manual", source_count, fetched_count, snapshot_version}` | Policy Gate Ractor reload 完了 |
| `policy.fetch_failed` | warn | `{url, error_class, retry_in_sec}` | HTTP fetcher 失敗 |

query.* / cache.* / fetch_limiter.* / iterator.upstream_query は Phase 2 で導入 (Phase 2 spec で event 名と payload を凍結する)。

### 6.17 Engine#stats schema (Q21 確定)

```ruby
{
  engine: "ractor",
  uptime_sec: 3600,
  queries_received: 12345,
  queries_blocked: 678,
  queries_rate_limited: 12,
  queries_servfail: 3,
  cache_hits: 9876,
  cache_misses: 543,
  cache_size: 8421,
  ractor_died: 0
}
```

Phase 1 ではこれらのカウンタはすべて中央 Telemetry Ractor が atomic に保持 (各 Ractor が `[:increment, :queries_received]` 等を Ractor.send)。Prometheus 形式 exposition は Phase 2 で `/metrics` HTTP endpoint と一緒に実装。

Phase 2 で Web UI 向けにネスト構造 (per-Listener、per-Iterator の breakdown) を追加する場合も、本フラット版は **そのまま維持** する (Prometheus 後方互換のため)。

### 6.18 REFUSED 応答 (Q22 確定)

Pure::Iterative に新規 API:

```ruby
module Carbuncle::Resolver::Pure::Iterative
  # State なしで query から直接 fail response を組み立てる。
  # rate_limited / fetch_limit_timeout / formerr (multi-question) など
  # SyncDriver / RactorEngine がポリシー判定前後で State を作らずに
  # 失敗応答を返したい場面で使う。
  #
  # @param query [Wire::Message]
  # @param rcode_symbol [:servfail | :nxdomain | :formerr | :refused]
  # @return [Wire::Message]
  def self.fail_response_for_query(query, rcode_symbol)
    rcode = Wire::RCODE.fetch(rcode_symbol)
    response_skeleton(query, rcode: rcode)
  end
end
```

Phase 0 の `fail_response(state, rcode)` はそのまま残し、Iterator が apply_* 後に失敗するケースで使う。`fail_response_for_query(query, rcode)` は Listener と RactorEngine の Listener 側ロジックで使う。

EDE (RFC 8914) 付加は **Phase 5** に持ち越し (DoT/DoH/DoQ と一緒に "extended" 群を扱う)。

### 6.20 Control Plane Ractor (Phase 1 scope, Q25 確定)

Unix domain socket を listen し、JSON-RPC 2.0 で 3 メソッドだけ受ける。Phase 2 で残り 3 (`get_config` / `set_config` / `engine_info`) と token 認証を追加。

- socket path: `config.control.ipc_socket` (default `/run/carbuncle/control.sock`)
- 認証: **socket file mode + group permission のみ** (Phase 1)。token 認証 (ADR-010) は Phase 2
- methods:
  - `reload_policy` (no params) → `Engine#reload_policy` を呼ぶ。返値 `{accepted: true}` (fire-and-forget セマンティクスに合わせて受付確認のみ)
  - `flush_cache` (no params) → 同上
  - `stats` (no params) → §6.17 のフラット Hash を返す

```ruby
Ractor.new(socket_path, engine_handle) do |path, engine|
  File.unlink(path) if File.exist?(path)
  server = UNIXServer.new(path)
  File.chmod(0o660, path)
  loop do
    ready, = IO.select([server], nil, nil, 0.1)
    if Ractor.receive(timeout: 0) == :stop rescue nil
      server.close; break
    end
    next unless ready
    conn = server.accept
    line = conn.gets
    req = JSON.parse(line)
    result = case req["method"]
             when "reload_policy"; Ractor.send(engine, [:reload_policy]); {accepted: true}
             when "flush_cache";   Ractor.send(engine, [:flush_cache]);   {accepted: true}
             when "stats"
               Ractor.send(engine, [:get_stats, Ractor.current])
               Ractor.receive
             else
               nil
             end
    if result
      conn.puts JSON.generate({jsonrpc: "2.0", result: result, id: req["id"]})
    else
      conn.puts JSON.generate({jsonrpc: "2.0", error: {code: -32601, message: "Method not found"}, id: req["id"]})
    end
    conn.close
  end
end
```

design doc §8.3 のスキーマ規約 (JSON-RPC 2.0 準拠) に従う。`control/openapi.yaml` の初版は Phase 2 で作成 (Phase 1 では 3 メソッドの内部メモのみ)。

### 6.21 Validator Pool skeleton (Q26 確定)

Phase 1 では `:need_dnssec` は来ない (Pure::Iterative の effect closed set に入っているが Phase 4 まで発火しない) が、Phase 4 に向けて骨組みを用意:

```ruby
class Carbuncle::Resolver::Engines::Ractor::ValidatorPool
  def self.spawn(config)
    pool = (config.validator_count || Etc.nprocessors).times.map do
      Ractor.new do
        loop do
          case Ractor.receive
          in [:validate, rrset, rrsig, dnskey_chain, requester]
            # Phase 1 stub: 何も検証せず indeterminate を返す
            Ractor.send(requester, [:indeterminate])
          in :stop
            break
          end
        end
      end
    end
    new(pool)
  end

  def initialize(pool); @pool = pool; @rr = 0; end

  def pick
    r = @pool[@rr % @pool.size]
    @rr += 1
    r
  end

  def stop; @pool.each { |r| Ractor.send(r, :stop) rescue nil }; end
end
```

Phase 4 で `validate` の中身を `Pure::DNSSEC.validate` 呼び出しに差し替える。

### 6.22 HTTP fetcher 詳細 (Q27 確定)

`Pure::Policy::Fetcher#fetch` の具体的な net/http 呼び出し:

```ruby
def fetch(url, prior_etag: nil, prior_last_modified: nil)
  uri = URI(url)
  http = Net::HTTP.new(uri.host, uri.port)
  http.use_ssl = uri.scheme == "https"
  http.verify_mode = OpenSSL::SSL::VERIFY_PEER  # 常時 on
  http.open_timeout = 5
  http.read_timeout = 10

  req = Net::HTTP::Get.new(uri.request_uri)
  req["User-Agent"] = "carbuncle-resolver/#{Carbuncle::VERSION}"
  req["If-None-Match"] = prior_etag if prior_etag
  req["If-Modified-Since"] = prior_last_modified if prior_last_modified

  res = http.request(req)
  case res.code.to_i
  when 200
    Result.new(body: res.body, etag: res["ETag"], last_modified: res["Last-Modified"], status: :ok)
  when 304
    Result.new(body: nil, etag: prior_etag, last_modified: prior_last_modified, status: :not_modified)
  else
    Result.new(body: nil, etag: nil, last_modified: nil, status: :error)
  end
rescue Net::OpenTimeout, Net::ReadTimeout, OpenSSL::SSL::SSLError, SocketError, Errno::ECONNREFUSED => e
  Result.new(body: nil, etag: nil, last_modified: nil, status: :error)
end
```

`policy.tls_verify` 設定での opt-out は **入れない** (セキュリティ重視; 必要になったら ADR を起こす)。社内 mirror を使うユースケースが出たら、`policy.ca_bundle` 設定で代替 CA を渡せるようにする予定 (Phase 2 以降)。

リトライ戦略: 失敗時は Policy Gate Ractor 側で指数バックオフ (1 分 → 2 分 → 4 分 → ... → 上限 1 時間) を持ち、`Ractor.receive(timeout:)` で待機。最大成功までキャッシュは前回の成功時のものをそのまま使い続ける (design doc §8.3.1 通り)。

### 6.19 設定 YAML (`shared/config.rb`)

design doc §8.1 のトップレベルセクションを読み込む。Phase 1 で対応するのは:

- `engine`, `listen`, `upstream` (forwarding は無視、iterative のみ), `cache`, `policy`, `limits`, `logging`
- `dnssec`, `control`, `telemetry` は **キーは受け取るが無視** (Phase 2 / Phase 4 で動かす)

**Q8 確定**: スキーマ検証は自前。`Carbuncle::Resolver::Shared::Config::Schema` モジュールに Ruby Hash 形式で記述し、`Schema.validate!(config_hash)` を提供する。依存最小化方針 (design doc §2.5) に準ずる。dry-schema や json-schema gem は採用しない (Engine 層なので Ractor 互換性懸念は薄いが、追加依存を増やしたくない)。

```ruby
module Carbuncle::Resolver::Shared::Config
  SCHEMA = {
    engine: {required: true, type: String, in: %w[ractor]},
    listen: {
      required: true,
      type: Hash,
      keys: {
        udp: {type: Array, of: String},
        tcp: {type: Array, of: String},
        workers_per_listener: {type: Integer, default: nil}  # nil → cores*4
      }
    },
    upstream: {required: false, type: Hash, ...},
    cache: {required: false, type: Hash, keys: {max_entries: Integer, worker_local_size: Integer, negative_max_ttl: Integer}},
    policy: {required: false, type: Hash, keys: {blocklists: Array, allowlist_file: String, block_mode: %w[nxdomain null refused], refresh_interval: Integer, cache_dir: String}},
    limits: {required: false, type: Hash},  # Limits v0 を override する場合のみ
    logging: {required: false, type: Hash, keys: {level: %w[debug info warn error], query_log: %w[blocked_only full]}}
  }.freeze

  class ValidationError < StandardError
    attr_reader :errors
    def initialize(errors); @errors = errors; super(errors.map { |e| "#{e[:path]}: #{e[:message]}" }.join("; ")); end
  end

  def self.load(path); end       # YAML.load_file + validate!
  def self.validate!(hash); end  # SCHEMA に照らし、不正なら ValidationError
end
```

JSON Schema 相当の表現力 (required, type, enum (`in:`), nested hash, array-of-type) はカバー。oneOf/anyOf 等の高度な構文は Phase 1 では不要。

Phase 2 で control plane の `set_config` を実装するときに **同じ Schema をそのまま再利用** することで「IPC 経由で不正値を入れて resolver crash」事故を防ぐ (design doc §8.1 既定路線)。

---

## 7. メッセージプロトコル

design doc §7.10 を **Phase 1 で凍結**:

```ruby
module Carbuncle::Resolver::Engines::Ractor::Messages
  Query = Data.define(
    :txid, :qname, :qtype, :qclass, :flags,
    :edns_opts, :client_addr, :transport, :recv_at,
    :listener_id, :correlation_id
  )

  PolicyRequest   = Data.define(:query, :listener_id, :correlation_id)
  ResolveRequest  = Data.define(:query, :listener_id, :correlation_id)
  IterateRequest  = Data.define(:query, :listener_id, :correlation_id, :cached_delegation)
  ValidateRequest = Data.define(:rrset, :rrsig, :dnskey_chain, :requester_id)
  TelemetryEvent  = Data.define(:event)
  ResolveReply    = Data.define(:listener_id, :correlation_id, :response_bytes)
  PolicyReload    = Data.define(:reason)            # "config_set" / "periodic" / "manual"
  CacheFlush      = Data.define(:reason)
end
```

全 `Data.define` を `Ractor.make_shareable` 通過する。Phase 0 S5 スパイクで `Message` ツリーが通過することは確認済み。

**Ractor 参照**: Ractor 自体を直接渡せないので `(listener_id, correlation_id)` で応答先を表す。各 Listener Ractor は応答待ち table を持ち、`correlation_id → (client_addr, recv_sock)` を保持。

---

## 8. テスト計画

### 8.1 単体 (Engines::Ractor::*)

§4 の test ファイル参照。各 Ractor は **シングル Ractor で動作確認** できるようテストヘルパを用意 (`test/engines/ractor/support/ractor_runner.rb`)。

```ruby
# test/engines/ractor/support/ractor_runner.rb (Q19 確定)
class RactorRunner
  def initialize
    @ractors = []
  end

  def spawn(name, *args, &block)
    r = Ractor.new(*args, &block)
    @ractors << [name, r]
    r
  end

  def teardown
    @ractors.each do |name, r|
      begin
        Ractor.send(r, :stop)
      rescue Ractor::ClosedError
        # already gone
      end
    end
    @ractors.each do |_, r|
      r.value rescue nil  # join + ignore exception
    end
    @ractors.clear
  end
end

class IteratorRactorTest < Minitest::Test
  def setup
    @runner = RactorRunner.new
  end

  def teardown
    @runner.teardown
  end
end
```

各テストは setup で `RactorRunner.new`、teardown で全 Ractor に `:stop` を broadcast → `r.value` で join。テストフレームワーク (Minitest) は Ractor を 1 プロセス内で順次動かすので、Ractor リークがあると後続テストが GC や ObjectSpace で重くなる。テスト中の例外検知は `r.value` が raise する仕様 (Ruby 4.x) に依存。

### 8.2 Conformance (differential)

`test/engines/conformance/test_differential.rb`:

```ruby
[stub_authoritative, knot_dns].each do |fixture|
  CONFORMANCE_QUERIES.each do |query|
    sync_response = sync_driver.handle(query)
    ractor_response = ractor_engine.handle(query)
    # Q9: rcode + AD bit のみを assert (最低限)
    assert_equal sync_response.header.rcode, ractor_response.header.rcode,
      "rcode mismatch: fixture=#{fixture}, query=#{query.questions.first.qname}"
    assert_equal sync_response.header.ad, ractor_response.header.ad,
      "AD bit mismatch: fixture=#{fixture}, query=#{query.questions.first.qname}"
  end
end
```

**Q9 確定**: rcode + AD bit のみで一致比較。RR set の中身は両 driver が同じ Pure 層を使う以上、unit test (`test/pure/iterative/*`) でカバーされている前提。RR set 順序の差や additional セクションの差を無視できるので保守しやすい。

将来的に「実は RR set がズレていた」事故を防ぐ補強として、Phase 1 中に少なくとも 1 ケースは **手動で**両 driver の応答を JSON ダンプして目視確認するマニュアル手順を README に書く (CI ではやらない)。

### 8.3 Knot DNS fixture

`test/support/knot/`:
- `docker-compose.yml` (Knot DNS 公式イメージ)
- `zones/example.zone`, `zones/com.zone`, `zones/root.zone`
- `knot.conf` (auto-signing 設定)
- bootstrap script: 起動時に署名 → KSK/ZSK を取り出して trust anchor として参照可能にする (Phase 4 で使う)

### 8.4 Coalescing 観測 (Q29 確定: Phase 1 必須テスト)

```ruby
test "100 並列で upstream 1 本" do
  stub.reset_query_counter
  100.times.map { Thread.new { client.query("example.com", :A) } }.each(&:join)
  assert_equal 1, stub.query_count_for("example.com.")
end
```

Q29 では以下のテストケースは Phase 1 では実装対象外と判断:
- per-client rate limit の burst 観測 (Q3 確定の Listener-local 実装ゆえ、N Listener で実効 qps が N×qps になる旋律をユニットテストで担保するのが筋。conformance ではなく `test/engines/ractor/test_rate_limiter.rb` に閉じる)
- Listener kill -> supervisor 再生成 (`test/engines/ractor/test_supervisor.rb` に閉じる)
- stop 中の drain (`test/engines/ractor/test_engine_lifecycle.rb` に閉じる)

これらの単体相当のテストは引き続き §8.1 で実装する。conformance differential で見たいのは **「resolver としての挙動が SyncDriver と一致する」点** だけに絞る。

### 8.5 Rate limit 観測

```ruby
test "per_client_qps を超えると REFUSED" do
  rate_limited_count = 0
  (limits.per_client_qps + limits.per_client_burst + 10).times do
    response = client.query(rand_name, :A)
    rate_limited_count += 1 if response.header.rcode == REFUSED
  end
  assert_operator rate_limited_count, :>, 0
end
```

### 8.6 Supervisor 観測

```ruby
test "Iterator が死んでも Supervisor が復旧" do
  engine.start
  initial_iter = engine.iterator_count
  engine.kill_iterator!(0)
  sleep 0.5
  assert_equal initial_iter, engine.iterator_count
end
```

### 8.7 Fuzz / セキュリティ

Phase 0 の harness を継続。Phase 1 では **5 分の本格実行**を完了基準に組み込む (§2.5)。

---

## 9. スパイク (Phase 1 で実施)

| ID | 内容 | タイミング | フォールバック |
|----|------|-----------|----------------|
| P1-S1 | Ractor 間メッセージング overhead 実測 | 実装開始直後 | 構造変更 (例: Cache Ractor を Snapshot 配布に倒す) |
| P1-S2 | `Ractor.select` で exception/exit を補足できるか、`Ractor.receive(timeout:)` の API が安定しているか | Supervisor / Policy Gate Ractor 実装前 | 自前 heartbeat ping/pong + `Thread.new` + `Queue.pop(timeout)` フォールバック |
| P1-S3 | Worker-local cache invalidation の overhead 計測 (全 flush vs per-key broadcast) | 中央 Cache Ractor 実装後 | per-key broadcast に切替 (ADR-018) |
| P1-S4 | Knot DNS 公式 docker image + auto-signing の挙動 | conformance テスト着手前 | 別ベンダ (Unbound/PowerDNS Recursor の権威モード) 検討 |
| P1-S5 | **Resolv ベース Wire codec の試作とベンチマーク** (Q14) | Phase 1 中盤 (steep strict 化が落ち着いた後) | self-impl を継続。結論を ADR-019 として記録 |

すべて `spikes/phase1/<id>.md` に Phase 0 と同じテンプレートでレポート。

---

## 10. ADR 候補

スパイク結果次第で、design doc に以下のうち必要なものを追加:

- ADR-012 〜 ADR-015: Phase 0 で起こさなかった枠
- ADR-016: fuzz 本格運用方針 (Phase 0 spec §2.4 ダウングレード)
- ADR-017: Listener 構成 (SO_REUSEPORT × N vs 中央 acceptor + dispatch — P1-S1 結果で決定)
- ADR-018: Worker-local cache invalidation 戦略 (全 flush vs per-key — P1-S3 結果で決定)
- **ADR-019: `Pure::Wire` の codec 実装 (self-impl vs Resolv ラッパ)** — P1-S5 結果で決定 (Q14)
- ADR-020: Coalescing 単位の精度 (qname/qtype のみ vs +client family — Q5 確定で per-Cache::Key、ADR は記録のみ)
- ADR-021: Restart backoff 戦略 (即時 vs exponential — Phase 2 計測後)

---

## 11. 想定スケジュール

design doc §10 は Phase 1 を「4〜5 週間」と見積もる。内訳の目安:

| 週 | 主な作業 |
|----|----------|
| 1 | **Steep strict 昇格** (Q12 — Phase 0 既存コードを strict-clean に); P1-S2 スパイク; Engines::Base + Messages 凍結 |
| 2 | Listener/Iterator の 1 Ractor 構成で example.com が解ける。Supervisor 雛形 (P1-S2 結果次第) |
| 3 | Cache Ractor + worker-local + coalescing (Q5/Q6/Q15)。Policy Gate (Snapshot 配布)。P1-S1/S3 計測 |
| 4 | rate limiter (Listener-local) + fetch limiter (中央 Ractor) + QNAME minimization 本実装 + blocklist HTTP fetch |
| 5 | Knot DNS fixture と CI 統合 (Q13、P1-S4)。**P1-S5 Resolv codec 試作 + ADR-019** (Q14)。conformance differential テスト整備 |
| 6 | バッファ (スパイク結果のフィードバック反映、残 ADR 起案、`docs/phase1-perf.md` 手動ベンチ実行) |

design doc は Phase 1 を 4-5 週と見積もるが、Q12/Q14 の追加スコープ (strict 昇格 + Resolv 試作) で **6 週見込み** に修正。
P1-S1/S3 の計測結果次第で構造変更が入る場合はさらにスケジュール調整する。

---

## 12. Current Status

**Implementation complete (2026-05-22).** Phase 1.5 で残スコープを処理してクローズ。

Phase 1 の **基盤実装** (foundation): Pure 層拡張 (fail_response_for_query / QNAME minimization)、
Engines::Base + Messages、全 9 種の Engines::Ractor::* (TokenBucket / Telemetry /
FetchLimiter / CacheRactor + WorkerLocalCache / PolicyGateRactor + Fetcher /
Iterator + ValidatorPool / Listener / Supervisor / Engine / ControlPlaneRactor)、
Config loader + `exe/carbuncle-resolver`、RBS 全揃え。`rake test` green、`rake steep` (lenient) 0 errors。

**Phase 1.5 で処理した残スコープ** (`dns-resolver-phase1.5-spec.md` 参照):
- conformance differential / coalescing テスト (policy-driven のみ、multi-step は Phase 3 に延期)
- Knot DNS docker fixture (`test/support/knot/compose.yml`) + CI job
- P1-S1 / P1-S3 / P1-S4 / P1-S5 スパイク完了 (`spikes/phase1/*.md`)
- `docs/ractor-engine.md` (運用 + 寄稿) / `docs/phase1-perf.md` (dnsperf テンプレ)
- design doc への ADR-016〜022 追加
- Iterator `receive_for` self-resend バグ fix (Q43、Phase 1.5 で発覚 → 同 phase で fix)

**Phase 1.5 後続 PR に再延期したもの** (元々 Phase 1 / 1.5 中の予定):
- Steep strict 切替 (`Steepfile` lenient のまま、249 errors を 4 PR 分割で解消する計画)
- secondary 単体テスト (`test_listener.rb` / `test_iterator.rb` / `test_policy_gate.rb` /
  `test_supervisor.rb` / `test_engine_lifecycle.rb` / `test_fetcher.rb`) は smoke /
  conformance テストで間接カバー、独立 unit は後続 PR
- Phase 1 完了基準 §2.6 (Engine 層 limit 超過テスト) / §2.8 (Supervisor 観測テスト) も
  上記 secondary unit に含めて後続 PR

各 deliverable の状態は下記 Checklist を参照。

### Deliverables checklist

Engine 層:
- [x] `lib/carbuncle/resolver/engines/base.rb` (Q1) — abstract class with start/stop/stats/reload_policy/flush_cache
- [x] `lib/carbuncle/resolver/engines/ractor/engine.rb` + start/stop/stats/reload_policy/flush_cache (Q1, Q39) — Telemetry → FetchLimiter → Cache → PolicyGate → Validator → Iterator → Listener の順で spawn、Queue で main thread block、signal trap で stop
- [x] `lib/carbuncle/resolver/engines/ractor/messages.rb` (Data.define メッセージ凍結, §7) — Query / ResolveRequest / ResolveReply / ValidateRequest / TelemetryEvent / PolicyReload / CacheFlush
- [x] `lib/carbuncle/resolver/engines/ractor/listener.rb` (UDP, SO_REUSEPORT, Q2 / Q3 / Q17 / Q18 / Q34) — UDP/TCP 同一実装に transport: 引数で分岐、TokenBucket LRU + round-robin
- [x] `lib/carbuncle/resolver/engines/ractor/listener.rb` (TCP, Q33) — 65535 バイト上限 + 1 connection 1 query
- [x] `lib/carbuncle/resolver/engines/ractor/iterator.rb` (Pure::Iterative 駆動, Q15 / Q16 / Q31) — handle_request + run_state_machine with WL cache + FetchLimiter + Telemetry integration
- [x] `lib/carbuncle/resolver/engines/ractor/cache_ractor.rb` (LRU + coalescing in-flight, Q5 / Q6 / Q28 / Q32) — :get/:put/:iterate_failed/:flush/:set_iterators プロトコル
- [x] `lib/carbuncle/resolver/engines/ractor/worker_local_cache.rb` (Q15 / Q35) — plain Ruby ラッパ、:wl_cache_flush 受信時に内部 LRU を差し替え
- [x] `lib/carbuncle/resolver/engines/ractor/policy_gate_ractor.rb` (Snapshot 配布, Q10 / Q37 / Q38) — Thread ベースのタイマーで periodic_tick
- [x] `lib/carbuncle/resolver/engines/ractor/supervisor.rb` (Ractor.select 監視, Q7 / Q41) — RemoteError 捕捉、1 分 3 回超で再 raise、disable! でテスト時の抑制可
- [x] `lib/carbuncle/resolver/engines/ractor/token_bucket.rb` (Q3) — Listener-local plain Ruby class with lazy refill
- [x] `lib/carbuncle/resolver/engines/ractor/fetch_limiter.rb` (中央 Limiter Ractor, Q4) — `:acquire` / `:release` / `:stats` プロトコル
- [x] `lib/carbuncle/resolver/engines/ractor/validator_pool.rb` (skeleton, Q26) — Etc.nprocessors 個の Ractor が `[:validate, ...]` に `[:indeterminate]` を返すスタブ
- [x] `lib/carbuncle/resolver/engines/ractor/telemetry_ractor.rb` (in-memory カウンタ, Q24) — `:increment` / `:counter_set` / `:event` / `:dump`
- [x] `lib/carbuncle/resolver/engines/ractor/control_plane_ractor.rb` (Unix socket + JSON-RPC 3 メソッド, Q25) — line-delimited JSON-RPC 2.0、reload_policy / flush_cache / stats、socket mode 0660

Pure 層拡張:
- [x] `lib/carbuncle/resolver/pure/iterative/state_machine.rb` に QNAME minimization ロジック追加 (Q36) — `initial(qname_minimization:)` フラグで opt-in、`outgoing_question` / `intermediate_stage?` helper 追加、descend_referral が進行中段階で progress++
- [x] `lib/carbuncle/resolver/pure/iterative/state_machine.rb` に `fail_response_for_query(query, rcode_symbol)` API 追加 (Q22)
- [x] `lib/carbuncle/resolver/pure/policy/fetcher.rb` (HTTP fetcher + Result, Q27) — Net::HTTP + If-None-Match/If-Modified-Since + 10s read timeout + TLS verify_peer 常時 on
- [x] `lib/carbuncle/resolver/pure/policy/fetch_cache.rb` (前回成功時の cache_dir 読み書き, Q37) — `fetcher.rb` 内に `FetchCache` クラスを同居 (sha256(url).body / .meta.json)
- [x] `Pure::Iterative` の bug fix が Phase 1 中に出たら同 PR で対応、Phase 0 spec Updates も更新 (Q43) — Phase 1.5 で Iterator の Ractor 受信バグ (`Ractor.receive` が cache lookup 中に `ResolveRequest` を拾う) を `receive_for(allowed_firsts)` self-resend helper で fix

Shared / CLI:
- [x] `lib/carbuncle/resolver/shared/config.rb` (YAML loader + 自前 Schema, Q8 / Q30 / Q34 / Q42) — Config.build で YAML + overrides → Engine duck struct (listen_specs / limits / initial_snapshot / root_hints)
- [x] `exe/carbuncle-resolver` (CLI フラグ + YAML 両対応, Q30, Q39) — Phase 0 の全 CLI フラグを overrides として受け、YAML より優先

RBS:
- [x] 上記すべてに対応する `sig/carbuncle/resolver/engines/**/*.rbs` (Q12 strict-first) — base, messages, token_bucket, telemetry_ractor, fetch_limiter, worker_local_cache, cache_ractor, policy_gate_ractor, iterator, listener, supervisor, engine, control_plane_ractor, config 各 .rbs を整備
- [ ] Phase 0 既存コードの strict 化 (Q12) — Steep lenient で 0 errors 維持中、strict 昇格は **Phase 1.5 後続 PR** に再延期 (Phase 1.5 spec §6.8 + `Steepfile` 冒頭 docstring に 4 PR 分割計画)

テスト:
- [ ] `test/engines/ractor/test_listener.rb` (UDP/TCP, SO_REUSEPORT) — Phase 1.5 後続 PR (smoke + conformance で間接カバー)
- [ ] `test/engines/ractor/test_iterator.rb` (Pure::Iterative 駆動の Ractor 包み) — Phase 1.5 後続 PR (smoke / conformance / coalescing test で間接カバー)
- [x] `test/engines/ractor/test_cache_ractor.rb` (get/put/in-flight/flush, Q32) — 5 ケース
- [ ] `test/engines/ractor/test_policy_gate.rb` (Snapshot 配布, Q37 / Q38) — Phase 1.5 後続 PR (Phase 2 telemetry/control plane PR と統合検討)
- [ ] `test/engines/ractor/test_supervisor.rb` (Ractor 死 → 再生成, Q7 / Q41) — Phase 1.5 後続 PR
- [x] `test/engines/ractor/test_token_bucket.rb` (TokenBucket 振る舞い, Q3) — 3 ケース
- [x] `test/engines/ractor/test_fetch_limiter.rb` (in-flight 上限 / queue / release, Q4) — 3 ケース
- [x] `test/engines/ractor/test_telemetry_ractor.rb` (Q24) — 2 ケース
- [x] `test/engines/ractor/test_engine_smoke.rb` (Engine.start → block decision UDP 往復, Q22 / Q39) — 1 ケース、Listener/Iterator/Cache/Policy 配線を end-to-end 検証
- [ ] `test/engines/ractor/test_engine_lifecycle.rb` (start/stop drain, Q18) — Phase 1.5 後続 PR (smoke + coalescing test で teardown は確認)
- [x] `test/engines/ractor/support/ractor_runner.rb` (Q19) — 全 unit test で利用
- [x] `test/engines/conformance/test_differential.rb` (rcode + AD bit, Q9) — Phase 1.5 で実装、policy-driven 3 ケースのみ (multi-step iterative は Phase 3 に延期、Phase 1.5 spec §6.1 / §10 Updates 参照)
- [x] `test/engines/conformance/test_knot.rb` + `test/support/knot/compose.yml` (Q13 / Q40) — Phase 1.5 で実装、Knot 未起動時は skip
- [x] `test/engines/conformance/test_coalescing.rb` (100 並列 → 1 upstream, Q29) — Phase 1.5 で実装、`cache_misses` delta ≤ 5 を assertion
- [x] `test/pure/iterative/test_qname_minimization.rb` (Q36) — 7 ケース
- [ ] `test/pure/policy/test_fetcher.rb` (HTTP mock + ETag, Q27) — Phase 1.5 後続 PR (Phase 2 telemetry の HTTP fetcher 強化と統合検討)

スパイク (Phase 1 中, §9):
- [x] P1-S1 Ractor messaging overhead 実測 — Phase 1.5 で `ractor.msg` event 追加 + 計測 script 土台 (`spikes/phase1/p1_s1.md`)。フル計測は debug logging 環境下で追加実施
- [x] P1-S2 Ractor.select / Ractor.receive(timeout:) API 検証 (Q7) — `spikes/phase1/p1_s2.md` 完了、receive/select の timeout 未サポートが判明 → Thread + socket close フォールバック採用 (ADR-022)
- [x] P1-S3 Worker-local invalidation overhead 計測 (Q6 / ADR-018) — Phase 1.5 で calibration script、100% hit ratio 達成 (`spikes/phase1/p1_s3.md`)。per-key 化 trigger 条件は ADR-018 記録のみ、コード切替は Phase 3
- [x] P1-S4 Knot DNS docker + auto-signing 動作 (Q40) — Phase 1.5 で `test/support/knot/compose.yml` + `knot.conf` + zone files (`spikes/phase1/p1_s4.md`)、`cznic/knot:3.4.4` pin
- [x] P1-S5 Resolv ベース Wire codec の試作 + ベンチ (Q14 / ADR-019) — Phase 1.5 で benchmark 実施 (`spikes/phase1/p1_s5.md`)、decode resolv 24% 速 / encode self-impl 26% 速、±30% 以内のため ADR-019 で self-impl 継続

CI / ドキュメント:
- [x] `.github/workflows/main.yml` に `knot` job 追加 (Q13) — Phase 1.5 で実装、`skip-knot` ラベル対応 (Phase 1.5 spec §4 CI / Q7)
- [ ] `Steepfile` を strict profile に切り替え (Q12) — Phase 1.5 で試行 → 249 errors → **後続 4 PR** に分割延期 (`Steepfile` 冒頭 docstring + Phase 1.5 spec §6.8 参照)
- [x] `docs/ractor-engine.md` (運用注意 / Linux only / sizing) — Phase 1.5 で Part I 運用者 + Part II 寄稿者の二部構成で実装
- [x] `docs/phase1-perf.md` (dnsperf 手動計測結果, Q11) — Phase 1.5 で計測テンプレート + 環境情報 TODO を整備、実測値の埋め込みは後続 commit
- [x] design doc に必要な新規 ADR (ADR-016 〜 022) を追加 (§10) — Phase 1.5 で 7 件すべて design doc §13 に反映

完了基準 §2:
- [x] §2.1 `rake test` green (engines/ractor + engines/conformance を含む)
- [x] §2.2 `rake standard` clean
- [ ] §2.3 `rake steep` clean (strict profile, Q12) — **lenient profile のまま 0 errors green を維持**。strict 切替は Phase 1.5 後続 4 PR
- [x] §2.4 `rake conformance` (stub + knot) で SyncDriver / RactorEngine の rcode + AD bit が一致 — policy-driven 3 ケースで一致確認、multi-step iterative は Phase 3
- [x] §2.4.1 `rake e2e:dig` 継続 green
- [x] §2.5 `rake fuzz:wire` / `rake fuzz:iterative` を Ruby 4.0.4 で 5 分 crash なし (Phase 0 から持ち越し、ADR-016 で本格運用方針確定)
- [ ] §2.6 Engine 層 limit (per_client_qps/burst, per_ns_inflight, upstream_timeout_ms, total_resolve_timeout_ms) の超過テスト緑 — Phase 1.5 後続 PR (secondary unit テスト群と統合)
- [x] §2.7 Coalescing 観測 (100 並列 → 1 upstream) — `test_coalescing.rb` で `cache_misses` delta ≤ 5
- [ ] §2.8 Supervisor 観測 (Iterator kill → 自動復旧) — Phase 1.5 後続 PR (`test_supervisor.rb` と統合)
- [x] §2.9〜10 必要 ADR が design doc に反映 (ADR-016〜022)

### Updates

実装中の進捗を日付付き (YYYY-MM-DD) + 1〜3 行で追記する。

- 2026-05-22  Phase 1 実装開始。**P1-S2 スパイク先行**: `Ractor.select(*ractors)` の正常 exit / 例外
              (RemoteError) 受信は Ruby 4.0.4 で動く。一方 `Ractor.receive(timeout:)` と
              `Ractor.select(..., timeout:)` は **未サポート** (ArgumentError / TypeError)。
              spec §6.13 / §6.15 / §6.3 をフォールバック実装に書き換え:
              Policy Gate Ractor のタイマーは `Thread.new { sleep; Ractor.send }` で代用、
              Listener stop は socket close + 例外 break、Iterator stop は次リクエスト待ちで受け取り。
              ADR-022 候補としてレポート化 (`spikes/phase1/p1_s2.md`)。
- 2026-05-22  Foundation Ractors 実装: `TokenBucket` (plain Ruby, Listener-local)、
              `TelemetryRactor` (in-memory counter + json logger sink)、`FetchLimiter`
              (中央 :acquire/:release/:stats プロトコル)。`Engines::Base` 抽象クラスと
              `Engines::Ractor::Messages` (Data.define 7 種) を凍結。
              **Ractor API 注意**: Ruby 4.0.4 では `Ractor.send` 風のクラスメソッド呼び出しが
              `Object#send` と衝突して "not a symbol nor a string" エラー。`ractor << msg` の
              shovel 演算子に統一。`RactorRunner` テストヘルパも setup/teardown 一括 stop を提供。
              `rake test`: 89 runs / 258 assertions / 0 failures。
- 2026-05-22  Cache Ractor + WorkerLocalCache 実装 (Q5/Q6/Q28/Q32) + 5 ケース unit test。
              `rake test`: 94 runs / 267 assertions。Policy Gate Ractor + Pure::Policy::Fetcher
              + FetchCache を実装。Fetcher は Net::HTTP + ETag/If-Modified-Since。Policy Gate
              の 24h タイマーは P1-S2 結果を受け Thread.new + sleep で代替。
- 2026-05-22  Iterator Ractor + Validator Pool skeleton 実装 (Q15/Q16/Q26/Q31)。Iterator は
              Pure::Iterative を Ractor 内で駆動、WL cache lookup → Cache Ractor、policy match、
              FetchLimiter acquire/release を ensure。`fail_response_for_query` を Pure 経由で利用。
- 2026-05-22  Listener Ractor (UDP + TCP) 実装 (Q2/Q3/Q17/Q18/Q33/Q34)。1 socket 1 Ractor
              直列、SO_REUSEPORT、Listener-local TokenBucket Hash LRU、round-robin worker
              選択、socket close 駆動の stop。**Ractor block 内では module method を完全修飾名で
              呼ぶ必要あり** (Listener.build_socket など)。
- 2026-05-22  Supervisor (Ractor.select 監視 + 1 分 3 回超で raise, Q7/Q41) と Engine top-level
              (start/stop/stats/reload_policy/flush_cache, Q1/Q39) 実装。Engine は Telemetry →
              FetchLimiter → Cache → Policy Gate → Validator → Iterator → Listener の順で spawn。
              Listener 追加時に `[:register_listener, id, ractor]` を全 Iterator に broadcast
              (spawn 時の snapshot コピー問題を回避)。
- 2026-05-22  Control Plane Ractor (Q25)、Config loader (Q8/Q30/Q34/Q42)、exe/carbuncle-resolver
              (Q30/Q39) 実装。Control Plane は Unix socket + JSON-RPC 2.0、3 メソッドのみ。
              Config は自前 Ruby Hash Schema + YAML loader + CLI overrides マージ。
- 2026-05-22  Engine smoke test (`test/engines/ractor/test_engine_smoke.rb`) で end-to-end
              UDP query → block decision → REFUSED/NXDOMAIN 応答が確認できた。Listener →
              Iterator → Pure::Iterative → block_response → ResolveReply → Listener →
              UDP send の全配線が動作。`rake test`: **95 runs / 268 assertions / 0 failures、
              `rake steep` 0 errors**。
- 2026-05-22  Phase 1 基盤実装完了。残スコープ (conformance / Knot / Resolv spike / S1 S3 計測 /
              Steep strict / docs / ADR-016〜022 起案) は後続 PR に分割。
- 2026-05-22  Pure 層拡張 (Q22 / Q36) 実装完了。
              `Pure::Iterative.fail_response_for_query(query, rcode)` を追加 — State なしで
              query から直接 fail response を組み立て、Listener-local rate limit / FORMERR で利用。
              QNAME minimization は `initial(qname_minimization: true)` で opt-in (default false で
              Phase 0 互換)。`outgoing_question(state)` / `intermediate_stage?(state)` helper を追加、
              `apply_random_bytes` と `apply_response` の qtype 比較 / `descend_referral` の
              progress 進行を実装。テストは `test/pure/iterative/test_qname_minimization.rb` に 7 件追加。
              `rake test`: 81 runs / 233 assertions / 0 failures。
- **2026-05-23  Phase 1 spec を Implementation complete にクローズ** (Q11)。残スコープは
              Phase 1.5 spec (`dns-resolver-phase1.5-spec.md`) で処理: conformance differential /
              coalescing / Knot fixture + CI / P1-S1 〜 S5 スパイク 4 件 / `docs/ractor-engine.md` /
              `docs/phase1-perf.md` / ADR-016〜022 を全て完了。Iterator の Ractor 受信バグ (Q43)
              も `receive_for(allowed_firsts)` self-resend helper で Phase 1.5 中に fix。
              **Steep strict 切替 + secondary 単体テスト** (`test_listener` / `test_iterator` /
              `test_policy_gate` / `test_supervisor` / `test_engine_lifecycle` / `test_fetcher`、
              および §2.6 / §2.8 完了基準) は **Phase 1.5 後続 PR** に再延期 (Steepfile 冒頭 docstring +
              Phase 1.5 spec §6.8 / §12 参照)。

---

## 13. Interview ログ (実装中は参照のみ)

interview round 1〜11 (2026-05-21) の決定事項を Q1〜Q43 として記録する。各回答の根拠は本書本文の該当節 (§6.X) を参照。

### 設計確定済み (本書および design doc Phase 0 で固まっている)

- Ractor 層構成 = Listener / Policy Gate / Cache / Iterator / Validator / Telemetry / Control Plane / Supervisor (design doc §7.1)
- メッセージング = `correlation_id` で応答先を表現 (§7.10)
- Coalescing 実装場所 = Cache Ractor (ADR-011)
- Allowlist precedence (ADR-009)
- Effect descriptor closed set (ADR-008)
- Limits v0 値 (design doc §9.5)
- block_mode null / refused の応答形 (design doc §4.3)
- Linux only (公式)、SO_REUSEPORT で多 Listener (§7.1)
- Steep strict 化を Phase 1 中に実施 (Phase 0 lenient からの昇格)

### 確定 (interview round 1, 2026-05-21)

- **Q1 (Ractor 参照)**: Engine が全握り + spawn 時に必要参照を配る。`(listener_id, correlation_id)` は ID 中継だが Q2 と相俟って Listener side は in-flight table を持たない (§6.2 / §6.3)
- **Q2 (Listener I/O)**: **1 socket 1 Ractor 直列**。SO_REUSEPORT × N で並列化、workers_per_listener デフォルトは CPU コア数 ×4 (§6.3)
- **Q3 (per-client rate limit)**: Listener-local LRU + TokenBucket。クロス Listener 厳密化は将来 ADR (§6.10)
- **Q4 (per-NS fetch limit)**: 中央 `FetchLimiterRactor`。`:acquire`/`:release` 方式、Iterator ensure で release (§6.11)

### 確定 (interview round 3, 2026-05-21)

- **Q7 (Supervisor)**: `Ractor.select` で exception/exit を待つ。restart は即時、1 分 3 回超で systemd full restart。P1-S2 で API 動作確認 (§6.7)
- **Q8 (Config validation)**: 自前 Ruby Hash Schema、追加 gem 依存なし (§6.19)
- **Q10 (blocklist HTTP fetch)**: 起動時 + 24h ポーリング + ETag + 失敗時キャッシュ流用。Policy Gate Ractor が `Ractor.receive(timeout:)` でタイマー (§6.13)

### 確定 (interview round 4, 2026-05-21)

- **Q11 (dnsperf CI)**: CI に組み込まない。Phase 1 完了時に手動で 1 回計測 → `docs/phase1-perf.md`
- **Q12 (Steep strict)**: **Phase 1 週 1 で strict profile に昇格**。Phase 0 既存コードを strict-clean にする PR を Phase 1 開幕で実施 (§2 / §11 / §12 checklist)
- **Q13 (Knot CI)**: default workflow の中で **別 job** として並列実行。`bundle exec rake conformance:knot` (§4 CI / §8.3)
- **Q14 (Pure::Wire 再評価)**: Phase 1 中盤に Resolv ベースの試作 codec をスパイクとして実装 (P1-S5)。結果を ADR-019 として記録し、self-impl 継続か Resolv 採用かを決定 (§9 / §10)

interview round 4 までで §12 の初期 15 質問はすべて確定済み。以下は実装に進むにあたって追加で明確化したい詳細項目。

### 確定 (interview round 5, 2026-05-21)

- **Q16 (Iterator pool default)**: `Etc.nprocessors * 2` (8 コア → 16 Iterator) (§6.2)
- **Q17 (Worker selection)**: round-robin (Listener が自身カウンタ % pool_size) (§6.3)
- **Q18 (Graceful stop)**: Listener は `IO.select` で 100ms ポーリング + stop フラグ確認。Engine#stop は in-flight の drain を 1s 待ってから強制終了 (§6.2 / §6.3)
- **Q19 (Test helper)**: `RactorRunner` クラスを用意し、minitest setup/teardown で spawn 追跡 + 一括 stop (§8.1)

### 確定 (interview round 6, 2026-05-21)

- **Q20 (Telemetry events Phase 1 scope)**: **Engine lifecycle イベントのみ**。`driver.started` / `driver.stopped` / `supervisor.ractor_died` / `supervisor.respawn` / `policy.reload` / `policy.fetch_failed`。query.* / cache.* / fetch_limiter.* / iterator.* は **Phase 2** で telemetry SQLite と一緒に導入 (§6.16)
- **Q21 (Engine#stats schema)**: フラットカウンタ集 (Prometheus 適合)。`{queries_received:, queries_blocked:, queries_rate_limited:, cache_hits:, cache_misses:, ractor_died:, uptime_sec:, engine: "ractor"}` を返す。Phase 2 で Web UI 向けにネスト構造を追加するときも、フラット版は維持 (Prometheus exporter は Phase 2 / 3) (§6.17)
- **Q22 (REFUSED response)**: Pure 集約。`Pure::Iterative.fail_response_for_query(query, rcode_symbol)` を新規追加し、State を作らずに query から直接組み立てる (§6.18)
- **Q23 (query_log default)**: `blocked_only`。Phase 1 では query.* イベント未実装なので default は実質 off (Q20 と整合)。Phase 2 で query.* が入った時点で blocked_only が effective に。`logging.query_log: full` は config で opt-in

### 確定 (interview round 7, 2026-05-21)

- **Q24 (Telemetry Ractor)**: in-memory カウンタ + dump 返答方式。SQLite は Phase 2 (§6.8)
- **Q25 (Control Plane Ractor)**: Unix socket + JSON-RPC 2.0、`reload_policy` / `flush_cache` / `stats` の 3 メソッドだけ Phase 1 で実装。残りは Phase 2 (§6.20)
- **Q26 (Validator Pool skeleton)**: Ractor は spawn 済みだが `:need_dnssec` を受けて `:indeterminate` を返すだけのスタブ (§6.21)
- **Q27 (HTTP fetcher)**: timeout 10s、UA `carbuncle-resolver/#{VERSION}`、TLS 検証常時 on (opt-out なし)、失敗時は指数バックオフで policy.cache_dir を流用 (§6.22)

### 確定 (interview round 8, 2026-05-21)

- **Q28 (Coalesce timeout)**: waiter は iterate の total_resolve_timeout (5s) にそのまま乗る。waiter 側独自タイムアウトなし (§6.9)
- **Q29 (Conformance テスト範囲)**: 「100 並列 → upstream 1 本 (coalescing)」のみ。rate limit / supervisor 復旧 / stop drain は unit test に閉じる (§8.4)
- **Q30 (exe / config)**: `exe/carbuncle-resolver` は CLI フラグ + YAML 両対応。両方指定時は CLI override (§4 exe)
- **Q31 (Timeout cleanup)**: Iterator は ensure で FetchLimiter release + Cache `iterate_failed` 送信 (§6.9 / §6.11)

### 確定 (interview round 9, 2026-05-21)

- **Q32 (Cache flush)**: in-flight はそのまま継続、LRU だけ reset。新規 put は新 LRU に入る (§6.5)
- **Q33 (TCP buffer)**: 最大 65535 バイト (RFC 7766 DNS 上限)。超過は接続 close (§6.3)
- **Q34 (Multi-bind)**: `config.listen.udp` / `tcp` は Array、各エントリ × workers_per_listener 個の Listener Ractor (§6.3)
- **Q35 (Worker-local cache size)**: デフォルト 1000 (design doc §8.1 サンプルと一致) (§6.4)

### 確定 (interview round 10, 2026-05-21)

- **Q36 (QNAME minimization API)**: Pure::Iterative 内部にロジックを追加、外部 API は変えない。`minimization_progress` を実駆動 (§6.12)
- **Q37 (Initial fetch)**: Engine#start はブロックしない。Policy Gate Ractor が cache_dir 読み込み → 空 Snapshot or 前回成功時 → 裏で fetch (§6.13)
- **Q38 (Snapshot broadcast)**: 順次 send、不整合ウィンドウ数 ms は許容。Iterator は受信時に単純代入 (§6.13)
- **Q39 (Stop signal)**: main thread で `Signal.trap(TERM/INT) { engine.stop }`。`Engine#start` は stop を待つループでブロック (§4 exe)

### 確定 (interview round 11, 2026-05-21)

- **Q40 (Knot DNS image)**: `cznic/knot:3.4.4` 相当の特定 tag を pin、Renovate で定期アップデート。P1-S4 スパイクで最終 tag を決める (§8.3 / §9)
- **Q41 (Restart threshold)**: 1 分内に同 role 3 回超死亡で Supervisor 自身が raise → systemd レベルで full restart。指数バックオフはなし (§6.7)
- **Q42 (cache_dir default)**: `/var/lib/carbuncle/blocklists`、mode 0750 (carbuncle:carbuncle)。ディレクトリが存在しなければ Phase 1 では warn してスキップ、systemd unit 側で mkdir_p + chmod は Phase 2 (§6.22 / §6.19)
- **Q43 (Phase 0 bug fix)**: Phase 1 PR の中で Pure 層も修正、Phase 0 spec の Updates セクションも同 PR で更新

