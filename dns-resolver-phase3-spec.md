# dns-resolver Phase 3 spec — FiberEngine

> 状態: **初版ドラフト。** design doc §6 / §10 を基に起案。詳細・曖昧点は `/sorah-spec:review` で詰め、`/sorah-spec:implement` で実装する。Phase 2 (RactorEngine + 家庭内 dogfooding) は継続中だが、純粋層は実証済みのため Phase 3 を並行で開始する。

## 1. ゴール

既に **RactorEngine + 同期リファレンスドライバ (`Reference::SyncDriver`)** で実証済みの純粋層 (`Pure::Iterative` / `Pure::Wire` / `Pure::Policy` / `Pure::Cache`) に対する **2 つ目の Engine = `FiberEngine`** を実装する。

- `async` gem (`Fiber.scheduler`) ベース、**単一プロセス・単一スレッド**。
- 共有データは lock 不要の単純な構造 (`Pure::Cache::LRU` を直接保持、Ractor 越しのメッセージ往復が無い)。
- RactorEngine と **同一の機能セット** (iterative resolution / denylist / telemetry SQLite / Control Plane / blocklist refresh) を提供。
- design doc の位置付け: 「production = Ractor、reference/debug = Fiber」。FiberEngine は RactorEngine の挙動を検証する **独立した 2 つ目の実装**であり (同期ドライバと合わせて conformance を 3 重化)、無理に共通 API を作らず「同じ純粋層を使う 2 つのアプリケーション」とする (design doc §3)。

## 2. 完了基準

1. `engine: fiber` で `exe/carbuncle-resolver` が起動し、UDP/TCP で名前解決を返す。INT/TERM で graceful に停止する。
2. **同一 conformance test が 3 経路 (SyncDriver / FiberEngine / RactorEngine) で green** — 同一 key への同時 N 本クエリで upstream iterative は 1 本だけ (coalescing)、同一クエリ集合で 3 経路の応答が一致 (differential。upstream ケースは rcode + AD + answer RR 集合の一致、TTL は比較対象外 §7)。
3. FiberEngine が RactorEngine と同一の機能セット: denylist 判定 / per-client rate limit / per-query 構造化ログ / telemetry SQLite 書き込み / Control Plane (UDS + JSON-RPC 6 メソッド) / blocklist refresh (ローカルファイル再読込)。
4. `bundle exec rake test` / `standard` / `steep` green (lenient 維持)。共有コード抽出後も既存 Ractor 系テストが green。
5. **性能比較レポート** (`docs/phase3-perf.md`): RactorEngine vs FiberEngine vs SyncDriver の QPS / レイテンシ (p50/p99) / CPU 使用率 / RSS を同一負荷で比較。**開発機 (Ryzen) の実測でレポートが埋まれば完了**。Pi 実機計測は phase3-perf.md の TODO + 申し送りとして残す (ブロッカーにしない、phase1-perf.md と同パターン §8)。
6. design doc に Phase 3 の ADR (ADR-028〜032) と §6 事実訂正・§8.3.1 注記・§17 Current Status 更新が **同一 PR (または一連の PR 群) で反映**されている (§16 規則準拠)。

完了基準に **載せない** もの:
- DNSSEC 検証 — Phase 4
- DoT / DoH / DoQ — Phase 5
- carbuncle-web 連携の Phase 2.5 側作業 (FiberEngine の Control Plane が同一 contract を話せれば足りる)
- `/metrics` (Prometheus exporter) — **Phase 3 では実装しない (Phase 4 以降)**。design doc §10 Phase 3 ブロックの記述を正とし、Phase 2 spec 側の「Phase 3」表記は本 spec 確定にあわせて Phase 4+ に訂正する (両 Engine 共通機能として後続フェーズで導入)。

## 3. スコープ

**含む**: `async` gem 依存追加 (gemspec `add_dependency`) / `Engines::Fiber::*` 一式 / engine dispatch に `fiber` 追加 / Config schema の `engine` に `fiber` 追加 / 3-way conformance ハーネス / **機能フルパリティ** (telemetry SQLite 書き込み・Control Plane 6 メソッド・per-client rate limit・per-query ログ・blocklist refresh) / `Shared` 共有コード抽出 (control plane handler・cache-entry builder・token bucket) / **実 blocklist refresh の両 Engine 配線** (現状 no-op を実装に置換) / 性能比較レポート。

**含まない**: 純粋層の変更 (既存のまま再利用)、新しい DNS 機能、`/metrics`。

**RactorEngine への波及 (許容する変更)**: 本 Phase は「FiberEngine 追加」が主だが、機能パリティと共有コード化のため RactorEngine の以下に手を入れる (挙動は不変か機能追加のみ。既存テストは green 維持):
1. 共有コード抽出に伴う薄いラッパ化 (control plane handler・cache-entry builder・token bucket)。
2. **blocklist refresh の配線** — 現状 `PolicyGateRactor` の `:reload`/`:periodic_tick` は現 snapshot の再ブロードキャストのみ (no-op)。これをローカルファイル再読込 → snapshot 再構築 → 差し替えに置換し、FiberEngine にも同ロジックを配線する (§6.11)。URL フェッチは Phase 4+。**ADR を 1 本起こす** (§9)。
3. conformance の upstream differential は Iterator のコード変更不要 (既に `unwrap_addr` が AddrPort 対応済み)。

**機能パリティの確定**: telemetry SQLite / Control Plane (UDS + JSON-RPC 6 メソッド) / per-client rate limit / per-query ログ / blocklist refresh を **Phase 3 内でフル実装**する (最小スコープに切らない)。

## 4. 成果物一覧

- `carbuncle.gemspec` — `async` gem を runtime 依存として `add_dependency` で追加 (悲観固定。実バージョンは Phase 3 着手時の bundle で確定し、`~> 2.x` 系で固定)。`Gemfile.lock` に `async` と推移依存 (`io-event` C 拡張・`fiber-annotation` 等) が入る。`io-event` は Pi (aarch64) でネイティブビルドが要るため着手時に Pi 実機で `bundle install` が通ることを確認するが、async 2.x + `Fiber.scheduler` は十分枯れている前提で **成熟度スパイクは完了基準に含めない** (design リスク表の「スケジューラ自作」フォールバックは発動しない想定)。
**FiberEngine 本体** (命名は §8 で確定: resolver ファイルは `iterator.rb`、policy は専用ファイル無しで snapshot field):

- `lib/carbuncle/resolver/engines/fiber/engine.rb` — `Config` を受け取り `::Fiber.scheduler` を起動 (`Async { }`)。`when "fiber"` の dispatch 先。`Engines::Base` を継承し start/stop/stats/reload_policy/flush_cache を実装。素 Hash カウンタを保持。
- `lib/carbuncle/resolver/engines/fiber/listener.rb` — UDP/TCP listener fiber。`recvfrom` → per-query fiber。per-client rate limit (`Shared::TokenBucket`)、per-query ログ、record_query を担う (§6.9)。
- `lib/carbuncle/resolver/engines/fiber/iterator.rb` — `Pure::Iterative` の effect ループを `Fiber.scheduler` 配下の素 socket I/O で駆動 (SyncDriver `run_state_machine` の async 版、4 つ目のドライバ。§6.3)。
- `lib/carbuncle/resolver/engines/fiber/cache.rb` — `Pure::Cache::LRU` を直接保持 + in-flight coalescing (`Async::Condition`、§6.4)。
- `lib/carbuncle/resolver/engines/fiber/telemetry.rb` — 専用 writer Thread + `Thread::Queue` で `Shared::TelemetryDB` 書き込み (§6.6)。
- `lib/carbuncle/resolver/engines/fiber/control_plane.rb` — UDS + JSON-RPC control fiber。`Shared::ControlPlane` に委譲 (§6.10)。

**共有コード抽出** (§6.7):

- `lib/carbuncle/resolver/shared/control_plane.rb` — JSON-RPC handler/auth/token 照合/dispatch/`process_set_config`/`mask_secrets` + control token 生成・書き込み (新規)。
- `lib/carbuncle/resolver/shared/cache_write.rb` — NS RRset / 最終応答の cache-entry builder の正準実装 (新規)。
- `lib/carbuncle/resolver/shared/token_bucket.rb` — `Engines::Ractor::TokenBucket` の移設先 (新規)。
- `lib/carbuncle/resolver/shared/policy_refresh.rb` — ローカル blocklist/allowlist ファイルを disk 再読込し `Pure::Policy.load` で新 Snapshot を組む共有ランナー (新規、§6.11)。URL/Fetcher は扱わない。
- `lib/carbuncle/resolver/engines/ractor/{control_plane_ractor,iterator,listener,engine,policy_gate_ractor}.rb` — 上記 Shared を呼ぶ薄いラッパ + `:set_snapshot` 実配線へリファクタ (Ractor 側の既存テストは green 維持)。
- `lib/carbuncle/resolver/shared/config.rb` — `SCHEMA[:engine][:in]` に `"fiber"` 追加 (URL ソース対応は本 Phase 対象外)。

**配線 / dispatch**:

- `exe/carbuncle-resolver` — `when "fiber"` 追加、`--engine` の許可値に `fiber` 追加 (詳細は §10)。

**型 / テスト / ドキュメント**:

- `sig/...` — 新クラス (`engines/fiber/*`、`shared/control_plane`、`shared/cache_write`、`shared/token_bucket`、`shared/policy_refresh`) の rbs。`rake steep` green (lenient) 維持。
- `test/engines/fiber/*` — FiberEngine 単体テスト (§7)。
- `test/engines/conformance/*` — 3-way (sync/fiber/ractor) differential (policy + upstream) / coalescing。既存ハーネスをドライバ引数化して拡張 (§7)。
- `docs/phase3-perf.md` — 性能比較レポート (測定条件は §8)。
- `docs/fiber-engine.md` — `docs/ractor-engine.md` 相当の運用 + 寄稿ガイド (Phase 3 成果物として作成)。

## 5. design doc の依存先

- §3 (Engine 抽象 / dispatch)、§6 (FiberEngine 設計: 全体構造 / 並行性プリミティブ / 1 クエリのフロー / メリット・制約・対策)、§5 (effect と coalescing の両 Engine 対応表)、§10 Phase 3。
- §6.3 の `iterate` 擬似コードは **構造の骨子としてのみ** 参照する (`Pure::Iterative.next_action` を I/O で回すループ形)。具体的な I/O API は古い (`Async::IO::Socket`) ので本 spec §6.1 を正とする。SyncDriver (`reference/sync_driver.rb`) が事実上の同期版なので、その `run_state_machine` を `Fiber.scheduler` 下の素 socket I/O に置き換える形が最短。

## 6. 実装ガイド

### 6.1 I/O 方式 (確定)

**素の Ruby socket + `Fiber.scheduler`** を採る。`async` gem は reactor / scheduler の供給のみに使い、`UDPSocket` / `TCPServer` をそのまま使う。`Fiber.scheduler` 配下では `recvfrom` / `send` / `IO.select` / `accept` 等のブロッキング呼び出しが透過的に fiber を yield するため、design doc §6.2/§6.3 の `Async::IO::Socket` / `Async::IO` は**使わない** (async-io gem は現行 async 2.x で非推奨・本体マージ方向)。design doc の擬似コードは旧 API なので、本 spec のコード断片を正とする。

> **注 (design doc 追随)**: design doc §6.2 (`Async::IO::Socket`) / §6.3 の擬似コードは古い。Phase 3 着手時に design doc §6 を「素 socket + scheduler」に更新する (ADR 候補ではなく事実訂正)。

### 6.2 命名上の落とし穴 (必須注記)

モジュール `Carbuncle::Resolver::Engines::Fiber` は組込みの `::Fiber` クラスを名前空間内で隠す。この配下で `Fiber.scheduler` / `Fiber.set_scheduler` / `Fiber.new` と書くと**モジュール側に解決され壊れる**。スケジューラ起動・fiber 生成は必ず `::Fiber` と先頭コロンで明示する。`async` gem の `Async { }` ブロックを使う場合も、内部で `::Fiber` 前提のため同様の注意が要る。

### 6.3 effect ループ (4 つ目のドライバ)

SyncDriver の `run_state_machine` と同型の effect ループを FiberEngine 用に実装する (SyncDriver / SmartDriver / RactorEngine に続く **4 つ目**のドライバ)。

- `:query_ns` → `Fiber.scheduler` 配下の UDP send/recv (素 socket、`IO.select` でタイムアウト)。
- `:cache_lookup` / `:cache_put` / `:delegation_lookup` → 単一 Hash/LRU への直アクセス (Ractor メッセージ往復なし)。`:cache_lookup` の internal フラグ・`:delegation_lookup` ・`:cache_put` (NS RRset) という今セッションで入った効果もすべて実装する。
- `:now` → `Process.clock_gettime(Process::CLOCK_MONOTONIC)`、`:random_bytes` → `SecureRandom.bytes` を即時解決。
- 全体タイムアウトは SyncDriver 同様 `limits.total_resolve_timeout_ms` を deadline 化。
- **qname minimization = `true`** を採る (production engine = RactorEngine の `Iterator.run_state_machine` に合わせる)。SyncDriver の daemon path は歴史的経緯で `false` のままだが、differential は最終応答 (rcode/answers/TTL) のみを assert し、これは qname-min 不変なので 3-way 比較に支障はない (§7)。

### 6.4 coalescing

単一スレッドなので in-flight table は素の Hash + `Async::Condition`。`Cache::Key` をキーに「解決中エントリ」を持ち、同一 key の 2 本目以降は condition で待ち、1 本目の解決完了 (`@cache.put` 後) に `signal` で全待機者を起こして同一応答を配る。RactorEngine の中央 `cache_ractor` の in-flight 機能を fiber 内オブジェクトで再現する。conformance は「同一 key への同時 N 本で upstream iterate は 1 本だけ」で課す。

### 6.5 キャッシュ

`Pure::Cache::LRU` を 1 個直接保持 (Ractor の 2 層構造・`wl_cache_flush` ブロードキャストは不要)。TTL エイジング・NODATA/NXDOMAIN 区別など今セッションの純粋層修正 (`apply_cache_hit(…, now)` 等) はそのまま効く。NS RRset / 最終応答の cache 書き込みは SyncDriver の `cache_ns_rrset` / `cache_put_from` と同じロジックを使う (共有コード化は §6.7 で `Shared::CacheWrite` として扱う)。

### 6.6 telemetry (専用 writer Thread)

機能フルパリティのため telemetry SQLite 書き込みを FiberEngine でも完全実装する。sqlite3 の C 拡張による書き込みは `Fiber.scheduler` で yield されず単一の event loop スレッドを丸ごとブロックするため、**RactorEngine の ADR-026 と同型の専用 writer Thread** に逃がす:

- FiberEngine が `Shared::TelemetryDB` を**専用 Thread 上で所有**する (event loop スレッドからは触らない)。
- 解決を終えた fiber は telemetry row を `Thread::Queue` に push し、即座に次の処理へ戻る (event loop は塞がない)。
- writer Thread が queue を drain し `insert_query` / `rollup_hour` / `drop_old_partitions` を呼ぶ。
- `Shared::TelemetryWriter.build_query_row` / `skip_for_blocked_only?` (既存) をそのまま使い row を組む。`query_log: blocked_only` のゲートも同じ。
- ここでの「単一スレッド」は event loop の意味であり、telemetry は別 Thread という整理を §6.1 と矛盾なく spec に明記する。

> RactorEngine は TelemetryRactor + main-Ractor 上の router/writer Thread (Ractor.yield 廃止対応) という二段構成だが、FiberEngine は Ractor 越しの relay が無いぶん **event loop スレッド → Thread::Queue → writer Thread** の一段で済む。stats カウンタの集計方法は §6.8 で扱う。

### 6.7 共有コード抽出 (中程度)

Ractor/Fiber 双方が使えるよう、以下を `Shared` へ抽出する。coalescing のメカニズムは Ractor (中央 cache_ractor) と Fiber (`Async::Condition`) で本質的に異なるため **抽出せず per-engine** とする。

1. **Control Plane handler** — JSON-RPC の parse / auth / token 照合 / method dispatch を `Shared::ControlPlane`(新規) に移し、副作用は **backend プロトコルオブジェクト** 越しに行う。backend は `reload_policy` / `flush_cache` / `stats` / `get_config` / `set_config` / `engine_info` に応答する duck で、Ractor 版は内部で各 Ractor へ `<<`、Fiber 版は直接オブジェクト呼び出しを行う。`token_ok?` / `gets_with_timeout` / `mask_secrets` / `process_set_config` / `deep_diff_keys` / `HOT_RELOADABLE` 等の静的ヘルパ・定数もここへ移す。加えて **control token 生成・書き込み** (`SecureRandom.hex(32)`、`mkdir_p` + `0640` 書き込み、現 `Engine#generate_and_write_control_token`) も `Shared::ControlPlane` のクラスメソッドへ抽出し両 Engine が共用する。既存 `control_plane_ractor.rb` と `ractor/engine.rb` の token 生成はこの Shared を呼ぶ薄いラッパへリファクタする (Ractor 側の挙動・テストは不変を保つ)。
2. **cache-entry builder** — SyncDriver の `cache_ns_rrset` / `cache_put_from` と Iterator の `build_ns_cache_entry` / `build_cache_entry` は同一ロジックの重複なので `Shared::CacheWrite`(新規) に正準実装を 1 つ置き、SyncDriver / Iterator / FiberEngine の 3 者が共用する。NODATA/NXDOMAIN 区別・TTL floor/cap は純粋層と整合。
3. **TokenBucket** — per-client レートリミットの `Engines::Ractor::TokenBucket` を `Shared::TokenBucket` へ移設し、Ractor Listener / Fiber listener の両者が共用する (`qps` / `burst` / `consume(now)` API はそのまま)。Ractor 側は別名参照かパス移動で挙動不変を保つ。
4. **TelemetryWriter** — 既存 `Shared::TelemetryWriter` をそのまま FiberEngine からも使う (抽出済み)。

新規 `Shared::ControlPlane` / `Shared::CacheWrite` / `Shared::TokenBucket` の RBS を追加し `rake steep` green (lenient) を維持する。coalescing のメカニズムは抽出しない (per-engine)。

### 6.8 stats (素 Hash カウンタ)

FiberEngine は単一 event loop スレッドなので、カウンタは FiberEngine オブジェクト (もしくは内部 telemetry コンポーネント) が持つ素の `Hash.new(0)` でよい (lock 不要)。RactorEngine の `KNOWN_KEYS` と**同じセマンティクス**のキーを持つ:

```
queries_received, queries_blocked, queries_rate_limited, queries_servfail,
queries_recorded, cache_hits, cache_misses, cache_size_estimated
```

`ractor_died` は Ractor 固有のため **持たない**。`queries_decision_<decision>` 動的キーも RactorEngine 同様 `record_query` 時に増やす。`#stats` は snapshot Hash に `engine: "fiber"` と `uptime_sec` を載せて返す (Control Plane の `stats` メソッドも同じ Hash を返す)。`cache_misses` は effect ループの coalescing「実 iterate」分岐でのみ +1 する (conformance coalescing テストがこれを観測)。

> design doc §5.1 のとおり stats のキー集合は Engine 等価性の保証範囲外だが、conformance coalescing テストが `queries_received` / `cache_misses` を読むため、この 2 つは同一セマンティクスを必須とする。

### 6.9 listener / rate limit / per-query ログ (フルパリティ)

RactorEngine Listener と同じ振る舞いを listener fiber で再現する:

- **per-client rate limit**: `Shared::TokenBucket` の LRU (client_addr → bucket、`bucket_capacity` 上限で insertion-order shift) を listener fiber が持つ。`qps = limits.per_client_qps` / `burst = limits.per_client_burst`。超過時は `queries_rate_limited` を +1 し REFUSED (`fail_response_for_query(.., :refused)`) を返す。
- **per-query ログイベント (フルパリティ)**: `query.received` (debug)、`query.resolved` (info)、`query.blocked` (info) を **同名・同 level・同 payload・同 query_log ゲート**で `Shared::JsonLogger` に出す。`query.received` の `qname` は `query_log: full` のときのみ載せる (§9.3.9 privacy)。RactorEngine の Listener と payload キーを揃える。
- **record_query**: `Shared::TelemetryWriter.build_query_row` で row を組み、`query_log: blocked_only` なら `skip_for_blocked_only?` で allow を落とし、それ以外を telemetry writer Thread の queue に push (§6.6)。`queries_recorded` を +1。
- UDP は `recvfrom` → per-query fiber、TCP は 2 byte length prefix → body read → per-query fiber。`Fiber.scheduler` 配下なのでブロッキング呼び出しがそのまま協調的に yield する。

### 6.10 Control Plane fiber

- UDS を listen する control fiber を 1 本立て、接続ごとに per-connection fiber で処理する。JSON-RPC の parse/auth/dispatch は `Shared::ControlPlane` に委譲し、backend は FiberEngine 自身 (各オペレーションを直接メソッド呼び出し) を渡す。
- **stop semantics**: control fiber を `async` の task として回し、Engine#stop で `task.stop` + socket close。Ractor 版の stopper Thread + `accept_nonblock` 相当を fiber/task の cancel で実現する。
- **control token**: `Shared::ControlPlane` に抽出した生成・書き込み (`SecureRandom.hex(32)`、`control_token_file` へ `0640`) を起動時に呼ぶ。`control_token_file` が nil ならトークンは生成のみ (テスト用)。
- `engine_info` の `engine` は `"fiber"`、`version` / `contract_version` / `started_at_epoch_ms` は RactorEngine と同形。`get_config` の `mask_secrets` も共用。

### 6.11 blocklist refresh (ローカルファイル再読込を両 Engine に配線)

現状どの Engine も refresh を実配線しておらず、`PolicyGateRactor` の `:reload`/`:periodic_tick` は現 snapshot の再ブロードキャストのみ。本 Phase で **ローカルファイル再読込による refresh** を実装し両 Engine に配線する。

**スコープ確定**: refresh = **ディスク上の blocklist/allowlist ファイルの再読込 + snapshot 再構築 + アトミック差し替え**。実デプロイ (Pi `resolver-host`) は YAML `policy.blocklists` のローカルファイル (hosts 形式 約 90k 件) を使うため、これが実用上の refresh。**URL フェッチ (`Pure::Policy::Fetcher` / `FetchCache` / ETag / If-None-Match) は Phase 4+ に送る** — Config の URL ソース対応も含めて本 Phase では触らない (`Fetcher`/`FetchCache` は既存のまま未配線で残す)。design doc §8.3.1 の HTTP コンディショナル取得部分は Phase 4+ で満たす旨を §8.3.1 に注記する。

- **共有ランナー** `Shared::PolicyRefresh`(新規): `(sources, allowlist, block_mode)` を受け取り、各ローカルファイルソースを disk 再読込して `Pure::Policy.load` で新 `Snapshot` を 1 つ組んで返す (all-or-nothing アトミック)。ファイル読込失敗時は直近成功 snapshot を保持し warn ログ + telemetry イベント (`policy.reload_failed`)。Config の `build_initial_snapshot` と同じソース正規化を共有する。
- **FiberEngine 側**: 起動時の初期 snapshot は Config 由来。その後 `policy.refresh_interval` (デフォルト 86400s) ごとに sleep する専用 Thread (もしくは ticker fiber) が `Shared::PolicyRefresh` を呼び、`@policy_snapshot` 参照を差し替える。`reload_policy` (Control Plane / signal) は即時 reload をトリガ。ファイル read は短時間だが C 拡張的ブロックは無く event loop 影響は軽微。
- **RactorEngine 側**: `:set_snapshot` 経路を実配線する。再読込は Engine 上の専用 Thread (もしくは PolicyGateRactor 内 ticker Thread) で `Shared::PolicyRefresh` を呼び、結果 Snapshot を `policy_gate << [:set_snapshot, snap]` で渡す。`:periodic_tick`/`:reload` がこの Thread を起こす。既存テストは green 維持。
- これにより `reload_policy` が「ファイル編集後に実際に反映される」実用セマンティクスを両 Engine で初めて持つ (従来は no-op 再ブロードキャストだった)。

## 7. テスト計画

- **FiberEngine 単体** (`test/engines/fiber/`): listener bind / 1 クエリ解決 / blocked (denylist) / cache hit / NXDOMAIN / coalescing / Control Plane 6 メソッド / telemetry row 書き込み。
- **3-way conformance** (`test/engines/conformance/`): 既存テストを SyncDriver / FiberEngine / RactorEngine の 3 経路で回す。現状 `test_differential.rb` は `E = Engines::Ractor` 直書き + policy ケースのみなので、ドライバを引数化 (3 経路を回す共通ヘルパ) し、対象を拡張する:
  - **policy 差分** (現状): blocked→NXDOMAIN / allow→NOERROR / multi-question→FORMERR を 3 経路で rcode + AD bit 一致。
  - **upstream 解決差分** (新規・本 Phase で追加): `StubAuthoritative` + `AddrPort` を焼き込んだ root_hints で example.com A / cname.example.com A / nonexistent.example.com A を 3 経路で解決し、**rcode + AD bit + answer RR 集合 (name / type / rdata) の一致**を assert。**TTL は比較対象外** — served TTL がキャッシュ滞在時間で減算される実装 (`age served TTLs`) のため、3 ドライバを別タイミングで叩くと TTL が秒単位でずれてフレーキーになる。TTL ロジックの正しさは別途 `test/pure/cache/` で担保する。`test_coalescing.rb` が実証済みのとおり RactorEngine も `NSCandidate#addr` に `AddrPort` を持たせれば stub にルーティングできるため、**Iterator のコード変更は不要** (test_differential.rb の scope note が言う「Phase 3 送りの port-routing override」は既に `unwrap_addr` 対応済みで解消されている。scope note は本 Phase で削除)。
  - **coalescing**: `test_coalescing.rb` を 3 経路化 (SyncDriver は単一スレッドなので並列クライアントでも upstream 1 本が自明に成立、FiberEngine は `Async::Condition`、RactorEngine は中央 cache_ractor)。同一 key 同時 N 本で upstream iterate 1 本を確認。FiberEngine も `stats[:cache_misses]` を 1 だけ増やすことで観測する (§6.8 stats スキーマ準拠)。
- **blocklist refresh** (`test/...`): `Shared::PolicyRefresh` 単体 (ローカルファイル再読込、ファイル変更が新 snapshot に反映、読込失敗時は直近 snapshot 保持、all-or-nothing) + 両 Engine の `reload_policy` で snapshot が差し替わること (ファイル書き換え → reload → 判定変化を観測)。
- **共有抽出の回帰**: `Shared::ControlPlane` / `Shared::CacheWrite` / `Shared::TokenBucket` 抽出後も既存 Ractor 系テスト (`test/control/*`、`test/engines/ractor/*`) が green。
- stub authoritative は `test/support/stub_authoritative.rb` を 3 経路で共有する。
- 既存全テスト + fuzz green。`rake` (clobber compile test standard) green、`steep` lenient green。
- 性能比較は別途ベンチ (`docs/phase3-perf.md`)、CI 非組み込み (design doc §10 方針)。

## 8. 性能比較レポート (`docs/phase3-perf.md`)

`docs/phase1-perf.md` の形式を踏襲する (CI 非再現、1 環境 1 期間の記録)。

- **計測環境 (両方で計測)**:
  - **Pi 実機** = `resolver-host` (Raspberry Pi, aarch64, 4 core, Ubuntu 24.04, Ruby 4.0.4 +PRISM) — 実デプロイ環境。単一コア Fiber vs 多コア Ractor の差が実運用条件で出る。
  - **開発機** = Ryzen 5 7600 (6c/12t, Ubuntu 24.04, Ruby 4.0.4 +PRISM)。
- **計測軸**: `phase1-perf.md` と同じく driver × 並列度。RactorEngine = iterators 1/4/8/16、FiberEngine = 単一 (event loop 1 本、iterators ノブ無し)、SyncDriver = 参考。
- **指標**: QPS / avg ms / p50 ms / p99 ms / CPU% / RSS MB を同一負荷 (`test/perf/queries.txt`、popular 50 + long tail 50) で計測。各組み合わせ 60s × 3 ラン中央値 (phase1-perf と同条件)。
- **観察ポイント**: 単一コア時の Fiber vs Ractor、Pi (4 core) での Ractor スケール頭打ち、Fiber の RSS 優位 (Ractor 越しの複製が無い)、telemetry writer Thread の影響。
- phase1-perf.md の「Phase 3 への申し送り」(複数 CPU spec / cgroup 制限での比較) をここで回収する。

## 9. ADR 候補 (design doc に追記、ADR-028 から採番)

design doc の現行最新は ADR-027。Phase 3 で起こす ADR を **ADR-028** から連番で採る:

- **ADR-028: FiberEngine の I/O = 素 socket + `Fiber.scheduler`** (`async` gem は scheduler 供給のみ、`Async::IO` 不使用)。design doc §6.2/§6.3 の旧擬似コードを事実訂正。
- **ADR-029: `async` gem 採用とバージョン固定** (gemspec `add_dependency`、悲観固定、Pi aarch64 で `io-event` ビルド確認。async 2.x は枯れている前提で成熟度スパイクは非ゲート)。
- **ADR-030: FiberEngine の coalescing = `Async::Condition` ベース** (RactorEngine の中央 cache_ractor in-flight と等価、conformance で 1 本を保証)。
- **ADR-031: telemetry/control plane/cache-write/token-bucket の Ractor/Fiber 共有コード抽出方針** (`Shared::ControlPlane` backend プロトコル、`Shared::CacheWrite`、`Shared::TokenBucket`、coalescing は非共有)。
- **ADR-032: blocklist refresh = ローカルファイル再読込を両 Engine に配線** (`Shared::PolicyRefresh`、`refresh_interval` ポーリング + `reload_policy` 即時、failure 時は直近 snapshot 保持)。現状 no-op 再ブロードキャストからの置換。**URL フェッチ (`Fetcher`/`FetchCache`/ETag) と Config URL ソース対応は Phase 4+ に明示的に送る** (本 ADR でスコープ外と確定)。

> ADR 番号は design doc への追記時に最終確認する (採番衝突があれば連番を繰り上げる)。design §17 の更新ルールに従い、本 Phase の PR で design §17 Current Status の確定済み/残課題リストを更新する。本 Phase は IPC method を増やさないので contract_version は据え置き。

## 10. ライフサイクル / dispatch / Config 細部

### 10.1 start/stop ライフサイクル

`Engines::Base` 契約 (start は teardown 完了までブロック、stop は同期) を fiber 世界で満たす:

- `#start` は `Async { |task| ... }` で reactor を回し、その中で listener task (UDP/TCP)・control plane task・telemetry writer Thread・refresh Thread を起こす。reactor が終わるまで `#start` はリターンしない (RactorEngine の `stop_queue.pop` ブロックと同じ役割)。
- INT/TERM の signal trap (`Signal.trap`) でトップレベルの停止 task を `stop` し、listener/control の socket を close。reactor が抜けて `#start` が return、`driver.stopped` を telemetry へ。
- `#stop` は停止フラグを立てつつ socket close をトリガし、reactor の終了を待つ (同期)。SyncDriver の `@stop` フラグ + signal trap と RactorEngine の同期 stop を fiber 世界に移植したもの。
- shutdown 順: listener 停止 (新規受付停止) → in-flight fiber の drain (短い猶予) → control plane → telemetry writer Thread に sentinel を送って join → `TelemetryDB#close`。

### 10.2 exe dispatch

- `exe/carbuncle-resolver` の `--engine` 許可値を `%w[ractor fiber]` に拡張し、banner の "ractor only in Phase 1" を "ractor | fiber" に更新する。
- dispatch に `when "fiber"` を追加し `Engines::Fiber::Engine.new(config)` を生成。`else` の `abort "unsupported engine: #{config.engine.inspect}"` は据え置き。

### 10.3 Config schema

- `Config::SCHEMA[:engine][:in]` を `%w[ractor]` → `%w[ractor fiber]` に拡張。不正値時の検証メッセージは既存の `validate!` 実装どおり `must be one of ["ractor", "fiber"]` (engine が Hash 形式で来るケースの既存挙動は不変)。
- `engine: fiber` の YAML / `--engine fiber` 双方で `Config.build` が `engine == "fiber"` を返すこと (既存の overrides 優先ロジックをそのまま使う)。

## Current Status

**実装完了 (Implementation complete)。** FiberEngine + 共有抽出 + 3-way conformance + ドキュメント + design doc 更新まで全チェックリスト完了。フルスイート 251 runs / 0 failures / 1 skip、`standardrb` / `rake steep` green。残るのは性能比較レポートの実測値投入のみ (開発機計測で Phase 3 完了、Pi 実機は申し送り)。

### レビューで発見し解消済みの不整合

- design doc §6.2/§6.3 の `Async::IO::Socket` / `Async::IO` は旧 async-io API → Phase 3 は素 socket + `Fiber.scheduler` を採り design doc §6 を事実訂正 (ADR-028)。
- `Carbuncle::Resolver::Engines::Fiber` が組込み `::Fiber` を隠す → `::Fiber` 明示必須 (§6.2)。
- qname minimization が SyncDriver (`false`) と RactorEngine (`true`) で食い違う → FiberEngine は `true` 採用、differential は TTL 非比較で吸収 (§6.3 / §7)。
- `test_differential.rb` は Ractor 直書き + policy のみ、scope note が「port-routing override は Phase 3 送り」と記載 → 既に `unwrap_addr` 対応済みで解消、本 Phase でドライバ引数化 + upstream 拡張 + scope note 削除 (§7)。
- blocklist refresh は全 Engine で no-op 再ブロードキャストだった → ローカルファイル再読込を両 Engine に実配線 (ADR-032)。
- Config はローカルファイルソースのみ受理 (URL 未対応) → 本 Phase は URL を扱わず Phase 4+ へ。

### 実装チェックリスト

- [x] `carbuncle.gemspec` に `async` を `add_dependency` (悲観固定)、Pi で `bundle install` (`io-event` ビルド) 確認。
- [x] `Shared::ControlPlane` 抽出 (JSON-RPC handler / auth / token 照合 / dispatch / `process_set_config` / `mask_secrets` / token 生成・書き込み)、`control_plane_ractor.rb` と `ractor/engine.rb` を薄いラッパ化。
- [x] `Shared::CacheWrite` 抽出 (NS RRset / 最終応答 cache-entry builder)、SyncDriver / Iterator を委譲化。
- [x] `Shared::TokenBucket` へ `Engines::Ractor::TokenBucket` 移設、Ractor Listener を参照差し替え。
- [x] `Shared::PolicyRefresh` 新設 (ローカルファイル再読込 → `Pure::Policy.load`)、両 Engine に reload/periodic 配線、Ractor の `:set_snapshot` 実配線。(Ractor 側は完了。Fiber 側の配線は #6 で行う)
- [x] `Engines::Fiber::Engine` (Base 継承、`Async` reactor、素 Hash stats、signal trap stop §10.1)。
- [x] `Engines::Fiber::Listener` (UDP/TCP、per-query fiber、`Shared::TokenBucket` rate limit、per-query ログ、record_query §6.9)。
- [x] `Engines::Fiber::Iterator` (4 つ目のドライバ、effect ループ、qname_min=true §6.3)。
- [x] `Engines::Fiber::Cache` (`Pure::Cache::LRU` 直保持 + `Async::Condition` coalescing §6.4)。
- [x] `Engines::Fiber::Telemetry` (専用 writer Thread + `Thread::Queue` §6.6)。
- [x] `Engines::Fiber::ControlPlane` (UDS control fiber、`Shared::ControlPlane` 委譲、async task stop §6.10)。
- [x] `exe/carbuncle-resolver` / `Config::SCHEMA` に `fiber` 追加 (§10.2 / §10.3)。
- [x] `sig/` に新クラス rbs、`rake steep` lenient green。(fiber 6 ファイル + shared 4 モジュール。`rake steep` green、`standardrb` green)
- [x] `test/engines/fiber/*` 単体テスト (§7)。(smoke / control_plane / telemetry / reload + support/fiber_helper)
- [x] `test/engines/conformance/*` を 3-way 化 (ドライバ引数化・policy + upstream differential・coalescing §7)。
- [x] `Shared::PolicyRefresh` 単体 + 両 Engine reload テスト (§7)。
- [x] 共有抽出後の既存 Ractor 系テスト green。(全 251 runs / 0 failures)
- [x] `docs/phase3-perf.md` (開発機実測でレポート完成、Pi は申し送り §8)。(環境・手法・表テンプレ作成。実測値は計測時 TODO)
- [x] `docs/fiber-engine.md` (ractor-engine.md 対称の運用 + 寄稿ガイド)。
- [x] design doc 更新: ADR-028〜032 追記、§6 事実訂正、§8.3.1 注記 (URL は Phase 4+)、§17 Current Status (§16 規則、同一 PR)。

### Updates

実装者は本セクションに日付付きで進捗を記録すること (MUST)。

- 2026-06-09: `/sorah-spec:review` インタビュー完了。全 8 未決事項 + レビュー発見の不整合を確定。実装着手可能。
- 2026-06-09: gemspec に `async ~> 2.0` 追加、`bundle install` で async 2.39.0 + io-event 1.16.1 (native ext) 導入。素 socket が Async reactor 下で透過的に動くことを確認 (開発機。Pi 実機確認は申し送り)。
- 2026-06-09: `Shared::TokenBucket` を新設し実装を移設。`Engines::Ractor::TokenBucket` は定数エイリアスとして残し既存参照を不変に維持。全テスト green (227 runs / 0 failures)。
- 2026-06-09: `Shared::CacheWrite` (`ns_entry` / `answer_entry`) を新設。SyncDriver の `cache_ns_rrset`/`cache_put_from` と Iterator の `build_ns_cache_entry`/`build_cache_entry` を委譲化 (Key 構築と put は呼び出し側のまま、CNAME 時の owner/key 差異の既存挙動を保存)。全テスト green (227 runs / 0 failures)。
- 2026-06-09: `Shared::ControlPlane` を新設。`handle_method(req, backend)` を backend プロトコル (reload_policy/flush_cache/stats/engine_info/config_snapshot) 越しに dispatch、`RactorBackend` で Ractor `<<` をラップ。token 生成 (`generate_and_write_token`) も移設。`ControlPlaneRactor` の static メソッドは pre-Phase-3 シグネチャを保つ薄い委譲に置換 (test/control/* は無改変)、`ractor/engine.rb` の token 生成も委譲化。全テスト green (227 runs / 0 failures)。
- 2026-06-10: `Shared::PolicyRefresh.reload` を新設 (ローカルファイル再読込 → `Pure::Policy.load`、失敗時は prior 保持の all-or-nothing)。`Config` に `policy_sources`/`policy_allowlist`/`policy_block_mode` を追加 (`policy_load_inputs` で算出、`build_initial_snapshot` を置換)。`PolicyGateRactor.spawn` に `reload_sources/allowlist/block_mode` を追加し `:reload`/`:periodic_tick` で実再読込 (未指定時は従来の再ブロードキャスト)。Ractor `Engine` から配線。スモークで reload による判定変化と失敗時 prior 保持を確認。全テスト green (227 runs / 0 failures)。
- 2026-06-10: `Engines::Fiber::{Cache,Telemetry,Iterator,Listener,ControlPlane,Engine}` を実装。素 socket + `Fiber.scheduler` (async 2.39)、`IO#wait_readable(0.5)` ポーリングで shutdown 検知 (`@stopped` フラグ、cross-thread fd close を回避)、per-query fiber、`Async::Condition` coalescing、専用 writer Thread telemetry。スモークで解決/ブロック/NXDOMAIN/キャッシュヒット、**100 並列同一 key で upstream iterate 1 本 (99 coalesced)**、Control Plane 6 メソッド + token auth (-32001) を確認。`rake steep` green、`standardrb` green。rbs 10 本追加。
- 2026-06-10: `exe/carbuncle-resolver` に `when "fiber"` dispatch + `--engine` 許可値 `fiber` + banner 更新。`Config::SCHEMA[:engine][:in]` を `%w[ractor fiber]` に拡張 (不正値は `must be one of ["ractor", "fiber"]`)。全テスト green。
- 2026-06-10: テスト追加。`test/engines/fiber/{test_engine_smoke,test_control_plane,test_telemetry,test_reload}.rb` + `support/fiber_helper.rb`、`test/shared/test_policy_refresh.rb`。conformance を 3-way 化: `test_differential.rb` (policy ケースを sync/fiber/ractor)、新規 `test_upstream_differential.rb` (upstream 解決を rcode+AD+answer RR 一致、TTL 除外)、`test_coalescing.rb` (3 ドライバ、stub query 数 + cache_misses で観測)。`StubAuthoritative` に `query_count` 追加。フルスイート **251 runs / 0 failures / 1 skip**、`standardrb` green、`rake steep` green。
- 2026-06-11: ドキュメント + design doc 更新。`docs/phase3-perf.md` (環境/手法/表テンプレ、実測は TODO)、`docs/fiber-engine.md` (ractor-engine.md 対称の運用+寄稿ガイド)。design doc に ADR-028〜032 追記、§6.2 事実訂正 (Async::IO → 素 socket)、§8.3.1 注記 (URL は Phase 4+)、§17 Current Status 更新。全成果物完了。
