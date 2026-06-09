# dns-resolver Phase 3 spec — FiberEngine

> 状態: **初版ドラフト。** design doc §6 / §10 を基に起案。詳細・曖昧点は `/sorah-spec:review` で詰め、`/sorah-spec:implement` で実装する。Phase 2 (RactorEngine + 家庭内 dogfooding) は継続中だが、純粋層は実証済みのため Phase 3 を並行で開始する。

## 1. ゴール

既に **RactorEngine + 同期リファレンスドライバ (`Reference::SyncDriver`)** で実証済みの純粋層 (`Pure::Iterative` / `Pure::Wire` / `Pure::Policy` / `Pure::Cache`) に対する **2 つ目の Engine = `FiberEngine`** を実装する。

- `async` gem (`Fiber.scheduler`) ベース、**単一プロセス・単一スレッド**。
- 共有データは lock 不要の単純な構造 (`Pure::Cache::LRU` を直接保持、Ractor 越しのメッセージ往復が無い)。
- RactorEngine と **同一の機能セット** (iterative resolution / denylist / telemetry SQLite / Control Plane / blocklist refresh) を提供。
- design doc の位置付け: 「production = Ractor、reference/debug = Fiber」。FiberEngine は RactorEngine の挙動を検証する **独立した 2 つ目の実装**であり (同期ドライバと合わせて conformance を 3 重化)、無理に共通 API を作らず「同じ純粋層を使う 2 つのアプリケーション」とする (design doc §3)。

## 2. 完了基準

1. `engine: fiber` で `exe/carbuncle-resolver` が起動し、UDP/TCP で名前解決を返す。
2. **同一 conformance test が 3 経路 (SyncDriver / FiberEngine / RactorEngine) で green** — 同一 key への同時 N 本クエリで upstream iterative は 1 本だけ (coalescing)、同一クエリ集合で 3 経路の応答が一致 (differential)。
3. FiberEngine が RactorEngine と同一の機能セット: denylist 判定 / telemetry SQLite 書き込み / Control Plane (UDS + JSON-RPC 6 メソッド) / blocklist refresh。
4. `bundle exec rake test` / `standard` / `steep` green (lenient 維持)。
5. **性能比較レポート** (`docs/phase3-perf.md`): RactorEngine vs FiberEngine の QPS / レイテンシ (p50/p99) / CPU 使用率 / RSS を同一負荷で比較。
6. design doc に Phase 3 で起こすべき ADR が反映されている。

完了基準に **載せない** もの:
- DNSSEC 検証 — Phase 4
- DoT / DoH / DoQ — Phase 5
- carbuncle-web 連携の Phase 2.5 側作業 (FiberEngine の Control Plane が同一 contract を話せれば足りる)
- `/metrics` (Prometheus exporter) — **要確認** (Phase 2 spec では「Phase 3」と記載、design doc §10 Phase 3 ブロックには未記載。スコープは §Current Status の Open で確定)

## 3. スコープ

**含む**: `async` gem 依存追加 / `Engines::Fiber::*` 一式 / engine dispatch に `fiber` 追加 / Config schema の `engine` に `fiber` 追加 / 3-way conformance ハーネス / 性能比較レポート。

**含まない**: 純粋層の変更 (既存のまま再利用)、RactorEngine の変更 (必要なら共有コードの抽出のみ)、新しい DNS 機能。

## 4. 成果物一覧

- `Gemfile` — `async` gem 追加 (バージョンは Open)。
- `lib/carbuncle/resolver/engines/fiber/engine.rb` — `Config` を受け取り fiber scheduler を起動。`when "fiber"` の dispatch 先。
- `lib/carbuncle/resolver/engines/fiber/listener.rb` — UDP/TCP listener fiber。`recvfrom` → `task.async { handle_query }`。
- `lib/carbuncle/resolver/engines/fiber/resolver.rb` (or `handle_query`) — `Pure::Iterative` の effect ループを async I/O で駆動 (SyncDriver の `run_state_machine` を async 化したもの)。
- `lib/carbuncle/resolver/engines/fiber/cache.rb` — `Pure::Cache::LRU` を直接保持 + in-flight coalescing (`Async::Condition`)。
- `lib/carbuncle/resolver/engines/fiber/telemetry.rb` — telemetry buffer fiber (既存 `Shared::TelemetryDB` / writer を再利用、SQLite バッチ書き込み)。
- `lib/carbuncle/resolver/engines/fiber/control_plane.rb` — UDS + JSON-RPC fiber (既存ハンドラ/auth を再利用)。
- `exe/carbuncle-resolver` — `when "fiber"` 追加。
- `lib/carbuncle/resolver/shared/config.rb` — `SCHEMA[:engine][:in]` に `"fiber"` 追加。
- `sig/...` — 新クラスの rbs。`rake steep` green 維持。
- `test/engines/fiber/*` — FiberEngine 単体テスト。
- `test/engines/conformance/*` — 3-way (sync/fiber/ractor) differential / coalescing を FiberEngine にも課す (既存 conformance ハーネスを拡張)。
- `docs/phase3-perf.md` — 性能比較レポート。
- `docs/ractor-engine.md` 相当の `docs/fiber-engine.md` (任意)。

## 5. design doc の依存先

- §3 (Engine 抽象 / dispatch)、§6 (FiberEngine 設計: 全体構造 / 並行性プリミティブ / 1 クエリのフロー / メリット・制約・対策)、§5 (effect と coalescing の両 Engine 対応表)、§10 Phase 3。
- §6.3 の `iterate` 擬似コードが実装の骨子 (`Pure::Iterative.next_action` を async I/O で回す)。SyncDriver (`reference/sync_driver.rb`) が事実上の同期版なので、それを async 化する形が最短。

## 6. 実装ガイド (骨子)

- **effect ループ**: SyncDriver の `run_state_machine` と同型。`:query_ns` を `async` な UDP send/recv に、`:cache_lookup`/`:cache_put`/`:delegation_lookup` を単一 Hash/LRU 直アクセスに、`:now`/`:random_bytes` を即時に解決。今セッションで入った効果 (`:delegation_lookup` / `:cache_put` / `:cache_lookup` の internal フラグ) も FiberEngine ドライバで実装する (4 つ目のドライバ。SyncDriver/SmartDriver/Ractor に続く)。
- **coalescing**: 単一スレッドなので in-flight table は Hash + `Async::Condition`。同一 key の 2 本目以降は condition で待ち、1 本目の解決で起こす。RactorEngine の中央 cache_ractor 相当を fiber 内オブジェクトで。
- **キャッシュ**: `Pure::Cache::LRU` を 1 個直接保持 (2 層も wl_cache_flush も不要)。TTL エイジング・NODATA/NXDOMAIN 区別など今セッションの修正は純粋層 (`build_response_from_cache` / `apply_cache_hit(…, now)`) に入っているので FiberEngine からも自動で効く。
- **telemetry / control plane**: 既存 `Shared` / control plane のロジックを再利用し、Ractor の代わりに fiber で駆動。共有コードは必要なら `Shared` へ抽出。

## 7. テスト計画

- FiberEngine 単体 (listener bind / 1 クエリ解決 / blocked / cache hit / NXDOMAIN)。
- **3-way conformance**: 既存 `test/engines/conformance/` の差分テスト (`test_differential` / `test_coalescing`) を FiberEngine にも適用。同一 stub に対し 3 経路の応答 (rcode / answers / TTL) が一致、coalescing は upstream 1 本。
- 既存全テスト + fuzz green。`rake` green。
- 性能比較は別途ベンチ (`docs/phase3-perf.md`)、CI 非組み込み (design doc §10 方針)。

## 8. ADR 候補

- FiberEngine の coalescing 実装 (`Async::Condition` ベース)。
- `async` gem 採用とバージョン固定。
- telemetry/control plane の Ractor/Fiber 共有コード抽出方針。

## Current Status

初版ドラフト。`/sorah-spec:review` でのインタビューを想定。**未決事項 (review で確定):**

1. **`/metrics` (Prometheus exporter)** を Phase 3 に含めるか (Phase 2 spec は Phase 3 と記載、design doc §10 Phase 3 ブロックは未記載)。含める場合 RactorEngine 側にも必要か。
2. **`async` gem のバージョン**と `Fiber.scheduler` の成熟度リスク (design doc リスク表で「Phase 3 着手時に評価、不可ならスケジューラ自作」)。`Async::IO` の API、Ruby 4.0.4 +PRISM (aarch64) での動作確認。
3. **機能パリティの範囲**: telemetry SQLite / Control Plane / blocklist refresh を Phase 3 で完全実装するか、最小 (解決 + denylist) で出して残りを follow-up にするか。
4. **共有コードの抽出方針**: telemetry writer / control plane handler / coalescing を Ractor/Fiber で共有するための `Shared` 抽出範囲。
5. **3-way conformance ハーネス**の具体構成 (既存 `test/engines/conformance/` の拡張点、stub authoritative の共有)。
6. **性能比較レポート**の測定条件 (負荷生成、QPS/p50/p99/CPU/RSS の取り方、Pi 実機 vs 開発機)。
7. design doc に起こす **ADR 番号** (ADR-0xx) の採番。
8. ファイル/クラス命名・`exe` dispatch・Config schema の `engine: fiber` 検証メッセージ等の細部。
