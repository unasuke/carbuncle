# Carbuncle FiberEngine — 運用 + 寄稿ガイド

Phase 3 spec §4 — FiberEngine の運用者向け解説と寄稿者向けドキュメントを
1 ファイルに 2 部構成でまとめたもの。`docs/ractor-engine.md` と対称。

## 読者

- **運用者** (家庭内 / 小規模 LAN で carbuncle を Fiber で立てたい人): Part I (§1〜§4) を読む
- **寄稿者** (FiberEngine のコードに手を入れる人): §1〜§4 を読んだ上で Part II (§5〜§8) も読む

FiberEngine は RactorEngine と **同じ純粋層を使う 2 つ目のアプリケーション**
であり、設計 doc の位置づけでは「production = Ractor、reference/debug = Fiber」。
単一プロセス・単一 event-loop スレッドで実装が単純なため、resolver ロジックの
デバッグや RactorEngine の挙動検証 (conformance の 3 重化) に向く。

---

# Part I: 運用

## §1 動作環境

- **公式サポート**: Linux のみ (Ubuntu LTS / Debian stable)
- **Ruby**: 4.0.x 以上 (+PRISM 推奨)
- **依存**: `async` gem (`Fiber.scheduler` 実装) + `io-event` (C 拡張)。aarch64
  (Raspberry Pi) でも native build が通る (Phase 3 着手時に `resolver-host` で確認)
- FiberEngine は **単一コア**しか使わない。多コアを使い切りたい本番は
  RactorEngine を選ぶ (`--engine ractor`)

起動:

```sh
carbuncle-resolver --engine fiber --listen 127.0.0.1:5353
# または config の engine: fiber
```

## §2 sizing 推奨値

FiberEngine には RactorEngine の `iterator_count` / `workers_per_listener` に
相当するノブが **無い** (event loop は 1 本、クエリごとに fiber を spawn する)。
効くのは主にキャッシュとリミットだけ:

| 設定キー | デフォルト | 備考 |
|----------|-----------|------|
| `cache.max_entries` | 100,000 | 家庭内なら default で十分 |
| `limits.per_client_qps` / `per_client_burst` | Limits v0 | per-client rate limit (Ractor と共有の TokenBucket) |
| `policy.refresh_interval` | 86,400 (24h) | ローカル blocklist の再読込間隔 |

単一コア飽和が見えてきたら本番は RactorEngine へ切り替える (両者は同じ wire 応答を
返すことを conformance で保証している)。CPU heavy な処理 (将来の DNSSEC 検証) が
1 つの fiber をブロックすると event loop 全体が止まる点に注意 (design §6.5)。

## §3 systemd / journalctl

RactorEngine と同じ unit を `--engine fiber` で使える (Phase 2 同梱予定の unit を
流用)。ログは JSON 構造化・stdout、journald で絞れる。`logging.level` の切替
(info / debug / warn / error) は config で。本番 default は `info`。

```
sudo journalctl -u carbuncle-resolver -f
```

## §4 トラブルシュート

### event loop が固まった系

- まず `Engine#stats` を Control Plane 越しに見て counter が止まっていないか確認:
  ```sh
  echo '{"jsonrpc":"2.0","method":"stats","id":1}' | socat - UNIX-CONNECT:/run/carbuncle/control.sock
  ```
- FiberEngine は単一スレッドなので、1 つの fiber が **yield しない CPU heavy な
  処理**でブロックすると全体が止まる。`iterator.unexpected_error` を
  `journalctl ... | grep error` で拾う
- telemetry SQLite 書き込みは別 Thread (writer Thread) に逃がしてあるので event
  loop は塞がない。SQLite が詰まると `[fiber telemetry writer]` の warn が stderr に出る

### SERVFAIL が増えた

- `Engine#stats` の `queries_servfail` を観察
- 上流到達不可: `dig` で直接上流に届くか確認
- cache hit ratio: `cache_hits` / `cache_misses` を観察 (coalescing が効くと同一 key
  高並列でも `cache_misses` はほぼ増えない)

### blocklist の更新が反映されない

- Control Plane に reload_policy を投げる (ローカルファイルを再読込する):
  ```sh
  echo '{"jsonrpc":"2.0","method":"reload_policy","id":1}' | socat - UNIX-CONNECT:/run/carbuncle/control.sock
  ```
- `policy.reloaded` / `policy.reload_failed` event が JSON ログに出ているか確認
- **URL からの取得は Phase 3 ではまだ未対応** (ローカルファイル再読込のみ。
  ADR-032 / Phase 4+ で URL フェッチを配線予定)

---

# Part II: 寄稿

## §5 設計概要

FiberEngine も **純粋層 (Pure) と並行性層 (Engine) の分離** を貫く:

- **Pure 層** (`lib/carbuncle/resolver/pure/`): RactorEngine と完全に同じものを再利用
- **Engines::Fiber 層** (`lib/carbuncle/resolver/engines/fiber/`): Pure 層を
  `Fiber.scheduler` 配下で駆動する I/O / 並行性プリミティブ

コンポーネント (design §6.1):

```
Process (1 thread, async reactor / Fiber.scheduler)
├─ Listener fibers (UDP / TCP、クエリごとに per-query fiber を spawn)
├─ Iterator       (Pure::Iterative の effect ループ = 4 つ目のドライバ)
├─ Cache          (単一 Pure::Cache::LRU + Async::Condition coalescing)
├─ Telemetry      (専用 writer Thread + Thread::Queue で SQLite)
└─ Control Plane fiber (UDS + JSON-RPC、Shared::ControlPlane へ委譲)
```

設計の詳細は `dns-resolver-design.md` §3 / §6、`dns-resolver-phase3-spec.md` §6。

## §6 FiberEngine の罠

### `Fiber` という名前は組込み `::Fiber` を隠す

モジュール `Carbuncle::Resolver::Engines::Fiber` の配下で `Fiber.scheduler` /
`Fiber.new` と書くと **モジュール側に解決されて壊れる**。組込みを参照するときは
必ず `::Fiber` と書く。実装では `async` gem の `Async { }` を使うのでこの罠を
踏みにくいが、覚えておくこと (spec §6.2)。

### 素の socket を `Fiber.scheduler` 配下で使う (Async::IO は使わない)

design doc §6.2/§6.3 の擬似コードは旧 `async-io` gem の `Async::IO::Socket` を
使っているが、現行 async 2.x では非推奨。FiberEngine は **素の `UDPSocket` /
`TCPServer`** を使い、scheduler が `recvfrom` / `IO#wait_readable` /
`accept` を透過的に yield する (ADR-028)。ブロッキング呼び出しがそのまま協調的
に動くので、特別な I/O ラッパは要らない。

```ruby
# OK: scheduler が wait_readable で yield する
return nil unless sock.wait_readable(timeout)
data, = sock.recvfrom(4096)
```

### shutdown は `@stopped` フラグ + ポーリング (cross-thread fd close を避ける)

listener / control / refresh の各ループは `IO#wait_readable(0.5)` /
`sleep 1` でポーリングしつつ `@engine.stopped?` を毎回チェックする。`#stop` は
**フラグを立てるだけ**で、socket は各 fiber が自分の ensure で閉じる。別スレッド
から reactor が握っている fd を close すると io-event の epoll を不正に起こす
おそれがあるため、cross-thread の fd close は意図的に避けている (spec §10.1)。

### coalescing は `Async::Condition`

`Fiber::Cache#lookup` が `[:hit, entry]` / `[:wait, cond]` / `[:iterate]` を返す。
単一スレッドなので `lookup` (get-miss → in-flight 登録) は await を挟まず
race-free。先頭クエリ (leader) が `[:iterate]` を得て解決し、`resolve(key, entry)`
で `cond.signal([:resolved, entry])` して待機 fiber を全員起こす。失敗時は
`fail(key)` で `[:failed]` を配る。RactorEngine の中央 CacheRactor の in-flight
table と等価 (ADR-030)。

## §7 共有コードの規約 (Ractor と Fiber)

Phase 3 で Ractor/Fiber 双方が使うコードを `Shared` に抽出した (ADR-031):

- `Shared::ControlPlane` — JSON-RPC handler / auth / dispatch / token 生成。
  副作用は **backend プロトコルオブジェクト** (`reload_policy` / `flush_cache` /
  `stats` / `engine_info` / `config_snapshot`) 越しに行う。Ractor 版は
  `RactorBackend` (Ractor へ `<<`)、Fiber 版は `ControlPlane::Backend` (engine を
  直接呼ぶ)
- `Shared::CacheWrite` — NS RRset / 最終応答の cache-entry builder (SyncDriver /
  Iterator / FiberEngine 共通)
- `Shared::TokenBucket` — per-client rate limit (旧 `Engines::Ractor::TokenBucket`)
- `Shared::PolicyRefresh` — ローカルファイル再読込で snapshot 再構築

新しい共有ロジックを足すときは「Engine 固有の副作用は backend / 引数で渡し、純粋な
計算だけ `Shared` に置く」方針を守る。`coalescing` のメカニズムは Ractor (中央
Ractor) と Fiber (`Async::Condition`) で本質的に違うので **共有しない**。

## §8 デバッグ / テスト

### per-query ログ

`logging.level = debug` で `query.received`、`info` で `query.resolved` /
`query.blocked` が JSON ログに出る (RactorEngine Listener と同名・同 level・同
payload)。`query.received` の `qname` は `query_log: full` のときだけ載る。

### テストの組み立て

`test/engines/fiber/support/fiber_helper.rb` の `FiberHelper` を minitest に
include すると、stub authoritative + FiberEngine をスレッドで起動して停止する
ヘルパ (`start_fiber_engine` / `stop_fiber_engine` / `ask`) が使える:

```ruby
class MyTest < Minitest::Test
  include FiberHelper
  def setup
    @stub = build_example_stub; @stub.start
    @engine, @port, @thread = start_fiber_engine(stub: @stub)
  end
  def teardown
    stop_fiber_engine(@engine, @thread); @stub.stop
  end
end
```

### conformance (3 ドライバ)

`test/engines/conformance/` の `test_differential.rb` (policy) /
`test_upstream_differential.rb` (upstream 解決、rcode + AD + answer RR 一致、
TTL 除外) / `test_coalescing.rb` を SyncDriver / FiberEngine / RactorEngine の
3 経路で回す。FiberEngine の挙動が他 2 経路と一致することがリグレッションの
切り分けになる。

---

## 関連

- design doc `dns-resolver-design.md` §3 / §6 (FiberEngine 設計)
- Phase 3 spec `dns-resolver-phase3-spec.md` §6 / §10
- `docs/ractor-engine.md` (対称の RactorEngine ガイド)
- `docs/phase3-perf.md` (RactorEngine vs FiberEngine 性能比較)
- ADR: 028 (素 socket + Fiber.scheduler) / 029 (async 採用) / 030 (Async::Condition coalescing) / 031 (共有コード抽出) / 032 (blocklist refresh)
