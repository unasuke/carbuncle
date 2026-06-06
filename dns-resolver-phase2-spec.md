# Carbuncle DNS — Phase 2 実装 spec

> 上位参照: `dns-resolver-design.md` (本書中の §X.Y は design doc の節を指す)
> 前提: `dns-resolver-phase0-spec.md`、`dns-resolver-phase1-spec.md`、**`dns-resolver-phase1.5-spec.md` 完了** (conformance / Knot fixture / Steep strict / P1-S1/S3/S4/S5 スパイク / ADR-016〜022 を Phase 2 着手前にクローズ)
>
> Phase 2 は design doc §10 で **「最初の実用マイルストーン」** と位置付けられる短い (1〜2 週間) フェーズ。Phase 2 自体は resolver 単体で家のネットワークに繋いで日常運用を開始すること。`carbuncle-web` の Web UI は **Phase 2.5 マイルストーン** で初版を作る。
>
> 本 spec は design doc §16 に従う。
>
> **Current Status**: Implementation in progress (2026-05-23 〜)。P2-S1 (sqlite3 + Ractor) spike を先行実行中。詳細は §12。

---

## 1. ゴール

design doc §10 Phase 2 を細分化:

| サブゴール | 内容 | 完了の観測 |
|------------|------|------------|
| G1. Telemetry SQLite 書き込み | Phase 1 skeleton の TelemetryRactor を SQLite 永続化に拡張 (design doc §8.2 スキーマ) | `queries_YYYYMMDD` / `stats_hourly` / `meta` テーブルにレコードが書き込まれる |
| G2. Telemetry イベント拡充 | Phase 1 で deferred した query.* / cache.* / fetch_limiter.* / iterator.* イベントを実装 | telemetry SQLite と JSON ログの両方で event が観測される |
| G3. Control Plane 残 3 メソッド | get_config / set_config / engine_info を JSON-RPC で実装 (Phase 1 は 3 メソッドのみ) | `bundle exec rake control:smoke` で 6 メソッドすべてが応答する |
| G4. Control Plane token 認証 | ADR-010 の token + socket permission 二重防御を追加 (Phase 1 は socket mode のみ) | token なしリクエストは `-32001` 相当のエラー、token 一致時のみ受付 |
| G5. control/openapi.yaml 初版 | IPC + telemetry スキーマを openapi.yaml で凍結し contract_version=1 を発行 | `control/openapi.yaml` + `control/schema/v1.sql` が存在し、test/control/ で実装との一致を検証 |
| G6. systemd unit + サンドボックス | `deploy/systemd/carbuncle-resolver.service` + 専用 UID `carbuncle` + capability drop (CAP_NET_BIND_SERVICE のみ) + ProtectSystem/ProtectHome/PrivateTmp/NoNewPrivileges | unit ファイル同梱、README に手動セットアップ手順 |
| G7. resolver 単体の docker image | resolver の Dockerfile を整備し、`compose.yml` で立ち上げ可能 (Phase 2 では resolver のみ。carbuncle-web 同梱は Phase 2.5) | `docker compose up resolver` で動く |
| G8. **家庭内 secondary DNS として 1 週間運用** | resolver をルータの secondary DNS に登録し、再起動 0 回 / 7 日連続稼働 / SERVFAIL < 0.1% | dogfooding ログを `docs/phase2-dogfood.md` に記録 |

「最初の実用マイルストーン」が完了の核。`carbuncle-web` の Web UI 初版作成は **Phase 2.5 マイルストーン**で別 spec を起こす (Q11 確定)。Phase 1 後続作業 (conformance / Knot / Steep strict / P1-S1〜S5 / ADR-016〜022) は **Phase 1.5 spec** で先行クローズ (Q10 確定)。

---

## 2. 完了基準

機械的に検証可能な観測条件:

1. `bundle exec rake test` で `test/shared/test_telemetry_db.rb` / `test/engines/ractor/test_telemetry_query_events.rb` / `test/control/**` を含む全テストが green (Phase 1.5 で追加した conformance も継続 green)
2. `bundle exec rake standard` clean
3. `bundle exec rake steep` clean (**Phase 1.5 で strict 化を試行 → 249 errors を観測、Phase 1.5 後続 4 PR に再延期**。Phase 2 中は **lenient + `:information` 降格を維持**。Phase 1.5 spec §6.8 / `Steepfile` 冒頭 docstring 参照)
4. `bundle exec rake control:smoke` が 6 メソッドすべて 200 相当の正常応答を返す
5. **手動運用 (Q13 / Q27 確定)**: 家庭内 LAN で resolver を secondary DNS に設定 → 7 日間連続稼働、再起動 0 回、SERVFAIL 率 < 0.1%、**SQLite ファイルサイズ < 1 GB** (30 日 retention 適用後の予測値、実測値は `docs/phase2-dogfood.md` に記録)
6. `deploy/systemd/carbuncle-resolver.service` で systemd 起動 + `journalctl -u carbuncle-resolver` で JSON ログ確認
7. `control/openapi.yaml` と `control/schema/v1.sql` が確定し、`contract_version = 1` が meta テーブルと engine_info に出る
8. P2-S1 (sqlite3 Ractor) / P2-S2 (systemd サンドボックス) スパイクのレポートが揃う
9. design doc に Phase 2 で起こすべき ADR (ADR-023〜026) が反映されている
10. `docs/phase2-dogfood.md` に dogfood ログ + 起こった incident と対応が記録される

完了基準に **載せない** もの:
- Phase 1.5 spec の項目 (conformance / Knot / Steep strict / P1-S1〜S5 / ADR-016〜022) — Phase 2 着手の **前提条件**
- carbuncle-web 初版 — Phase 2.5 マイルストーンで別 spec
- Prometheus exporter (`/metrics`) — Phase 3 (Q12 確定)
- FiberEngine — Phase 3
- DNSSEC — Phase 4
- DoT/DoH/DoQ — Phase 5

---

## 3. スコープ

### in-scope

- TelemetryRactor の SQLite 永続化拡張 (Phase 1 in-memory カウンタの上に乗せる)
- design doc §8.2 のテーブル群 (`queries_YYYYMMDD`, `stats_hourly`, `meta`) + 日次パーティション管理 + retention sweep
- query.* / cache.* / fetch_limiter.* / iterator.upstream_query イベントの実装 (Phase 1 で deferred)
- Control Plane の `get_config` / `set_config` / `engine_info` 3 メソッド追加
- Control Plane token 認証 (ADR-010 / ADR-025)
- `control/openapi.yaml` + `control/schema/v1.sql` の初版 (contract_version=1 凍結)
- systemd unit + サンドボックス設定 (`deploy/systemd/carbuncle-resolver.service` + sysusers + tmpfiles)
- `compose.yml` (resolver 単体起動。carbuncle-web は Phase 2.5 で追加)
- resolver の Dockerfile (debian-slim ベース、Q9 確定)
- スパイク P2-S1 (sqlite3 Ractor 互換性) + P2-S2 (systemd サンドボックス syscall フィルタ)
- 7 日間家庭内 dogfooding + `docs/phase2-dogfood.md`

### out-of-scope

- Phase 1.5 spec の項目 (conformance / Knot / Steep strict / P1-S1〜S5 / ADR-016〜022) — **Phase 2 着手の前提**
- carbuncle-web リポジトリ作成 + Web UI — **Phase 2.5 で別 spec** (resolver の openapi.yaml が contract_version=1 で凍結された時点で起案)
- Prometheus `/metrics` exporter — Phase 3
- FiberEngine — Phase 3
- DNSSEC — Phase 4
- DoT/DoH/DoQ / per-client policy — Phase 5

---

## 4. 成果物一覧

### resolver リポジトリ

#### ライブラリコード (`lib/carbuncle/resolver/`)

| パス | 役割 |
|------|------|
| `shared/telemetry_db.rb` | SQLite 接続管理、`queries_YYYYMMDD` 動的作成、`stats_hourly` ロールアップ、retention DROP |
| `shared/telemetry_writer.rb` | TelemetryRactor 内から呼ばれる pure-ish 書き込みヘルパ (`record_query`, `record_event`) |
| `engines/ractor/telemetry_ractor.rb` | 既存 (Phase 1) を拡張: `:record_query`, `:rollup_now`, `:retention_sweep` を追加 |
| `engines/ractor/control_plane_ractor.rb` | 既存を拡張: `get_config` / `set_config` / `engine_info` 追加、token 認証 |
| `engines/ractor/iterator.rb` | query.* / iterator.upstream_query / cache.* event を telemetry に emit (Phase 1 で deferred) |
| `engines/ractor/listener.rb` | query.received + query.rate_limited event を telemetry に emit |
| `engines/ractor/cache_ractor.rb` | cache.hit / cache.miss / cache.put / cache.coalesced を emit |
| `shared/contract.rb` | `CONTRACT_VERSION = 1` を一元定数化 (meta + engine_info で参照) |

#### 公開境界 (`control/`)

| パス | 役割 |
|------|------|
| `control/openapi.yaml` | IPC JSON-RPC スキーマ (6 メソッド、エラーコード、認証ヘッダ仕様) |
| `control/schema/v1.sql` | `queries_*` / `stats_hourly` / `meta` の DDL (contract_version=1) |
| `control/schema/README.md` | 列挙値一覧、partition 命名、後方互換ルール |

#### exe / deploy

- `exe/carbuncle-resolver` を拡張: `--write-token PATH` (起動時 token を所定パスに書き出す)
- `deploy/systemd/carbuncle-resolver.service` (resolver 本体)
- `deploy/systemd/carbuncle-resolver.sysusers` (`u carbuncle - "Carbuncle DNS" /var/lib/carbuncle /usr/sbin/nologin`)
- `deploy/systemd/carbuncle-resolver.tmpfiles` (`/run/carbuncle` のディレクトリ作成)
- `compose.yml` (resolver + carbuncle-web の dev 起動)

#### テスト (`test/`)

| パス | 役割 |
|------|------|
| `test/shared/test_telemetry_db.rb` | SQLite スキーマ作成、partition 動的作成、retention DROP、rollup (provisional 含む) |
| `test/engines/ractor/test_telemetry_query_events.rb` | query.* / cache.* / iterator.upstream_query が SQLite と JSON ログ両方に出る |
| `test/control/test_openapi_contract.rb` | `control/openapi.yaml` と実装の一致 (method 名、param、response shape) |
| `test/control/test_set_config.rb` | set_config の hot-reload 可否判定、不正値拒否、restart_required error |
| `test/control/test_token_auth.rb` | token なし → -32001 / token 不一致 → -32001 / token 一致 → 200 |
| `test/integration/test_systemd_unit.rb` | `systemd-analyze verify deploy/systemd/*.service` (CI が systemd を持つ場合) |

#### スパイク (Phase 2)

| パス | 役割 |
|------|------|
| `spikes/phase2/p2_s1.md` + `scripts/` | sqlite3 gem の Ractor 互換性 (Phase 0 S3 ペンディング解消) |
| `spikes/phase2/p2_s2.md` + `scripts/` | systemd サンドボックス (SystemCallFilter 下で bind/sqlite3 が落ちないか) |

#### ドキュメント

| パス | 役割 |
|------|------|
| `docs/telemetry-schema.md` | telemetry SQLite の使い方、列挙値、SQLite クエリ例、retention/partition の注意 |
| `docs/control-plane.md` | IPC エンドポイントの使い方、token の場所、socat / Ruby ベースの呼び出し例 |
| `docs/operations.md` | systemd unit インストール手順、`carbuncle` ユーザ作成、ログ確認、トラブルシュート |
| `docs/phase2-dogfood.md` | 7 日 dogfooding 中の incident と対応の記録 (完了時に最終版) |

#### RBS (`sig/`)

新規モジュール (telemetry_db, telemetry_writer, contract) に対応する `.rbs`。Phase 1.5 で既存コードは strict 化済み前提。

#### CI

- 既存 `build` / `knot` (Phase 1.5 で追加) jobs に加え、`test/control/test_openapi_contract.rb` を含む形で run
- `compose.yml` の docker build を `compose-smoke` job として PR ごとに走らせる

---

## 5. design doc の依存先

Phase 2 spec は以下を **動かさない前提** で書かれている:

- §8.1 設定 YAML のトップレベル構造 (Phase 1 で実装済み、Phase 2 で hot-reload 範囲を実 effective に)
- §8.2 telemetry スキーマ (contract v1) — 列挙値、テーブル定義
- §8.3 Control Plane の JSON-RPC 2.0 形式、6 メソッド、token 認証
- §8.3.1 Blocklist ライフサイクル (Phase 1 で実装済み)
- §8.4 Web UI 別リポジトリ方針
- §8.5 contract_version 連動、互換性マトリクス
- §9.3.7 管理面の攻撃面 (Control Plane の認証)
- §9.3.8 systemd サンドボックス + 専用 UID + capability drop
- §9.4.2 FHS パス表
- ADR-010 (Control Plane token + socket permission)

Phase 1 後続作業の前提は本書 §11 (スケジュール) で順序を整理する。

---

## 6. 実装ガイド

### 6.1 Telemetry SQLite 永続化 (`shared/telemetry_db.rb`)

design doc §8.2 のスキーマをベースに、Phase 2 で確定した拡張 (Q2 / Q14 / Q16):

```sql
-- contract_version: 1 (Phase 2 凍結)
-- 日次パーティション (queries_YYYYMMDD)
CREATE TABLE queries_YYYYMMDD (
  ts           INTEGER NOT NULL,    -- epoch ms
  client       TEXT NOT NULL,
  qname        TEXT NOT NULL,
  qtype        INTEGER NOT NULL,
  decision     TEXT NOT NULL,        -- enum (design doc §8.2)
  upstream     TEXT,
  cache        TEXT NOT NULL,        -- enum (hit / miss / coalesced / stale)
  latency_ms   REAL NOT NULL,
  dnssec_state TEXT,                 -- enum (secure / insecure / bogus / indeterminate)
  rcode        INTEGER NOT NULL
);

-- Q16: index 3 個
CREATE INDEX idx_queries_YYYYMMDD_ts       ON queries_YYYYMMDD(ts DESC);
CREATE INDEX idx_queries_YYYYMMDD_decision ON queries_YYYYMMDD(decision, ts DESC);
CREATE INDEX idx_queries_YYYYMMDD_qname    ON queries_YYYYMMDD(qname);

-- 時間別集計 (Q2: provisional flag 付き)
CREATE TABLE stats_hourly (
  hour            INTEGER PRIMARY KEY,  -- epoch ms, hour boundary
  total           INTEGER NOT NULL DEFAULT 0,
  blocked         INTEGER NOT NULL DEFAULT 0,
  cached          INTEGER NOT NULL DEFAULT 0,
  avg_latency_ms  REAL,
  p99_latency_ms  REAL,
  provisional     INTEGER NOT NULL DEFAULT 0  -- 1 = 直近 1 時間 (5 分ごと上書き)、0 = 確定
);

-- メタデータ (Phase 2 凍結キー)
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT
);
-- 初期 INSERT (Q17 確定 — Phase 2 では contract_version のみ必須)
INSERT INTO meta(key, value) VALUES ('contract_version', '1');
-- 任意キー (resolver_version / schema_initialized_at / last_partition_created_at) は Phase 3 以降で必要になれば追加
```

**Q18 (Partition TZ 確定)**: `queries_YYYYMMDD` の `YYYYMMDD` は **UTC** で区切る。`ts` 列の epoch ms と整合し、サーバ TZ 変更や複数ホスト clustering 時のリグレッションを防ぐ。Web UI は表示時のみ JST に変換 (carbuncle-web 側の責務)。

```ruby
def partition_name(epoch_ms)
  Time.at(epoch_ms / 1000.0).utc.strftime("queries_%Y%m%d")
end
```

**Q14 (query log policy)**: `queries_YYYYMMDD` には `decision != 'allow'` のクエリだけ INSERT する (= `block_*` / `rate_limited` / `refused`)。`decision = allow` は Telemetry Ractor 内の `stats_hourly.total` カウンタを +1 するだけ。`config.logging.query_log = full` 設定時のみ allow も INSERT。design doc §9.3.9 のプライバシー方針に integral。

```ruby
module Carbuncle::Resolver::Shared
  class TelemetryDB
    PRAGMAS = [
      "PRAGMA journal_mode = WAL",
      "PRAGMA synchronous = NORMAL",
      "PRAGMA cache_size = -64000",
      "PRAGMA mmap_size = 268435456",
      "PRAGMA temp_store = MEMORY"
    ].freeze

    def initialize(path:, retention_days: 30)
      @db = SQLite3::Database.new(path)
      PRAGMAS.each { |p| @db.execute(p) }
      ensure_meta_table!
      @retention_days = retention_days
    end

    # @param row [Hash] {ts:, client:, qname:, qtype:, decision:, upstream:, cache:, latency_ms:, dnssec_state:, rcode:}
    def insert_query(row); end       # routes to queries_YYYYMMDD (auto-create partition)
    def rollup_hour(epoch_ms); end   # writes/updates stats_hourly row
    def drop_old_partitions(now);end # DROP TABLE queries_YYYYMMDD for partitions older than retention_days
    def meta_get(key); end
    def meta_set(key, value); end
  end
end
```

**partition 作成タイミング (Q22 確定)**: `insert_query` 内で **CREATE TABLE IF NOT EXISTS + CREATE INDEX IF NOT EXISTS** を毎回呼ぶ。Telemetry Ractor 1 個なので race condition は原理的に起きないが、IF NOT EXISTS はメタデータ cache hit でほぼ無コスト。`@created_partitions = Set` で in-process メモ化して `execute` 呼び出しを抑える。

```ruby
def insert_query(row)
  table = partition_name(row[:ts])
  unless @created_partitions.include?(table)
    @db.execute("CREATE TABLE IF NOT EXISTS #{table} (...)")
    @db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_ts ON #{table}(ts DESC)")
    @db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_decision ON #{table}(decision, ts DESC)")
    @db.execute("CREATE INDEX IF NOT EXISTS idx_#{table}_qname ON #{table}(qname)")
    @created_partitions << table
  end
  @db.execute("INSERT INTO #{table} VALUES (...)", row.values_at(:ts, :client, :qname, :qtype, :decision, :upstream, :cache, :latency_ms, :dnssec_state, :rcode))
end
```

**retention sweep の責務 (Q1 確定)**: TelemetryRactor 内に `Thread.new { loop { sleep 3600; ractor << [:retention_sweep] } }` を立て、Ractor 本体で `db.drop_old_partitions(Time.now)` を実行。外部依存ゼロ・コード一原則を優先。design doc §8.2 が Phase 2 spec で決めるとした項目をクローズ。

**stats_hourly rollup 戦略 (Q2 確定)**: 1 時間に 1 回 Thread が「直前 1 時間分を集計 → `INSERT ... ON CONFLICT UPDATE` (UPSERT)」を実行。直近 1 時間 (時刻境界をまたいでまだ確定していない現在進行中の hour) は 5 分ごとに同 Thread が `provisional = TRUE` 行で上書き。Web UI backend は `stats_hourly` を SELECT するだけで現在時刻まで確定 + provisional 値が見える。

```ruby
# Telemetry Ractor 内 Thread
Thread.new do
  loop do
    sleep 60
    now_ms = Time.now.to_i * 1000
    hour_ms = now_ms - (now_ms % 3_600_000)
    # 5 分ごとに current hour の provisional 書き換え
    if (now_ms / 1000) % 300 < 60
      ractor << [:rollup, hour_ms, provisional: true]
    end
    # 毎時境界の数分後に直前 1 時間を確定書き
    if (now_ms / 1000) % 3600 < 60 && hour_ms != @last_rolled_up
      ractor << [:rollup, hour_ms - 3_600_000, provisional: false]
      @last_rolled_up = hour_ms
    end
  end
end
```

`stats_hourly` のカラム拡張: `provisional INTEGER NOT NULL DEFAULT 0` を追加 (contract v1 で初版から含める)。

**Web UI からの読み出し (Q7 確定)**: SQLite path は design doc §9.4.2 通り `/var/lib/carbuncle/stats.db`、mode 0640、owner `carbuncle:carbuncle`。WAL モードなので `stats.db-wal` / `stats.db-shm` も同ディレクトリに出る。

Web UI backend が SQLite を直接読みたいので、Phase 2 では **Web UI 側は同一ホスト上 + carbuncle group に追加** する運用前提とする。`/etc/carbuncle/` の `compose.yml` (§6.6) でも `read_only: true` ではなく read-write mount で stats.db-shm の書き込みを許可する (SQLite WAL モードは reader も -shm に書く)。

Web UI が**別ホスト**にいる構成は Phase 5 (`carbuncle-web` の独立化深化) で改めて評価。

### 6.2 TelemetryRactor 拡張

Phase 1 の in-memory カウンタは維持し、追加で SQLite 書き込みを行う。

```ruby
# spec §6.8 (Phase 1) に以下を追加:
case msg
when [:record_query, row]
  counters[:queries_received] += 1
  counters[row[:decision].to_sym] += 1 if row[:decision]
  db.insert_query(row)
when [:rollup_now]
  db.rollup_hour(monotonic_ms)
when [:retention_sweep]
  db.drop_old_partitions(Time.now)
end
```

Iterator / Listener / Cache Ractor は telemetry に `[:record_query, row]` を fire-and-forget で送る。row 構築は Iterator が担う (decision / cache / dnssec_state / latency_ms / rcode が揃うのは Iterator)。

**event 名と payload の凍結** (Phase 1 spec §6.16 で deferred):

| event | level | payload |
|-------|-------|---------|
| `query.received` | debug | `{listener_id, transport, client_addr, qname (logging.query_log=full 時のみ), qtype}` |
| `query.resolved` | info (blocked_only mode では出さない) | `{qname, qtype, decision, cache, rcode, latency_ms}` |
| `query.blocked` | info | `{qname, qtype, decision, rcode}` |
| `query.rate_limited` | info | `{client_addr}` (qname は記録しない、§9.3.9 プライバシー) |
| `cache.hit` | debug | `{key_name, key_qtype, key_qclass}` |
| `cache.miss` | debug | 同上 |
| `cache.coalesced` | debug | 同上 + `waiter_count` |
| `cache.put` | debug | 同上 + `ttl` |
| `cache.evict` | debug | `{count}` |
| `iterator.upstream_query` | debug | `{ns_addr, qname_intermediate, qtype, depth, sidequery_budget_remaining}` |
| `fetch_limiter.queued` | debug | `{ns_addr, queue_depth_at_event}` |
| `fetch_limiter.released` | debug | `{ns_addr}` |

debug レベルは default では出力されない (log_level=info)。`logging.query_log: full` で query.received も含めて記録、blocked_only では blocked + rate_limited のみ。

**Q20 (SQLite + JSON 二重出力)**: 確定 — query.* / cache.* event は **SQLite と JSON ログの両方に出す**。SQLite は集計用、JSON ログは journald での grep / リアルタイム監視用。`logging.query_log = blocked_only` のときは両方とも blocked / rate_limited / refused のみ。`logging.query_log = full` のときは両方とも全イベント。

cache.* / fetch_limiter.* / iterator.upstream_query は debug レベル限定なので、本番運用 (info) では JSON ログには出ない (SQLite にも書かない — debug ログ無効化と同じ条件)。

**Q21 (row 構築の責務)**: 確定 — **Listener が telemetry row を組み立てる**。Iterator は処理結果 (decision / cache / dnssec_state / upstream / rcode) を `ResolveReply` に拡張フィールドとして含めて Listener へ返し、Listener が recv_at + response_sent_at + client_addr + qname と合わせて完成 row を作って Telemetry に送る。`latency_ms = response_sent_at - recv_at`。

```ruby
# Phase 2 で ResolveReply を拡張 (Phase 1 messages.rb を更新)
ResolveReply = Data.define(
  :listener_id, :correlation_id, :response_bytes,
  :decision, :cache, :dnssec_state, :upstream, :rcode  # Phase 2 追加
)

# Listener 側
reply = ::Ractor.receive
response_sent_at = monotonic
sock.send(reply.response_bytes, 0, from[3], from[1])
tel << [:record_query, {
  ts: (Time.now.to_f * 1000).to_i,
  client: client_addr,
  qname: query.questions.first.qname,
  qtype: query.questions.first.qtype,
  decision: reply.decision,
  upstream: reply.upstream,
  cache: reply.cache,
  latency_ms: (response_sent_at - recv_at) * 1000.0,
  dnssec_state: reply.dnssec_state,
  rcode: reply.rcode
}] if telemetry
```

### 6.3 Control Plane 残メソッド (Q3 / Q4)

#### get_config

現行の `Carbuncle::Resolver::Shared::Config` のスナップショットを Hash で返す。token / secret は含めない (`control.token` の値はマスク)。

```json
{"jsonrpc":"2.0","method":"get_config","id":1}
→ {"jsonrpc":"2.0","result":{"engine":"ractor", "listen":{...}, "cache":{...}, ...}, "id":1}
```

#### set_config (Q3 / Q5 確定)

全置換セマンティクス (design doc §8.3 既定)。受付時:

1. `Config::Schema.validate!` で構文検証 (Phase 1 既存)
2. Engine 側で現行 Config と **ディープ diff** (Hash 単位)
3. diff に含まれる top-level key が `HOT_RELOADABLE` 外であれば `-32002 restart_required` を返して中断
4. 該当する場合だけ反映 — `policy.*` の変更 → `reload_policy` 相当を発火、`logging.*` の変更 → `JsonLogger` の level/format 差し替え、`telemetry.retention_days` の変更 → `TelemetryDB#update_retention(n)` を呼ぶ

```ruby
HOT_RELOADABLE = %i[policy logging telemetry].freeze
# telemetry は retention_days のみ実 effect。他キーは validate 段階で弾く別チェック。

def handle_set_config(new_config_hash)
  Config::Schema.validate!(new_config_hash)
  diff = deep_diff(@current_config.raw, new_config_hash)
  bad = diff.keys.reject { |k| HOT_RELOADABLE.include?(k) }
  return error(-32002, "restart_required", {fields: bad}) if bad.any?
  apply_reloadable(diff)
  {accepted: true, applied: diff.keys}
end
```

`HOT_RELOADABLE = {policy / logging / telemetry.retention_days}` は design doc §8.1 と整合。`engine / listen / cache.max_entries / dnssec / upstream / control / limits` の変更は `restart_required`。

#### engine_info

```json
{"engine":"ractor", "version":"0.2.0", "contract_version":1, "started_at_epoch_ms":..., "uptime_sec":...}
```

**contract_version mismatch 時の挙動 (Q26 確定)**: resolver は `contract_version: 1` を `engine_info` で返すだけ。Web UI 側 (carbuncle-web) が `1` を期待しているかどうかをチェックし、不一致なら警告 + degraded mode で動く。Phase 2 では contract v1 のみなので mismatch は起きない。Phase 3 以降で v2 を出すときに resolver が同時に v1 + v2 を サポートするかは、その時点の design doc 更新で確定 (本書 §10 ADR 候補としては立てない)。

#### token 認証 (Q4 確定: ADR-010)

起動時に `SecureRandom.hex(32)` で 64 文字の token を生成し、`config.control.token_file` (default `/run/carbuncle/control.token`、mode 0640、owner carbuncle:carbuncle-web) に書き出す。

クライアントは **socket 接続直後 1 行目に `auth: Bearer <token>\n` を送信** する。これが正しければ以降は通常の JSON-RPC 2.0 セッションとして扱う。

```
Client -> Server:
  auth: Bearer abc123def...\n
  {"jsonrpc":"2.0","method":"stats","id":1}\n

Server (token 一致):
  {"jsonrpc":"2.0","result":{...},"id":1}\n

Server (token 不一致 / auth ヘッダ無し):
  {"jsonrpc":"2.0","error":{"code":-32001,"message":"unauthorized"},"id":null}\n
  (接続を close)
```

実装メモ:
- 比較は `Rack::Utils.secure_compare` 相当の constant-time で行う (Phase 2 では自前実装 — `OpenSSL.fixed_length_secure_compare` が標準添付なのでそれを使う)
- token 文字列は ASCII 64 文字 (hex)。`auth:` は大文字小文字区別なし、token 値は区別あり
- token の再生成は resolver 再起動でのみ。`set_config` で `control.token_file` パスは変更不可 (HOT_RELOADABLE 外)
- design doc §8.3 の "Authorization: Bearer" は HTTP 風表記。Phase 2 では UDS 上での区切り単純化のため `auth: Bearer` を採用 (ADR-025 として記録)

### 6.4 `control/openapi.yaml` 初版 (Q6 確定)

JSON-RPC 2.0 over UDS は OpenAPI 3 で素直に表現できないため、**カスタム YAML schema** を採用。OpenAPI 互換ではないが、`methods/<method>/params` と `result` には JSON Schema (Draft 2020-12 サブセット) を埋めて型検証を可能にする。carbuncle-web は同 YAML を git submodule か CI artifact 経由で取り込む。

```yaml
contract_version: 1
auth:
  type: bearer_token
  header_line: "auth: Bearer <token>"
methods:
  reload_policy:
    params: {}
    result:
      type: object
      properties:
        accepted: {type: boolean}
  flush_cache:
    params: {}
    result:
      type: object
      properties:
        accepted: {type: boolean}
  stats:
    params: {}
    result:
      type: object
      properties:
        engine:           {type: string}
        uptime_sec:       {type: number}
        queries_received: {type: integer}
        queries_blocked:  {type: integer}
        # ... (Phase 1 §6.17 schema 全部 + Phase 2 で追加した cache_size / coalesced 等)
  get_config:
    params: {}
    result:
      description: 'Full config snapshot; control.token は ****** にマスク'
      type: object
  set_config:
    params:
      type: object
      properties:
        config: {type: object}
      required: [config]
    result:
      type: object
      properties:
        accepted: {type: boolean}
        applied:  {type: array, items: {type: string}}  # 反映した top-level key 一覧
  engine_info:
    params: {}
    result:
      type: object
      properties:
        engine:           {type: string}
        version:          {type: string}
        contract_version: {type: integer}
        started_at_epoch_ms: {type: integer}
        uptime_sec:       {type: number}
# Q19 確定: -32001 unauthorized / -32002 restart_required / -32003 validation_failed
errors:
  -32001: {message: unauthorized,       description: "auth header missing or token mismatch"}
  -32002: {message: restart_required,   description: "set_config touched a non-hot-reloadable field"}
  -32003: {message: validation_failed,  description: "set_config payload failed Config::Schema.validate!"}
```

`test/control/test_openapi_contract.rb` がこの YAML を読んで、実装が同じ method 名と result shape を返すかを assert。

### 6.5 systemd unit + サンドボックス (`deploy/systemd/`)

design doc §9.3.8 / §9.4.2 に従う。

```ini
# deploy/systemd/carbuncle-resolver.service
[Unit]
Description=Carbuncle DNS resolver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=carbuncle
Group=carbuncle
ExecStart=/usr/local/bin/carbuncle-resolver --config /etc/carbuncle/resolver.yaml
Restart=on-failure
RestartSec=2s

# Capability drop: bind 53 needs CAP_NET_BIND_SERVICE, nothing else.
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

# Sandbox
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

ReadWritePaths=/var/lib/carbuncle /run/carbuncle
RuntimeDirectory=carbuncle
RuntimeDirectoryMode=0750
StateDirectory=carbuncle
StateDirectoryMode=0750

[Install]
WantedBy=multi-user.target
```

`deploy/systemd/carbuncle-resolver.sysusers`:
```
u carbuncle - "Carbuncle DNS" /var/lib/carbuncle /usr/sbin/nologin
```

`deploy/systemd/carbuncle-resolver.tmpfiles`:
```
d /run/carbuncle 0750 carbuncle carbuncle-web -
```

セットアップ手順は `docs/operations.md`。

### 6.6 docker compose 開発環境 (`compose.yml`, Q25 確定)

Phase 2 は resolver サービスのみ。Web UI は **Phase 2.5 でコメント外す形** で雛形だけ用意:

```yaml
services:
  resolver:
    build: .
    volumes:
      - ./compose/resolver-config.yaml:/etc/carbuncle/resolver.yaml:ro
      - resolver-data:/var/lib/carbuncle
      - resolver-run:/run/carbuncle
    ports:
      - "5353:5353/udp"
      - "5353:5353/tcp"
  # web: (Phase 2.5 でコメントを外す)
  #   image: ghcr.io/unasuke/carbuncle-web:latest
  #   volumes:
  #     - resolver-data:/var/lib/carbuncle:ro
  #     - resolver-run:/run/carbuncle:ro
  #   ports: ["3000:3000"]
  #   depends_on: [resolver]
volumes:
  resolver-data:
  resolver-run:
```

`./compose/resolver-config.yaml` は dev 用の最小設定 (listen 127.0.0.1:5353, plain blocklist, allowlist 空)。Phase 2 では実プロダクション設定 (`/etc/carbuncle/resolver.yaml`) のサンプルとは別に持つ。

### 6.7 carbuncle-web 別リポジトリ初版 (本 spec ではコントラクトのみ)

別リポジトリの作業範囲は **本 spec 完了基準には含めない**が、Phase 2 マイルストーンの一部として並行作業する。本 spec が規定するのは:
- resolver の `control/openapi.yaml` と `control/schema/v1.sql` の生成
- contract_version 1 の凍結
- docker image 用の Dockerfile (resolver 側)

carbuncle-web 側の spec は別リポジトリの spec として作成。

---

## 7. Phase 2 着手前の前提 (Phase 1.5 spec で先行クローズ)

Phase 1 spec §12 で「後続 PR」とした項目は **Phase 1.5 spec** に集約する (Q10 確定)。Phase 2 spec は Phase 1.5 が完了していることを前提とする。Phase 1.5 spec は本書とは独立に起案 → 実装 → クローズの流れ。

Phase 1.5 spec が扱う項目:

- `test/engines/conformance/test_differential.rb` (SyncDriver vs RactorEngine rcode + AD bit、Q9)
- `test/engines/conformance/test_coalescing.rb` (100 並列 → 1 upstream、Q29)
- `test/engines/conformance/test_knot.rb` + `test/support/knot/` (P1-S4 を伴う Knot DNS fixture)
- P1-S1 / P1-S3 / P1-S5 スパイクとレポート
- Steep strict 化 (Phase 0 既存コードも含む)
- `docs/ractor-engine.md` / `docs/phase1-perf.md`
- design doc への ADR-016 (fuzz 本格運用) / ADR-017 (Listener 構成) / ADR-018 (WL invalidation) / ADR-019 (Wire codec) / ADR-020 (Coalescing key) / ADR-021 (Restart backoff) / ADR-022 (Ractor receive/select timeout フォールバック) 追加

Phase 1.5 が未完了の状態で Phase 2 に入ると、Telemetry SQLite 設計と conformance のリグレッションが重なって debug がきつくなる。Phase 1.5 → Phase 2 の順序を守る。

---

## 8. テスト計画

### 8.1 Telemetry SQLite (`test/shared/test_telemetry_db.rb`)

- partition 動的作成 (異なる日付の insert で別 partition が作られる)
- `stats_hourly` ロールアップが累計値を正しく更新
- retention DROP が `now - retention_days` より古い partition を DROP
- WAL モードで concurrent reader が壊れない
- contract_version = 1 が meta に書かれる

### 8.2 Telemetry event 経路 (`test/engines/ractor/test_telemetry_query_events.rb`)

Phase 1 smoke 拡張: ResolveRequest → Iterator → done → TelemetryRactor `[:record_query, row]` → SQLite に row が観測される。

### 8.3 Control Plane (`test/control/`)

- `test_openapi_contract.rb`: `control/openapi.yaml` の methods と実装の一致
- `test_set_config.rb`: hot-reload 可否判定、不正値拒否
- `test_token_auth.rb`: token なし / 不一致 / 一致 の 3 ケース

### 8.4 Conformance (Phase 1 後続)

- `test/engines/conformance/test_differential.rb`: SyncDriver / RactorEngine の rcode + AD bit (Q9 既定)
- `test/engines/conformance/test_coalescing.rb`: 100 並列 → 1 upstream (Q29)
- `test/engines/conformance/test_knot.rb` + `docker-compose.yml`: Knot DNS docker (Q13 + P1-S4)

### 8.5 systemd unit 妥当性 (optional)

`systemd-analyze verify deploy/systemd/carbuncle-resolver.service` が CI で実行できれば assert。手動でも OK。

---

## 9. スパイク

| ID | 内容 | 完了レポート |
|----|------|------------|
| P2-S1 | sqlite3 gem の Ractor 互換性 (Phase 0 S3 で skip だった件) — **Phase 2 着手直後に先行**。動かなければ §6.1 のフォールバック (Thread 隔離) に切替 | `spikes/phase2/p2_s1.md` |
| P2-S2 | systemd サンドボックス設定の動作確認 (NoNewPrivileges / SystemCallFilter で bind 53 / sqlite3 が落ちないか)。`compose.yml` 上ではなく実 systemd で検証 | `spikes/phase2/p2_s2.md` |

P1-S1 / P1-S3 / P1-S4 / P1-S5 は Phase 1.5 spec の管掌 (本書 §7)。

---

## 10. ADR 候補

Phase 1.5 spec が ADR-016〜022 を扱う。Phase 2 spec で起こす ADR:

- **ADR-023**: retention sweep の実装場所 = Telemetry Ractor 内 Thread (Q1 確定) — 記録のみ
- **ADR-024**: stats_hourly rollup 戦略 = 1 時間バッチ + 5 分 provisional (Q2 確定) — 記録のみ
- **ADR-025**: token auth フレーム形式 = 接続直後 1 行目 `auth: Bearer <token>` (Q4 確定) — design doc §8.3 を補強
- **ADR-026**: P2-S1 結果に基づく sqlite3 Ractor 戦略 (動けば Ractor 直接 / 動かなければ Thread 隔離) — スパイク後確定

---

## 11. 想定スケジュール

design doc §10 は Phase 2 を「1〜2 週間」と見積もる。Phase 1.5 が完了している前提でも、dogfooding 1 週間を含めて **3 週間** が現実的。

| 週 | 主な作業 |
|----|----------|
| 1 | P2-S1 (sqlite3 Ractor) 先行 → TelemetryDB 実装 + partition + retention + provisional rollup + query.* event |
| 2 | Control Plane 残 3 メソッド + token 認証 + `control/openapi.yaml` + `control/schema/v1.sql` 凍結 + Dockerfile + `compose.yml` |
| 3 | systemd unit + **P2-S2 spike (auditctl で NG syscall 抽出 → SystemCallFilter 補完)** + 家庭内 dogfooding 開始 (実装作業と並行で 7 日連続稼働を観測) + `docs/phase2-dogfood.md` |

dogfooding 期間中に incident が出たら隔週 Phase 2 を伸ばす。Phase 2 完了後すぐに **Phase 2.5 spec** (carbuncle-web 初版) を起案 → 着手。

---

## 12. Current Status

**Implementation in progress (2026-05-23 〜).** P2-S1 (sqlite3 + Ractor 互換性) を先行実行中。Phase 1.5 で Steep strict 化を後続 PR に再延期したため、本 spec §2.3 は lenient + `:information` 降格のままを正と読み替える (§2 参照)。実装者は以下の Checklist を更新しながら進め、設計上の発見や追加 ADR は Updates に追記すること。

### Deliverables checklist

Telemetry SQLite:
- [x] `lib/carbuncle/resolver/shared/telemetry_db.rb` (Q1 / Q2 / Q16 / Q17 / Q18 / Q22) — PRAGMA、partition + index 作成、stats_hourly UPSERT + provisional、retention sweep
- [x] `lib/carbuncle/resolver/shared/telemetry_writer.rb` (row 構築ヘルパ)
- [x] `lib/carbuncle/resolver/engines/ractor/telemetry_ractor.rb` 拡張 — `:record_query` / `:rollup_now` / `:retention_sweep` ハンドラ + 2 本の内部 Thread (rollup タイマー 60s、retention タイマー 3600s)。**ADR-026 + P2-S1 反映**: SQLite には触れず `main_ractor << [:db_write, row]` で main Ractor inbox に push (`Ractor.yield` は Ruby 4.0.4 で削除)。Engine 側で router Thread が振り分け
- [x] P2-S1 スパイク (sqlite3 + Ractor) — Phase 2 着手直後に先行 (§9)。**結果**: sqlite3 2.9.4 は Ractor 内で open 不可、ADR-026 で「main thread Thread 所有 + TelemetryRactor relay」設計を採用

Telemetry events:
- [x] `Engines::Ractor::Messages::ResolveReply` を decision / cache / dnssec_state / upstream / rcode で拡張 (Q21、すべて nil 許容で Phase 1 互換)
- [x] Iterator が `ResolveReply` にこれらのフィールドを詰める — handle_request / run_state_machine が `[bytes, meta]` を返す形に変更
- [x] Listener が `:record_query` を Telemetry に送る (Q21 row 構築) — `TelemetryWriter.build_query_row` で組み立て、`query_log = blocked_only` のときは allow row を drop
- [x] cache.* event (hit / miss / coalesced / put / evict) を debug レベルで emit (Q20) — CacheRactor 拡張 + `Pure::Cache::LRU#put` が evict 数を返すよう変更 + Engine 配線 + `test_cache_events.rb` 5 ケース
- [x] iterator.upstream_query event を debug で emit (ns_addr / qname_intermediate / qtype / depth / sidequery_budget_remaining、:query_ns 送信直前、qname privacy ガードなし) — Iterator inline emit + test_iterator_events.rb
- [x] fetch_limiter.* event (queued / released) を debug で emit (Q20) — FetchLimiter に `telemetry:` 追加 + inline emit (queued は acquire 待ち行列入り時に `queue_depth_at_event`、released は :release ごと無条件、ns_addr は IP のみ) + Engine 配線 + `test_fetch_limiter_events.rb` 4 ケース
- [x] query.received event を debug で emit (qname は qlog == :full のときのみ、§9.3.9) — Listener、decode 成功後 + Iterator dispatch 手前。rate_limit hit 時は emit しない
- [x] query.resolved event を info で emit (qlog == :blocked_only のときは skip) — Listener、reply 送信後の allow decision
- [x] query.blocked event を info で emit (block_* + refused decision を集約) — Listener、reply 送信後。payload は cache / latency_ms を含めない
- [x] query.rate_limited event を info で emit (qname なし、§9.3.9) — Listener、rate_limit hit 直後

Control Plane:
- [x] `lib/carbuncle/resolver/engines/ractor/control_plane_ractor.rb` 拡張 — `get_config` / `set_config` / `engine_info` の 3 メソッド追加 (Q3 / Q5)。HOT_RELOADABLE = %i[policy logging telemetry]、deep_diff で他は -32002 restart_required、Config::Schema.validate! 失敗で -32003 validation_failed
- [x] auth header (`auth: Bearer <token>\n`) を connection の 1 行目で検証 (Q4)。`IO.select` 2 秒 timeout で silent client から保護
- [x] `OpenSSL.fixed_length_secure_compare` で token 比較 (Q4)
- [x] `Engine#start` で `SecureRandom.hex(32)` を生成し `config.control.token_file` に書き出す。`token_file: nil` (テスト) では token はメモリ内のみ
- [x] `lib/carbuncle/resolver/shared/contract.rb` で `CONTRACT_VERSION = 1` を一元定数化

公開境界 (`control/`):
- [x] `control/openapi.yaml` — 6 メソッドの params/result/errors を JSON Schema 2020-12 で記述 (Q6 / Q19)。カスタム YAML schema (OpenAPI 3 非互換、JSON-RPC over UDS 用)。auth プリアンブル / transport セクションも含む
- [x] `control/schema/v1.sql` — `queries_YYYYMMDD` (テンプレート) / `stats_hourly` / `meta` の DDL (Q16 index 3 個 + provisional 列)
- [x] `control/schema/README.md` — 列挙値一覧、partition 命名 (UTC)、後方互換ルール

deploy / exe:
- [x] `exe/carbuncle-resolver` を拡張 — `--write-token PATH` (起動時 token の書き出し先を `control_token_file` override 経由で上書き、`test/shared/test_config.rb` 4 ケース)
- [x] `Dockerfile` (debian-slim + libsqlite3-0, Q9) — multi-stage (builder + runtime)、`ruby:4.0.4-slim-bookworm` を `ARG RUBY_IMAGE` で一元化、libsqlite3-0 / libyaml-0-2 / git、USER 1000:1000、bundle deployment mode で `vendor/bundle` を runtime stage にコピー
- [x] `compose.yml` (resolver サービスのみ、Q25) — ports 5353/udp + 5353/tcp、volumes (config + data + run)、web 用コメント残置 (Phase 2.5 で外す)
- [x] `compose/resolver-config.yaml` (dev 用 minimal config) — listen 0.0.0.0:5353、blocked_only / SQLite (/var/lib/carbuncle/stats.db) / control socket + token
- [x] `deploy/systemd/carbuncle-resolver.service` (capability drop + sandbox, Q24) — spec §6.5 凍結内容で作成、`systemd-analyze verify` ディレクティブ妥当性 OK
- [x] `deploy/systemd/carbuncle-resolver.sysusers`
- [x] `deploy/systemd/carbuncle-resolver.tmpfiles`
- [x] `.dockerignore` (build context 軽量化、test / spikes / docs / sig / spec ファイル除外)

スパイク:
- [x] P2-S1 (sqlite3 + Ractor) — `spikes/phase2/p2_s1.md` (2026-05-23 完了。Ractor 内 SQLite 不可と判明、ADR-026 でフォールバック確定)
- [ ] P2-S2 (systemd sandbox + audit syscalls) — `spikes/phase2/p2_s2.md` (Q28) — レポート足場 + Pi 監査手順 + `scripts/p2_s2_syscall_audit.sh` 用意済み、**実機 (Pi) 実行待ち**

テスト:
- [x] `test/shared/test_telemetry_db.rb` (partition / rollup / retention / provisional) — 11 ケース
- [x] `test/engines/ractor/test_telemetry_query_events.rb` (Listener → Telemetry → SQLite 二重) — 2 ケース (blocked_only mode で blocked row が観測される / allow row が drop される)
- [x] `test/control/test_set_config.rb` (Q3 / Q5) — get_config mask / hot-reload accept (policy / logging) / restart_required (listen) / validation_failed / engine_info contract_version の 5 ケース
- [x] `test/control/test_token_auth.rb` (Q4: missing / mismatch / match / case-insensitive header) — 4 ケース
- [x] `test/control/test_openapi_contract.rb` (Q6) — contract_version 一致 / 6 method 全部の result required keys / 3 error code shape / token_ok? 不一致パスの 12 ケース
- [x] `test/shared/test_config.rb` — `control_token_file` override 契約 (`--write-token` 依存) 4 ケース
- [ ] `test/integration/test_systemd_unit.rb` (optional, `systemd-analyze verify`)

ドキュメント:
- [x] `docs/telemetry-schema.md` — telemetry 有効化 / ファイル構成 / read-only 読み出し / 運用クエリ集 / retention / backup。列挙値・互換性は `control/schema/README.md` を正典として参照 (重複なし)
- [x] `docs/control-plane.md` — エンドポイント / Bearer token 認証 / 6 メソッド概要 / socat + Ruby 呼び出し例 / set_config hot-reload / エラーコード / トラブルシュート。スキーマは `control/openapi.yaml` を正典として参照
- [x] `docs/operations.md` — Docker compose / systemd unit (sysusers + tmpfiles + service) / 設定ファイル / ログ確認 (journald + jq) / 動作確認 / トラブルシュート。**systemd unit ファイル自体は未 commit のため先行ドキュメント化 (状態注記あり)**
- [ ] `docs/phase2-dogfood.md` — 7 日 dogfooding ログ、incident、最終 SQLite サイズ実測

ADR (design doc 更新):
- [x] ADR-023 (retention sweep = Telemetry Ractor 内 Thread) — Q1 (2026-05-24)
- [x] ADR-024 (rollup = 1h batch + 5m provisional) — Q2 (2026-05-24 / 実装は 60s tick)
- [x] ADR-025 (token auth = 接続 1 行目 `auth: Bearer`) — Q4 (2026-05-24)
- [x] ADR-026 (sqlite3 Ractor 戦略 = main thread Thread 所有 + TelemetryRactor relay) — P2-S1 結果反映 (2026-05-23、G1 実装時に `Ractor.yield` 削除発見を反映して改訂)

完了基準 §2:
- [ ] §2.1 `rake test` green
- [ ] §2.2 `rake standard` clean
- [ ] §2.3 `rake steep` clean (**lenient + `:information` 降格を維持**。strict 昇格は Phase 1.5 後続 PR に再延期、Phase 2 ではキックオフしない)
- [x] §2.4 `rake control:smoke` 6 メソッド green (`test/control/smoke_runner.rb` + Rakefile `control:smoke`、単体 ControlPlaneRactor を throwaway UDS に spawn して 6 メソッド + auth-reject を検証)
- [ ] §2.5 家庭内 7 日連続稼働 / 再起動 0 / SERVFAIL < 0.1% / SQLite < 1 GB
- [ ] §2.6 systemd unit + journalctl 確認
- [x] §2.7 contract_version=1 が meta + engine_info に出る (Shared::Contract::VERSION = 1、TelemetryDB が meta テーブルに、ControlPlaneRactor が engine_info JSON-RPC レスポンスに含める)
- [ ] §2.8 P2-S1 / P2-S2 スパイクレポート
- [x] §2.9 ADR-023〜026 design doc 反映 (design doc §13 に ADR-023 / ADR-024 / ADR-025 / ADR-026 を確認)
- [ ] §2.10 `docs/phase2-dogfood.md` 完成

### Updates

実装中の進捗を日付付き (YYYY-MM-DD) + 1〜3 行で追記する。

- **2026-05-23** Phase 2 着手。Phase 1.5 で Steep strict 化を後続 PR に再延期したため、本 spec §2.3 を「lenient + `:information` 降格を維持」に注記更新 (Phase 1.5 spec §6.8 / `Steepfile` 冒頭 docstring と整合)。
- **2026-05-23** `sqlite3 ~> 2.9` gem を carbuncle.gemspec の dependency に追加。bundle install 後 sqlite3 2.9.4 (x86_64-linux-gnu, precompiled) が入る。
- **2026-05-23** **P2-S1 スパイク (sqlite3 + Ractor 互換性) 完了**。`spikes/phase2/p2_s1.md` + `scripts/p2_s1_sqlite3_ractor.rb`。9 観点で検証した結果、**sqlite3 2.9.4 は `SQLite3::Database#open_v2` を Ractor-unsafe としてマークしており、Ractor 内 (sub-Ractor) で open 不可** (Ractor 内 Thread でも同じ、unsafe チェックは Ractor 単位)。`T_DATA` のため Ractor 間 share も不可。fallback A (main thread Thread 所有) / C (receiver Ractor → main thread relay) は動作。Phase 2 spec §6.1 の TelemetryRactor 設計を **ADR-026 で書き換え**: TelemetryDB は main thread が所有、TelemetryRactor は relay 役、Engine#start で relay Thread + writer Thread を起動する形へ移行。
- **2026-05-23** **ADR-026 (sqlite3 Ractor 戦略)** を `dns-resolver-design.md` §13 に追加。ADR-023〜025 は実装着手時に確定記録予定。
- **2026-05-23** **Telemetry SQLite 基盤 (G1) 完了**: `shared/contract.rb` (CONTRACT_VERSION=1)、`shared/telemetry_db.rb` (SQLite handle + PRAGMAS + queries_YYYYMMDD 動的作成 + stats_hourly UPSERT + provisional + drop_old_partitions + meta CRUD)、`shared/telemetry_writer.rb` (row 構築 + blocked_only gate + client 正規化) を実装。`control/schema/v1.sql` (DDL) + `control/schema/README.md` (列挙値 / 命名 / 後方互換ルール) を凍結。RBS 3 種追加、`test/shared/test_telemetry_db.rb` で 11 ケース (partition / rollup with extra_total / provisional UPSERT / empty hour / retention DROP / reopen 後の永続性 など)。`rake test` 109 runs / 314 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。TelemetryRactor 拡張は別 commit (ADR-026 の relay 設計を実装) で対応。
- **2026-05-24** **TelemetryRactor relay + Listener 配線 (G1 完了)**: Messages::ResolveReply に decision / cache / dnssec_state / upstream / rcode を追加 (nil 許容)、Iterator の handle_request / run_state_machine が `[bytes, meta]` を返す形に変更、Listener が `TelemetryWriter.build_query_row` で row を組み立てて `[:record_query, row]` を Telemetry に送る配線を追加。Config に `telemetry_db_path` / `telemetry_retention_days` / `query_log` を追加。Engine#start に TelemetryDB instantiate + main Ractor inbox を読む **router Thread** + SQLite 書き込み専用 **writer Thread** を追加。Engine#stats も snapshot 経路を `@stats_snapshot_queue` 経由に切り替え (router Thread が振り分け)。`test/engines/ractor/test_telemetry_query_events.rb` で end-to-end (blocked NXDOMAIN → SQLite に row 観測 / allow row drop) を 2 ケース検証。**`Ractor.yield` は Ruby 4.0.4 で削除されていることが判明** (Ractor.singleton_methods に存在しない)、設計を一段書き直し: TelemetryRactor は yield ではなく `main_ractor << msg` で送るパターンに統一。decision enum も Phase 1 Policy.match の既存 symbol (`block_nxdomain` / `block_null` / `block_refused`) に揃えて schema/README + telemetry_db を修正 (`block_nx` / `block_zero` は廃止)。`rake test` 111 runs / 328 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。
- **2026-05-24** **Control Plane 拡張 (G3/G4) 完了**: ControlPlaneRactor に token 認証 (`auth: Bearer <hex64>\n` を接続 1 行目で `OpenSSL.fixed_length_secure_compare` で検証、IO.select 2 秒 timeout で silent client 防護)、`get_config` / `set_config` / `engine_info` 3 メソッドを追加。`HOT_RELOADABLE = %i[policy logging telemetry]`、deep_diff で他キー変更は -32002 restart_required、Config::Schema.validate! 失敗で -32003 validation_failed、get_config は control.token を `******` でマスク。Engine#start で `SecureRandom.hex(32)` 生成 + `config.control.token_file` (nil 可) に mode 0640 で書き出し。Phase 1 既存 ControlPlaneRactor の `Ractor.receive_if` (Ruby 4.0.4 未サポート、Phase 1 で気づかなかった bug) を **Thread + Ractor.receive + socket close** パターンに置換 (stopper Thread が `:stop` 受信時に server.close、main loop が IOError で break)。`Config::SCHEMA` を `Ractor.make_shareable` でラップ (Ractor 内 `validate!` 時の IsolationError を回避)。テストは `test/control/test_token_auth.rb` 4 ケース + `test/control/test_set_config.rb` 5 ケース。ADR-023〜025 を design doc §13 に追加 + ADR-026 を `Ractor.yield` 削除発見を反映して改訂。`rake test` 121 runs / 354 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。
- **2026-05-25** **openapi.yaml 凍結 (G5) 完了**: `control/openapi.yaml` を contract_version 1 として凍結。トップに `contract_version` / `transport` (jsonrpc-2.0 over UDS) / `auth` (Bearer 形式、case-insensitive header、constant-time 比較、2 秒 silent timeout)、`methods` に 6 メソッド (reload_policy / flush_cache / stats / get_config / set_config / engine_info) の params + result を JSON Schema 2020-12 サブセットで記述、`errors` に -32001 / -32002 / -32003 (unauthorized / restart_required / validation_failed)。`test/control/test_openapi_contract.rb` で 12 ケース検証: contract_version 一致 / methods キー集合一致 / errors キー集合一致 / 各 method の result required keys (engine_info / reload_policy / flush_cache / stats) / get_config の token mask / set_config の applied shape / -32002 / -32003 / -32601 / token_ok? のフェールパス全部。テストは `JSON.generate + JSON.parse` でラウンドトリップしてワイヤ実態 (string key) で assertion (内部 hash は symbol key)。**ControlPlaneRactor の stats レスポンス整形を修正**: openapi.yaml の `required: [engine, uptime_sec]` に合わせて、ControlPlaneRactor 自身が telemetry dump 直後に `:engine` 注入 + `:_uptime_sec` → `:uptime_sec` リネームを実行 (Engine#stats と同じ shape)。`rake test` 133 runs / 389 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。
- **2026-05-25** **Dockerfile + compose.yml (G7) 完了**: multi-stage `Dockerfile` (builder = `ruby:4.0.4-slim-bookworm` + build-essential + libsqlite3-dev + libyaml-dev + git で `bundle install --deployment` + `rake compile`、runtime = 同 image + libsqlite3-0 + libyaml-0-2 + git、USER 1000:1000)。base image は `ARG RUBY_IMAGE` で一元化。`compose.yml` (Compose v2 ファイル名規約) は resolver サービスのみ + web 用 Phase 2.5 placeholder コメント。`compose/resolver-config.yaml` は dev 用 minimal (listen 0.0.0.0:5353 / blocked_only / SQLite at /var/lib/carbuncle/stats.db / control socket + token_file)。`.dockerignore` で test / spikes / docs / sig / spec ファイル / .git / vendor/bundle を除外。**動作確認**: `docker build` 成功 → コンテナ起動 → DNS query が SERVFAIL (root_hints 未設定の予期動作) で返ることを `dig @127.0.0.1 -p 6053 example.com.` で観測。**副次的 bug fix**: `Config.build` の `hash.dig(:engine, :iterator_count)` が `engine: "ractor"` (string) の YAML に対して `String#dig` がないと落ちる Phase 1 既存 bug を、`hash[:engine].is_a?(Hash) ? ... : nil` に安全化。**Build hurdle メモ**: gemspec が `git ls-files -z` を呼ぶため builder + runtime 両方に git バイナリ必須、psych が libyaml に動的リンクするため libyaml-dev (build) + libyaml-0-2 (runtime) が必須、bundler の lockfile 自動アップグレード (4.0.10 → 4.0.12) でビルドが一度走り直すが結果は same。`rake test` 133 runs / 389 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。
- **2026-05-27** **G2 cache.* events 完了**: Phase 2 spec §6.2 / Q20 のうち cache.* (hit / miss / coalesced / put / evict) のみを実装。`Pure::Cache::LRU#put` の戻り値を `nil` から evict 数 (Integer) に変更 (既存呼び出し側は戻り値を無視、後方互換)。`CacheRactor.spawn` に `telemetry:` キーワード追加 (nil でも動く Phase 1 互換)、`:get` / `:put` 分岐で `CacheRactor.emit(tel, name, key, **extras)` を呼ぶ。payload は `{name, qtype, qclass}` + 各 event の extras (cache.coalesced は `waiter_count`、cache.put は `ttl`、cache.evict は `count`)。Engine#start で CacheRactor に telemetry を渡す。`test/engines/ractor/test_cache_events.rb` 5 ケース (miss / put + hit / coalesced + waiter_count / evict / telemetry nil でクラッシュしない)。spy receiver Ractor で event を直接観測 (TelemetryRactor の JsonLogger を経由しない)。**Gating は案 A** (現状維持、JsonLogger filter のみ) — TelemetryRactor 側 / emit 側に分岐は入れず、debug event は info production でも Ractor 間メッセージは飛ぶが JsonLogger で drop。Phase 3 で量が問題になれば再検討。**iterator.upstream_query / fetch_limiter.* / query.* event は Phase 2 後続 PR に延期**。`rake test` 138 runs / 406 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。
- **2026-05-28** **G2 query.* events 完了** (plan `.claude/plans/fluffy-sniffing-candy.md`): Listener に `emit_query_event(tel, name, level, **payload)` helper を追加し、4 event を emit。`query.received` (debug、decode 成功後 + Iterator dispatch 手前、qname は `query_log == :full` のときのみ §9.3.9)、`query.rate_limited` (info、rate_limit hit 直後、payload は client_addr のみ qname なし)、`query.resolved` (info、allow decision、`query_log == :blocked_only` のとき skip)、`query.blocked` (info、`block_*` + `refused` decision を集約、cache/latency_ms は payload に含めない)。emit 順序は response 送信 → query.* event → record_query。**`decision: "refused"` (FORMERR/SERVFAIL) は query.blocked に集約**、`Wire::DecodeError` は Phase 1 通り silently drop (event なし)、rate_limit hit 時は decode 前なので query.received は出さない。Gating は cache.* と同じ案 A。`test/engines/ractor/test_listener_events.rb` 6 ケース (spy Ractor + 各 test 直書きダミー Iterator + UDPSocket)、`test_telemetry_query_events.rb` に `query.blocked` event が SQLite row を増やさない regression 1 ケース追加。Phase 2 spec §6.2 表本体は当初設計の凍結記録として不変更。`rake test` 145 runs / 443 assertions / 0 failures、`rake standard` clean、`rake steep` 0 errors。**iterator.upstream_query / fetch_limiter.* event のみ Phase 2 後続 PR に延期**。
- **2026-05-30** **G2 iterator.upstream_query event 完了** (plan `.claude/plans/amber-drifting-heron.md`): Iterator の `run_state_machine` `:query_ns` 分岐、fetch slot acquire 後・`udp_send_recv` 直前に inline emit を追加。payload は §6.2 表通り 5 key (`ns_addr` は IP のみ・port なし / `qname_intermediate` は `Pure::Iterative.outgoing_question(state)` 由来の clean lowercase / `qtype` は outgoing 値 = QMin 中間段 NS / 最終段は client qtype / `depth` `sidequery_budget_remaining` は state そのまま)。粒度は「送信試行ごと」(timeout / txid mismatch で失敗する hop も emit、addr-less candidate と total_resolve_timeout 超過は emit なし)。qname privacy ガードなし (§6.2 表に注記なし、debug 限定で production JSON ログ・SQLite 共に出ない)。Gating は案 A、production コード変更は iterator.rb 1 箇所のみ (Engine は既に `Iterator.spawn(telemetry:)` で配線済み、RBS は `run_state_machine` が未記載 + `outgoing_question` 型付け済みで無変更、openapi.yaml は telemetry event 非記載で無変更)。`test/engines/ractor/test_iterator_events.rb` 4 ケース (intermediate qtype=NS payload / final qtype=A 成功 + A answer / dead候補`127.0.0.2:65535` + `upstream_timeout_ms: 200` で budget `[32, 31]` 減 + ns_addr `["127.0.0.2", "127.0.0.1"]` 識別 / telemetry nil でクラッシュしない)。spy receiver Ractor + main を listener として register する方式。SQLite 非汚染の regression テストは追加なし (query.* で同経路を実証済み + `:event` は構造上 `:db_write` に到達不能)。`rake test` 149 runs / 465 assertions / 0 failures / 1 skip (既存 Knot)、`rake standard` clean、`rake steep` 0 errors。**残るは fetch_limiter.* (queued / released) のみ**、FetchLimiter Ractor に telemetry 引数追加が必要なため別 PR に延期。
- **2026-05-31** **G2 fetch_limiter.* event 完了 → G2 (Telemetry イベント拡充) 全完了** (plan `.claude/plans/merry-crafting-newell.md`): FetchLimiter に `spawn(limit:, telemetry: nil)` を追加し block へ `tel` を受け渡し、inline emit 2 箇所を追加。`fetch_limiter.queued` (debug) は `:acquire` で slot 満杯のため待ち行列入りした直後に emit、payload は `{ns_addr, queue_depth_at_event}` (`queue_depth_at_event` = requester 追加後の `waiters[addr].size`、per-addr 待ち行列長)。`fetch_limiter.released` (debug) は `:release` 分岐の先頭で**無条件** emit (`counts[addr]` が 0 でも待機者ゼロでも 1 回、payload `{ns_addr}`)。**`ns_addr` は IP のみ (port なし)** — FetchLimiter が受け取る addr は iterator.rb の `unwrap_addr(addr).first.to_s` = `addr.ip.to_s` であり port を含まないため (iterator.upstream_query の ns_addr と同一値)。**Iterator の ensure 例外パス (`iterator.rb` ensure) が投げる :release も released を emit** するが、正常フローでは `acquired_addrs.delete` 済みで二重 release は起きず、FetchLimiter 側では出所を区別しない。Gating は案 A (JsonLogger filter のみ、debug は production info で drop)、§6.2 表本体は凍結のまま (clarification は本ログのみ)。production コード変更は `fetch_limiter.rb` (emit + docstring + `@param`) と `engine.rb` (`FetchLimiter.spawn(telemetry:)` 配線) の 2 箇所、RBS は `fetch_limiter` 型定義が元々無く無変更、openapi.yaml は telemetry event 非記載で無変更。`test/engines/ractor/test_fetch_limiter_events.rb` 4 ケース (queued depth 1→2 増加 + 即時付与で queued 非発火の負 assertion / release 待機者ありで released / release 待機者なし counts 1→0 でも released / telemetry nil 非クラッシュ)、spy receiver Ractor + `Ractor.current` requester + `[:granted]` 明示 drain。SQLite 非汚染 regression は `:event` が構造上 `:db_write`/`:record_query` に到達不能なため追加なし。`rake test` 153 runs / 474 assertions / 0 failures / 1 skip (既存 Knot)、`rake standard` clean、`rake steep` 0 errors。
- **2026-06-05** **`docs/phase2-dogfood.md` scaffold 作成**: `phase1-perf.md` の TODO プレースホルダー方式で、運用環境 / セットアップ / 完了基準表 (§2.5 の 4 基準: 7 日連続 / 再起動 0 / SERVFAIL < 0.1% / SQLite < 1 GB と測定コマンド) / 日次観測ログ (Day 1〜7 表) / incident ログ (P2-S2 syscall 知見の受け皿) / 最終 SQLite サイズ実測 / 観察 / Phase 2.5・3 申し送り の枠を用意。冒頭に「運用前 (scaffold)」注記。**実データは dogfooding 開始〜終了で埋める**ため §12 doc チェックリストと §2.5 / §2.10 は `[ ]` のまま。コード作業はこれで完了、以降は実機 dogfooding フェーズ。
- **2026-06-05** **`rake control:smoke` 作成 (§2.4)**: `test/control/smoke_runner.rb` (`ControlSmokeRunner.run!`、`e2e:dig` ランナーの module_function + abort パターン踏襲) と Rakefile の `control:smoke` namespace task を追加。Engine 全体ではなく ControlPlaneRactor を **単体 spawn** (policy_gate / cache / telemetry を nil — 各ハンドラは nil-safe で success payload を返す) し、throwaway UDS (`Dir.tmpdir`) + 自動生成 token で 6 メソッド (engine_info / stats / get_config / reload_policy / flush_cache / set_config) を Bearer auth 経由で叩いて全て `result` を返すことを検証。ディスパッチャが 1 接続 1 リクエスト (応答後 conn.close) のため各メソッドで再接続。加えて不正 token で `-32001 unauthorized` が返ることも確認。set_config は CONFIG_SNAPSHOT をそのまま送り deep-diff 空 → `accepted, applied: []`。`e2e:dig` / `conformance:knot` 同様 default task には含めない (socket/Ractor を張るため別 task)。`rake control:smoke` green、`rake standard` clean。
- **2026-06-05** **spec bookkeeping 掃除**: §12 テストチェックリストの重複 `[ ]` 4 行 (`test_telemetry_query_events` / `test_openapi_contract` / `test_set_config` / `test_token_auth` — いずれも上部で `[x]` 済み) を削除し、未記録だった `test/shared/test_config.rb` を追加。§2.9 (ADR-023〜026 design doc 反映) は design doc §13 に 4 件すべて存在することを確認し `[x]` 化。コード変更なし。残る未完は実機系 (§2.5 dogfooding / §2.6 systemd+journalctl / §2.8 P2-S2 spike / §2.10 phase2-dogfood.md)、optional の `test/integration/test_systemd_unit.rb`、最終ゲート §2.1〜2.4 のみ。
- **2026-06-05** **`exe/carbuncle-resolver --write-token PATH` 追加**: spec §112 の「起動時 token を所定パスに書き出す」を、書き出し先 (`control_token_file`) の override として実装。CLI フラグ → `overrides[:control_token_file]` → `Config.build` → `Engine#start` の `generate_and_write_control_token` が既に config.control_token_file へ mode 0640 で書く既存経路に流すだけ (Engine 側は無変更)。YAML `control.token_file` より優先。exe は steep 非対象・既存テストなしのため、依存する override 契約を `test/shared/test_config.rb` 4 ケース (default nil / YAML / override 優先 / override 単独) で新規担保。フラグ登録は `--help` で目視確認 (exit 0)。`docs/control-plane.md` §2 と `docs/operations.md` §4 に追記。`rake test` 157 runs / 478 assertions / 0 failures / 1 skip、`rake standard` clean、`rake steep` 0 errors。**deploy/exe ブロック完了** (残るは実機検証 §2.6 / P2-S2 spike / dogfood)。
- **2026-06-04** **systemd unit 3 ファイル作成**: `deploy/systemd/carbuncle-resolver.service` / `.sysusers` / `.tmpfiles` を spec §6.5 の凍結内容で作成。`.service` は capability drop (`CAP_NET_BIND_SERVICE` のみ) + サンドボックス (`ProtectSystem=strict` / `SystemCallFilter=@system-service` / `RestrictAddressFamilies` 等) + `RuntimeDirectory`/`StateDirectory`。`.sysusers` は `carbuncle` システムユーザ、`.tmpfiles` は `/run/carbuncle` (0750、group `carbuncle-web` で web から socket/token を読める、group が無ければ `carbuncle` に変える旨をコメント)。`systemd-analyze verify` はディレクティブ妥当性 OK (dev 環境ではバイナリ未インストールの警告のみ)。`docs/operations.md` の「未 commit」状態注記を「同梱済み」に更新。残 deploy/exe は `exe/carbuncle-resolver --write-token PATH` のみ、実機検証 (§2.6) と P2-S2 サンドボックス syscall 検証は別途。
- **2026-06-03** **運用ドキュメント 3 本作成**: `docs/telemetry-schema.md` (telemetry SQLite 運用ガイド — 有効化条件 `telemetry.db_path` / WAL サイドカー / read-only 読み出し / 運用クエリ集 / retention sweep / backup)、`docs/control-plane.md` (control plane 運用ガイド — UDS socket + Bearer token 認証フロー / 6 メソッド概要 / socat + Ruby 呼び出し例 / set_config の hot-reload vs restart_required / エラーコード / トラブルシュート)、`docs/operations.md` (デプロイ運用ガイド — Docker compose / systemd unit 3 種 / 設定ファイル / journald + jq ログ確認 / 動作確認 / トラブルシュート)。3 本とも **重複を避け**、列挙値・後方互換は `control/schema/README.md`、IPC スキーマは `control/openapi.yaml` を正典として参照する構成。`operations.md` は `deploy/systemd/*` unit ファイルが未 commit のため spec §6.5 の凍結内容を先行ドキュメント化し、冒頭に状態注記を付与。既存 `docs/` (ractor-engine.md / phase1-perf.md / security-tracking.md) と相互リンク。残ドキュメントは `docs/phase2-dogfood.md` (7 日運用後に実データで確定) のみ。
- **2026-06-06** **P2-S2 spike 着手 (足場)**: `spikes/phase2/p2_s2.md` (レポート scaffold) + `scripts/p2_s2_syscall_audit.sh` を作成。`p2_s1.md` の体裁に倣い、検証環境 / 対象ユニットの sandbox 指定 / ワークロード別の要求 syscall 群と `@system-service` 充足見込み表 / Pi 実機手順 (ハード化ユニット起動 → 全経路ワークロード発火 → SECCOMP 拒否回収) / 結果表 (TODO) / 判定を用意。**実機未実施** (実 systemd + audit subsystem を要するため Pi で回す)。要注意点を 2 つ明記: (1) **`MemoryDenyWriteExecute=yes` は Ruby YJIT と両立しない** (W→X ページ書換が EPERM)、+PRISM のみで YJIT 無効を実機で確認すること、(2) **`clone3`** が古い systemd の `@system-service` セットに含まれず Ractor の pthread 生成が EPERM になりうる最優先確認点。スクリプトは auditd (`ausearch`/`ausyscall`、spec が指す auditctl 経路) と auditd 無し環境の `journalctl -k` SECCOMP 監査の両経路をフォールバックで試し、拒否 syscall 番号を名前解決して出力。`bash -n` 構文 OK。SECCOMP 拒否があれば追加 `SystemCallFilter=` 行で最小補完 → 0 件まで反復し、結果と最終フィルタを表に記入する運用。

---

## 13. Interview ログ (実装中は参照のみ)

### 設計確定済み (本書および design doc / Phase 1 spec で固まっている)

- contract_version の単一値運用 (design doc §8.5)
- telemetry スキーマの基本構造 (design doc §8.2)
- IPC は JSON-RPC 2.0 over UDS、6 メソッド (design doc §8.3)
- token 認証 (ADR-010)
- systemd 専用 UID `carbuncle`、capability drop (design doc §9.3.8)
- Web UI は別リポジトリ `carbuncle-web` (ADR-003)
- query log default は blocked_only (Phase 1 Q23、Phase 2 で実 effective)
- Phase 1 で deferred した event 名 (query.* / cache.* / fetch_limiter.* / iterator.upstream_query) を Phase 2 で実装

### 確定 (interview round 1, 2026-05-22)

- **Q15 (sqlite3 Ractor 互換性)**: P2-S1 を Phase 2 着手直後に先行実行。動けば **Telemetry Ractor 内で直接 SQLite を扱う**。フォールバックは Thread 隔離 (Telemetry Ractor → in-process Queue → main thread が SQLite を引く) (§6.1)
- **Q1 (Retention sweep)**: Telemetry Ractor 内 `Thread.new { loop { sleep 3600; ractor << [:retention_sweep] } }` で 1 時間 1 回。外部依存ゼロ (§6.1)
- **Q2 (Hourly rollup)**: Telemetry Ractor 内 Thread が 1 時間ごとに直前時間を UPSERT、5 分ごとに current hour を `provisional = TRUE` 行で上書き。Web UI は `stats_hourly` を SELECT するだけで現在時刻まで見える (§6.1)
- **Q7 (stats.db path)**: design doc §9.4.2 通り `/var/lib/carbuncle/stats.db`、mode 0640、owner `carbuncle:carbuncle`。Web UI backend は同一ホスト + carbuncle group メンバ前提 (§6.1)

### 確定 (interview round 2, 2026-05-22)

- **Q3 (Hot-reload range)**: design doc §8.1 通り — `policy.*` / `logging.*` / `telemetry.retention_days` のみ hot-reload。他は `-32002 restart_required` (§6.3 set_config)
- **Q4 (Token frame)**: 接続直後 1 行目に `auth: Bearer <token>\n`、OpenSSL.fixed_length_secure_compare で検証 (§6.3 token 認証、ADR-025)
- **Q5 (set_config diff)**: 全置換で受付 → ディープ diff → HOT_RELOADABLE 外が変わってたら restart_required (§6.3 set_config)
- **Q6 (openapi.yaml form)**: カスタム YAML schema (methods/params/result/errors を JSON Schema 2020-12 で記述) (§6.4)

### 確定 (interview round 3, 2026-05-22)

- **Q9 (Docker base)**: `ruby:4.0.4-slim-bookworm` 相当 + `libsqlite3-0`。USER 1000:1000 で非 root (§4 exe / Dockerfile)
- **Q10 (Phase 1 後続)**: 別 `dns-resolver-phase1.5-spec.md` を起案。Phase 2 は Phase 1.5 完了が前提 (§7)
- **Q11 (carbuncle-web)**: Phase 2 完了後の **Phase 2.5 マイルストーン** で別 spec として起案。Phase 2 自体は resolver 単体での dogfooding (§1 / §11)
- **Q12 (Prometheus /metrics)**: Phase 3 で FiberEngine と一緒に。Phase 2 は SQLite + ad hoc クエリで代替 (§3 out-of-scope)
- **Q8 (Frontend framework)**: Phase 2 では決めない (carbuncle-web 側 spec の管掌)

### 確定 (interview round 4, 2026-05-22)

- **Q13 (Dogfooding gate)**: 完了基準に含める — 7 日連続稼働 / 再起動 0 回 / SERVFAIL < 0.1% (§2.5)
- **Q14 (query log policy)**: blocked_only default — `decision != allow` だけ `queries_*` に詳細 INSERT、`allow` は `stats_hourly.total` カウンタのみ (§6.1)
- **Q16 (queries_* index)**: `(ts DESC)` / `(decision, ts DESC)` / `(qname)` の 3 個 (§6.1)

### 確定 (interview round 5, 2026-05-22)

- **Q17 (meta keys)**: Phase 2 では `contract_version` のみ。他は Phase 3 以降で必要になれば追加 (§6.1)
- **Q18 (partition TZ)**: UTC 固定 (§6.1)
- **Q19 (error codes)**: `-32001 unauthorized` / `-32002 restart_required` / `-32003 validation_failed` (§6.4 openapi.yaml)
- **Q20 (SQLite + JSON 二重)**: query.* は SQLite + JSON 両方に出す。`logging.query_log` で出力範囲を制御 (§6.2)

### 確定 (interview round 6, 2026-05-22)

- **Q21 (Row builder)**: Listener が組み立てる。`ResolveReply` を decision / cache / dnssec_state / upstream / rcode で拡張 (§6.2)
- **Q22 (Partition race)**: `CREATE TABLE IF NOT EXISTS` + in-process Set memo で insert 前に毎回 idempotent 確認 (§6.1)
- **Q23 (Control Plane concurrency)**: Phase 1 の 1 接続シリアル処理を維持、Phase 3 で見直し
- **Q24 (systemd SystemCallFilter)**: `@system-service` でスタート、P2-S2 で audit log から NG syscall を抽出して spec を補強

### 確定 (interview round 7, 2026-05-22)

- **Q25 (compose.yml)**: Phase 2 は resolver サービスのみ。Phase 2.5 で `# web:` コメントを外す形 (§6.6)
- **Q26 (contract mismatch)**: resolver は `engine_info` で返すだけ、Web UI が version 一致をチェックする責務 (§6.3 engine_info)
- **Q27 (SQLite size budget)**: 30 日 retention で **1 GB 以下** を完了基準ライン (§2.5)
- **Q28 (P2-S2 placement)**: 週 3 で systemd unit と同週、SystemCallFilter は audit log を見て補強 (§11)

