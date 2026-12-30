# Carbuncle DNS — Telemetry SQLite 運用ガイド

Phase 2 spec §6.1 / §6.2 — resolver が書き出す telemetry SQLite データベースを
運用者・外部コンシューマ (carbuncle-web、ad hoc な `sqlite3` CLI) が読むための
ガイド。

**正典 (source of truth) は分けて管理している。** 本書は「使い方」に集中し、
スキーマの確定仕様は以下に委ねる:

- [`control/schema/v1.sql`](../control/schema/v1.sql) — 凍結済み DDL
- [`control/schema/README.md`](../control/schema/README.md) — **列挙値・partition 命名・後方互換ルールの正典**
- [`lib/carbuncle/resolver/shared/telemetry_db.rb`](../lib/carbuncle/resolver/shared/telemetry_db.rb) — ランタイム実装

列挙値 (`decision` / `cache` / `dnssec_state` など) の完全な意味と、外部リーダーが
守るべき互換性ルールは `control/schema/README.md` を参照すること。本書では重複させない。

---

## 1. telemetry を有効にする

telemetry SQLite は **`telemetry.db_path` が設定されているときだけ** 作られる。
未設定なら resolver は in-memory カウンタ (control plane の `stats` で取得可能) のみ
動かし、SQLite ファイルは一切作らない。

```yaml
# /etc/carbuncle/resolver.yaml
telemetry:
  db_path: /var/lib/carbuncle/stats.db   # これが無いと SQLite は無効
  retention_days: 30                      # default 30

logging:
  level: info            # debug / info / warn / error。default info
  query_log: blocked_only # blocked_only (default) | full
```

- `logging.query_log` が `blocked_only` (default) のとき、`decision = 'allow'` の行は
  `queries_YYYYMMDD` に **insert されない**。許可クエリはエンジンがメモリ上で時間ごとに
  数え、rollup で `stats_hourly` (と `stats_hourly_by_engine`) の `total` / `cached` /
  `avg_latency_ms` に足す (`avg_latency_ms` は許可も含む全クエリの平均)。この集計は
  `dnssec_*` と同じく再起動で進行中の時間のぶんが消える。プライバシー上、許可ドメイン名を
  残したくない家庭内運用での既定。
- `full` にすると全クエリ (qname 込み) が partition に記録される。
- `cache.* / fetch_limiter.* / iterator.upstream_query` の debug イベントは
  `logging.level: debug` のときだけ JSON ログに出る。これらは SQLite には書かれない
  (JSON ログ専用、§6.2)。SQLite に入るのは `[:record_query, row]` 経路の 1 クエリ
  1 行だけ。

---

## 2. ファイルの場所と構成

| ファイル | 役割 |
|----------|------|
| `stats.db` | 本体 (`telemetry.db_path` で指定したパス) |
| `stats.db-wal` | WAL (Write-Ahead Log) サイドカー |
| `stats.db-shm` | WAL 共有メモリインデックス |

WAL モードで動くため `-wal` / `-shm` の 2 ファイルが同じディレクトリに生成される。
リーダー (carbuncle-web 等) は **3 ファイルすべてに read 権限** が必要。書き込むのは
resolver の UID だけ。

テーブルは 4 つ。詳細は `control/schema/README.md` §2 を参照:

| table | 概要 |
|-------|------|
| `meta` | key/value。`contract_version` などを保持 |
| `queries_YYYYMMDD` | UTC 日付ごとの partition。1 クエリ 1 行 (blocked_only では非 allow のみ) |
| `stats_hourly` | UTC 1 時間ごとの集計。`provisional = 1` は進行中の時間。Phase 4 で `dnssec_*` 4 列、Phase 5 で `dot_*` 8 列、`doh_*` 4 列、`adot_*` 6 列を追加 (§4) |
| `stats_hourly_by_engine` | 上記の **engine 別** 内訳 (`PRIMARY KEY (hour, engine)`)。同じく `dnssec_*` / `dot_*` / `doh_*` / `adot_*` 列を持つ |

partition 名は **UTC 日付** で決まる (JST 変換は書き込み時に行わない)。詳細は
README §3。

各 `queries_*` 行には Phase 3 で追加された `engine` 列 (`ractor` | `fiber`、どちらの
engine が記録したか) がある。resolver は一度に片方の engine だけで動くため、同一
DB を複数実行 / engine 切替で共有したときにレコードを区別できる。`engine` 列導入前の
既存行はすべて `ractor` として backfill される (README §4.6 / §6.6)。

---

## 3. 安全な読み方

resolver を止めずに読む。WAL モードなので concurrent reader は壊れないが、必ず
**read-only** で開くこと:

```sh
# read-only で開く (file: URI + mode=ro)。誤って WAL を巻き戻さない。
sqlite3 'file:/var/lib/carbuncle/stats.db?mode=ro' \
  'SELECT key, value FROM meta;'
```

`contract_version` を最初に確認し、`1` 以外なら本書の前提が崩れている可能性がある
(将来の破壊的変更時に bump される、README §1):

```sh
sqlite3 'file:/var/lib/carbuncle/stats.db?mode=ro' \
  "SELECT value FROM meta WHERE key = 'contract_version';"
```

partition テーブルは遅延作成なので、まだクエリが来ていない日付のテーブルは存在
しない。リーダーは `queries_20260101` が無く `queries_20260201` がある状況を許容
すること (README §6.4)。存在確認は:

```sh
sqlite3 'file:/var/lib/carbuncle/stats.db?mode=ro' \
  "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'queries_%' ORDER BY name;"
```

---

## 4. 運用クエリ集

`control/schema/README.md` §8 のサンプルに加えて、運用でよく使うもの。日付
`20260601` の部分は対象日 (UTC) に置き換える。

```sql
-- 今日ブロックされたクエリの直近 100 件
SELECT ts, client, qname, qtype, decision
FROM   queries_20260601
WHERE  decision IN ('block_nxdomain', 'block_refused', 'block_null')
ORDER  BY ts DESC
LIMIT  100;

-- 今日いちばんブロックされているドメイン上位 20
SELECT qname, COUNT(*) AS hits
FROM   queries_20260601
WHERE  decision LIKE 'block_%'
GROUP  BY qname
ORDER  BY hits DESC
LIMIT  20;

-- 直近 24 時間のブロック率 (stats_hourly は allow も total に含む)
SELECT hour,
       blocked,
       total,
       CASE WHEN total > 0 THEN ROUND(blocked * 100.0 / total, 2) ELSE NULL END AS block_pct
FROM   stats_hourly
WHERE  hour >= (strftime('%s','now') - 86400) * 1000
ORDER  BY hour DESC;

-- SERVFAIL を返したクエリ (rcode = 2) — 上流障害の調査
SELECT ts, client, qname, qtype, upstream
FROM   queries_20260601
WHERE  rcode = 2
ORDER  BY ts DESC
LIMIT  50;

-- レイテンシの時間帯別平均 (provisional 行も含む)
SELECT hour, ROUND(avg_latency_ms, 1) AS avg_ms, total
FROM   stats_hourly
ORDER  BY hour DESC
LIMIT  24;

-- どちらの engine が今日のレコードを記録したか (ractor / fiber)
SELECT engine, COUNT(*) AS hits
FROM   queries_20260601
GROUP  BY engine
ORDER  BY hits DESC;

-- engine 別の時間帯別集計 (直近 24h)
SELECT hour, engine, total, blocked, cached
FROM   stats_hourly_by_engine
WHERE  hour >= (strftime('%s','now') - 86400) * 1000
ORDER  BY hour DESC, engine ASC;

-- 直近 24 時間の DNSSEC 保護率 (4 状態件数と secure%)
SELECT hour,
       dnssec_secure, dnssec_insecure, dnssec_bogus, dnssec_indeterminate,
       (dnssec_secure + dnssec_insecure + dnssec_bogus + dnssec_indeterminate) AS evaluated,
       CASE
         WHEN (dnssec_secure + dnssec_insecure + dnssec_bogus + dnssec_indeterminate) > 0
         THEN ROUND(dnssec_secure * 100.0 /
              (dnssec_secure + dnssec_insecure + dnssec_bogus + dnssec_indeterminate), 1)
         ELSE NULL
       END AS secure_pct
FROM   stats_hourly
WHERE  hour >= (strftime('%s','now') - 86400) * 1000
ORDER  BY hour DESC;
```

> `carbuncle-telemetry` の出力にも period 単位の "By engine" 内訳 (text 表 +
> JSON `by_engine`) が出る。

### DoT カウンタの読み方

`stats_hourly` / `stats_hourly_by_engine` の `dot_*` 6 列は、DoT の層 1 イベントと
1 対 1 に対応する件数 (ADR-051)。層 1 が「なぜ」を JSON ログで説明するのに対し、
この列は「いつから起きているか」を答える。

| 列 | 対応イベント | 動く条件 |
|----|--------------|----------|
| `dot_iterator_handshake_ok` | `iterator.dot_handshake_ok` | forwarding モード時のみ |
| `dot_iterator_handshake_fail` | `iterator.dot_handshake_fail` | 同上 |
| `dot_iterator_query_fail` | `iterator.dot_query_fail` | 同上 |
| `dot_iterator_all_failed` | `iterator.dot_all_failed` | 同上 |
| `dot_listener_handshake_ok` | `listener.dot_handshake_ok` | DoT リスナ設定時のみ |
| `dot_listener_handshake_fail` | `listener.dot_handshake_fail` | 同上 |
| `dot_listener_queries` | (イベントではない) | DoT 接続上で返した応答数 |
| `dot_listener_conn_refused` | `listener.dot_conn_refused` | `dot_max_connections` 到達で断った接続数 |

- **`reason` では分割していない**。`reason` の列挙値をスキーマに固定しないための
  意図的な設計で、新しい `reason` が増えても列追加は要らない。カウンタが動いたら
  JSON ログ (`docs/dot.md` §観測) を見て原因を切り分ける。
  2026-08-15 に本番 7 日分で再検討したが `*_handshake_fail` が両方とも 0 だったため
  現状維持とした (ADR-051 の「`reason` 分割の再検討」に条件と手順)。**`fail` 系カウンタが
  常態的に 0 でなくなり、かつ `reason` が混在したとき**が再検討のタイミング。
- **`logging.level` から独立**。`listener.dot_handshake_ok` は `debug` イベントなので
  本番の `info` ではログに出ないが、カウンタは常に動く。ログレベルを上げずに
  ハンドシェイク数を追えるのはこの列だけ。
- **`queries_per_conn`** (`carbuncle-telemetry` が導出、列ではない) は
  `dot_listener_queries / dot_listener_handshake_ok`。**接続再利用 (ADR-049) が
  効いているかの直接の指標**で、1 接続 1 クエリなら ~1.0、正常な再利用では
  それより大きくなる。
  **`total` を分子に使ってはいけない**: `total` は全トランスポート (UDP/TCP/DoT)・
  全クライアントのクエリ数なので、DoT 限定のハンドシェイク数と割ると比にならない
  (本番で 3 ハンドシェイクに対し 32259 queries/conn という無意味な値が出た)。
  そのために `dot_listener_queries` を別に数えている。
- 件数の出どころと再起動の制限は下の DNSSEC と同じ (in-memory タリー、`provisional`
  の時間は再起動で部分的に失われる)。

### DoH カウンタの読み方

`doh_*` 4 列は DoT の `dot_*` と同じ設計 (ADR-058)。上り DoH は存在しないので
`iterator_*` は無い。

| 列 | 動くとき |
|----|----------|
| `doh_listener_handshake_ok` | 接続を受け入れた (TLS 成立後) |
| `doh_listener_handshake_fail` | **常に 0**。async-http がハンドシェイクを内部で完了するため観測できない (ADR-057) |
| `doh_listener_queries` | HTTP 200 で応答した回数。rate_limited の REFUSED は含まない |
| `doh_listener_conn_refused` | `doh_max_connections` で断った回数 |

`queries_per_conn` の導出も DoT と同じで、分子は `doh_listener_queries`。
`total` を使ってはいけない理由も同じ (§DoT カウンタの読み方を参照)。

`queries_*` に `transport` 列は足していない (ADR-051 と同じ判断)。

### ADoT カウンタの読み方

`adot_*` 6 列は iterative 解決で**権威サーバへ送ったクエリ**を数える (RFC 9539、ADR-063)。
`upstream.adot` を有効にした FiberEngine だけが動かし、無効時は常に 0。`dot_iterator_*`
(forwarding の上り) とは別物。

| 列 | 数えるもの |
|----|-----------|
| `adot_sent_encrypted` | 権威へ DoT でクエリを**書き込んだ**回数 (probe を含む) |
| `adot_sent_cleartext` | 権威へ Do53 (UDP / TCP) でクエリを**送った**回数 |
| `adot_handshake_ok` | 成立した DoT ハンドシェイク (probe と、既知サーバへの張り直し) |
| `adot_handshake_fail` | 失敗した DoT 接続 (connect 失敗を含む)。853 を開けていないサーバへの probe で大きくなるのが正常 |
| `adot_probe_ok` | 新しく DoT 対応と分かったサーバ |
| `adot_fallback` | DoT で送ろうとして失敗し、Do53 で送り直したクエリ |

- **暗号化率** = `adot_sent_encrypted / (adot_sent_encrypted + adot_sent_cleartext)`。
  列にはせず reader が導出する (`carbuncle-telemetry` の `ADoT:` 行)。「送った回数」で
  数えるのは、平文で送った時点で漏れていて、応答の有無は関係ないため。同じクエリを
  probe で両方に送ったら両方に 1 ずつ入る。
- `queries_per_adot_conn` = `adot_sent_encrypted / adot_handshake_ok`。
- どちらの式にも `total` を使ってはいけない。`total` はクライアントからのクエリ数で、
  権威へ送った数ではない (1 回の解決で権威へは何回も送るし、キャッシュ命中なら 0 回)。
- 件数の出どころと再起動の制限は DoT と同じ。

### DNSSEC 保護率の読み方

`stats_hourly` / `stats_hourly_by_engine` の `dnssec_*` 4 列は、その時間に解決した
クエリの `dnssec_state` 別件数。`carbuncle-telemetry` はこれを period / 時間別 /
engine 別に集計し、**secure%** を次式で出す:

```
secure% = dnssec_secure / (dnssec_secure + dnssec_insecure + dnssec_bogus + dnssec_indeterminate)
```

- 分母 (`evaluated`) は **4 状態すべての和**。`indeterminate`（検証未到達）も分母に
  含むため、検証が結論に達したクエリだけの比率を見たい場合は
  `dnssec_secure / (dnssec_secure + dnssec_insecure + dnssec_bogus)` を自前で計算する。
- `evaluated == 0`（DNSSEC 無効など、全件 `dnssec_state = NULL`）のときは secure% は
  `n/a`（JSON では `null`）。text 表の `dnssec%` 列・period の DNSSEC 行・`by_engine`
  も同様で、DNSSEC 未使用環境でも列/行は常に出力される（件数 0 + secure% n/a）。
- **重要 — 件数は `queries_*` を SUM していない**。既定の `query_log=blocked_only`
  では `decision=allow` 行が `queries_*` に保存されない（README §4.7）。DNSSEC で
  守られるのはまさにこの allow クエリなので、resolver は in-memory の per-hour タリー
  で全件を数え、rollup 時に `dnssec_*` 列へ直接書く。よって blocked_only でも
  `dnssec_secure` 等は 0 にならない。
- **再起動の制限**: in-memory タリーは揮発するため、**進行中 (`provisional = 1`) の
  時間の DNSSEC 件数は再起動で部分的に失われる**。確定済み (`provisional = 0`) の
  時間は安定。allow が永続化されない blocked_only では本質的に不可避。

> `p99_latency_ms` は Phase 2 では常に NULL (Phase 3 で埋める)。`provisional = 1` の
> 行は進行中の時間で、値はまだ変わりうる。UI ではストライプ表示等で区別すること
> (README §4.5)。

---

## 5. retention と partition の注意

- 古い partition は **hourly の retention sweep** が `now.utc - retention_days` より
  古い `queries_YYYYMMDD` を `DROP TABLE` する (README §7、ADR-023)。`stats_hourly` と
  `meta` は削除されない。
- `telemetry.retention_days` を縮めると、次の sweep で古い partition が黙って消える。
  リーダーは partition の欠落を許容すること。
- 30 日 retention での想定 SQLite サイズは < 1 GB (実測値は `運用ログ (非公開)`
  に記録予定)。これを大きく超える場合は `query_log` が `full` になっていないか、
  retention が長すぎないかを疑う。
- **2026-12-30 より前に書かれた行は、`client` と `qname` が BLOB で入っている。**
  リスナーから届くクライアントアドレスと、decode した qname はどちらも BINARY
  エンコーディングの Ruby 文字列で、sqlite3 gem はこれを BLOB としてバインドしていた
  (`TelemetryDB#insert_query` で直した)。表示や `LIKE` では普通の文字列に見えるが、
  BLOB は TEXT と `=` / `IN` で一致せず、`GROUP BY` でも別の値として扱われる。
  そのため、古い行には §4 の `WHERE client = '…'` のようなクエリが当たらない。
  古い行も対象にしたいときは、`CAST(client AS TEXT) = '…'` と書くか、resolver を
  止めて一度だけ変換する。古い partition は retention で順に消えるので、変換しなくても
  `retention_days` が過ぎれば TEXT だけになる。

  ```sh
  # resolver を止めてから実行する (書き込み中の DB を UPDATE しない)
  for t in $(sqlite3 /var/lib/carbuncle/stats.db \
      "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'queries_%'"); do
    sqlite3 /var/lib/carbuncle/stats.db \
      "UPDATE $t SET client = CAST(client AS TEXT), qname = CAST(qname AS TEXT),
                     upstream = CAST(upstream AS TEXT)
       WHERE typeof(client) = 'blob' OR typeof(qname) = 'blob' OR typeof(upstream) = 'blob';"
  done
  ```

---

## 6. バックアップ

resolver 稼働中でも WAL モード + `.backup` で一貫スナップショットが取れる。生 `cp`
は WAL に残った行を取りこぼすので使わないこと (README §7):

```sh
sqlite3 /var/lib/carbuncle/stats.db ".backup '/var/backups/carbuncle-stats-$(date -u +%Y%m%d).db'"
```

---

## 7. 外部コンシューマ (carbuncle-web 等) 向け

- 読む前に必ず `meta.contract_version = 1` を確認し、pin すること。
- 列挙値・列追加・partition 欠落の扱いは `control/schema/README.md` §6 の後方互換
  ルールに従う。未知の `decision` 値を `blocked` に分類しない、列は ordinal でなく
  名前で select する、など。
- control plane (`stats` / `engine_info`) 経由のリアルタイム値については
  [`control-plane.md`](control-plane.md) を参照。
