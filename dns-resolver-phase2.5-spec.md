# Phase 2.5 spec — `carbuncle-web`(統計ダッシュボード + リスト管理 UI)

> **状態: レビュー完了(2026-06-07)。** backend / 契約 / デプロイ / 運用の設計判断は確定。
> 唯一の残項目 frontend フレームワーク選定は本 spec のスコープ外(別 frontend spec)。
> 実装は別リポジトリ `carbuncle-web` で進める。詳細は末尾「Current Status」。

## 1. Context / 目的

Phase 2 完了基準「RactorEngine + `carbuncle-web` で家のネットワークに繋いで日常運用
開始できる ← 最初の実用マイルストーン」の **Web 側**を担う。resolver 本体(このリポジトリ)
は telemetry SQLite と control plane(UDS + JSON-RPC)を公開するだけで UI を持たない
(ADR-003)。`carbuncle-web` は **別リポジトリ**として、

1. telemetry SQLite を read-only で読んで統計ダッシュボードを出す、
2. control plane IPC を叩いて blocklist / allowlist / cache / config を操作する、

backend + フロントエンド SPA を提供する。pi-hole の `pi-hole/web` と同じ立ち位置
(`pi-hole/pi-hole` = resolver 本体 : `pi-hole/web` = UI)。

**疎結合の原則(design doc §8.4 / §8.5 / ADR-003)**:
- `carbuncle-web` は resolver の**バージョンには依存せず、契約バージョン
  (`contract_version`)にのみ依存**する。
- 契約は 2 つだけ: `control/openapi.yaml`(IPC スキーマ)と `control/schema/`
  (telemetry DB スキーマ)。どちらも resolver リポジトリが所有・凍結済み(現行 v1)。
- resolver が落ちても UI は degraded mode で生存、UI が落ちても DNS 解決には無影響。
- resolver と `carbuncle-web` backend は**別 UID・別プロセス・別 systemd unit**。

## 2. スコープ

### 2.1 In scope(v0 = Phase 2.5)
- backend: telemetry SQLite read-only 集計 + control plane IPC クライアント + HTTP API。
- frontend: ダッシュボード(サマリ / 時系列 / top blocked / 直近クエリ)+ リスト管理
  (blocklist / allowlist の**閲覧・編集**)+ cache flush / policy reload 操作 + config
  **閲覧のみ**(全体 PUT は v0 では持たない)。
- v0 の書き込みは **managed allowlist / custom blocklist の中身編集まで**(managed ファイル
  書き込み + IPC `reload_policy`、§4.6)。config 全体の書き換え・feed ソース構成変更は
  follow-up。
- contract_version ピン留め + degraded mode。
- 別リポジトリ + 別 systemd unit + docker compose(resolver リポジトリ側)で resolver と
  並走起動。
- 契約テスト(クライアント側 = `carbuncle-web` が resolver の `openapi.yaml` に対して検証)。

### 2.2 Out of scope(follow-up)
- 認証の本格化(マルチユーザ / RBAC / OIDC)。v0 は LAN 前提の最小認証(§5.4 / Open Q)。
- p99 レイテンシ表示(`stats_hourly.p99_latency_ms` は Phase 3 で resolver 側が埋める)。
- DNSSEC AD バッジ等(Phase 4 で `dnssec_state` が secure/bogus を持つようになってから)。
- 複数 resolver インスタンスの集約ビュー。
- DuckDB `sqlite_scanner` での重集計(SQLite 直読みで足りなくなったら follow-up、§4.2)。

## 3. 契約(resolver との境界)

`carbuncle-web` が依存してよいのは以下の 2 ファイルのみ。resolver の内部実装
(`lib/...`)には一切依存しない。

### 3.1 telemetry SQLite スキーマ(`control/schema/v1.sql` + `README.md`、contract v1)
- `meta(key, value)`: `contract_version='1'` を含む。
- `queries_YYYYMMDD(ts, client, qname, qtype, decision, upstream, cache, latency_ms,
  dnssec_state, rcode)`: UTC 日次パーティション。`ts` は epoch ms(UTC)、`qname` は
  小文字・末尾ドット。`query_log=blocked_only`(既定)では `decision='allow'` 行は
  入らず、件数は `stats_hourly.total` にのみ反映。
- `stats_hourly(hour, total, blocked, cached, avg_latency_ms, p99_latency_ms,
  provisional)`: UTC 時バケット。`provisional=1` が現在進行中の時(5 分ごと更新、
  ADR-024)、`0` が確定。`p99_latency_ms` は v1 では NULL(Phase 3)。
- **列挙値(contract v1、`README.md` §4)**:
  - `decision`: `allow` / `block_nxdomain` / `block_refused` / `block_null` / `refused`
    / `rate_limited`。blocked 集計対象は `TelemetryDB::BLOCKED_DECISIONS`
    = `block_nxdomain, block_refused, block_null, refused, rate_limited`。
  - `cache`: `hit` / `miss` / `coalesced` / `stale`。cached 集計対象 = `hit, coalesced, stale`。
  - `dnssec_state`: `secure` / `insecure` / `bogus` / `indeterminate` / NULL。
- **後方互換ルール(必読)**: 未知の `decision`/`cache`/`dnssec_state` 値は**保守的**に
  扱う(total には数えるが blocked には数えない 等)。`README.md` §3 のルールに従う。
- **read-only 接続**: `file:<path>?mode=ro`(`SQLite3::Constants::Open::READONLY | URI`)。
  稼働中 WAL DB を妨げない。`-shm`/`-wal` の権限に注意(`telemetry-schema.md`)。
- **参照実装**: resolver リポジトリの `Shared::TelemetrySummary`
  (`carbuncle-telemetry` CLI のコア)が、同じスキーマに対する read-only 集計
  (時間窓 / 加重平均 latency / top blocked / ゼロ補完 per-hour)の**模範**。backend は
  これを依存ではなく**設計の参照**として同等のクエリを再実装する。

### 3.2 control plane IPC(`control/openapi.yaml`、contract v1)
- **transport**: line-delimited JSON-RPC 2.0 over Unix domain socket。既定
  `/run/carbuncle/control.sock`(mode 0660)。
- **auth(ADR-025)**: 接続の 1 行目に `auth: Bearer <token>\n`(token = 64 桁小文字
  hex、resolver 起動時に `SecureRandom.hex(32)` 生成 → `control.token_file`(mode 0640)
  に書かれる)。header 名は case-insensitive、比較は constant-time、silent client は
  2 秒で切断。`carbuncle-web` backend は同じ token ファイルを読んで付ける。
- **メソッド 6 種**(result 形は openapi.yaml が正典):
  - `engine_info` → `{engine, version, contract_version, started_at_epoch_ms, uptime_sec}`
    — **起動時に最初に叩いて `contract_version` をピン照合**。
  - `stats` → in-memory カウンタ snapshot(`engine, uptime_sec` + `queries_*`/`cache_*`、
    キーは open-ended、未知キー許容)。
  - `get_config` → Config snapshot(`control.token` は `******` でマスク、スキーマは open)。
  - `set_config` → `{config}` を full-replace deep-diff。`HOT_RELOADABLE`
    (`policy`/`logging`/`telemetry`)以外の差分は `-32002 restart_required`、スキーマ不正は
    `-32003 validation_failed`。result `{accepted, applied:[...]}`。
  - `reload_policy` → `{accepted}`(非同期 fetch、冪等)。**v0 の list 編集はこの
    `reload_policy` + managed ファイル書き込み(§4.6)で実現し、`set_config` は list 編集に
    使わない**(`set_config` は中身を round-trip しないため)。
  - `flush_cache` → `{accepted}`(冪等)。
- **エラーコード**: `-32001 unauthorized` / `-32002 restart_required`(`data.fields`) /
  `-32003 validation_failed`(`data.errors[{path,message}]`)+ 標準 JSON-RPC コード。

### 3.3 contract_version ピン留めと degraded mode
- backend は起動時 + 定期(例: 30s)に `engine_info.contract_version` と telemetry
  `meta.contract_version` を確認。
- 期待値(`1`)と一致しない場合:
  - **resolver 不在 / IPC 接続不可**: IPC 系エンドポイントは 503 を返し、UI は
    telemetry の読めるものだけ表示(read-only degraded)。
  - **contract_version 不一致**: 警告バナーを出し、**読めるものだけ表示**する degraded
    mode で動く(design doc §8.5)。書き込み系(list 編集 = managed ファイル + reload)は無効化。
- 互換マトリクスは `carbuncle-web` の README に明記(design doc §8.5 の表に倣う)。初期値:

  | resolver | `carbuncle-web` | contract |
  |----------|-----------------|----------|
  | 0.1.x    | 0.1.x           | v1       |

  `carbuncle-web` の初版は **0.1.0**。contract は `engine_info.contract_version` /
  telemetry `meta.contract_version` の数値(現行 `1`)で判定する。

## 4. Backend 設計

### 4.1 技術選定
- 言語/フレームワーク: **Ruby + Sinatra**(design doc §8.4「契約テストを共有する都合で
  Ruby が無難」)。Sinatra で薄い HTTP 層を組む。Ractor 互換性の懸念は resolver 本体と
  無関係(別プロセス)なので不問。
- resolver の gem には依存しない(契約のみ)。SQLite は `sqlite3` gem を read-only で使う。

### 4.2 telemetry SQLite 読み出し
- read-only 接続(`mode=ro`)。パーティション(`queries_YYYYMMDD`)は
  `sqlite_master LIKE 'queries_%'` から期間で絞る。テーブル欠落を許容(空 DB でも動く)。
- 集計は `Shared::TelemetrySummary` と同等のロジック(UTC 時バケット窓 / `stats_hourly`
  からの加重平均 latency / `queries_*` UNION の top blocked / per-hour ゼロ補完)。
- **provisional 行の扱い**: resolver 側が現在時を provisional 行として 5 分ごとに更新
  済み(ADR-024)。backend は `stats_hourly` をそのまま読めばよく、独自の on-the-fly
  集計は不要(design doc §8.2 の「UI 側集計」案は resolver 側 provisional 実装で解消)。
  per-hour 行には `provisional` フラグを載せてフロントで区別表示。
- 重い時系列集計が問題になったら DuckDB `sqlite_scanner` を検討(follow-up、§2.2)。

### 4.3 control plane IPC クライアント
- **リクエスト毎に新規 UDS 接続** → 1 行目に auth フレーム(`auth: Bearer <token>\n`)→
  line-delimited JSON-RPC リクエスト → 1 行レスポンス → close。resolver の dispatcher が
  応答後 `conn.close` する 1 接続 1 リクエスト方式なので、backend も毎回再接続する
  (接続プールは作らない)。
- **token**: 起動時に `control.token_file` を読んでメモリに保持。`-32001 unauthorized` が
  返ったら token ファイルを**再読込して 1 回だけリトライ**(resolver 再起動で token が
  rotate したケースに追従)。再試行も失敗なら 500。
- **タイムアウト**: connect / read 各 **2 秒**(resolver の silent client timeout に揃える)。
  超過は IPC 失敗扱い(§4.5 / §4.7)。
- IPC エラー → HTTP ステータスへのマッピング(§4.5)。

### 4.4 HTTP API(`carbuncle-web` backend が所有)

> design doc §8.4 の当初案は blocklist/allowlist 編集を IPC `set_config` で行う想定
> だったが、現契約(v1)では `set_config` が list の中身を round-trip しない(§4.6)。
> 本 spec では list 編集を**ファイル編集 + `reload_policy`** に置き換える。

| メソッド + パス | 実装 |
|----------------|------|
| `GET /health` | backend 生存のみの**浅い liveness**(常に 200、resolver 非依存。healthcheck 用) |
| `GET /api/engine` | degraded ステータスキャッシュ(§4.7、IPC `engine_info` を 30s ポーリング) |
| `GET /api/stats/summary` | telemetry DB 集計(§4.4.1) |
| `GET /api/stats/timeline?range=…` | telemetry DB 集計(§4.4.1、chart 向け series) |
| `GET /api/stats/top-blocked?range=…&limit=…` | telemetry DB(`queries_*` の blocked を qname 集計) |
| `GET /api/queries?limit=…&decision=…&qname=…&since=…&until=…` | telemetry DB 直読み(§4.4.2) |
| `GET /api/cache/stats` | IPC `stats` を**そのまま pass-through**(未知キー許容、フロントが選択) |
| `POST /api/cache/flush` | IPC `flush_cache` |
| `GET /api/config` | IPC `get_config`(token マスク済み、**v0 は read-only 表示**) |
| `GET /api/allowlist` | managed allowlist ファイルの中身(§4.6) |
| `POST /api/allowlist` `{domain}` | managed allowlist に追記 → `reload_policy`(§4.6) |
| `DELETE /api/allowlist/:domain` | managed allowlist から削除 → `reload_policy` |
| `GET /api/blocklist/custom` | managed custom blocklist ファイルの中身(§4.6) |
| `POST /api/blocklist/custom` `{domain}` | custom blocklist に追記 → `reload_policy` |
| `DELETE /api/blocklist/custom/:domain` | custom blocklist から削除 → `reload_policy` |
| `POST /api/policy/reload` | IPC `reload_policy`(手動) |

- **range パラメータ**: 許可リスト `1h` / `6h` / `24h`(既定)/ `7d` / `30d`。`30d` は
  retention 上限。未知値は 400。内部では時バケット数 `hours`(1/6/24/168/720)に変換。
- `:domain` パスパラメータは URL エンコード。レスポンスは JSON、エラーは
  `{error: {code, message}}`(HTTP ステータス併用、§4.5)。

#### 4.4.1 stats レスポンス形(chart 向けに再設計)

集計の内部ロジックは `Shared::TelemetrySummary` 相当(UTC 時バケット窓 / `stats_hourly`
からの加重平均 latency / per-hour ゼロ補完 / `queries_*` UNION の top blocked)を再実装
するが、HTTP レスポンスはフロントが直接消費できる形に整える。

`GET /api/stats/summary?range=24h`:
```json
{
  "range": "24h",
  "from": "2026-06-06T00:00:00+09:00",
  "to":   "2026-06-07T00:00:00+09:00",
  "total": 12345, "blocked": 2345, "cached": 8000,
  "block_pct": 19.0, "cache_pct": 64.8, "avg_latency_ms": 12.3,
  "db_size": {"db_bytes": 0, "wal_bytes": 0, "total_bytes": 0}
}
```
- `block_pct` / `cache_pct` は 0–100 の数値、`total == 0` のとき `null`。
- `avg_latency_ms` は加重平均(`Σ(avg_i × total_i)/Σ(total_i)`、nil バケット除外)、
  n/a のとき `null`。

`GET /api/stats/timeline?range=24h`(chart 直結の series 形):
```json
{
  "range": "24h",
  "from": "...", "to": "...",
  "labels": ["2026-06-06T00:00:00+09:00", "..."],
  "series": {"total": [..], "blocked": [..], "cached": [..], "avg_latency_ms": [..]},
  "provisional": [false, ..., true]
}
```
- `labels` は窓内 hours 個の時バケット(ローカル TZ ISO8601、古→新)。トラフィックの
  無い時はゼロ補完、`provisional[i]` で現在進行中の時を区別(フロントは淡色描画)。
- `avg_latency_ms` の配列は nil 要素を許容(その時バケットに latency なし)。

`GET /api/stats/top-blocked?range=24h&limit=10`:
```json
{"range": "24h", "items": [{"qname": "ads.example.com.", "count": 321}]}
```
- `queries_*` を窓で UNION し `decision IN BLOCKED_DECISIONS` を `GROUP BY qname`
  (型横断)、`ORDER BY count DESC, qname ASC`、`LIMIT limit`(既定 10、上限 100)。

#### 4.4.2 queries レスポンス形(直近クエリログ)

`GET /api/queries?limit=100&decision=…&qname=…&since=…&until=…`:
```json
{
  "items": [
    {"ts": "2026-06-06T21:00:01+09:00", "client": "192.0.2.10", "qname": "x.com.",
     "qtype": "A", "decision": "allow", "upstream": "162.159.140.229",
     "cache": "miss", "latency_ms": 12.3, "dnssec_state": null, "rcode": "NOERROR"}
  ],
  "count": 1
}
```
- queries_* の**全列**を返す。`ts` はローカル TZ ISO8601、`qtype` は型名(未知は数値)、
  `rcode` は名前(未知は数値)、`client` はそのまま(LAN 前提・§5.4)。
- フィルタ: `decision`(列挙のいずれか)、`qname`(部分一致 `LIKE %…%`)、
  `since`/`until`(ISO8601 または epoch ms)、`limit`(既定 100、上限 1000)。`ts DESC`。
- 窓に該当する `queries_*` パーティションを UNION して取得(`query_log=blocked_only`
  では `allow` 行は存在しないため、UI に「allow は記録対象外」と注記)。

### 4.5 エラーハンドリング
- IPC 未接続 / resolver 不在 → 503 + UI degraded。
- IPC `-32001 unauthorized` → 500(token ファイル不整合。運用エラーとしてログ)。
- IPC `-32002 restart_required` → 409 + `fields` をフロントに渡し「再起動が必要」と表示。
- IPC `-32003 validation_failed` → 422 + `errors[{path,message}]` をフォームに反映。
- telemetry DB 不在 / 破損 → stats 系のみ 503、IPC 系は影響なし(部分 degraded)。
- contract_version 不一致 → 警告ヘッダ/バナー + 書き込み無効化。

### 4.6 managed list ファイル(ファイルベース編集)

v1 契約では `set_config` が list の中身を round-trip しない(reload を投げるだけ、
blocklists は CLI フラグ専用、allowlist は**ファイルパス**)。そこで `carbuncle-web` は
**自分が所有する 2 つの plain list ファイル**の中身を編集し、`reload_policy` で resolver に
再読込させる。

- **managed allowlist**: 既定 `/var/lib/carbuncle-web/lists/allowlist.txt`。
- **managed custom blocklist**: 既定 `/var/lib/carbuncle-web/lists/blocklist-custom.txt`
  (ユーザが UI から足す単一の blocklist)。
- ファイル形式は plain(`Pure::Policy::Loader` plain と同一): **1 行 1 ドメイン**、`#`
  以降はコメント、空行無視。内部正規化(ASCII 小文字 + 末尾ドット)は resolver が行うので、
  `carbuncle-web` は**小文字化 + 末尾ドット除去**で保存し、重複は大文字小文字無視で排除。
- **所有・権限**: managed ディレクトリは **`carbuncle-web` が所有・書き込み**、resolver
  (`carbuncle`)は **read-only で読む**。`/var/lib/carbuncle-web/` を `carbuncle-web` の
  StateDirectory とし、`lists/` は 0755 / ファイル 0644(resolver が読めればよい)。
  resolver の `ProtectSystem=strict` 下でも `/var` 配下の**読み取りは可**なので、
  resolver 側に ReadWritePaths 追加は不要(書きはしないため)。
- **resolver 側の設定**: resolver はこれらを読むよう構成する — `policy.allowlist_file`
  を managed allowlist に向け、`--blocklist plain:/var/lib/carbuncle-web/lists/blocklist-custom.txt`
  を ExecStart に追加(feed 系の大きい blocklist は別の `--blocklist` のまま)。
  docker compose では web の named volume を resolver に **read-only マウント**で共有。
- **ドメイン入力バリデーション(POST)**: LDH ラベル(英数 + ハイフン、各ラベル
  1–63 文字、全体 ≤253)を検証し、適合しなければ **400**。**IDN(非 ASCII)は punycode
  (`xn--`)に変換**して保存。保存前に小文字化 + 末尾ドット除去で正規化。
- **編集操作**: 読み込み → 行集合を編集 → **一時ファイル + `rename` でアトミック置換**
  → IPC `reload_policy`。`POST` は正規化後に既存と重複なら 200(冪等)、`DELETE` で
  不在ドメインは 404。1 ファイルへの同時書き込みは backend 内のプロセス内ロックで直列化。
- **v0 の制約(既知)**: 編集できるのは**この 2 ファイルの中身のみ**。feed 由来の
  blocklist ソースの**追加・削除や一覧表示**は v0 では行わない(ソース構成は resolver の
  ExecStart 由来で IPC からは見えず、変更は restart が必要)。UI にその旨を注記する。

### 4.7 degraded ステータスのポーリング

- backend は**起動時 + 30 秒ごと**に IPC `engine_info` と telemetry `meta.contract_version`
  を確認し、`{reachable, contract_version, contract_ok, telemetry_ok, checked_at}` を
  キャッシュする。
- `GET /api/engine` はこのキャッシュ(+ `engine_info` の `engine`/`version`/`uptime_sec`)を
  返す。フロントはこれを見て degraded バナーと書き込み無効化を判断。
- 個々の IPC / telemetry リクエストでの失敗もその場で検知し、キャッシュを即時更新
  (次の 30s を待たない)。
- 判定: `reachable == false` → IPC 系 503・read-only degraded、`contract_ok == false`
  (期待 `1` と不一致)→ 警告 + 書き込み無効化、`telemetry_ok == false`(DB 不在/破損)
  → stats 系のみ 503。

### 4.8 ログ
- resolver の `Shared::JsonLogger` に揃えた **JSON Lines**(`timestamp` / `level` /
  `component` / `event` / payload)。journald で `jq` しやすい形。
- 主な event: HTTP request log(method / path / status / duration_ms)、IPC エラー
  (`ipc.error` に method / code)、list 編集(`list.edit` に file / op / domain)、
  degraded 遷移(`degraded.changed` に reachable / contract_ok)。
- レベルは env / YAML(`log_level`、既定 `info`)で調整。クライアント IP / qname など
  PII は LAN 前提で出すが、必要なら follow-up でマスク可能にする。

## 5. Frontend 設計

### 5.1 技術選定
- **Vite + SPA**(design doc §8.4 確定)。**フレームワーク(React / Vue / Svelte)と
  チャートライブラリ(uPlot / Chart.js 等)は backend 確定後に別途 frontend spec で決める**
  (本 spec の唯一の残 Open Question)。本 spec は backend の HTTP API までを確定し、
  frontend はそれを消費する SPA とだけ規定する。

### 5.2 画面(v0)
1. **ダッシュボード**: サマリカード(総数 / block% / cache% / avg latency / DB サイズ)、
   時系列チャート(total / blocked / cached、provisional 時は淡色)、top blocked qname、
   直近クエリログ表(qname / type / decision / cache / latency / rcode / time)。
2. **リスト管理**: managed allowlist と managed custom blocklist の中身(ドメイン一覧)を
   閲覧・追加・削除、手動 reload ボタン。feed 由来の blocklist ソースは v0 では非表示
   (§4.6 の制約を注記)。
3. **メンテナンス**: cache flush ボタン、config(read-only 表示、token マスク済み)。
4. **degraded バナー**: resolver 不在 / contract 不一致時に常時表示、書き込み UI を disable。

### 5.3 表示の約束
- 時刻はブラウザのローカル TZ 表示(集計の内部は UTC)。
- 未知の `decision`/`cache`/`dnssec_state` 値は「その他」に倒す(契約 §3.1 の保守ルール)。
- 書き込み操作は degraded mode で disable。

### 5.4 Web UI 自身の認証
- **v0 は認証なし(LAN 内・信頼ネットワーク前提)**。control plane の token はあくまで
  backend↔resolver 間であり、ブラウザ↔backend の認証は別物(v0 では設けない)。
- **外部公開する場合はリバースプロキシ + 認証(Basic / OIDC 等)を必須**とし、
  `carbuncle-web` の README / docs に明記する。バインドは既定で LAN 内アドレスに限定。
- 認証本格化(マルチユーザ / セッション / OIDC)は follow-up(§2.2 / §10)。

## 6. デプロイ / 運用

### 6.1 プロセス分離(design doc §9.3.7 / §9.4)
- 別 systemd unit `carbuncle-web.service`、専用 UID `carbuncle-web`。
- `/run/carbuncle/control.sock`(`carbuncle:carbuncle-web`, 0660)と
  `/run/carbuncle/control.token`(`carbuncle:carbuncle-web`, 0640)を**group 経由で読む**。
  resolver の `.tmpfiles` は `/run/carbuncle` を group `carbuncle-web` で作る既存設定。
- telemetry SQLite は read-only(`mode=ro`)で読む(`/var/lib/carbuncle/stats.db`、read 可)。
- `StateDirectory=carbuncle-web`(`/var/lib/carbuncle-web`)を web 自身が所有し、
  `lists/` に managed list を書く(§4.6)。resolver はこれを read-only で読む。
- HTTP ポートは backend のみが持つ(resolver は DNS と UDS のみ)。`Restart=on-failure` /
  `RestartSec=2s`。サンドボックス指定は resolver unit に倣う(`ProtectSystem=strict` 等、
  ただし `AF_NET` + UDS + HTTP bind が必要なので `RestrictAddressFamilies` は
  `AF_INET AF_INET6 AF_UNIX`)。具体の syscall フィルタ調整は実装時に確認。

### 6.2 docker compose(resolver リポジトリ側)
- 現行 `compose.yml` の web placeholder を実体化し、`resolver` + `carbuncle-web` を一発起動。
- **web イメージは `carbuncle-web` リポジトリの Dockerfile で build**(ローカルは build
  context を `../carbuncle-web` 等に向ける)。
- ボリューム共有:
  - `resolver-run`(socket / token)を web に **read-only** マウント。
  - web の lists volume(managed allowlist / custom blocklist)を resolver に
    **read-only** マウント。
  - `resolver-data`(`stats.db`)を web に **read-only** マウント。
  - web は `8080` を publish(`listen=0.0.0.0:8080` を env で渡す)。`GET /health` を
    compose healthcheck に使う。
- フロント開発時は Vite dev server から backend へ proxy、backend は実 resolver か
  mock IPC に接続(design doc §8.5)。

### 6.3 carbuncle-web 自身の設定

resolver の `Config` と同じ「**YAML + env override**」方式。`carbuncle-web.yaml` を読み、
同名キーを環境変数で上書きできる。

```yaml
listen: 127.0.0.1:8080            # 既定 LAN 内 / loopback。外部公開はプロキシ経由(§5.4)
control:
  socket: /run/carbuncle/control.sock
  token_file: /run/carbuncle/control.token
telemetry:
  db_path: /var/lib/carbuncle/stats.db   # read-only で開く
lists:
  allowlist: /var/lib/carbuncle-web/lists/allowlist.txt
  blocklist_custom: /var/lib/carbuncle-web/lists/blocklist-custom.txt
resolver:
  contract_version: 1               # 期待値。engine_info / telemetry meta と照合
poll_interval_sec: 30               # degraded ステータスのポーリング間隔(§4.7)
log_level: info                     # debug | info | warn | error(§4.8)
```

- env 上書き: `CARBUNCLE_WEB_LISTEN` / `_CONTROL_SOCKET` / `_CONTROL_TOKEN_FILE` /
  `_DB_PATH` / `_ALLOWLIST` / `_BLOCKLIST_CUSTOM` / `_CONTRACT_VERSION` /
  `_POLL_INTERVAL_SEC` / `_LOG_LEVEL`(YAML キーに 1:1 対応)。
- 既定 `listen` は loopback。docker では `0.0.0.0:8080` を env で渡し、compose の
  ポート公開で LAN に出す。

## 7. 契約テスト
- **契約の取得**: `carbuncle-web` は **resolver リポジトリを git submodule で pin** し、
  `control/openapi.yaml` と `control/schema/` を参照する。contract_version を更新するときは
  submodule をその commit に進める。
- **client 側契約テスト**(`carbuncle-web` リポジトリが所有): IPC クライアントの組み立てる
  params / 解釈する result が submodule の `openapi.yaml` 各メソッド schema に一致することを
  検証(resolver 側 `test/control/test_openapi_contract.rb` の対向)。
- telemetry 読み出しは submodule の `control/schema/v1.sql` の固定スキーマに対する fixture
  テスト(seed → read-only 集計を assert、resolver の `test_telemetry_summary.rb` に相当)。
- CI で resolver と突き合わせる仕組みは Phase 3 までに整備(design doc §8.5)。

> **spec の配置**: 本 spec(`dns-resolver-phase2.5-spec.md`)は他 phase spec と並べて
> resolver リポジトリに留める。実装は別リポジトリ `carbuncle-web` で進め、resolver を
> submodule として取り込む。

## 8. セキュリティ
- **プロセス/UID 分離**: Web フロントの脆弱性が resolver 権限に直結しない(別 UID)。
- **token 取り扱い**: token ファイルは backend のみが group 経由で読む。ブラウザには
  渡さない。`get_config` のレスポンスは resolver 側で `control.token` を `******` マスク済み
  だが、backend も二重に漏らさないこと。
- **書き込み経路(managed file + reload_policy)**: list 編集は managed ファイルを書いて
  resolver に reload させる(§4.6)。CSRF 対策(SPA の書き込みリクエスト)とドメイン入力
  バリデーション(§4.6)を backend で行う。書き込み先は managed ディレクトリ配下に限定し、
  パストラバーサルを防ぐ(`:domain` は検証済みドメインのみ、ファイルパスには使わない)。
- **XSS**: qname など外部由来文字列を表示するため、フロントで確実にエスケープ。
- **LAN 前提**: HTTP は LAN 内のみ公開。外部公開する場合はリバースプロキシ + 認証必須
  (§5.4)。
- セキュリティ追跡は resolver リポジトリ `docs/security-tracking.md` の方針に倣い、
  `carbuncle-web` 側にも同等のトラッキングを用意。

## 9. 検証 / 完了基準
1. backend が telemetry DB(read-only)から summary / timeline / top-blocked / queries を
   返し、空 DB でもクラッシュしない。
2. backend が IPC 経由で `engine_info` / `stats` / `get_config` / `flush_cache` /
   `reload_policy` を叩け、エラーコードを HTTP に正しくマップする(`set_config` は v0 では
   list 編集に使わない)。
3. managed allowlist / custom blocklist の追加・削除がファイルに反映され、`reload_policy`
   後に resolver の解決挙動へ効く(ドメイン検証・冪等・アトミック書き込み込み)。
4. contract_version 不一致・resolver 不在で degraded mode に落ち、UI が生存する。
5. frontend のダッシュボードとリスト管理が一通り動く。
6. docker compose で resolver + carbuncle-web が一発起動、ルータの secondary DNS に
   resolver を据えた状態で UI から運用状況が見える。
7. **Phase 2 完了基準の達成**: RactorEngine + `carbuncle-web` で家庭内ネットワークの
   日常運用を開始できる(最初の実用マイルストーン)。
8. client 側契約テストが resolver の `openapi.yaml`(contract v1)に対して green。

## 10. v0 で見送る(follow-up）
- 認証本格化(マルチユーザ / OIDC)、p99 表示(Phase 3)、DNSSEC バッジ(Phase 4)。
- DuckDB による重集計、複数 resolver 集約、アラート/通知。
- inline での個別ドメイン allow/deny ワンクリック(クエリログ行から)。
- feed 由来 blocklist ソースの追加/削除・一覧(restart を要するため。§4.6)。
- config 全体の UI 編集(`PUT /api/config` / `set_config`)。

## 11. 成果物

### 新リポジトリ `carbuncle-web`
- **backend**(Ruby + Sinatra): 設定ローダ(YAML + env、§6.3)、telemetry read-only
  集計層(§4.4.1 / §4.4.2)、control plane IPC クライアント(§4.3)、HTTP API(§4.4)、
  managed list 編集 + ドメイン検証(§4.6)、degraded ポーリング(§4.7)、JsonLogger 風ログ
  (§4.8)、`GET /health`。
- **frontend**(Vite + SPA、フレームワークは別 frontend spec): ダッシュボード /
  リスト管理 / メンテナンス / degraded バナー(§5.2)。
- **契約**: resolver リポジトリを git submodule で取り込み、`control/openapi.yaml` /
  `control/schema/` を参照。client 側契約テスト + telemetry fixture テスト(§7)。
- **配布**: `Dockerfile`、`deploy/systemd/carbuncle-web.service`(専用 UID・権限・サンド
  ボックス、§6.1)、README(互換マトリクス §3.3、外部公開時の認証注意 §5.4)。

### resolver リポジトリ側(本リポジトリ)
- `compose.yml` の web placeholder を実体化(§6.2)。
- 必要なら `deploy/systemd/carbuncle-web.service` の同梱と `.sysusers`/`.tmpfiles` に
  `carbuncle-web` UID / group の追補(既存 `/run/carbuncle` group 設定を活用)。
- `docs/operations.md` に carbuncle-web の起動・managed list 運用へのリンクを追記。
- 本 spec(`dns-resolver-phase2.5-spec.md`)は resolver リポジトリに留置(§7)。

> frontend フレームワーク確定は別途 frontend spec で行う(本 spec は backend HTTP API
> までを確定)。

---

## Current Status

`/sorah-spec:review` インタビュー完了(2026-06-07)。backend / 契約 / デプロイ / 運用の
設計判断はすべて確定。**唯一の残項目は frontend フレームワーク選定で、これは本 spec の
スコープ外(別途 frontend spec)として明示的に分離**してある(本 spec は backend の HTTP
API までを確定)。実装は別リポジトリ `carbuncle-web` で進める。

**実装者はこの節を作業しながら更新すること。**

### 確定事項サマリ
- 別リポジトリ `carbuncle-web`、依存は契約 2 つ(`openapi.yaml` IPC v1 + `control/schema/`
  DB v1)のみ、resolver バージョン非依存。resolver を git submodule で pin(§7)。
- backend = **Ruby + Sinatra**。telemetry read-only 集計 + IPC クライアント + HTTP API。
- list 編集 = **managed ファイル書き込み + `reload_policy`**(§4.6)。`set_config` は v0 では
  list 編集に使わない。編集対象は managed allowlist + custom blocklist の中身のみ。
- HTTP API = §4.4(stats/queries は web 向け再設計 §4.4.1/§4.4.2、cache/stats は pass-through、
  `GET /health` liveness)。
- degraded = 起動時 + 30s ポーリング(§4.7)。Web UI 認証 = なし(LAN 前提、§5.4)。
- backend 設定 = YAML + env override(§6.3)。IPC = リクエスト毎新規接続 + `-32001` token
  再読込リトライ + 2s timeout(§4.3)。ログ = JsonLogger 風 JSON Lines(§4.8)。
- managed dir = `/var/lib/carbuncle-web/lists/`(web 所有・書き、resolver read-only)。
  別 UID `carbuncle-web` / 別 systemd unit / docker compose 並走(web は carbuncle-web リポ
  の Dockerfile で build、§6.2)。
- バージョン = carbuncle-web 0.1.0 / contract v1(§3.3 互換表)。ドメイン検証 = LDH +
  IDN→punycode(§4.6)。

### 残 Open Question(本 spec スコープ外)
- **frontend フレームワーク + チャートライブラリ**: 別途 frontend spec で決定
  (React / Vue / Svelte、uPlot / Chart.js 等)。本 spec の HTTP API を消費する SPA。

### Checklist(実装着手で使う)
- [ ] `carbuncle-web` リポジトリ初期化(Ruby + Sinatra backend + frontend スケルトン、
      resolver を git submodule で取り込み)
- [ ] backend: 設定ローダ(YAML + env、§6.3)
- [ ] backend: telemetry read-only 集計層(§4.4.1 / §4.4.2、`TelemetrySummary` 相当)
- [ ] backend: control plane IPC クライアント(auth + JSON-RPC、token 再読込、2s timeout)
- [ ] backend: HTTP API(§4.4)+ エラーマッピング(§4.5)+ degraded ポーリング(§4.7)+
      `GET /health`
- [ ] backend: managed list 編集(ドメイン検証 + アトミック書き込み + reload_policy、§4.6)
- [ ] backend: JsonLogger 風ログ(§4.8)
- [ ] frontend: ダッシュボード + リスト管理 + メンテナンス + degraded バナー
      (フレームワークは別 frontend spec で確定後)
- [ ] client 側契約テスト(submodule の `openapi.yaml` 対向)+ telemetry fixture テスト(§7)
- [ ] `Dockerfile` + `deploy/systemd/carbuncle-web.service`(UID・権限・サンドボックス、§6.1)
- [ ] README(互換マトリクス §3.3、外部公開時の認証注意 §5.4)
- [ ] resolver リポジトリ `compose.yml` の web 実体化(§6.2)+ 必要なら
      `.sysusers`/`.tmpfiles` に `carbuncle-web` 追補 + `docs/operations.md` リンク
- [ ] 実機(Pi)で resolver + carbuncle-web 並走、家庭運用開始(Phase 2 完了基準)
- [ ] 別途: frontend spec を起案し frontend フレームワークを確定

### Updates
- 2026-06-06: 初版起案。design doc §8.4/§8.5/ADR-003、`control/openapi.yaml`(v1)、
  `control/schema/`(v1)、`Shared::TelemetrySummary` を根拠に骨子を作成。
- 2026-06-07: `/sorah-spec:review` 完了。**重要な契約ギャップを発見・解消**: v1 契約の
  `set_config` は blocklist/allowlist の中身を round-trip しない(reload を投げるだけ・
  blocklists は CLI フラグ専用・allowlist はファイルパス)ため、design doc §8.4 の
  set_config ベース list 編集を**ファイル編集 + reload_policy**(§4.6)に置換。backend =
  Ruby + Sinatra、Web 認証なし(LAN)、HTTP API 再設計(§4.4)、degraded 30s ポーリング、
  IPC クライアント詳細、managed dir 権限、ドメイン検証、バージョン 0.1.0、ログ方針、health、
  docker compose、成果物スコープを確定。frontend フレームワークのみ別 spec に分離。
