# Phase 3 Performance Comparison — RactorEngine vs FiberEngine

Phase 3 spec §8 — RactorEngine / FiberEngine / SyncDriver の同一負荷比較。
`docs/phase1-perf.md` と同じ位置づけ (CI 再現性は不要、1 環境 1 期間の記録)。

完了基準 (spec §2.5): **開発機 (Ryzen) の実測でこのレポートが埋まれば Phase 3
完了**。Pi 実機計測は本ファイルの TODO + 申し送りとして残す (ブロッカーにしない)。

## 計測環境

### 開発機 (Phase 3 完了の必須計測)

- **OS**: Ubuntu 24.04 LTS (実機)
- **CPU**: AMD Ryzen 5 7600 (6 cores / 12 threads)
- **RAM**: 32 GB DDR5
- **Ruby**: 4.0.x +PRISM (`bundle` の `async` 2.39 / `io-event` 1.16)
- **計測日**: 2026-MM-DD (TODO: 実機計測時)
- **dnsperf version**: TODO

### Pi 実機 (申し送り — 実デプロイ環境)

- **ホスト**: `resolver-host` (Raspberry Pi, aarch64, 4 core)
- **OS**: Ubuntu 24.04 LTS / **Ruby**: 4.0.x +PRISM (`/opt/ruby`)
- 単一コア Fiber vs 多コア Ractor の差が実運用条件 (4 core) で出る点を確認する。
- TODO: Pi 実機で計測して下表に追記する。

## 計測手法

```sh
# 1. carbuncle-resolver と stub authoritative を起動
ruby test/perf/run_stub_and_resolver.rb &  # TODO: 実機計測時に作成

# 2. dnsperf を 60 秒走らせる (3 ラン、中央値採用)
dnsperf -s 127.0.0.1 -p 5353 -d test/perf/queries.txt -l 60

# 3. driver × 並列度を総当たり:
#    - RactorEngine: --engine ractor --iterators {1,4,8,16}
#    - FiberEngine:  --engine fiber  (単一 event loop、iterators ノブ無し)
#    - SyncDriver:   参考 (exe/carbuncle-sync-resolver)
```

- `test/perf/queries.txt`: popular 50 + long tail 50 の mix (Phase 1 Q6 確定)。
- 各 driver / 並列度の組み合わせで 60 秒ラン × 3、中央値を採用。

## 結果 — 開発機 (Ryzen 5 7600)

(Phase 3 完了時に実機計測 → 表を埋める)

| Driver       | Iterators | QPS  | avg ms | p50 ms | p99 ms | CPU % | RSS MB |
|--------------|-----------|------|--------|--------|--------|-------|--------|
| SyncDriver   | n/a       | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| FiberEngine  | n/a       | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 1         | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 4         | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 8         | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 16        | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |

## 結果 — Pi 実機 (resolver-host, 申し送り)

(Pi 実機計測時 → 表を埋める。4 core なので Ractor の iterators スケールは 4 前後で頭打ちの想定)

| Driver       | Iterators | QPS  | avg ms | p50 ms | p99 ms | CPU % | RSS MB |
|--------------|-----------|------|--------|--------|--------|-------|--------|
| SyncDriver   | n/a       | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| FiberEngine  | n/a       | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 1/4/8     | TODO | TODO   | TODO   | TODO   | TODO  | TODO   |

## 観察ポイント (実機計測後に追記)

- 単一コア時の FiberEngine vs RactorEngine(iterators=1)。
- Pi (4 core) での RactorEngine スケールの頭打ち。
- FiberEngine の RSS 優位 (Ractor 越しのメッセージ複製・worker-local cache の重複が無い)。
- telemetry writer Thread が p99 に与える影響。
- coalescing 効果 (同一 key 高並列時の upstream QPS) — 両 Engine とも conformance で 1 本を確認済み。

## 関連

- Phase 3 spec §8 / §2.5
- docs/phase1-perf.md (Phase 1 ベースライン、「Phase 3 への申し送り」をここで回収)
- design doc §6 (FiberEngine 設計) / §10 Phase 3
