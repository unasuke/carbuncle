# Phase 1 Performance Snapshot

Phase 1.5 spec §6.9 / Q6 / Q16 — Phase 1 (RactorEngine 基盤完成) 時点の
dnsperf 計測結果スナップショット。CI 再現性は不要、Phase 1.5 完了時点の
1 環境計測の記録。

## 計測環境

- **OS**: Ubuntu 24.04 LTS (実機)
- **CPU**: AMD Ryzen 5 7600 (6 cores / 12 threads) — TODO: 実機計測時に書き換える
- **RAM**: 32 GB DDR5
- **Ruby**: 4.0.4 +PRISM
- **計測日**: 2026-MM-DD (TODO: 実機計測時)
- **dnsperf version**: TODO

## 計測手法

```sh
# 1. carbuncle-resolver と stub authoritative を起動
ruby test/perf/run_stub_and_resolver.rb &  # TODO: 実機計測時に作成

# 2. dnsperf を 60 秒走らせる (3 ラン)
dnsperf -s 127.0.0.1 -p 5353 -d test/perf/queries.txt -l 60

# 3. SyncDriver / RactorEngine 各並列度 (iterators=1, 4, 8, 16) で計測
```

- `test/perf/queries.txt`: popular 50 + long tail 50 の mix (Q6 確定)
- 各 driver / 並列度の組み合わせで 60 秒ラン × 3、中央値を採用 (Q16 確定)

## 結果

(Phase 1.5 完了時に実機計測 → 表を埋める)

| Driver       | Iterators | QPS    | avg ms | p99 ms | CPU % | RSS MB |
|--------------|-----------|--------|--------|--------|-------|--------|
| SyncDriver   | n/a       | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 1         | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 4         | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 8         | TODO   | TODO   | TODO   | TODO  | TODO   |
| RactorEngine | 16        | TODO   | TODO   | TODO   | TODO  | TODO   |

## 観察 (TODO)

- (実機計測後に追記) Ractor 並列度の伸び方
- (実機計測後に追記) CPU 使用率の傾向
- (実機計測後に追記) メモリ使用量

## Phase 3 への申し送り

- 複数 CPU spec / cgroup 制限での比較は Phase 3 (FiberEngine 比較) で実施
- 本数値は Phase 3 FiberEngine とのベンチ比較のベースライン
- 数値が想定より大きく劣る場合は P1-S1 ractor.msg event で Ractor 往復 overhead を調査

## 関連

- Phase 1.5 spec §6.9
- Phase 1 spec Q11 / Phase 1.5 spec Q16
- design doc §11.4 (負荷試験方針)
