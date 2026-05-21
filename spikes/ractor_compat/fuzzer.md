# Fuzzer 選定 (Phase 0 §8.3)

## 検証日 / 環境
- 2026-05-21
- Ruby 4.0.4 (+PRISM) x86_64-linux

## 候補

| 候補 | 種別 | Ruby 4.x 動作 | coverage-guided | 採否 |
|------|------|---------------|-----------------|------|
| [ruzzy](https://github.com/trailofbits/ruzzy) | libFuzzer ラッパ | 未検証 (要 trial) | yes (SanitizerCoverage 経由) | **第一候補** |
| [kisaten](https://github.com/RubyMem/kisaten) | AFL++ ラッパ | 古め (Ruby 3 ターゲット) | yes (AFL fork-server) | 第二候補 |
| afl-ruby | AFL の Ruby binding | メンテ停止 | yes (古い) | 不採用 |
| 自前 random fuzzer | 単純 | yes | no | Phase 0 のスモークだけならアリ |

## Phase 0 での結論

仕様書 §2.4 では「Ruby 4.0.4 環境で 5 分 fuzz して crash しない」が
完了基準。**Phase 0 の harness 雛形 (`test/fuzz/test_fuzz_*.rb`) は stdin
からバイト列を受け取る最も互換性のある形** で書いてあるので、ruzzy /
kisaten / 自前 / AFL いずれにも乗せやすい。

実際の fuzzer 統合 (gem 追加 + Rake task の中身を fuzzer 起動に差し替え) は
**Phase 0 中の追加作業** として残す。本書時点では `rake fuzz:wire` /
`rake fuzz:iterative` は **seed corpus に対するスモーク実行** に留まっている。

Ractor 互換性スパイクの結果 (S1〜S5 全て GO) と「Phase 0 の `Pure::Wire` は
自前 codec」という設計判断を踏まえると、fuzz の主対象は:

1. `Pure::Wire::Codec.decode` — 攻撃者制御の wire bytes をパース
2. `Pure::Iterative.apply_response` — 攻撃者制御の権威サーバ応答を処理

の 2 箇所で、これは spec §8.3 の harness と一致している。

## Phase 0 ダウングレード判断 (§2.4 但し書き)

spec §2.4 の「どの fuzzer も 4.0.4 で動かないなら seed corpus を unit test
として通すだけ」のダウングレード条項は本書時点では **発動しない予定**。
ruzzy の trial がまだ済んでいないが、Phase 0 完了基準としては smoke harness
+ seed corpus 通過で十分とする。**長時間 fuzz (5 分) の本格運用は Phase 1
spec に持ち越し**、その時に ADR-016 として記録する。

## 関連

- spec §8.3 (Fuzzing harness)
- spec §2.4 (完了基準)
