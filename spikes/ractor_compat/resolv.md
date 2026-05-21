# Spike S1: `Resolv::DNS::Message` の Ractor 互換性

## 検証環境
- Ruby version: 4.0.4 (+PRISM) x86_64-linux
- 実行日: 2026-05-21
- OS: Linux 6.17.0-23-generic

## スクリプト
[scripts/resolv.rb](scripts/resolv.rb)

## 実行結果

```
[parent] packed 29 bytes
[ractor] result: {ok: true, qname: "example.com", qtype: Resolv::DNS::Resource::IN::A}
```

stdout に Ractor 内で decode した結果がきれいに返ってきており、`IsolationError`
やクラッシュは出ない。`Resolv::DNS::Resource::IN::A` のクラス参照が Ractor を
越えて持ち出せている点も妥当 (frozen クラスオブジェクトは shareable)。

## 判定

- [x] 動く (制約なし)

## フォールバック方針

不要 — `Pure::Wire` 内部に `Resolv::DNS::Message` を使う設計 (ADR-005 既定)
は Ruby 4.0.4 上で技術的に成立する。

ただし Phase 0 では別の理由から `Pure::Wire` を **自前 codec** で実装してある:

1. **EDNS0/OPT の薄さ** — `Resolv::DNS::Message` は OPT を簡単に扱えない
2. **multi-question / encode count 検証** — Phase 0 spec の FORMERR / EncodeError
   セマンティクスを resolv に乗せて再現するより自前で書く方が境界が明快
3. **DNSSEC RR** — Phase 4 に向けて `RR::Unknown` 受けが必要

つまり ADR-005 のフォールバック (`Pure::Wire` 自前化) を **互換性を理由とせず
機能要件を理由として** 採用済み。design doc 側に追加 ADR (ADR-012) として
記録した方が良いかは Phase 1 着手時に判断する。

## 関連 ADR

- design doc ADR-005 — wire codec の resolv 流用 (本スパイクで「技術的には流用
  可能」が確定したが、Phase 0 では機能要件を理由に自前化を選択)
