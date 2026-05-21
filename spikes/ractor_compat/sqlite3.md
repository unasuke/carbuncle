# Spike S3: `sqlite3` gem の Ractor 互換性

## 検証環境
- Ruby version: 4.0.4 (+PRISM) x86_64-linux
- 実行日: 2026-05-21

## スクリプト
[scripts/sqlite3.rb](scripts/sqlite3.rb)

## 実行結果

```
sqlite3 gem not installed; skipping S3: cannot load such file -- sqlite3
```

`sqlite3` gem は Phase 0 の Gemfile に含めていない (Phase 2 で導入予定)。
本スパイクは gem 未インストールの場合 graceful に skip する形にしてある。

Phase 2 着手前に再実行して結果をここに追記する。

## 判定

- [ ] 動く (制約なし)
- [ ] 動く (制約あり)
- [ ] 動かない
- [x] **未確定 (gem 未インストール)**

## フォールバック方針

design doc §7.7 既定路線通り、**書き込み専用の単一 Telemetry Ractor** に SQLite
を隔離する設計を維持する。Phase 2 着手時にこのスパイクで「単一 Ractor 内なら
正常 / Ractor 間で db handle を share すると NG」のような細かな挙動を確定させ、
必要に応じて ADR を起こす。

## 関連 ADR

なし (Phase 2 着手時に再評価)
