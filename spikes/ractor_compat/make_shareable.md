# Spike S5: `Ractor.make_shareable` on Pure::Wire::Message ツリー

## 検証環境
- Ruby version: 4.0.4 (+PRISM) x86_64-linux
- 実行日: 2026-05-21

## スクリプト
[scripts/make_shareable.rb](scripts/make_shareable.rb)

## 実行結果

```
[parent] shareable=true
[ractor] sent across: [1, "example.com.", "1.2.3.4"]
```

`Pure::Wire::Message` (Data.define) と入れ子の `Header` / `Question` /
`RR::A` (内部に `IPAddr.freeze`) のツリー全体が `Ractor.make_shareable` を
通過し、子 Ractor に渡しても header.id / questions / answers.first.addr が
読み出せた。

## 判定

- [x] 動く (制約なし)

## 制約 / 注意

- IPAddr インスタンスは `.freeze` 必須 (`Data.define` のフィールドに突っ込む前に
  `IPAddr.new(...).freeze`)。本プロジェクトの `Pure::Wire::Codec` は decode で
  IPAddr を作るときに `.freeze` を呼んでいるので満たしている
- TXT の strings 配列は ASCII-8BIT String を中身に持つが、各文字列を `.freeze`
  し、配列自体も `.freeze` している (これも codec で対応済み)

## フォールバック方針

不要。Data.define 中心の Message ツリーは Ractor 間メッセージング向きであり、
本プロジェクトの設計方針 (§2.4 frozen/shareable 規律) に整合。

## 関連 ADR

なし
