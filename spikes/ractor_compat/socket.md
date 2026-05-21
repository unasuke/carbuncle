# Spike S4: `UDPSocket` + SO_REUSEPORT の Ractor 互換性

## 検証環境
- Ruby version: 4.0.4 (+PRISM) x86_64-linux
- 実行日: 2026-05-21
- OS: Linux 6.17.0-23-generic (`SO_REUSEPORT` supported)

## スクリプト
[scripts/socket.rb](scripts/socket.rb)

## 実行結果

```
ractor 1 bound ok (REUSEPORT=yes)
ractor 2 bound ok (REUSEPORT=yes)
```

2 つの Ractor から同じ `127.0.0.1:<ephemeral>` に `SO_REUSEPORT` を立てて
bind が成功した。`Ractor::IsolationError` や bind 競合は観測されなかった。

## 判定

- [x] 動く (制約あり: Linux 限定の前提)

## 制約 / 注意

- macOS は `SO_REUSEPORT` の意味論が異なる (Linux のような per-socket dispatch
  ではなく旧 BSD 互換) ため、Phase 1 で本気で多 Listener にするなら CI を
  Linux のみに絞る必要がある。design doc §9.4.2 で `Linux only` を公式サポート
  と宣言済みなので方針は一貫
- 本スパイクは bind 直後に close している。Phase 1 では 2 Listener が同時に
  `recvfrom` を回してパケットが両 Listener に dispatch されることを確認する
  追加スパイクが要りそう

## フォールバック方針

`SO_REUSEPORT` が将来うまく機能しないと判明した場合は design doc §7.1 の
「中央 acceptor + dispatch」構成に倒す (ADR-014 として起こす)。Phase 0 時点では
不要。

## 関連 ADR

なし (Phase 1 で多 Listener 実装時に再検証)
