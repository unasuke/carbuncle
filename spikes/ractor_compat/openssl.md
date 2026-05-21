# Spike S2: OpenSSL::PKey の Ractor 互換性

## 検証環境
- Ruby version: 4.0.4 (+PRISM) x86_64-linux
- 実行日: 2026-05-21

## スクリプト
[scripts/openssl.rb](scripts/openssl.rb)

## 実行結果

```
[ecdsa_p256] ok: true
[rsa_2048] ok: true
[ed25519] ok: true
```

3 algorithm すべて、Ractor 内で:
- 鍵生成 (`OpenSSL::PKey::EC.generate`, `OpenSSL::PKey::RSA.generate`, `OpenSSL::PKey.generate_key("ED25519")`)
- 署名 (`pkey.sign(...)`)
- PEM 経由の公開鍵レンダリングと verify

がいずれも成功。`Ractor::IsolationError` も Segfault も観測されなかった。

## 判定

- [x] 動く (制約なし、観測した範囲では)

## フォールバック方針

Phase 4 着手時に DNSKEY / RRSIG パスを通すときも、別 Validator Ractor で直接
`OpenSSL::PKey::*` を呼ぶ前提で組んで問題なさそう。FFI で libsodium / libcrypto
を薄く包むフォールバックは今のところ不要。

ただし注意点:
- Ed25519 は OpenSSL 1.1.1+ が前提。本検証の Ruby 4.0.4 同梱の openssl gem は
  問題なくサポートしていた
- `OpenSSL::PKey::EC.generate` は Ractor 内で *新規 EC キーを生成* しているが、
  Phase 4 での実運用は **trust anchor 由来の公開鍵で verify するだけ** のはず。
  生成側が動けば verify 側はまず確実に動く

## 関連 ADR

なし (Phase 4 着手時に再確認)
