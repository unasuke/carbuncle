# Spike: OpenSSL::SSL（TLS ソケット）の Ractor / Fiber scheduler 互換性

Phase 5 DoT (RFC 7858) の実装着手前のハードゲート。TLS ソケット層が
RactorEngine（Ractor 内）と FiberEngine（async scheduler 下）で動くかを確認する。

## 検証環境
- Ruby version: 4.0.5 (+PRISM) x86_64-linux
- OpenSSL: gem 4.0.0 / OpenSSL 3.5.3
- 実行日: 2026-06-23

## スクリプト
- [scripts/openssl_ssl.rb](scripts/openssl_ssl.rb) — Ractor 互換性
- [scripts/openssl_ssl_fiber.rb](scripts/openssl_ssl_fiber.rb) — async scheduler 協調

## 実行結果（Ractor）

```
[sslcontext_in_ractor] ok: OpenSSL::SSL::SSLContext
[tls_handshake_ractor_to_ractor] ok: server=server-done reply="echo:hello\n"
[cert_object_across_ractor] UNEXPECTED ok: /CN=spike.test (expected to be unshareable)
```

- `OpenSSL::SSL::SSLContext.new` は Ractor 内で生成可。
- 自己署名 cert/key を **PEM 文字列で渡し各 Ractor 内で再構築** した上で、server Ractor の
  `SSLSocket#accept` と client Ractor の `SSLSocket#connect`（SNI＋ホスト名検証つき）の
  フルハンドシェイクが成功。
- 想定外だが、Ruby 4.0.5 / OpenSSL 4.0.0 では `OpenSSL::X509::Certificate` オブジェクトが
  Ractor 境界を越えられた。これは **制約が想定より緩い**ことを意味し、PEM から各 Ractor 内で
  生成する保守設計はそのまま安全に成立する（むしろ余裕がある）。

## 実行結果（Fiber / async）

```
[tls_read_under_async] "echo:hello\n"
[ticker_interleaved_during_tls] true
[verdict] ok
```

- `SSLSocket#connect_nonblock` ＋下層ソケットの `wait_readable/writable` で reactor に協調する
  ハンドシェイクが成功。read も `read_nonblock`＋`wait_readable` で協調。
- TLS のハンドシェイク/read が pending の間も並走する別 fiber（ticker）が進行 → reactor を
  ブロックしていないことを確認。

## 判定

- [x] 動く（Ractor 内・async scheduler 下とも、制約なし）

## 設計への反映

- spec の **contingency（TLS を Ractor 外 Thread にオフロード）は不要**。Ractor 内で
  `SSLContext`/`SSLSocket` を直接扱う設計で進める。
- Ractor では `SSLContext` を **spawn ブロック内で cert/key の PEM/パスから生成**する方針を維持
  （cert オブジェクト共有可だが、保守的に各 Ractor 内生成）。
- Fiber では **ハンドシェイクのみ `connect_nonblock` の nonblock ループ**が必要。read 経路は
  既存 `read_nonblock`+`wait_readable` がそのまま SSLSocket に使える。
