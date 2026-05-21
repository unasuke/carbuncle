# Phase 0 Ractor 互換性スパイク

Phase 1 で RactorEngine 着手前に、純粋層が依存するライブラリ群が Ruby 4.0.4
の Ractor 環境で実用に耐えるかを確かめるための雛形。各スパイクは:

| ID | スクリプト | レポート | 検証対象 |
|----|-----------|---------|---------|
| S1 | `scripts/resolv.rb` | `resolv.md` | `Resolv::DNS::Message.decode/encode` (Pure::Wire の codec 内部実装候補) |
| S2 | `scripts/openssl.rb` | `openssl.md` | `OpenSSL::PKey::EC` / RSA / Ed25519 (Phase 4 DNSSEC) |
| S3 | `scripts/sqlite3.rb` | `sqlite3.md` | `SQLite3::Database` (Phase 2 telemetry) |
| S4 | `scripts/socket.rb` | `socket.md` | `UDPSocket` + `SO_REUSEPORT` (Phase 1 Listener) |
| S5 | `scripts/make_shareable.rb` | `make_shareable.md` | `Ractor.make_shareable` on Data ツリー |

加えて `fuzzer.md` に Phase 0 で選定した fuzzer (`ruzzy` / `kisaten` / 他) の
評価結果を記録する。

## 再現手順

```sh
# 個別実行
bundle exec ruby spikes/ractor_compat/scripts/<name>.rb

# 全部いっぺんに (Phase 1 着手前のサニティチェック用)
for f in spikes/ractor_compat/scripts/*.rb; do
  echo "=== $f ==="
  bundle exec ruby "$f"
done
```

スパイクが「動かない (NG)」を出した場合、design doc の §13 に新規 ADR
(ADR-012〜016 の枠) を追加し、本書 §9.2 の表に従って Phase 0 spec から
リンクする。
