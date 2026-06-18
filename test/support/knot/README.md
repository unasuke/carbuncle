# Knot DNS conformance fixture

Phase 1.5 spec §6.3 — Knot DNS authoritative server fixture used by
`test/engines/conformance/test_knot.rb` and the `knot` CI job.

## ローカル起動

```sh
docker compose -f test/support/knot/compose.yml up -d
# wait for healthcheck (~5 sec)
docker compose -f test/support/knot/compose.yml ps

bundle exec rake conformance:knot

docker compose -f test/support/knot/compose.yml down
```

`rake conformance:knot` 自体は **test 実行のみ** を行う (Q18)。docker compose
up / down は呼び出し側で。

## ファイル

| パス | 役割 |
|------|------|
| `compose.yml` | Knot 3.4.4 を 53053:53 で公開 |
| `knot.conf`   | server / template / zone 定義 |
| `zones/root.zone` | root (`.`) zone — `com.` への delegation + glue |
| `zones/com.zone`  | TLD (`com.`) zone — `example.com.` への delegation + glue |
| `zones/example.com.zone` | leaf zone — Phase 0 stub と同じレコード |

## DNSSEC (Phase 4)

`knot.conf` の `signed` テンプレートで `dnssec-signing: on` を有効化し、
`.` / `com.` / `example.com.` を自動署名 (NSEC) する。`unsigned.` は
`default` テンプレート (未署名) で、root から **DS なしで委任**するため
insecure 経路を検証できる。

`test/engines/conformance/test_dnssec.rb` は fixture 到達 **かつ**
root KSK をエクスポートした `trust-anchor.key` がある時のみ実行する
(なければ skip)。初回起動後にエクスポート:

```sh
docker compose -f test/support/knot/compose.yml up -d
docker compose -f test/support/knot/compose.yml exec knot \
  keymgr . dnskey | awk '/DNSKEY 257/' > test/support/knot/trust-anchor.key
```

`bundle exec rake conformance:knot` で SyncDriver 経由の signed→AD /
unsigned→insecure / 署名 NXDOMAIN→AD を検証する。Fiber / Ractor は同一の
`Shared::DnssecValidation` + `Pure::DNSSEC::Chain` 経路を通るため
dnssec_state は構造的に一致する (`test/shared/test_dnssec_validation.rb`、
`test/engines/ractor/test_validator_pool.rb` で個別に検証)。

## タグ pin の方針

`compose.yml` は `cznic/knot:3.4.4` を pin する (Q17)。Renovate / Dependabot
の自動 PR は使わない — Knot のリリース changelog を確認してから手動 PR で
bump する。
