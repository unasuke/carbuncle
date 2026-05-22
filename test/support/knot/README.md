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

## DNSSEC

Phase 1.5 では zone を unsigned のまま使う (Q14)。`knot.conf` 内に
`# dnssec-signing: on` のコメントを残してあり、Phase 4 で有効化する。

## タグ pin の方針

`compose.yml` は `cznic/knot:3.4.4` を pin する (Q17)。Renovate / Dependabot
の自動 PR は使わない — Knot のリリース changelog を確認してから手動 PR で
bump する。
