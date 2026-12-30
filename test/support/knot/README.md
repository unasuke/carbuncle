# Knot DNS conformance fixture

Phase 1.5 spec §6.3 — Knot DNS authoritative server fixture used by
`test_knot.rb` / `test_knot_adot.rb` / `test_dnssec.rb`
(`test/engines/conformance/`) and the `knot` CI job.

## ローカル起動

```sh
docker compose -f test/support/knot/compose.yml up -d
# wait for healthcheck (~5 sec)
docker compose -f test/support/knot/compose.yml ps

test/support/knot/setup-dnssec.sh   # up のたびに実行 (下の DNSSEC 節)
bundle exec rake conformance:knot

docker compose -f test/support/knot/compose.yml down
```

`rake conformance:knot` 自体は **test 実行のみ** を行う (Q18)。docker compose
up / down は呼び出し側で。fixture の用意が足りないとき、このタスクは skip ではなく
**失敗**する (`KNOT_REQUIRED`)。skip にすると、何も検証していない CI が緑になるため。
素の `rake test` では従来どおり skip する。

## ファイル

| パス | 役割 |
|------|------|
| `compose.yml` | Knot 3.4.4 を 53053:53 で公開 |
| `knot.conf`   | server / template / zone 定義 |
| `setup-dnssec.sh` | 起動後に DS を登録し、root KSK を `trust-anchor.key` に書き出す |
| `zones/root.zone` | root (`.`) zone — `com.` への delegation + glue |
| `zones/com.zone`  | TLD (`com.`) zone — `example.com.` への delegation + glue |
| `zones/example.com.zone` | leaf zone — Phase 0 stub と同じレコード |

## DNSSEC (Phase 4)

`knot.conf` の `signed` テンプレートで `dnssec-signing: on` を有効化し、
`.` / `com.` / `example.com.` を自動署名 (NSEC) する。`unsigned.` は
`default` テンプレート (未署名) で、root から **DS なしで委任**するため
insecure 経路を検証できる。

鍵はコンテナを作るたびに変わり、Knot は子ゾーンの DS を親ゾーンに足さない。DS が
ないと root から先が未署名扱いになり AD が付かない。`setup-dnssec.sh` が `com.` と
`example.com.` の DS を `knotc` で親に登録し、root KSK を `trust-anchor.key` に
書き出す。**`up` でコンテナを作り直したら毎回実行する** (古い鍵のままだと検証が
bogus になる)。`test_dnssec.rb` は `trust-anchor.key` がある時のみ実行する。

`bundle exec rake conformance:knot` で SyncDriver 経由の signed→AD /
unsigned→insecure / 署名 NXDOMAIN→AD を検証する。Fiber / Ractor は同一の
`Shared::DnssecValidation` + `Pure::DNSSEC::Chain` 経路を通るため
dnssec_state は構造的に一致する (`test/shared/test_dnssec_validation.rb`、
`test/engines/ractor/test_validator_pool.rb` で個別に検証)。

## タグ pin の方針

`compose.yml` は `cznic/knot:3.4.4` を pin する (Q17)。Renovate / Dependabot
の自動 PR は使わない — Knot のリリース changelog を確認してから手動 PR で
bump する。
