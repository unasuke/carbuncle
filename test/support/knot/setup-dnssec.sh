#!/bin/sh
# Run once after each `docker compose up` of this fixture, before
# `rake conformance:knot`. Knot signs the zones with fresh keys when the
# container is created, which leaves two things to do:
#
#   - put each child's DS into its parent. Knot does not do that here, and
#     without it a validator rightly treats com. and example.com. as unsigned.
#   - export the root KSK to trust-anchor.key for test_dnssec.rb.
set -eu
cd "$(dirname "$0")"

knot() { docker compose exec -T knot "$@"; }
keymgr() { knot keymgr -c /etc/knot/knot.conf "$@"; }

# The healthcheck passes before the zones are signed.
for zone in . com. example.com.; do
  tries=0
  until knot knotc zone-read "$zone" @ DNSKEY 2>/dev/null | grep -q DNSKEY; do
    tries=$((tries + 1))
    if [ "$tries" -ge 30 ]; then
      echo "setup-dnssec: Knot has not signed $zone (see: docker compose logs knot)" >&2
      exit 1
    fi
    sleep 0.5
  done
done

add_ds() { # child parent
  ds=$(keymgr "$1" ds | awk '$2 == "DS" && $5 == 2 { print $3, $4, $5, $6 }')
  [ -n "$ds" ] || { echo "setup-dnssec: no SHA-256 DS for $1" >&2; exit 1; }
  knot knotc zone-begin "$2" >/dev/null
  knot knotc zone-unset "$2" "$1" DS >/dev/null 2>&1 || true # left by an earlier run
  # shellcheck disable=SC2086 # the four rdata fields are separate arguments
  knot knotc zone-set "$2" "$1" 3600 DS $ds >/dev/null
  knot knotc zone-commit "$2" >/dev/null
}
add_ds com. .
add_ds example.com. com.

anchor=$(keymgr . dnskey | awk '/DNSKEY 257/')
[ -n "$anchor" ] || { echo "setup-dnssec: no root KSK to export" >&2; exit 1; }
echo "$anchor" > trust-anchor.key
echo "setup-dnssec: DS added for com. and example.com., root KSK written to $(pwd)/trust-anchor.key"
