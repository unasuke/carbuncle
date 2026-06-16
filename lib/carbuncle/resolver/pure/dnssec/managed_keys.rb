# frozen_string_literal: true

require "json"
require "base64"

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # RFC 5011 trust-anchor maintenance: tracks the resolver's view of each
        # trust-point KSK across the Start/AddPend/Valid/Missing/Revoked/Removed
        # state machine (RFC 5011 §4). Pure transition logic + JSON persistence;
        # the driver supplies a freshly *validated* apex DNSKEY RRset and the set
        # of key tags whose RRSIG verified it, and persists the result to the
        # read-write managed_keys_path. On a failed refresh the driver simply
        # does not call update and keeps using active_dnskeys (design doc §4.4:
        # "continue with the last good anchor + warn").
        module ManagedKeys
          ADD_HOLD_DOWN_SECONDS = 30 * 86_400    # RFC 5011 §2.4.1
          REMOVE_HOLD_DOWN_SECONDS = 30 * 86_400 # RFC 5011 §2.4.2
          STATE_VERSION = 1

          # One trust-point key plus its RFC 5011 lifecycle state.
          Key = Data.define(
            :algorithm, :flags, :protocol, :public_key,
            :state,        # :add_pend | :valid | :missing | :revoked | :removed
            :first_seen, :add_time, :remove_time
          ) do
            def dnskey(zone)
              Wire::DnssecRR::DNSKEY.new(name: zone, ttl: 0, flags: flags, protocol: protocol, algorithm: algorithm, public_key: public_key)
            end

            def identity = [algorithm, public_key]

            # Usable as a trust anchor? Valid keys, plus Missing (still trusted,
            # RFC 5011 §4.2). AddPend/Revoked/Removed are not.
            def anchor? = state == :valid || state == :missing
          end

          module_function

          # Seed managed state from the configured bootstrap anchors. DNSKEY-form
          # anchors start Valid (the operator vouches for them); DS-form anchors
          # cannot seed a managed DNSKEY directly and are left to the first
          # validated fetch (the driver uses the DS to validate it, then update
          # adds the keys as AddPend).
          # @return [Hash{String=>Array<Key>}]
          def bootstrap(anchors, now)
            state = {}
            anchors.zones.each do |zone|
              dnskeys = anchors.for(zone)[:dnskeys]
              next if dnskeys.empty?
              state[zone] = dnskeys.map do |dk|
                Key.new(algorithm: dk.algorithm, flags: dk.flags, protocol: dk.protocol,
                  public_key: dk.public_key, state: :valid, first_seen: now,
                  add_time: now, remove_time: nil)
              end
            end
            state
          end

          # Apply RFC 5011 events for one trust point given a validated DNSKEY
          # RRset. Only SEP (KSK) keys are tracked as trust anchors.
          #
          # @param keys [Array<Key>] current managed keys for the zone
          # @param observed [Array<DnssecRR::DNSKEY>] keys in the validated RRset
          # @param signed_key_tags [Array<Integer>] key tags whose RRSIG verified
          #   the RRset (needed to honour a REVOKE per RFC 5011 §2.1)
          # @return [Array<Key>] new managed keys
          def update_zone(keys, observed, signed_key_tags, now,
            add_hold_down: ADD_HOLD_DOWN_SECONDS, remove_hold_down: REMOVE_HOLD_DOWN_SECONDS)
            by_id = keys.to_h { |k| [k.identity, k] }
            seen = {}
            result = []

            observed.each do |dk|
              next unless sep?(dk)
              id = [dk.algorithm, dk.public_key]
              seen[id] = true
              existing = by_id[id]
              revoked = (dk.flags & Wire::DnssecRR::FLAG_REVOKE) != 0

              if existing.nil?
                next if revoked # never seen + already revoked: ignore
                result << Key.new(algorithm: dk.algorithm, flags: dk.flags, protocol: dk.protocol,
                  public_key: dk.public_key, state: :add_pend, first_seen: now,
                  add_time: now + add_hold_down, remove_time: nil) # NewKey -> AddPend
              elsif revoked && signed_key_tags.include?(Wire::DnssecRR.key_tag(dk))
                # RevBit: permanently invalid; schedule removal.
                result << existing.with(state: :revoked, flags: dk.flags, remove_time: now + remove_hold_down)
              else
                result << advance_present(existing, now)
              end
            end

            keys.each do |k|
              next if seen[k.identity]
              advanced = advance_absent(k, now)
              result << advanced if advanced
            end
            result
          end

          # Present-in-RRset transitions (non-revoke).
          def advance_present(key, now)
            case key.state
            when :add_pend then (now >= key.add_time) ? key.with(state: :valid) : key # AddTime
            when :missing then key.with(state: :valid)                                 # KeyPres
            else key # Valid stays Valid; Revoked stays Revoked
            end
          end

          # Absent-from-RRset transitions. Returns nil to drop the key.
          def advance_absent(key, now)
            case key.state
            when :add_pend then nil                       # KeyRem -> Start (drop)
            when :valid then key.with(state: :missing)    # KeyRem -> Missing
            when :revoked
              (key.remove_time && now >= key.remove_time) ? nil : key # RemTime -> Removed
            else key
            end
          end

          def sep?(dnskey)
            (dnskey.flags & Wire::DnssecRR::FLAG_ZONE_KEY) != 0 &&
              (dnskey.flags & Wire::DnssecRR::FLAG_SECURE_ENTRY) != 0
          end

          # Keys currently usable as trust anchors for a zone.
          # @return [Array<DnssecRR::DNSKEY>]
          def active_dnskeys(keys, zone)
            keys.select(&:anchor?).map { |k| k.dnskey(zone) }
          end

          # Build a TrustAnchor::Anchors from managed state (DNSKEY-form), for the
          # Chain to consume.
          def to_anchors(state)
            by_zone = {}
            state.each do |zone, keys|
              active = active_dnskeys(keys, zone)
              by_zone[zone] = {dnskeys: active.freeze, ds: [].freeze} unless active.empty?
            end
            TrustAnchor::Anchors.new(by_zone: by_zone.freeze)
          end

          # === persistence (JSON at managed_keys_path) =======================

          def load(path)
            return {} unless File.exist?(path)
            from_h(JSON.parse(File.read(path)))
          end

          def save(path, state)
            File.write(path, JSON.pretty_generate(to_h(state)))
          end

          def to_h(state)
            {
              "version" => STATE_VERSION,
              "trust_points" => state.transform_values { |keys| keys.map { |k| key_to_h(k) } }
            }
          end

          def from_h(hash)
            (hash["trust_points"] || {}).transform_values do |keys|
              keys.map { |kh| key_from_h(kh) }
            end
          end

          def key_to_h(key)
            {
              "algorithm" => key.algorithm, "flags" => key.flags, "protocol" => key.protocol,
              "public_key" => Base64.strict_encode64(key.public_key),
              "state" => key.state.to_s, "first_seen" => key.first_seen,
              "add_time" => key.add_time, "remove_time" => key.remove_time
            }
          end

          def key_from_h(h)
            Key.new(
              algorithm: h["algorithm"], flags: h["flags"], protocol: h["protocol"],
              public_key: Base64.decode64(h["public_key"]).b.freeze,
              state: h["state"].to_sym, first_seen: h["first_seen"],
              add_time: h["add_time"], remove_time: h["remove_time"]
            )
          end
        end
      end
    end
  end
end
