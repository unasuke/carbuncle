# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # Aggressive use of DNSSEC-validated denial of existence (RFC 8198).
        #
        # Holds NSEC/NSEC3 records that were already RRSIG-verified during a real
        # resolution, grouped by signer zone, each with an expiry. On a cache
        # miss the driver consults this store *before* going upstream: if the
        # cached ranges already prove the new query's name does not exist (or has
        # no data), the resolver synthesises NXDOMAIN/NODATA locally (RFC 8198
        # §5) — no upstream query, lower latency, more privacy.
        #
        # This is the negative-cache extension called for in the Phase 4 spec:
        # the exact-key Pure::Cache stores specific NODATA/NXDOMAIN entries, while
        # this range-indexed store lets a single verified NSEC span answer many
        # future names. Single-threaded; the engine owns locking. Bounded like
        # Pure::Cache::LRU (oldest verified zone-record evicted on overflow).
        class AggressiveCache
          # RFC 8198 §5.4 / RFC 2308 §5: cap effective negative TTL at 3h.
          MAX_TTL = 10_800

          Record = Data.define(:rr, :zone, :kind, :expires_at) # kind: :nsec | :nsec3

          attr_reader :capacity

          def initialize(capacity:)
            raise ArgumentError, "capacity must be positive" if capacity <= 0
            @capacity = capacity
            @store = {} # key [zone, kind, owner_lc] => Record (insertion-ordered LRU)
            @soa = {}   # zone => {rr:, expires_at:} for synthesised-response authority
          end

          def size = @store.size

          # Insert RRSIG-verified denial records for a zone, plus the zone SOA so
          # a synthesised NXDOMAIN/NODATA can carry it in the authority section.
          # @param zone [String] the signer zone (lowercased FQDN)
          # @param nsec [Array<DnssecRR::NSEC>]
          # @param nsec3 [Array<DnssecRR::NSEC3>]
          # @param soa [Wire::RR::SOA, nil]
          # @param expires_at [Numeric] absolute expiry (now + capped TTL)
          def insert(zone:, expires_at:, nsec: [], nsec3: [], soa: nil)
            zone = Denial.normalize(zone)
            nsec.each { |rr| store_record(zone, :nsec, rr, expires_at) }
            nsec3.each { |rr| store_record(zone, :nsec3, rr, expires_at) }
            @soa[zone] = {rr: soa, expires_at: expires_at} if soa
            evict_overflow
          end

          # SOA for the deepest cached zone covering qname (for response synthesis).
          # @return [Wire::RR::SOA, nil]
          def negative_soa(qname, now)
            qname = Denial.normalize(qname)
            candidate_zones(qname, now).each do |zone|
              entry = @soa[zone]
              return entry[:rr] if entry && entry[:expires_at] > now
            end
            nil
          end

          # Try to synthesise a negative answer for (qname, qtype) from the cache.
          # @return [:nxdomain, :nodata, nil] nil means "must query upstream"
          def synthesize(qname, qtype, qclass, now, limits: Shared::LIMITS_V0)
            return nil unless qclass == Wire::CLASS_IN
            qname = Denial.normalize(qname)

            candidate_zones(qname, now).each do |zone|
              nsec3 = live_records(zone, :nsec3, now)
              nsec = live_records(zone, :nsec, now)
              result =
                if !nsec3.empty?
                  Denial.verify_nsec3_denial(nsec3, qname, qtype, zone, limits: limits, aggressive: true)
                elsif !nsec.empty?
                  Denial.verify_nsec_denial(nsec, qname, qtype, zone)
                end
              # Only a positive denial proof is reusable; :insecure_delegation or
              # an incomplete proof (nil) falls back to a real upstream query.
              return result if result == :nxdomain || result == :nodata
            end
            nil
          end

          # Drop expired records (engine calls this periodically, like the LRU).
          def evict_expired(now)
            before = @store.size
            @store.delete_if { |_k, rec| rec.expires_at <= now }
            @soa.delete_if { |_z, e| e[:expires_at] <= now }
            before - @store.size
          end

          private

          def store_record(zone, kind, rr, expires_at)
            key = [zone, kind, rr.name.downcase]
            @store.delete(key)
            @store[key] = Record.new(rr: rr, zone: zone, kind: kind, expires_at: expires_at)
          end

          def evict_overflow
            @store.shift while @store.size > @capacity
          end

          # Zones (ancestors-or-equal of qname) that currently hold records,
          # deepest first so the most specific zone is tried before its parent.
          def candidate_zones(qname, now)
            zones = @store.each_value.select { |r| r.expires_at > now }.map(&:zone).uniq
            zones.select { |z| Denial.ancestor_or_equal?(z, qname) }
              .sort_by { |z| -Denial.canonical_labels(z).length }
          end

          def live_records(zone, kind, now)
            @store.filter_map do |(z, k, _owner), rec|
              rec.rr if z == zone && k == kind && rec.expires_at > now
            end
          end
        end
      end
    end
  end
end
