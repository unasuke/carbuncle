# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Phase 3 (ADR-031) — canonical cache-entry builders shared by the
      # Reference SyncDriver, the RactorEngine Iterator, and the FiberEngine
      # iterator. Each driver previously carried an identical copy of this
      # logic (cache_ns_rrset / cache_put_from in SyncDriver,
      # build_ns_cache_entry / build_cache_entry in Iterator). The builders
      # return a Pure::Cache::Entry (or nil when nothing should be cached); the
      # caller owns Key construction and the actual put, because the Key's
      # name_lc differs between callers (final qname) from the Entry owner
      # (original client qname) on CNAME chains — a pre-existing quirk preserved
      # here.
      module CacheWrite
        module_function

        # Positive cache entry for a delegation NS RRset or NS address (A/AAAA)
        # from a :cache_put effect. Positive-only; TTL floored to the RRset
        # minimum, capped at the positive ceiling.
        #
        # @param key [Pure::Cache::Key] owner/type for the entry
        # @param rrs [Array<Pure::Wire::RR>] the RRset to cache
        # @param limits [Shared::Limits]
        # @param now [Float] monotonic seconds
        # @return [Pure::Cache::Entry, nil] nil when rrs is empty
        def ns_entry(key:, rrs:, limits:, now:)
          return nil if rrs.nil? || rrs.empty?
          ttl = [rrs.map(&:ttl).min, limits.positive_max_ttl].min
          # :cache_put only carries delegation NS RRsets and NS addresses (glue
          # or sidequery results, unvalidated): the addresses rank as glue so a
          # client's own question never gets them (ADR-070).
          address = [Pure::Wire::TYPE[:A], Pure::Wire::TYPE[:AAAA]].include?(key.qtype)
          Pure::Cache::Entry.new(
            owner: key.name_lc,
            type: key.qtype,
            rdata: rrs,
            ttl: ttl,
            inserted_at: now,
            dnssec_state: :indeterminate,
            rrsig: nil,
            negative: false,
            negative_soa: nil,
            rank: address ? :glue : :answer
          )
        end

        # Cache entry for a final response Message (positive or negative).
        # Negative (NXDOMAIN / NODATA) entries floor the TTL to the SOA MINIMUM
        # / SOA TTL / negative ceiling; positive entries floor to the answer
        # RRset minimum capped at the positive ceiling. The :nxdomain vs :nodata
        # distinction is preserved so a cached NODATA (NOERROR + no answer) is
        # not reconstructed as NXDOMAIN on a later cache hit.
        #
        # @param question [Pure::Wire::Question] the client query's first
        #   question (supplies the entry owner name/type)
        # @param response [Object] the response Message (or non-Message → nil)
        # @param limits [Shared::Limits]
        # @param now [Float] monotonic seconds
        # @return [Pure::Cache::Entry, nil] nil when the response is not cacheable
        # @param dnssec_state [Symbol] the 2nd pass's verdict (Phase 6 spec B-5):
        #   :secure / :insecure entries are served on a hit without validating
        #   again, so their TTL is also capped by the RRSIGs (RFC 4035 §5.3.3);
        #   :indeterminate entries are validated on a hit
        # @param wall_now [Integer, nil] unix seconds, for RRSIG expiration
        def answer_entry(question:, response:, limits:, now:, dnssec_state: :indeterminate, wall_now: nil)
          entry = build_answer_entry(question, response, limits, now)
          return nil if entry.nil?
          return entry if dnssec_state == :indeterminate
          entry.with(dnssec_state: dnssec_state, ttl: rrsig_capped_ttl(entry.ttl, entry.rrsig, wall_now))
        end

        # RFC 4035 §5.3.3: never keep a validated RRset longer than any covering
        # signature allows — its Original TTL, or the time left before it expires.
        def rrsig_capped_ttl(ttl, aux, wall_now)
          sigs = (aux || []).select { |rr| rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
          caps = sigs.map(&:original_ttl)
          caps += sigs.map { |s| [s.expiration - wall_now, 0].max } if wall_now
          ([ttl] + caps).min
        end

        def cname_chain_only?(answers, qtype)
          return false if qtype == Pure::Wire::TYPE[:CNAME]
          answers.all? { |rr| rr.is_a?(Pure::Wire::RR::CNAME) || rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
        end

        def build_answer_entry(question, response, limits, now)
          return nil unless response.is_a?(Pure::Wire::Message)
          return nil if question.nil?
          # A truncated response is incomplete (Phase 6 spec C-6): the
          # forwarder relays an upstream TC=1 as-is, and it must not be served
          # from the cache as if it were the whole answer.
          return nil if response.header.tc == 1
          rcode = response.header.rcode

          soa = response.authority.find { |rr| rr.is_a?(Pure::Wire::RR::SOA) }
          if rcode == Pure::Wire::RCODE[:nxdomain] || (rcode == Pure::Wire::RCODE[:noerror] && response.answers.empty?)
            # RFC 2308 §5: a negative without an SOA has no TTL to go by and
            # must not be cached (Phase 6 spec D-2). The state machine returns
            # an unconfirmed negative this way.
            return nil if soa.nil?
            ttls = [limits.negative_max_ttl, soa.minimum, soa.ttl]
            # Capture NSEC/NSEC3 + RRSIG proof records so a cache hit can
            # reconstruct a response the 2nd-pass DNSSEC validator can verify.
            # Without these the chain falls to :insecure (ADR-043, cascade 5).
            dnssec_aux = response.authority.select do |rr|
              rr.is_a?(Pure::Wire::DnssecRR::NSEC) ||
                rr.is_a?(Pure::Wire::DnssecRR::NSEC3) ||
                rr.is_a?(Pure::Wire::DnssecRR::RRSIG)
            end
            # A CNAME chain in front of the negative belongs to the answer
            # (RFC 2308 §1): keep it, and its RRSIGs, so a hit returns the same
            # chain and the 2nd pass can validate each hop (Phase 6 R-17 b).
            chain = response.answers.reject { |rr| rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
            dnssec_aux += response.answers.select { |rr| rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
            Pure::Cache::Entry.new(
              owner: question.qname,
              type: question.qtype,
              rdata: chain.freeze,
              ttl: ttls.min,
              inserted_at: now,
              dnssec_state: :indeterminate,
              rrsig: dnssec_aux.empty? ? nil : dnssec_aux.freeze,
              negative: (rcode == Pure::Wire::RCODE[:nxdomain]) ? :nxdomain : :nodata,
              negative_soa: soa
            )
          elsif rcode == Pure::Wire::RCODE[:noerror] && !response.answers.empty?
            # A CNAME chain that ends in NODATA without an SOA is a negative
            # too, only with answers in front (D-2): do not cache it either.
            return nil if soa.nil? && cname_chain_only?(response.answers, question.qtype)
            # Split DNSSEC RRSIG out of the plain RRset so rdata keeps the
            # historical "typed answer RRs only" shape, while rrsig carries the
            # covering signatures for revalidation on cache hit (ADR-043).
            # DNSKEY/DS answers (when the client queried for them) remain in
            # rdata via Wire.rr_type — they are the "typed" answer in that case.
            plain = response.answers.reject { |rr| rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
            rrsigs = response.answers.select { |rr| rr.is_a?(Pure::Wire::DnssecRR::RRSIG) }
            # The authority's NSEC/NSEC3 (+ RRSIGs) prove a wildcard expansion
            # (Phase 6 spec R-05); keep them so a hit validates the same way.
            nsec_types = [Pure::Wire::TYPE[:NSEC], Pure::Wire::TYPE[:NSEC3]]
            rrsigs += response.authority.select do |rr|
              rr.is_a?(Pure::Wire::DnssecRR::NSEC) || rr.is_a?(Pure::Wire::DnssecRR::NSEC3) ||
                (rr.is_a?(Pure::Wire::DnssecRR::RRSIG) && nsec_types.include?(rr.type_covered))
            end
            ttl = [response.answers.map(&:ttl).min, limits.positive_max_ttl].min
            Pure::Cache::Entry.new(
              owner: question.qname,
              type: question.qtype,
              rdata: plain.freeze,
              ttl: ttl,
              inserted_at: now,
              dnssec_state: :indeterminate,
              rrsig: rrsigs.empty? ? nil : rrsigs.freeze,
              negative: false,
              negative_soa: nil
            )
          end
        end
      end
    end
  end
end
