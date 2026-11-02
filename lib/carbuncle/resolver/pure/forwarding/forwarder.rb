# frozen_string_literal: true

require "securerandom"

module Carbuncle
  module Resolver
    module Pure
      # Phase 5 DoT (ADR-044). Pure, engine-agnostic helpers for forwarding mode:
      # build the upstream query, validate the upstream response, and rebuild the
      # client-facing response. No I/O here — the engines inject the TLS transport
      # via Shared::ForwarderPool.
      module Forwarding
        W = Pure::Wire

        module_function

        # Build the upstream query packet for a client query.
        #
        # dnssec ON  (trust anchor present): DO=1, CD=1 — suppress the upstream's
        #   own validation and receive the RRSIGs so carbuncle validates locally.
        # dnssec OFF: DO/CD mirror the client (passthrough) so the upstream
        #   validates on our behalf.
        #
        # Always: fresh random TXID, RD=1, question copied case-preserved, EDNS
        # buffer 1232 (DNS flag-day; over TLS it's not a real limit but kept for
        # interop). Client EDNS options (e.g. COOKIE) are NOT inherited.
        #
        # @param client_query [Wire::Message]
        # @param dnssec [Boolean] local validation enabled (trust anchor present)
        # @return [Array(String, Integer)] (wire bytes, txid)
        def build_query(client_query, dnssec:)
          q = client_query.questions.first
          txid = SecureRandom.random_number(65_536)

          do_flag = dnssec ? true : client_do?(client_query)
          cd = dnssec ? 1 : client_query.header.cd

          header = W::Header.new(
            id: txid, qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
            z: 0, ad: 0, cd: cd, rcode: 0,
            qd_count: 1, an_count: 0, ns_count: 0, ar_count: 1
          )
          question = W::Question.new(qname: q.qname, qtype: q.qtype, qclass: q.qclass)
          edns = W::Edns.new(udp_size: 1232, extended_rcode: 0, version: 0, do_flag: do_flag, options: [].freeze)
          msg = W::Message.new(
            header: header, questions: [question].freeze,
            answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: edns
          )
          [W.encode(msg), txid]
        end

        # Decode + sanity-check an upstream response. Returns the Message only when
        # the TXID matches and the question echoes the client's (case-insensitive
        # name, exact qtype/qclass); otherwise nil so the ForwarderPool moves on.
        #
        # @return [Wire::Message, nil]
        def parse_response(bytes, expected_txid, client_query)
          return nil if bytes.nil?
          msg =
            begin
              W.decode(bytes)
            rescue W::DecodeError
              return nil
            end
          return nil unless msg.header.id == expected_txid
          cq = client_query.questions.first
          uq = msg.questions.first
          return nil if uq.nil?
          return nil unless uq.qname.downcase == cq.qname.downcase &&
            uq.qtype == cq.qtype && uq.qclass == cq.qclass
          msg
        end

        # Rebuild the client-facing response from an upstream answer. The upstream
        # used our own TXID, so the header is reconstructed: id = client's id,
        # qr=1/ra=1/aa=0, tc copied from upstream (Phase 6 spec C-6: a truncated
        # upstream answer stays marked truncated, and CacheWrite does not cache
        # it), rd echoed, ad=0 (cleared — when DNSSEC is on the
        # later finalize_dnssec sets AD via apply). rcode and the answer/authority/
        # additional sections are relayed verbatim. The EDNS OPT is reconstructed
        # from the client (present only if the client sent EDNS), mirroring
        # response_skeleton; DNSSEC RR stripping for non-DO clients still happens
        # downstream in DnssecValidation.apply.
        #
        # @param max_ttl [Integer, nil] cap on every TTL the client sees
        #   (limits.positive_max_ttl, Phase 6 spec D-4), as on a cache hit
        # @return [Wire::Message]
        def relay_response(upstream_msg, client_query, max_ttl: nil)
          q = client_query.questions.first
          questions = [W::Question.new(qname: q.qname, qtype: q.qtype, qclass: q.qclass)]
          answers = cap_ttls(upstream_msg.answers, max_ttl)
          authority = cap_ttls(upstream_msg.authority, max_ttl)
          additional = cap_ttls(upstream_msg.additional, max_ttl)
          edns = client_query.edns ? rebuild_edns(client_query) : nil
          header = W::Header.new(
            id: client_query.header.id,
            qr: 1, opcode: client_query.header.opcode, aa: 0, tc: upstream_msg.header.tc,
            rd: client_query.header.rd, ra: 1, z: 0, ad: 0, cd: client_query.header.cd,
            rcode: upstream_msg.header.rcode,
            qd_count: questions.length,
            an_count: answers.length,
            ns_count: authority.length,
            ar_count: additional.length + (edns ? 1 : 0)
          )
          W::Message.new(
            header: header,
            questions: questions.freeze,
            answers: answers,
            authority: authority,
            additional: additional,
            edns: edns
          )
        end

        def cap_ttls(rrs, max_ttl)
          return rrs if max_ttl.nil?
          rrs.map { |rr| (rr.respond_to?(:ttl) && rr.ttl > max_ttl) ? rr.with(ttl: max_ttl) : rr }
        end

        # Reconstruct a client-facing response from a cached Cache::Entry, for
        # serving forwarding cache hits without re-querying upstream. Mirrors the
        # state machine's build_response_from_cache (TTL aging, positive vs
        # negative, RRSIG re-emission for the 2nd-pass validator) but standalone
        # — forwarding has no accumulated CNAME chain. ADR-043 cache shape.
        #
        # @param entry [Pure::Cache::Entry]
        # @param now [Float] monotonic seconds (for TTL aging)
        # @return [Wire::Message]
        def response_from_entry(client_query, entry, now)
          remaining = [entry.ttl - (now - entry.inserted_at).floor, 0].max
          age = ->(rr) { (rr.respond_to?(:with) && rr.respond_to?(:ttl)) ? rr.with(ttl: remaining) : rr }
          rrsigs = (entry.rrsig || []).map(&age)
          q = client_query.questions.first
          questions = [W::Question.new(qname: q.qname, qtype: q.qtype, qclass: q.qclass)]

          if entry.negative
            answers = []
            authority = entry.negative_soa ? [age.call(entry.negative_soa)] : []
            authority += rrsigs
            rcode = (entry.negative == :nxdomain) ? W::RCODE[:nxdomain] : W::RCODE[:noerror]
          else
            answers = entry.rdata.map(&age) + rrsigs
            authority = []
            rcode = W::RCODE[:noerror]
          end

          edns = client_query.edns ? rebuild_edns(client_query) : nil
          header = W::Header.new(
            id: client_query.header.id,
            qr: 1, opcode: client_query.header.opcode, aa: 0, tc: 0,
            rd: client_query.header.rd, ra: 1, z: 0, ad: 0, cd: client_query.header.cd,
            rcode: rcode,
            qd_count: questions.length,
            an_count: answers.length,
            ns_count: authority.length,
            ar_count: (edns ? 1 : 0)
          )
          W::Message.new(
            header: header,
            questions: questions.freeze,
            answers: answers.freeze,
            authority: authority.freeze,
            additional: [].freeze,
            edns: edns
          )
        end

        def client_do?(client_query)
          client_query.edns&.do_flag ? true : false
        end

        def rebuild_edns(client_query)
          W::Edns.new(
            udp_size: [client_query.edns.udp_size, 4096].min,
            extended_rcode: 0, version: 0,
            do_flag: client_query.edns.do_flag, options: [].freeze
          )
        end
      end
    end
  end
end
