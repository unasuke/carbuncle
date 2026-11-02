# frozen_string_literal: true

require "openssl"

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # Authenticated denial of existence (RFC 4035 §5.4 for NSEC, RFC 5155 §8
        # for NSEC3). These functions check only the *proof structure*; the Chain
        # must have already RRSIG-verified the NSEC/NSEC3 RRsets (design doc
        # §9.3.6) before calling here.
        #
        # Each verify_* returns:
        #   :nxdomain / :nodata  — denial proven secure
        #   :insecure_delegation — NSEC3 opt-out proves an unsigned delegation
        #                          (the DS does not exist; treat child as insecure)
        #   nil                  — proof failed (caller treats as bogus)
        module Denial
          BASE32HEX = "0123456789abcdefghijklmnopqrstuv"
          BASE32HEX_INV = BASE32HEX.each_char.with_index.to_h { |c, i| [c, i] }.freeze

          # NSEC3 type bit / flag helpers.
          OPT_OUT = 0x01

          module_function

          # === canonical name ordering (RFC 4034 §6.1) =======================

          # @return [-1,0,1] canonical comparison of two FQDNs, case-insensitive
          def name_cmp(a, b)
            la = canonical_labels(a)
            lb = canonical_labels(b)
            # Compare from the rightmost (most significant) label.
            ra = la.reverse
            rb = lb.reverse
            ra.each_index do |i|
              return 1 if i >= rb.length # b is a proper ancestor → sorts first
              c = ra[i] <=> rb[i]
              return c unless c.zero?
            end
            (la.length <=> lb.length)
          end

          # Does NSEC [owner, next) cover `name` (strictly between), with the
          # zone-apex wraparound at the last NSEC (owner >= next)?
          def covered_by?(owner, next_name, name)
            o = name_cmp(owner, name)
            n = name_cmp(next_name, name)
            if name_cmp(owner, next_name) < 0
              o < 0 && n > 0 # owner < name < next
            else
              # wrap: last NSEC of the zone. covers name > owner OR name < next.
              o < 0 || n > 0
            end
          end

          def canonical_labels(name)
            return [] if name == "." || name.empty?
            stripped = name.end_with?(".") ? name[0..-2] : name
            stripped.split(".").map { |l| l.b.downcase }
          end

          # === NSEC (RFC 4035 §5.4) ==========================================

          # @param nsec_rrs [Array<DnssecRR::NSEC>] verified NSEC records
          # @param zone [String, nil] the zone whose NSECs these are (the signer);
          #   it can only deny names at or below its apex
          def verify_nsec_denial(nsec_rrs, qname, qtype, zone)
            qname = normalize(qname)
            # A wrap-around NSEC (next = apex) "covers" names above the zone too;
            # those are not the zone's to deny.
            return nil if zone && !ancestor_or_equal?(normalize(zone), qname)
            # NODATA: an NSEC whose owner == qname and bitmap lacks qtype + CNAME.
            match = nsec_rrs.find { |n| name_cmp(n.name, qname) == 0 }
            if match
              return nil if match.types.include?(qtype)
              return nil if match.types.include?(Wire::TYPE[:CNAME])
              # R-07: an NSEC at a delegation point (NS, no SOA) is the parent's
              # record. It speaks for the DS RRset only; every other type lives
              # in the child zone (RFC 6840 §4.1).
              return nil if delegation_nsec?(match) && qtype != Wire::TYPE[:DS]
              return :nodata
            end

            # NXDOMAIN: an NSEC covers qname AND an NSEC covers *.closest-encloser.
            # Neither may be a delegation-point NSEC whose owner is above the name
            # it would deny: names below a cut belong to the child (R-07).
            usable = nsec_rrs.reject { |n| delegation_nsec?(n) && ancestor_or_equal?(n.name, qname) }
            cover = usable.find { |n| covered_by?(n.name, n.next_domain, qname) }
            return nil unless cover
            # Empty non-terminal (RFC 4035 §3.1.3.2): the covering NSEC's next
            # name lies below qname, so qname exists but owns no RRset at all.
            # The authority sends just this NSEC, without a wildcard proof.
            if ancestor_or_equal?(qname, cover.next_domain) && name_cmp(qname, cover.next_domain) != 0
              return :nodata
            end
            ce = nsec_closest_encloser(cover, qname)
            return nil unless ce
            wildcard = "*.#{ce}"
            return nil unless name_cmp(wildcard, qname) != 0 # sanity
            # R-08: an NSEC *owned by* the wildcard proves it exists, so the name
            # would have been synthesized — that is not an NXDOMAIN proof.
            return nil if nsec_rrs.any? { |n| name_cmp(n.name, wildcard) == 0 }
            wc_cover = usable.any? { |n| covered_by?(n.name, n.next_domain, wildcard) }
            wc_cover ? :nxdomain : nil
          end

          # Phase 6 spec B-2 (R-03): what an authenticated "no DS here" says about
          # `name`, from the parent zone's NSEC/NSEC3:
          #   :unsigned_delegation — a zone cut (NS, no SOA) without DS
          #   :insecure_delegation — covered by an NSEC3 Opt-Out span
          #   :not_a_cut           — the name holds no NS (an empty non-terminal
          #                          or a host), or the parent says it does not
          #                          exist at all; either way no delegation is
          #                          there, so the chain steps over it
          #   nil                  — the proof does not hold (DS present, a
          #                          child-apex NSEC, or a broken proof)
          def ds_absence(rrs, name, parent, limits: Shared::LIMITS_V0)
            name = normalize(name)
            nsec3 = rrs.select { |r| r.is_a?(Wire::DnssecRR::NSEC3) }
            nsec = rrs.select { |r| r.is_a?(Wire::DnssecRR::NSEC) }
            if !nsec3.empty?
              proof = verify_nsec3_denial(nsec3, name, Wire::TYPE[:DS], parent, limits: limits)
              return proof if proof == :insecure_delegation
              return :not_a_cut if proof == :nxdomain
              return nil unless proof == :nodata
              indexed = index_nsec3(nsec3)
              match = indexed && nsec3_match(indexed, name, nsec3.first)
              return match ? cut_from_bitmap(match.types) : nil
            elsif !nsec.empty?
              proof = verify_nsec_denial(nsec, name, Wire::TYPE[:DS], parent)
              return :not_a_cut if proof == :nxdomain
              return nil unless proof == :nodata
              match = nsec.find { |n| name_cmp(n.name, name) == 0 }
              # No NSEC owned by the name: verify_nsec_denial proved it an
              # empty non-terminal, which holds no NS.
              return match ? cut_from_bitmap(match.types) : :not_a_cut
            end
            nil
          end

          def cut_from_bitmap(types)
            return nil if types.include?(Wire::TYPE[:DS]) || types.include?(Wire::TYPE[:SOA])
            types.include?(Wire::TYPE[:NS]) ? :unsigned_delegation : :not_a_cut
          end

          # NS without SOA: the parent side of a zone cut.
          def delegation_nsec?(nsec)
            nsec.types.include?(Wire::TYPE[:NS]) && !nsec.types.include?(Wire::TYPE[:SOA])
          end

          # R-05 (RFC 4035 §5.3.4 / RFC 5155 §8.8): does the proof show that no
          # name closer to `qname` than `encloser` exists, so the wildcard at
          # `encloser` legitimately answered?
          def proves_wildcard_expansion?(rrs, qname, encloser, zone, limits: Shared::LIMITS_V0)
            qname = normalize(qname)
            encloser = normalize(encloser)
            nsec3 = rrs.select { |r| r.is_a?(Wire::DnssecRR::NSEC3) }
            unless nsec3.empty?
              return false unless nsec3.all? { |n| same_params?(n, nsec3.first) }
              return false unless nsec3.first.hash_algorithm == 1
              return false if nsec3.first.iterations > limits.nsec3_max_iterations
              indexed = index_nsec3(nsec3)
              return false if indexed.nil?
              next_closer = next_closer_name(qname, encloser)
              return false if next_closer.nil?
              return !nsec3_cover(indexed, next_closer, nsec3.first).nil?
            end
            nsec = rrs.select { |r| r.is_a?(Wire::DnssecRR::NSEC) }
            cover = nsec.find { |n| covered_by?(n.name, n.next_domain, qname) }
            return false unless cover
            return false if delegation_nsec?(cover) && ancestor_or_equal?(cover.name, qname)
            name_cmp(nsec_closest_encloser(cover, qname).to_s, encloser) == 0
          end

          # The ancestor of qname one label longer than encloser.
          def next_closer_name(qname, encloser)
            ql = canonical_labels(qname)
            el = canonical_labels(encloser)
            return nil unless ql.length > el.length
            ql.last(el.length + 1).join(".") + "."
          end

          # Closest encloser for NSEC NXDOMAIN: the longest ancestor of qname that
          # is also an ancestor-or-self of the covering NSEC's owner or next.
          def nsec_closest_encloser(cover, qname)
            ancestors = ancestors_of(qname)
            ancestors.each do |anc|
              return anc if ancestor_or_equal?(anc, cover.name) || ancestor_or_equal?(anc, cover.next_domain)
            end
            nil
          end

          # === NSEC3 (RFC 5155 §8) ===========================================

          # @param nsec3_rrs [Array<DnssecRR::NSEC3>] verified NSEC3 records
          # @param aggressive [Boolean] when true (RFC 8198 §5.2) an opt-out
          #   covering NSEC3 cannot prove NXDOMAIN, so synthesis is refused
          # @return [Symbol, nil]
          def verify_nsec3_denial(nsec3_rrs, qname, qtype, zone, limits: Shared::LIMITS_V0, aggressive: false)
            return nil if nsec3_rrs.empty?
            qname = normalize(qname)
            zone = normalize(zone)
            return nil unless ancestor_or_equal?(zone, qname) # only names in the zone
            params = nsec3_rrs.first
            # §8.2: reject mixed params; §8.1: only hash alg 1 (SHA-1) defined.
            return nil unless nsec3_rrs.all? { |n| same_params?(n, params) }
            return nil unless params.hash_algorithm == 1
            return nil if params.iterations > limits.nsec3_max_iterations

            indexed = index_nsec3(nsec3_rrs)
            return nil if indexed.nil?

            if (m = nsec3_match(indexed, qname, params))
              # NODATA: matching NSEC3 for QNAME, QTYPE + CNAME absent (§8.5/§8.6).
              return nil if m.types.include?(qtype) || m.types.include?(Wire::TYPE[:CNAME])
              return :nodata
            end

            # No direct match → need a closest encloser proof (§8.3).
            ce, next_closer = closest_encloser_nsec3(indexed, qname, zone, params)
            return nil unless ce
            nc_cover = nsec3_cover(indexed, next_closer, params)
            return nil unless nc_cover

            if qtype == Wire::TYPE[:DS] && (nc_cover.flags & OPT_OUT) != 0
              # §8.6: DS NODATA via opt-out → the delegation is unsigned (insecure).
              return :insecure_delegation
            end

            if (nc_cover.flags & OPT_OUT) != 0
              # RFC 8198 §5.2: an opt-out covering NSEC3 does not prove the name's
              # non-existence, so it cannot be used for aggressive synthesis.
              return nil if aggressive
              # R-06 / RFC 5155 §9.2: an unsigned delegation may hide in the
              # span, so this is no proof of absence — never AD, but not bogus.
              return :optout_insecure
            end

            # §8.4 Name Error: also need the wildcard at the closest encloser
            # covered. A *matching* NSEC3 proves the wildcard exists (R-08).
            wildcard = "*.#{ce}"
            return nil if nsec3_match(indexed, wildcard, params)
            nsec3_cover(indexed, wildcard, params) ? :nxdomain : nil
          end

          # Build [{owner_hash, record}] + a hash->record map; nil on bad base32.
          def index_nsec3(nsec3_rrs)
            list = nsec3_rrs.map do |rr|
              first_label = rr.name.split(".").first
              owner_hash = base32hex_decode(first_label)
              return nil unless owner_hash
              {owner_hash: owner_hash, next_hash: rr.next_hashed_owner.b, rr: rr}
            end
            {list: list, by_hash: list.to_h { |e| [e[:owner_hash], e[:rr]] }}
          end

          def nsec3_match(indexed, name, params)
            h = nsec3_hash(name, params)
            indexed[:by_hash][h]
          end

          def nsec3_cover(indexed, name, params)
            h = nsec3_hash(name, params)
            indexed[:list].each do |e|
              return e[:rr] if hash_covered?(e[:owner_hash], e[:next_hash], h)
            end
            nil
          end

          # RFC 5155 §8.3 closest encloser proof. Returns [ce_name, next_closer].
          def closest_encloser_nsec3(indexed, qname, zone, params)
            ancestors = ancestors_within_zone(qname, zone) # qname's parent .. zone, longest first
            ancestors.each_with_index do |anc, i|
              next unless nsec3_match(indexed, anc, params)
              # anc is matched → it's the closest encloser; next closer is one
              # label longer toward qname.
              next_closer = (i == 0) ? qname : ancestors[i - 1]
              return [anc, next_closer]
            end
            nil
          end

          def same_params?(a, b)
            a.hash_algorithm == b.hash_algorithm && a.iterations == b.iterations && a.salt == b.salt
          end

          # IH(salt, name, iterations) per RFC 5155 §5.
          def nsec3_hash(name, params)
            wire = Wire::Codec.encode_name(downcase_name(name))
            digest = OpenSSL::Digest.digest("SHA1", wire + params.salt.b)
            params.iterations.times do
              digest = OpenSSL::Digest.digest("SHA1", digest + params.salt.b)
            end
            digest
          end

          def hash_covered?(owner_hash, next_hash, h)
            if owner_hash < next_hash
              owner_hash < h && h < next_hash
            else
              # wrap at the last NSEC3 of the chain
              h > owner_hash || h < next_hash
            end
          end

          # === shared name helpers ===========================================

          def normalize(name)
            return "." if name.nil? || name.empty? || name == "."
            n = name.b
            n.end_with?(".") ? n : "#{n}."
          end

          def downcase_name(name)
            name.b.gsub(/[A-Z]/) { |c| (c.ord + 0x20).chr }
          end

          # Proper ancestors of qname (excluding qname itself), longest first,
          # down to the root.
          def ancestors_of(qname)
            labels = canonical_labels(qname)
            (1...labels.length).map { |i| labels[i..].join(".") + "." } + ["."]
          end

          # Ancestors of qname from its parent up to and including zone, longest
          # first. Used to walk the closest-encloser candidates within the zone.
          def ancestors_within_zone(qname, zone)
            ql = canonical_labels(qname)
            zl = canonical_labels(zone)
            result = []
            depth = ql.length - 1
            while depth >= zl.length
              result << (ql[(ql.length - depth)..].join(".") + ".")
              depth -= 1
            end
            result << (zl.empty? ? "." : zl.join(".") + ".")
            result
          end

          # Is `anc` an ancestor of (or equal to) `name`?
          def ancestor_or_equal?(anc, name)
            al = canonical_labels(anc)
            nl = canonical_labels(name)
            return false if al.length > nl.length
            al.reverse.each_index.all? { |i| al.reverse[i] == nl.reverse[i] }
          end

          # === base32hex (RFC 4648 §7, lowercase, no padding) ================

          def base32hex_decode(label)
            return nil if label.nil? || label.empty?
            bits = 0
            value = 0
            out = String.new(encoding: Encoding::ASCII_8BIT)
            label.downcase.each_char do |ch|
              v = BASE32HEX_INV[ch]
              return nil unless v
              value = (value << 5) | v
              bits += 5
              if bits >= 8
                bits -= 8
                out << ((value >> bits) & 0xFF).chr
              end
            end
            out
          end
        end
      end
    end
  end
end
