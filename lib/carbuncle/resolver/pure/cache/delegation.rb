# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Cache
        # Raw delegation data returned by .closest_delegation: the cached NS RRset
        # for a zone cut plus whatever A/AAAA addresses are cached for those NS
        # names. NSCandidate assembly is the Iterative layer's job (Cache must not
        # depend on Iterative), so this carries only Wire RRs.
        Delegation = Data.define(:zone_cut, :ns_rrs, :addr_rrs_by_name)

        module_function

        # Find the deepest cached delegation at-or-above `qname` (excluding the
        # root). Walks ancestor suffixes deepest-first, returning the first zone
        # cut that has a positive, non-expired NS RRset cached, together with any
        # cached A/AAAA addresses for its NS names. Returns nil when nothing is
        # cached (caller falls back to root hints).
        #
        # @param lru [LRU]
        # @param qname [String] fully-qualified, lowercase
        # @param qclass [Integer]
        # @param now [Float] monotonic seconds (for lazy expiry)
        # @return [Delegation, nil]
        def closest_delegation(lru, qname:, qclass:, now:)
          labels = qname.chomp(".").split(".")
          labels.each_index do |i|
            suffix = "#{labels[i..].join(".")}."
            ns_entry = lru.get(Key.new(name_lc: suffix, qtype: Wire::TYPE[:NS], qclass: qclass), now: now)
            next if ns_entry.nil? || ns_entry.negative || ns_entry.rdata.empty?

            addr_rrs_by_name = {}
            ns_entry.rdata.each do |ns_rr|
              name = ns_rr.nsdname.downcase
              next if addr_rrs_by_name.key?(name)
              addrs = []
              [Wire::TYPE[:A], Wire::TYPE[:AAAA]].each do |t|
                e = lru.get(Key.new(name_lc: name, qtype: t, qclass: qclass), now: now)
                addrs.concat(e.rdata) if e && !e.negative
              end
              addr_rrs_by_name[name] = addrs.freeze
            end

            return Delegation.new(
              zone_cut: suffix,
              ns_rrs: ns_entry.rdata,
              addr_rrs_by_name: addr_rrs_by_name.freeze
            )
          end
          nil
        end
      end
    end
  end
end
