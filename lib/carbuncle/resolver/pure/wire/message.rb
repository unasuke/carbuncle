# frozen_string_literal: true

require "ipaddr"

module Carbuncle
  module Resolver
    module Pure
      module Wire
        Header = Data.define(
          :id,
          :qr,
          :opcode,
          :aa,
          :tc,
          :rd,
          :ra,
          :z,
          :ad,
          :cd,
          :rcode,
          :qd_count,
          :an_count,
          :ns_count,
          :ar_count
        )

        Question = Data.define(:qname, :qtype, :qclass)

        Message = Data.define(
          :header,
          :questions,
          :answers,
          :authority,
          :additional,
          :edns
        )

        module RR
          A = Data.define(:name, :ttl, :addr)
          AAAA = Data.define(:name, :ttl, :addr)
          NS = Data.define(:name, :ttl, :nsdname)
          CNAME = Data.define(:name, :ttl, :target)
          SOA = Data.define(:name, :ttl, :mname, :rname, :serial, :refresh, :retry, :expire, :minimum)
          PTR = Data.define(:name, :ttl, :ptrdname)
          MX = Data.define(:name, :ttl, :preference, :exchange)
          TXT = Data.define(:name, :ttl, :strings)
          SRV = Data.define(:name, :ttl, :priority, :weight, :port, :target)
          Unknown = Data.define(:name, :ttl, :type, :rdata)
        end

        TYPE = {
          A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16,
          AAAA: 28, SRV: 33, OPT: 41,
          DNSKEY: 48, RRSIG: 46, NSEC: 47, NSEC3: 50, DS: 43,
          ANY: 255
        }.freeze

        TYPE_NAMES = TYPE.invert.freeze

        CLASS_IN = 1

        RCODE = {
          noerror: 0,
          formerr: 1,
          servfail: 2,
          nxdomain: 3,
          notimp: 4,
          refused: 5
        }.freeze

        RCODE_NAMES = RCODE.invert.freeze
      end
    end
  end
end
