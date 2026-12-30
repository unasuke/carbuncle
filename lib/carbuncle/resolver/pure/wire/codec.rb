# frozen_string_literal: true

require "ipaddr"

module Carbuncle
  module Resolver
    module Pure
      module Wire
        class DecodeError < StandardError; end

        class EncodeError < StandardError; end

        # Self-contained DNS wire format codec. Handles the RR types named in the
        # Phase 0 spec (A/AAAA/NS/CNAME/SOA/PTR/MX/TXT/SRV) plus EDNS OPT; everything
        # else is preserved as RR::Unknown(type, rdata).
        module Codec
          HEADER_SIZE = 12
          MAX_NAME_LENGTH = 255
          MAX_LABEL_LENGTH = 63
          POINTER_MASK = 0xC0
          # A compression pointer is 14 bits of offset (RFC 1035 §4.1.4).
          MAX_POINTER_OFFSET = 0x3FFF
          OPT_TYPE = TYPE[:OPT]
          # The RR types whose RDATA names `encode` compresses: the RFC 1035
          # types this codec models, which RFC 3597 §4 allows compression in.
          COMPRESSIBLE_RDATA_TYPES = {
            RR::NS => TYPE[:NS],
            RR::CNAME => TYPE[:CNAME],
            RR::PTR => TYPE[:PTR],
            RR::SOA => TYPE[:SOA],
            RR::MX => TYPE[:MX]
          }.freeze

          module_function

          # @param bytes [String] ASCII-8BIT
          # @return [Carbuncle::Resolver::Pure::Wire::Message]
          # @raise [DecodeError]
          def decode(bytes)
            buf = bytes.dup.force_encoding(Encoding::ASCII_8BIT)
            raise DecodeError, "message too short" if buf.bytesize < HEADER_SIZE

            id, flags, qd, an, ns, ar = buf.byteslice(0, HEADER_SIZE).unpack("n6")
            header = decode_header(id, flags, qd, an, ns, ar)
            pos = HEADER_SIZE

            questions = []
            qd.times do
              # Preserve original case of Question.qname so Pure::Iterative can verify
              # 0x20 case echoes. RR names are lowercased per the spec but Question
              # qname is kept verbatim — the apply_response 0x20 check depends on it.
              qname, pos = decode_name(buf, pos, lowercase: false)
              raise DecodeError, "truncated question" if pos + 4 > buf.bytesize
              qtype, qclass = buf.byteslice(pos, 4).unpack("nn")
              pos += 4
              questions << Question.new(qname: qname, qtype: qtype, qclass: qclass)
            end

            answers, pos = decode_rrs(buf, pos, an)
            authority, pos = decode_rrs(buf, pos, ns)
            additional_raw, _pos = decode_rrs(buf, pos, ar)

            additional = []
            edns = nil
            additional_raw.each do |entry|
              if entry.is_a?(Hash) && entry[:opt]
                edns = entry[:edns] if edns.nil?
              else
                additional << entry
              end
            end

            # Re-derive header to reflect extended rcode from OPT (high 8 bits).
            header = if edns && edns.extended_rcode != 0
              extended = (edns.extended_rcode << 4) | header.rcode
              Header.new(
                id: header.id, qr: header.qr, opcode: header.opcode,
                aa: header.aa, tc: header.tc, rd: header.rd, ra: header.ra,
                z: header.z, ad: header.ad, cd: header.cd, rcode: extended,
                qd_count: header.qd_count, an_count: header.an_count,
                ns_count: header.ns_count, ar_count: header.ar_count
              )
            else
              header
            end

            Message.new(
              header: header,
              questions: questions.freeze,
              answers: answers.freeze,
              authority: authority.freeze,
              additional: additional.freeze,
              edns: edns
            )
          rescue DecodeError
            raise
          rescue => e
            raise DecodeError, "unexpected decode failure: #{e.class}: #{e.message}"
          end

          # Names are compressed (RFC 1035 §4.1.4, ADR-075): the question name,
          # every owner name, and the names inside NS / CNAME / PTR / SOA / MX
          # RDATA, the RFC 1035 types RFC 3597 §4 allows compression in. Every
          # other RDATA is written as-is: SRV targets (RFC 2782), RRSIG signer
          # and NSEC next names (RFC 4034 §3.1.7, §4.1.1) and opaque types such
          # as HTTPS/SVCB stay uncompressed.
          #
          # @param message [Message]
          # @return [String] ASCII-8BIT
          # @raise [EncodeError]
          def encode(message)
            validate_counts!(message)
            out = String.new(encoding: Encoding::ASCII_8BIT)

            header = message.header
            flags = pack_flags(header)
            out << [header.id, flags, header.qd_count, header.an_count,
              header.ns_count, header.ar_count].pack("n6")

            names = {}
            message.questions.each do |q|
              write_name(out, q.qname, names)
              out << [q.qtype, q.qclass].pack("nn")
            end

            message.answers.each { |rr| write_rr(out, rr, names) }
            message.authority.each { |rr| write_rr(out, rr, names) }
            message.additional.each { |rr| write_rr(out, rr, names) }

            if message.edns
              out << encode_edns(message.edns, header.rcode)
            end

            out
          end

          # Return the encoded (compressed) byte size of the message.
          def estimate_size(message)
            encode(message).bytesize
          end

          # Canonical RDATA per RFC 4034 §6.2 as corrected by RFC 6840 §5.1.
          # Returns ONLY the RDATA bytes (no owner/type/class/ttl/rdlength) with
          # every embedded domain name fully expanded (uncompressed) and the names
          # of the listed RR types downcased. The two RFC 6840 corrections matter
          # for verification correctness:
          #   * RRSIG signer name IS downcased.
          #   * NSEC next domain name is NOT downcased.
          # @param rr a parsed RR struct
          # @return [String] ASCII-8BIT canonical RDATA
          def canonical_rdata(rr)
            case rr
            when RR::A, RR::AAAA
              rr.addr.hton
            when RR::NS
              canonical_name(rr.nsdname)
            when RR::CNAME
              canonical_name(rr.target)
            when RR::PTR
              canonical_name(rr.ptrdname)
            when RR::SOA
              out = String.new(encoding: Encoding::ASCII_8BIT)
              out << canonical_name(rr.mname)
              out << canonical_name(rr.rname)
              out << [rr.serial, rr.refresh, rr.retry, rr.expire, rr.minimum].pack("N5")
              out
            when RR::MX
              [rr.preference].pack("n") + canonical_name(rr.exchange)
            when RR::SRV
              [rr.priority, rr.weight, rr.port].pack("nnn") + canonical_name(rr.target)
            when RR::TXT
              out = String.new(encoding: Encoding::ASCII_8BIT)
              rr.strings.each do |s|
                bytes = s.b
                out << [bytes.bytesize].pack("C") << bytes
              end
              out
            when DnssecRR::DNSKEY
              DnssecRR.encode_dnskey_rdata(rr)
            when DnssecRR::RRSIG
              # signer name downcased (RFC 6840 §5.1). Note this whole-RR canonical
              # RDATA is for completeness; verification uses the signer-canonical
              # RRSIG prefix built in Pure::DNSSEC, not this.
              out = String.new(encoding: Encoding::ASCII_8BIT)
              out << [rr.type_covered, rr.algorithm, rr.labels, rr.original_ttl,
                rr.expiration, rr.inception, rr.key_tag].pack("nCCNNNn")
              out << canonical_name(rr.signer_name)
              out << rr.signature.b
              out
            when DnssecRR::NSEC
              # next domain NOT downcased (RFC 6840 §5.1); uncompressed.
              out = String.new(encoding: Encoding::ASCII_8BIT)
              out << encode_name(rr.next_domain)
              out << DnssecRR.encode_type_bitmap(rr.types)
              out
            when DnssecRR::NSEC3
              DnssecRR.encode_nsec3_rdata(rr)
            when DnssecRR::DS
              DnssecRR.encode_ds_rdata(rr)
            when RR::Unknown
              rr.rdata.b
            else
              raise EncodeError, "no canonical_rdata for RR class: #{rr.class}"
            end
          end

          # Encode a domain name in canonical form: ASCII-downcased and uncompressed.
          def canonical_name(name)
            encode_name(ascii_downcase(name))
          end

          # === decode helpers ===

          def decode_header(id, flags, qd, an, ns, ar)
            qr = (flags >> 15) & 1
            opcode = (flags >> 11) & 0xF
            aa = (flags >> 10) & 1
            tc = (flags >> 9) & 1
            rd = (flags >> 8) & 1
            ra = (flags >> 7) & 1
            z = (flags >> 6) & 1
            ad = (flags >> 5) & 1
            cd = (flags >> 4) & 1
            rcode = flags & 0xF

            Header.new(
              id: id, qr: qr, opcode: opcode, aa: aa, tc: tc, rd: rd, ra: ra,
              z: z, ad: ad, cd: cd, rcode: rcode,
              qd_count: qd, an_count: an, ns_count: ns, ar_count: ar
            )
          end

          def decode_name(buf, start, lowercase: true)
            labels = []
            pos = start
            jumped = false
            cursor = start
            visited = {}
            total_len = 0

            loop do
              raise DecodeError, "truncated name" if pos >= buf.bytesize

              len = buf.getbyte(pos)
              if len == 0
                pos += 1
                cursor = pos unless jumped
                break
              elsif (len & POINTER_MASK) == POINTER_MASK
                raise DecodeError, "truncated name pointer" if pos + 1 >= buf.bytesize
                ptr = ((len & 0x3F) << 8) | buf.getbyte(pos + 1)
                raise DecodeError, "name pointer loop" if visited[ptr]
                visited[ptr] = true
                unless jumped
                  cursor = pos + 2
                  jumped = true
                end
                raise DecodeError, "forward name pointer" if ptr >= buf.bytesize
                pos = ptr
              elsif (len & POINTER_MASK) == 0
                raise DecodeError, "label too long" if len > MAX_LABEL_LENGTH
                raise DecodeError, "truncated label" if pos + 1 + len > buf.bytesize
                label = buf.byteslice(pos + 1, len)
                total_len += len + 1
                raise DecodeError, "name too long" if total_len > MAX_NAME_LENGTH
                labels << label
                pos += 1 + len
                cursor = pos unless jumped
              else
                raise DecodeError, "reserved label type"
              end
            end

            if labels.empty?
              [".", cursor]
            else
              transformed = lowercase ? labels.map { |l| ascii_downcase(l) } : labels.map { |l| l.dup.force_encoding(Encoding::ASCII_8BIT) }
              name = transformed.join(".") + "."
              [name.freeze, cursor]
            end
          end

          def decode_rrs(buf, pos, count)
            rrs = []
            count.times do
              name, pos = decode_name(buf, pos)
              raise DecodeError, "truncated RR header" if pos + 10 > buf.bytesize
              type, klass, ttl, rdlength = buf.byteslice(pos, 10).unpack("nnNn")
              pos += 10
              raise DecodeError, "truncated rdata" if pos + rdlength > buf.bytesize
              rdata = buf.byteslice(pos, rdlength)
              if type == OPT_TYPE
                edns = decode_edns(name, klass, ttl, rdata)
                rrs << {opt: true, edns: edns}
              else
                # RFC 2181 §8: a TTL with the top bit set counts as zero
                # (Phase 6 spec D-4 / R-23). OPT's TTL field holds flags.
                ttl = 0 if ttl >= 0x80000000
                rrs << decode_rr(name, type, ttl, rdata, buf, pos)
              end
              pos += rdlength
            end
            [rrs, pos]
          end

          def decode_rr(name, type, ttl, rdata, full_buf, rdata_start)
            case type
            when TYPE[:A]
              raise DecodeError, "invalid A rdlength" if rdata.bytesize != 4
              RR::A.new(name: name, ttl: ttl, addr: IPAddr.new_ntoh(rdata).freeze)
            when TYPE[:AAAA]
              raise DecodeError, "invalid AAAA rdlength" if rdata.bytesize != 16
              RR::AAAA.new(name: name, ttl: ttl, addr: IPAddr.new_ntoh(rdata).freeze)
            when TYPE[:NS]
              target, = decode_name(full_buf, rdata_start)
              RR::NS.new(name: name, ttl: ttl, nsdname: target)
            when TYPE[:CNAME]
              target, = decode_name(full_buf, rdata_start)
              RR::CNAME.new(name: name, ttl: ttl, target: target)
            when TYPE[:PTR]
              target, = decode_name(full_buf, rdata_start)
              RR::PTR.new(name: name, ttl: ttl, ptrdname: target)
            when TYPE[:SOA]
              mname, after = decode_name(full_buf, rdata_start)
              rname, after = decode_name(full_buf, after)
              raise DecodeError, "truncated SOA" if after + 20 > full_buf.bytesize
              serial, refresh, retry_, expire, minimum = full_buf.byteslice(after, 20).unpack("N5")
              RR::SOA.new(
                name: name, ttl: ttl, mname: mname, rname: rname,
                serial: serial, refresh: refresh, retry: retry_,
                expire: expire, minimum: minimum
              )
            when TYPE[:MX]
              raise DecodeError, "truncated MX" if rdata.bytesize < 3
              preference = rdata.byteslice(0, 2).unpack1("n")
              exchange, = decode_name(full_buf, rdata_start + 2)
              RR::MX.new(name: name, ttl: ttl, preference: preference, exchange: exchange)
            when TYPE[:TXT]
              strings = []
              i = 0
              while i < rdata.bytesize
                len = rdata.getbyte(i)
                raise DecodeError, "truncated TXT string" if i + 1 + len > rdata.bytesize
                strings << rdata.byteslice(i + 1, len).force_encoding(Encoding::ASCII_8BIT).freeze
                i += 1 + len
              end
              RR::TXT.new(name: name, ttl: ttl, strings: strings.freeze)
            when TYPE[:SRV]
              raise DecodeError, "truncated SRV" if rdata.bytesize < 7
              priority, weight, port = rdata.byteslice(0, 6).unpack("nnn")
              target, = decode_name(full_buf, rdata_start + 6)
              RR::SRV.new(
                name: name, ttl: ttl, priority: priority,
                weight: weight, port: port, target: target
              )
            when TYPE[:DNSKEY]
              DnssecRR.decode_dnskey(name, ttl, rdata)
            when TYPE[:RRSIG]
              DnssecRR.decode_rrsig(name, ttl, rdata, full_buf, rdata_start)
            when TYPE[:NSEC]
              DnssecRR.decode_nsec(name, ttl, rdata, full_buf, rdata_start)
            when TYPE[:NSEC3]
              DnssecRR.decode_nsec3(name, ttl, rdata)
            when TYPE[:DS]
              DnssecRR.decode_ds(name, ttl, rdata)
            else
              RR::Unknown.new(
                name: name, ttl: ttl, type: type,
                rdata: rdata.dup.force_encoding(Encoding::ASCII_8BIT).freeze
              )
            end
          end

          def decode_edns(name, klass, ttl, rdata)
            # name should be root for valid OPT; we don't strictly enforce
            raise DecodeError, "OPT must have root name" if name != "."

            udp_size = klass
            extended_rcode = (ttl >> 24) & 0xFF
            version = (ttl >> 16) & 0xFF
            do_flag = ((ttl >> 15) & 1) == 1

            options = []
            i = 0
            while i < rdata.bytesize
              raise DecodeError, "truncated EDNS option header" if i + 4 > rdata.bytesize
              code, length = rdata.byteslice(i, 4).unpack("nn")
              raise DecodeError, "truncated EDNS option data" if i + 4 + length > rdata.bytesize
              data = rdata.byteslice(i + 4, length).dup.force_encoding(Encoding::ASCII_8BIT).freeze
              options << EdnsOption.new(code: code, data: data)
              i += 4 + length
            end

            Edns.new(
              udp_size: udp_size,
              extended_rcode: extended_rcode,
              version: version,
              do_flag: do_flag,
              options: options.freeze
            )
          end

          # === encode helpers ===

          def validate_counts!(message)
            header = message.header
            if header.qd_count != message.questions.length
              raise EncodeError, "qd_count #{header.qd_count} != questions #{message.questions.length}"
            end
            if header.an_count != message.answers.length
              raise EncodeError, "an_count #{header.an_count} != answers #{message.answers.length}"
            end
            if header.ns_count != message.authority.length
              raise EncodeError, "ns_count #{header.ns_count} != authority #{message.authority.length}"
            end
            expected_ar = message.additional.length + (message.edns ? 1 : 0)
            if header.ar_count != expected_ar
              raise EncodeError, "ar_count #{header.ar_count} != additional+OPT #{expected_ar}"
            end
          end

          def pack_flags(header)
            (header.qr & 1) << 15 |
              (header.opcode & 0xF) << 11 |
              (header.aa & 1) << 10 |
              (header.tc & 1) << 9 |
              (header.rd & 1) << 8 |
              (header.ra & 1) << 7 |
              (header.z & 1) << 6 |
              (header.ad & 1) << 5 |
              (header.cd & 1) << 4 |
              (header.rcode & 0xF)
          end

          # Encode a domain name uncompressed. This is the form the DNSSEC code
          # hashes and signs, and the form required inside RDATA that must not be
          # compressed; `encode` itself writes names through `write_name`.
          def encode_name(name)
            out = String.new(encoding: Encoding::ASCII_8BIT)
            name_labels(name).each { |bytes| out << [bytes.bytesize].pack("C") << bytes }
            out << "\x00".b
            out
          end

          # Split a name into its labels as ASCII-8BIT strings, rejecting what
          # cannot go on the wire. The root name has no labels.
          def name_labels(name)
            return [] if name == "."
            stripped = name.end_with?(".") ? name[0..-2] : name
            total = 0
            stripped.split(".").map do |label|
              bytes = label.b
              raise EncodeError, "label too long: #{label.inspect}" if bytes.bytesize > MAX_LABEL_LENGTH
              raise EncodeError, "empty label inside name #{name.inspect}" if bytes.bytesize.zero?
              total += bytes.bytesize + 1
              raise EncodeError, "name too long: #{name.inspect}" if total + 1 > MAX_NAME_LENGTH
              bytes
            end
          end

          # Append `name` to `out`, replacing the longest suffix already written
          # with a pointer to it (RFC 1035 §4.1.4). `names` maps each suffix
          # written so far to its offset, and gains the suffixes written here.
          #
          # Suffixes match byte for byte, case included, so a decoded message
          # carries exactly the names that were encoded: an answer never comes
          # back in the case of a 0x20-randomised question it pointed at.
          # A pointer holds 14 bits, so a suffix past offset 0x3FFF is written
          # but never pointed at.
          def write_name(out, name, names)
            labels = name_labels(name)
            labels.each_index do |i|
              suffix = labels[i..].join(".".b)
              if (offset = names[suffix])
                out << [0xC000 | offset].pack("n")
                return out
              end
              names[suffix] = out.bytesize if out.bytesize <= MAX_POINTER_OFFSET
              out << [labels[i].bytesize].pack("C") << labels[i]
            end
            out << "\x00".b
          end

          # Append one RR to `out`, compressing its owner name and, for the
          # types RFC 3597 §4 allows, the names in its RDATA. RDLENGTH counts
          # the compressed RDATA (RFC 1035 §4.1.4).
          def write_rr(out, rr, names)
            write_name(out, rr.name, names)
            if (type = COMPRESSIBLE_RDATA_TYPES[rr.class])
              out << [type, CLASS_IN, rr.ttl, 0].pack("nnNn")
              rdlength_at = out.bytesize - 2
              rdata_start = out.bytesize
              write_compressible_rdata(out, rr, names)
              out[rdlength_at, 2] = [out.bytesize - rdata_start].pack("n")
            else
              type, rdata = rr_type_and_rdata(rr)
              out << [type, CLASS_IN, rr.ttl, rdata.bytesize].pack("nnNn") << rdata
            end
            out
          end

          def write_compressible_rdata(out, rr, names)
            case rr
            when RR::NS then write_name(out, rr.nsdname, names)
            when RR::CNAME then write_name(out, rr.target, names)
            when RR::PTR then write_name(out, rr.ptrdname, names)
            when RR::SOA
              write_name(out, rr.mname, names)
              write_name(out, rr.rname, names)
              out << [rr.serial, rr.refresh, rr.retry, rr.expire, rr.minimum].pack("N5")
            when RR::MX
              out << [rr.preference].pack("n")
              write_name(out, rr.exchange, names)
            end
          end

          # One RR on its own, uncompressed.
          def encode_rr(rr)
            type, rdata = rr_type_and_rdata(rr)
            encode_rr_frame(rr.name, type, CLASS_IN, rr.ttl, rdata)
          end

          # The type code and uncompressed RDATA of an RR.
          def rr_type_and_rdata(rr)
            case rr
            when RR::A then [TYPE[:A], rr.addr.hton]
            when RR::AAAA then [TYPE[:AAAA], rr.addr.hton]
            when RR::NS then [TYPE[:NS], encode_name(rr.nsdname)]
            when RR::CNAME then [TYPE[:CNAME], encode_name(rr.target)]
            when RR::PTR then [TYPE[:PTR], encode_name(rr.ptrdname)]
            when RR::SOA
              rdata = String.new(encoding: Encoding::ASCII_8BIT)
              rdata << encode_name(rr.mname)
              rdata << encode_name(rr.rname)
              rdata << [rr.serial, rr.refresh, rr.retry, rr.expire, rr.minimum].pack("N5")
              [TYPE[:SOA], rdata]
            when RR::MX then [TYPE[:MX], [rr.preference].pack("n") + encode_name(rr.exchange)]
            when RR::TXT
              rdata = String.new(encoding: Encoding::ASCII_8BIT)
              rr.strings.each do |s|
                bytes = s.b
                raise EncodeError, "TXT string too long" if bytes.bytesize > 255
                rdata << [bytes.bytesize].pack("C") << bytes
              end
              [TYPE[:TXT], rdata]
            when RR::SRV
              [TYPE[:SRV], [rr.priority, rr.weight, rr.port].pack("nnn") + encode_name(rr.target)]
            when DnssecRR::DNSKEY then [TYPE[:DNSKEY], DnssecRR.encode_dnskey_rdata(rr)]
            when DnssecRR::RRSIG then [TYPE[:RRSIG], DnssecRR.encode_rrsig_rdata(rr)]
            when DnssecRR::NSEC then [TYPE[:NSEC], DnssecRR.encode_nsec_rdata(rr)]
            when DnssecRR::NSEC3 then [TYPE[:NSEC3], DnssecRR.encode_nsec3_rdata(rr)]
            when DnssecRR::DS then [TYPE[:DS], DnssecRR.encode_ds_rdata(rr)]
            when RR::Unknown then [rr.type, rr.rdata.b]
            else
              raise EncodeError, "unknown RR class: #{rr.class}"
            end
          end

          def encode_rr_frame(name, type, klass, ttl, rdata)
            out = encode_name(name)
            out << [type, klass, ttl, rdata.bytesize].pack("nnNn")
            out << rdata
            out
          end

          def encode_edns(edns, base_rcode)
            extended_high = (edns.extended_rcode >> 0) & 0xFF
            # base_rcode high bits live in OPT; we keep extended_rcode as-given.
            ttl = (extended_high << 24) |
              ((edns.version & 0xFF) << 16) |
              (edns.do_flag ? 0x8000 : 0)
            rdata = String.new(encoding: Encoding::ASCII_8BIT)
            edns.options.each do |opt|
              rdata << [opt.code, opt.data.bytesize].pack("nn") << opt.data.b
            end
            encode_rr_frame(".", OPT_TYPE, edns.udp_size, ttl, rdata)
          end

          def ascii_downcase(bytes)
            out = String.new(capacity: bytes.bytesize, encoding: Encoding::ASCII_8BIT)
            bytes.each_byte do |b|
              out << (b.between?(0x41, 0x5A) ? (b + 0x20).chr : b.chr)
            end
            out
          end
        end

        def self.decode(bytes)
          Codec.decode(bytes)
        end

        def self.encode(message)
          Codec.encode(message)
        end

        def self.estimate_size(message)
          Codec.estimate_size(message)
        end
      end
    end
  end
end
