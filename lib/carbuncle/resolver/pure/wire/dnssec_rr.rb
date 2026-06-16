# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Wire
        # Typed DNSSEC RR structures (RFC 4034 / RFC 5155) and their wire
        # (de)serialisation. Phase 0-3 accepted these RRs as RR::Unknown; Phase 4
        # parses them into structs so Pure::DNSSEC can validate signatures and
        # negation proofs.
        #
        # The structs live here (not in message.rb's RR module) per the Phase 4
        # spec, but Codec.decode_rr / encode_rr dispatch to the helpers below so
        # the rest of the codec treats them uniformly with the classic RR types.
        module DnssecRR
          # RFC 4034 §2.1
          DNSKEY = Data.define(:name, :ttl, :flags, :protocol, :algorithm, :public_key)
          # RFC 4034 §3.1
          RRSIG = Data.define(
            :name, :ttl, :type_covered, :algorithm, :labels, :original_ttl,
            :expiration, :inception, :key_tag, :signer_name, :signature
          )
          # RFC 4034 §4.1
          NSEC = Data.define(:name, :ttl, :next_domain, :types)
          # RFC 5155 §3.2
          NSEC3 = Data.define(
            :name, :ttl, :hash_algorithm, :flags, :iterations,
            :salt, :next_hashed_owner, :types
          )
          # RFC 4034 §5.1
          DS = Data.define(:name, :ttl, :key_tag, :algorithm, :digest_type, :digest)

          # DNSKEY flag bits (RFC 4034 §2.1.1, RFC 5011 §7).
          FLAG_ZONE_KEY = 0x0100      # bit 7 (ZONE): owner name is a zone key
          FLAG_SECURE_ENTRY = 0x0001  # bit 15 (SEP): Secure Entry Point (KSK)
          FLAG_REVOKE = 0x0080        # bit 8 (REVOKE), RFC 5011

          module_function

          # === decode (rdata -> struct) =======================================
          # Each takes the already-sliced rdata; RRSIG/NSEC additionally take the
          # full buffer + rdata start so embedded domain names that were (against
          # RFC 4034, but tolerated per RFC 3597 §4) compressed still decode.

          def decode_dnskey(name, ttl, rdata)
            raise DecodeError, "truncated DNSKEY" if rdata.bytesize < 4
            flags, protocol, algorithm = rdata.byteslice(0, 4).unpack("nCC")
            public_key = rdata.byteslice(4, rdata.bytesize - 4)
              .dup.force_encoding(Encoding::ASCII_8BIT).freeze
            DNSKEY.new(
              name: name, ttl: ttl, flags: flags, protocol: protocol,
              algorithm: algorithm, public_key: public_key
            )
          end

          def decode_rrsig(name, ttl, rdata, full_buf, rdata_start)
            raise DecodeError, "truncated RRSIG" if rdata.bytesize < 18
            type_covered, algorithm, labels, original_ttl, expiration,
              inception, key_tag = rdata.byteslice(0, 18).unpack("nCCNNNn")
            # signer name starts at rdata offset 18; decode against full buffer to
            # tolerate compression, but keep original case (canonical_rdata lowers).
            signer_name, after = Codec.decode_name(full_buf, rdata_start + 18, lowercase: false)
            sig_len = (rdata_start + rdata.bytesize) - after
            raise DecodeError, "negative RRSIG signature length" if sig_len < 0
            signature = full_buf.byteslice(after, sig_len)
              .dup.force_encoding(Encoding::ASCII_8BIT).freeze
            RRSIG.new(
              name: name, ttl: ttl, type_covered: type_covered, algorithm: algorithm,
              labels: labels, original_ttl: original_ttl, expiration: expiration,
              inception: inception, key_tag: key_tag, signer_name: signer_name,
              signature: signature
            )
          end

          def decode_nsec(name, ttl, rdata, full_buf, rdata_start)
            next_domain, after = Codec.decode_name(full_buf, rdata_start, lowercase: false)
            consumed = after - rdata_start
            bitmap = rdata.byteslice(consumed, rdata.bytesize - consumed) || "".b
            NSEC.new(name: name, ttl: ttl, next_domain: next_domain, types: parse_type_bitmap(bitmap))
          end

          def decode_nsec3(name, ttl, rdata)
            raise DecodeError, "truncated NSEC3" if rdata.bytesize < 5
            hash_algorithm, flags, iterations, salt_length = rdata.byteslice(0, 5).unpack("CCnC")
            pos = 5
            raise DecodeError, "truncated NSEC3 salt" if pos + salt_length > rdata.bytesize
            salt = rdata.byteslice(pos, salt_length).dup.force_encoding(Encoding::ASCII_8BIT).freeze
            pos += salt_length
            raise DecodeError, "truncated NSEC3 hash length" if pos + 1 > rdata.bytesize
            hash_length = rdata.getbyte(pos)
            pos += 1
            raise DecodeError, "truncated NSEC3 next owner" if pos + hash_length > rdata.bytesize
            next_hashed = rdata.byteslice(pos, hash_length).dup.force_encoding(Encoding::ASCII_8BIT).freeze
            pos += hash_length
            bitmap = rdata.byteslice(pos, rdata.bytesize - pos) || "".b
            NSEC3.new(
              name: name, ttl: ttl, hash_algorithm: hash_algorithm, flags: flags,
              iterations: iterations, salt: salt, next_hashed_owner: next_hashed,
              types: parse_type_bitmap(bitmap)
            )
          end

          def decode_ds(name, ttl, rdata)
            raise DecodeError, "truncated DS" if rdata.bytesize < 4
            key_tag, algorithm, digest_type = rdata.byteslice(0, 4).unpack("nCC")
            digest = rdata.byteslice(4, rdata.bytesize - 4)
              .dup.force_encoding(Encoding::ASCII_8BIT).freeze
            DS.new(
              name: name, ttl: ttl, key_tag: key_tag, algorithm: algorithm,
              digest_type: digest_type, digest: digest
            )
          end

          # === encode (struct -> rdata) =======================================

          def encode_dnskey_rdata(rr)
            out = String.new(encoding: Encoding::ASCII_8BIT)
            out << [rr.flags, rr.protocol, rr.algorithm].pack("nCC")
            out << rr.public_key.b
            out
          end

          # RRSIG signer name is NOT compressed (RFC 4034 §3.1.7).
          def encode_rrsig_rdata(rr)
            out = String.new(encoding: Encoding::ASCII_8BIT)
            out << [rr.type_covered, rr.algorithm, rr.labels, rr.original_ttl,
              rr.expiration, rr.inception, rr.key_tag].pack("nCCNNNn")
            out << Codec.encode_name(rr.signer_name)
            out << rr.signature.b
            out
          end

          # NSEC next domain name is NOT compressed (RFC 4034 §4.1.1).
          def encode_nsec_rdata(rr)
            out = String.new(encoding: Encoding::ASCII_8BIT)
            out << Codec.encode_name(rr.next_domain)
            out << encode_type_bitmap(rr.types)
            out
          end

          def encode_nsec3_rdata(rr)
            out = String.new(encoding: Encoding::ASCII_8BIT)
            salt = rr.salt.b
            next_owner = rr.next_hashed_owner.b
            out << [rr.hash_algorithm, rr.flags, rr.iterations, salt.bytesize].pack("CCnC")
            out << salt
            out << [next_owner.bytesize].pack("C")
            out << next_owner
            out << encode_type_bitmap(rr.types)
            out
          end

          def encode_ds_rdata(rr)
            out = String.new(encoding: Encoding::ASCII_8BIT)
            out << [rr.key_tag, rr.algorithm, rr.digest_type].pack("nCC")
            out << rr.digest.b
            out
          end

          # === type bitmap (RFC 4034 §4.1.2) ==================================

          # @return [Array<Integer>] sorted, de-duplicated RR type numbers
          def parse_type_bitmap(bytes)
            types = []
            i = 0
            n = bytes.bytesize
            while i < n
              raise DecodeError, "truncated type bitmap window" if i + 2 > n
              window = bytes.getbyte(i)
              length = bytes.getbyte(i + 1)
              raise DecodeError, "invalid type bitmap window length" if length < 1 || length > 32
              raise DecodeError, "truncated type bitmap block" if i + 2 + length > n
              block = bytes.byteslice(i + 2, length)
              block.each_byte.with_index do |octet, byte_index|
                next if octet.zero?
                7.downto(0) do |bit|
                  next if (octet & (1 << bit)).zero?
                  types << (((window << 8) | (byte_index * 8)) | (7 - bit))
                end
              end
              i += 2 + length
            end
            types.freeze
          end

          # @param types [Array<Integer>]
          def encode_type_bitmap(types)
            windows = {}
            types.each do |t|
              window = (t >> 8) & 0xFF
              offset = t & 0xFF
              (windows[window] ||= []) << offset
            end
            out = String.new(encoding: Encoding::ASCII_8BIT)
            windows.keys.sort.each do |window|
              offsets = windows[window]
              max_octet = offsets.max / 8
              block = Array.new(max_octet + 1, 0)
              offsets.each do |offset|
                block[offset / 8] |= 1 << (7 - (offset % 8))
              end
              out << [window, block.length].pack("CC")
              out << block.pack("C*")
            end
            out
          end

          # === key tag (RFC 4034 Appendix B) ==================================

          # @param dnskey [DNSKEY]
          # @return [Integer] 16-bit key tag
          def key_tag(dnskey)
            rdata = encode_dnskey_rdata(dnskey)
            if dnskey.algorithm == 1
              # RSA/MD5 (deprecated, unsupported): tag is the next-to-last 2 octets.
              return 0 if rdata.bytesize < 3
              return ((rdata.getbyte(rdata.bytesize - 3) << 8) | rdata.getbyte(rdata.bytesize - 2)) & 0xFFFF
            end
            ac = 0
            rdata.each_byte.with_index do |b, i|
              ac += i.even? ? (b << 8) : b
            end
            ac += (ac >> 16) & 0xFFFF
            ac & 0xFFFF
          end
        end
      end
    end
  end
end
