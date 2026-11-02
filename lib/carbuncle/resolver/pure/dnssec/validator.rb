# frozen_string_literal: true

require "openssl"

module Carbuncle
  module Resolver
    module Pure
      # Pure DNSSEC verification. CPU-bound crypto only — no I/O — so it lives in
      # the pure layer (design doc §4.4). RactorEngine runs validate_rrset on a
      # Validator Pool Ractor for time isolation; Fiber/Sync call it synchronously.
      #
      # validate_rrset verifies a single RRset against an RRSIG using a set of
      # candidate DNSKEYs, enforcing the KeyTrap (CVE-2023-50387) cost limits
      # (design doc §9.3.6): per-RRset key tries (dnssec_max_key_try) and a
      # resolution-wide signature-verification budget (dnssec_max_sig_verify).
      module DNSSEC
        # RFC 8624 MUST/RECOMMENDED algorithms we verify (design doc §4.4).
        # Everything else is treated as insecure (unsigned) by the Chain.
        ALGORITHMS = {
          8 => :rsa_sha256,
          10 => :rsa_sha512,
          13 => :ecdsa_p256_sha256,
          14 => :ecdsa_p384_sha384,
          15 => :ed25519,
          16 => :ed448
        }.freeze

        # Supported DS digest types (design doc §4.4): 2=SHA-256, 4=SHA-384.
        DS_DIGESTS = {
          2 => "SHA256",
          4 => "SHA384"
        }.freeze

        UINT32_MOD = 1 << 32

        # Mutable per-resolution cost accountant for the KeyTrap signature-verify
        # budget. Created by the Chain and threaded through every validate_rrset
        # call so the cap spans the whole resolution (design doc §9.3.6 counter 1).
        class Budget
          attr_reader :sig_verifies

          def initialize(limits)
            @limits = limits
            @sig_verifies = 0
          end

          # @return [Boolean] false once the resolution-wide cap is exceeded
          def charge_sig_verify!
            @sig_verifies += 1
            @sig_verifies <= @limits.dnssec_max_sig_verify
          end

          def exhausted?
            @sig_verifies >= @limits.dnssec_max_sig_verify
          end
        end

        module_function

        # @param algo [Integer]
        # @return [Boolean] whether this build can verify the algorithm
        def algorithm_supported?(algo)
          name = ALGORITHMS[algo]
          return false unless name
          case name
          when :ed25519 then openssl_pkey?("ED25519")
          when :ed448 then openssl_pkey?("ED448")
          else true
          end
        end

        # Verify one RRset (given its pre-assembled canonical wire bytes) against
        # an RRSIG using candidate DNSKEYs.
        #
        # @param canonical_rrset_bytes [String] concatenated, sorted RR(i) wire
        #   bytes from rrset_canonical_bytes (ASCII-8BIT, shareable)
        # @param rrsig [Wire::DnssecRR::RRSIG]
        # @param dnskey_set [Array<Wire::DnssecRR::DNSKEY>] the zone apex DNSKEYs
        # @param now [Integer] current unix time
        # @param limits [Shared::Limits]
        # @param budget [Budget, nil] resolution-wide sig-verify budget; a fresh
        #   per-call budget is used when nil (RactorEngine per-message semantics)
        # @return [[:secure]] | [[:bogus, Symbol]]
        def validate_rrset(canonical_rrset_bytes, rrsig, dnskey_set, now, limits: Shared::LIMITS_V0, budget: nil)
          budget ||= Budget.new(limits)
          return [:bogus, :unsupported_algorithm] unless algorithm_supported?(rrsig.algorithm)
          return [:bogus, :signature_not_yet_valid] unless serial_le?(rrsig.inception, now)
          return [:bogus, :signature_expired] unless serial_le?(now, rrsig.expiration)

          signed = signed_data(rrsig, canonical_rrset_bytes)

          candidates = dnskey_set.select do |k|
            usable_key?(k, limits) &&
              k.algorithm == rrsig.algorithm &&
              (k.flags & Wire::DnssecRR::FLAG_ZONE_KEY) != 0 &&
              (k.flags & Wire::DnssecRR::FLAG_REVOKE) == 0 &&
              Wire::DnssecRR.key_tag(k) == rrsig.key_tag
          end
          return [:bogus, :no_matching_key] if candidates.empty?

          tries = 0
          candidates.each do |key|
            tries += 1
            return [:bogus, :key_try_exceeded] if tries > limits.dnssec_max_key_try
            return [:bogus, :sig_verify_exceeded] unless budget.charge_sig_verify!
            return [:secure] if verify_signature(rrsig.algorithm, key, rrsig.signature, signed)
          rescue OpenSSL::OpenSSLError
            next
          end
          [:bogus, :signature_invalid]
        end

        # Phase 6 spec B-7: a DS this build can use (algorithm and digest type).
        def supported_ds?(ds)
          algorithm_supported?(ds.algorithm) && DS_DIGESTS.key?(ds.digest_type)
        end

        # Longest RSA public exponent accepted, in bytes (64 bits). OpenSSL
        # already refuses more for moduli over 3072 bits; below that a huge
        # exponent would make each verification as costly as a private-key op.
        MAX_RSA_EXPONENT_BYTES = 8

        # Phase 6 spec B-8: an RSA key longer than dnssec_max_rsa_bits, or with
        # an exponent over MAX_RSA_EXPONENT_BYTES, counts as unsupported (each
        # verification with it costs too much).
        def usable_key?(dnskey, limits)
          return true unless %i[rsa_sha256 rsa_sha512].include?(ALGORITHMS[dnskey.algorithm])
          exp_len = rsa_exponent_bytes(dnskey.public_key)
          return false if exp_len.nil? || exp_len.zero? || exp_len > MAX_RSA_EXPONENT_BYTES
          bits = rsa_modulus_bits(dnskey.public_key)
          !bits.nil? && bits <= limits.dnssec_max_rsa_bits
        end

        # Length of an RFC 3110 RSA key's exponent, nil when malformed.
        def rsa_exponent_bytes(key)
          return nil if key.bytesize < 3
          key.getbyte(0).zero? ? ((key.getbyte(1) << 8) | key.getbyte(2)) : key.getbyte(0)
        end

        # Modulus length of an RFC 3110 RSA public key, nil when malformed.
        def rsa_modulus_bits(key)
          return nil if key.bytesize < 3
          if key.getbyte(0).zero?
            exp_len = (key.getbyte(1) << 8) | key.getbyte(2)
            off = 3
          else
            exp_len = key.getbyte(0)
            off = 1
          end
          modulus = key.byteslice(off + exp_len, key.bytesize - off - exp_len)
          return nil if modulus.nil? || modulus.empty?
          OpenSSL::BN.new(modulus, 2).num_bits
        end

        # RFC 4035 §5.3.2: signed_data = RRSIG_RDATA (signature excluded, signer
        # name canonical) | canonical RRset bytes.
        def signed_data(rrsig, canonical_rrset_bytes)
          out = String.new(encoding: Encoding::ASCII_8BIT)
          out << [rrsig.type_covered, rrsig.algorithm, rrsig.labels, rrsig.original_ttl,
            rrsig.expiration, rrsig.inception, rrsig.key_tag].pack("nCCNNNn")
          out << Wire::Codec.canonical_name(rrsig.signer_name)
          out << canonical_rrset_bytes
          out
        end

        # Assemble the canonical wire bytes of an RRset for signing (RFC 4035
        # §5.3.2 / RFC 4034 §6.2-6.3): each RR(i) = name | type | class | OrigTTL
        # | rdlen | canonical_rdata, sorted by canonical RDATA, duplicates removed.
        #
        # @param rrs [Array] RR structs sharing owner/type/class
        # @param rrsig [Wire::DnssecRR::RRSIG]
        # @return [String] ASCII-8BIT, or raises ArgumentError if labels invalid
        def rrset_canonical_bytes(rrs, rrsig)
          raise ArgumentError, "empty rrset" if rrs.empty?
          owner = rrs.first.name
          name_wire = Wire::Codec.encode_name(signing_owner(owner, rrsig.labels))
          prefix = name_wire + [rrsig.type_covered, Wire::CLASS_IN, rrsig.original_ttl].pack("nnN")
          records = rrs.map do |rr|
            rdata = Wire::Codec.canonical_rdata(rr)
            [rdata, prefix + [rdata.bytesize].pack("n") + rdata]
          end
          records.sort_by!(&:first)
          out = String.new(encoding: Encoding::ASCII_8BIT)
          last = nil
          records.each do |rdata, record|
            next if rdata == last # RFC 4034 §6.3 duplicate removal
            out << record
            last = rdata
          end
          out
        end

        # RFC 4035 §5.3.2 owner-name computation (handles wildcard expansion).
        def signing_owner(owner_fqdn, rrsig_labels)
          labels = owner_labels(owner_fqdn)
          fqdn_labels = labels.length
          if rrsig_labels == fqdn_labels
            ascii_downcase_name(owner_fqdn)
          elsif rrsig_labels < fqdn_labels
            "*." + labels.last(rrsig_labels).map { |l| ascii_downcase_label(l) }.join(".") + "."
          else
            raise ArgumentError, "rrsig labels #{rrsig_labels} > owner labels #{fqdn_labels}"
          end
        end

        # === DS digest (RFC 4034 §5.1.4) ===================================

        # Compute the DS digest for a DNSKEY: digest = H(owner_canonical_wire |
        # DNSKEY_RDATA). @return [String, nil] hex-less raw digest, or nil if the
        # digest type is unsupported.
        def ds_digest(dnskey, digest_type)
          name = DS_DIGESTS[digest_type]
          return nil unless name
          data = Wire::Codec.encode_name(ascii_downcase_name(dnskey.name)) +
            Wire::DnssecRR.encode_dnskey_rdata(dnskey)
          OpenSSL::Digest.digest(name, data)
        end

        # @return [Boolean] whether DS matches DNSKEY (key tag, algorithm, digest)
        def ds_matches?(ds, dnskey)
          return false unless ds.algorithm == dnskey.algorithm
          return false unless ds.key_tag == Wire::DnssecRR.key_tag(dnskey)
          digest = ds_digest(dnskey, ds.digest_type)
          return false unless digest
          secure_compare(digest, ds.digest)
        end

        # === crypto ========================================================

        def verify_signature(algo, dnskey, signature, data)
          case ALGORITHMS[algo]
          when :rsa_sha256 then rsa_pkey(dnskey.public_key).verify("SHA256", signature, data)
          when :rsa_sha512 then rsa_pkey(dnskey.public_key).verify("SHA512", signature, data)
          when :ecdsa_p256_sha256
            ec_pkey("prime256v1", dnskey.public_key).verify("SHA256", ecdsa_der(signature, 32), data)
          when :ecdsa_p384_sha384
            ec_pkey("secp384r1", dnskey.public_key).verify("SHA384", ecdsa_der(signature, 48), data)
          when :ed25519 then ed_pkey("ED25519", dnskey.public_key).verify(nil, signature, data)
          when :ed448 then ed_pkey("ED448", dnskey.public_key).verify(nil, signature, data)
          else false
          end
        end

        # RFC 3110 RSA public key: exponent length byte(s) | exponent | modulus.
        def rsa_pkey(key)
          raise OpenSSL::PKey::PKeyError, "short RSA key" if key.bytesize < 3
          if key.getbyte(0).zero?
            exp_len = (key.getbyte(1) << 8) | key.getbyte(2)
            off = 3
          else
            exp_len = key.getbyte(0)
            off = 1
          end
          raise OpenSSL::PKey::PKeyError, "bad RSA key" if off + exp_len >= key.bytesize
          e = OpenSSL::BN.new(key.byteslice(off, exp_len), 2)
          n = OpenSSL::BN.new(key.byteslice(off + exp_len, key.bytesize - off - exp_len), 2)
          rsa_pub = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(n), OpenSSL::ASN1::Integer.new(e)])
          spki = OpenSSL::ASN1::Sequence.new([
            OpenSSL::ASN1::Sequence.new([
              OpenSSL::ASN1::ObjectId.new("rsaEncryption"),
              OpenSSL::ASN1::Null.new(nil)
            ]),
            OpenSSL::ASN1::BitString.new(rsa_pub.to_der)
          ])
          OpenSSL::PKey.read(spki.to_der)
        end

        # ECDSA DNSKEY public key is the raw uncompressed point X||Y (no 0x04).
        def ec_pkey(curve, key)
          oid = (curve == "prime256v1") ? "prime256v1" : "secp384r1"
          point = "\x04".b + key.b
          spki = OpenSSL::ASN1::Sequence.new([
            OpenSSL::ASN1::Sequence.new([
              OpenSSL::ASN1::ObjectId.new("id-ecPublicKey"),
              OpenSSL::ASN1::ObjectId.new(oid)
            ]),
            OpenSSL::ASN1::BitString.new(point)
          ])
          OpenSSL::PKey.read(spki.to_der)
        end

        def ed_pkey(name, key)
          OpenSSL::PKey.new_raw_public_key(name, key.b)
        end

        # DNSSEC ECDSA signature is fixed-width r||s; OpenSSL wants ASN.1 DER.
        def ecdsa_der(signature, half)
          raise OpenSSL::PKey::PKeyError, "bad ECDSA sig length" if signature.bytesize != half * 2
          r = OpenSSL::BN.new(signature.byteslice(0, half), 2)
          s = OpenSSL::BN.new(signature.byteslice(half, half), 2)
          OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(r), OpenSSL::ASN1::Integer.new(s)]).to_der
        end

        # === helpers =======================================================

        def openssl_pkey?(name)
          OpenSSL::PKey.generate_key(name)
          true
        rescue
          false
        end

        # RFC 1982 serial-number comparison: a <= b within mod-2^32 window.
        def serial_le?(a, b)
          a %= UINT32_MOD
          b %= UINT32_MOD
          return true if a == b
          diff = (b - a) % UINT32_MOD
          diff < (UINT32_MOD >> 1)
        end

        def owner_labels(name)
          return [] if name == "."
          stripped = name.end_with?(".") ? name[0..-2] : name
          stripped.split(".")
        end

        def ascii_downcase_name(name)
          name.b.gsub(/[A-Z]/) { |c| (c.ord + 0x20).chr }
        end

        def ascii_downcase_label(label)
          label.b.gsub(/[A-Z]/) { |c| (c.ord + 0x20).chr }
        end

        # Constant-time-ish digest comparison.
        def secure_compare(a, b)
          return false unless a.bytesize == b.bytesize
          OpenSSL.fixed_length_secure_compare(a, b)
        end
      end
    end
  end
end
