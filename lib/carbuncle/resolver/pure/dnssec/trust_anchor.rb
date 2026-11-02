# frozen_string_literal: true

require "base64"

module Carbuncle
  module Resolver
    module Pure
      module DNSSEC
        # Parses DNSSEC trust anchors in DNS presentation format (DNSKEY or DS
        # records, as produced by `unbound-anchor`/`dig`). Handles `;` comments
        # and `( ... )` multi-line continuation. Trailing RFC 5011 state
        # annotations (after `;`) are ignored here; the read-write managed-keys
        # state is a separate file (see ManagedKeys, Phase 4 item 7).
        #
        # No IANA root anchor is bundled (design doc §4.4); operators install one.
        module TrustAnchor
          class ParseError < StandardError; end

          # @return [Hash{String=>{dnskeys:Array<DnssecRR::DNSKEY>,ds:Array<DnssecRR::DS>}}]
          #   anchors grouped by (lowercased, fully-qualified) zone name
          Anchors = Data.define(:by_zone) do
            def for(zone)
              by_zone[zone] || {dnskeys: [].freeze, ds: [].freeze}
            end

            def zones
              by_zone.keys
            end

            def empty?
              by_zone.empty?
            end
          end

          module_function

          # A root trust anchor is a few hundred bytes; anything this large is
          # not one, and set_config (ADR-074) may point here at any file.
          MAX_FILE_BYTES = 1_048_576

          def load_file(path)
            raise ParseError, "not a regular file" unless File.file?(path)
            text = File.open(path, "rb") { |f| f.read(MAX_FILE_BYTES + 1) } || ""
            raise ParseError, "file is larger than #{MAX_FILE_BYTES} bytes" if text.bytesize > MAX_FILE_BYTES
            parse(text.force_encoding(Encoding::UTF_8))
          end

          # @param text [String] presentation-format anchor records
          # @return [Anchors]
          def parse(text)
            by_zone = Hash.new { |h, k| h[k] = {dnskeys: [], ds: []} }
            each_record(text) do |tokens|
              owner, type, rdata = split_record(tokens)
              case type.upcase
              when "DNSKEY"
                by_zone[owner][:dnskeys] << parse_dnskey(owner, rdata)
              when "DS"
                by_zone[owner][:ds] << parse_ds(owner, rdata)
              else
                # The token is not quoted: it comes from the file, and the
                # message reaches set_config callers (ADR-074).
                raise ParseError, "unsupported record type (only DNSKEY and DS)"
              end
            end
            frozen = by_zone.transform_values do |v|
              {dnskeys: v[:dnskeys].freeze, ds: v[:ds].freeze}
            end
            Anchors.new(by_zone: frozen.freeze)
          end

          # Yield each record's token array, honouring comments + parentheses.
          def each_record(text)
            buffer = []
            depth = 0
            text.each_line do |raw|
              line = raw.sub(/;.*/, "")
              line.scan(/\(|\)|[^\s()]+/).each do |tok|
                case tok
                when "(" then depth += 1
                when ")" then depth -= 1
                else buffer << tok
                end
              end
              if depth <= 0 && !buffer.empty?
                yield buffer
                buffer = []
                depth = 0
              end
            end
            yield buffer unless buffer.empty?
          end

          # tokens: owner [TTL] [CLASS] TYPE rdata...
          def split_record(tokens)
            raise ParseError, "empty record" if tokens.length < 2
            owner = normalize_owner(tokens[0])
            i = 1
            i += 1 if tokens[i]&.match?(/\A\d+\z/)             # TTL
            i += 1 if %w[IN CH HS].include?(tokens[i]&.upcase) # CLASS
            type = tokens[i]
            raise ParseError, "missing record type" unless type
            [owner, type, tokens[(i + 1)..]]
          end

          def normalize_owner(owner)
            return "." if owner == "@" || owner == "."
            o = owner.downcase
            o.end_with?(".") ? o : "#{o}."
          end

          def parse_dnskey(owner, rdata)
            raise ParseError, "short DNSKEY rdata" if rdata.length < 4
            flags, protocol, algorithm = rdata[0, 3].map { |t| Integer(t) }
            key = Base64.decode64(rdata[3..].join).b.freeze
            Wire::DnssecRR::DNSKEY.new(
              name: owner, ttl: 0, flags: flags, protocol: protocol,
              algorithm: algorithm, public_key: key
            )
          rescue ArgumentError => e
            raise ParseError, "invalid DNSKEY rdata: #{e.message}"
          end

          def parse_ds(owner, rdata)
            raise ParseError, "short DS rdata" if rdata.length < 4
            key_tag, algorithm, digest_type = rdata[0, 3].map { |t| Integer(t) }
            digest = [rdata[3..].join].pack("H*").b.freeze
            Wire::DnssecRR::DS.new(
              name: owner, ttl: 0, key_tag: key_tag, algorithm: algorithm,
              digest_type: digest_type, digest: digest
            )
          rescue ArgumentError => e
            raise ParseError, "invalid DS rdata: #{e.message}"
          end
        end
      end
    end
  end
end
