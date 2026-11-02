# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Policy
        # Parsers for the three supported blocklist input formats.
        # All loaders return Array<String> of normalized (ASCII-lowercase, trailing dot) domains.
        #
        # Phase 6 spec F-5 (R-40): hosts and plain lines may be `*.example.com`,
        # read like adblock's `||example.com^` — example.com and everything
        # under it — and handed to the `suffix:` collector. Entries that are
        # dropped are counted in `stats:` ({non_ascii:, invalid:}) so the caller
        # can report them: an IDN in Unicode form cannot match (queries arrive
        # as Punycode) and used to vanish without a word.
        module Loader
          BOM = (+"\xEF\xBB\xBF").force_encoding(Encoding::UTF_8).freeze

          module_function

          # @param text [String]
          # @param suffix [Array<String>, nil] receives `*.` entries' bases
          # @param stats [Hash{Symbol=>Integer}, nil] counts dropped entries
          # @return [Array<String>]
          def parse_hosts(text, suffix: nil, stats: nil)
            domains = []
            each_line(text) do |line|
              line = line.split("#", 2).first.to_s.strip
              next if line.empty?
              tokens = line.split(/\s+/)
              next if tokens.size < 2
              tokens.drop(1).each { |name| collect(name, domains, suffix, stats) }
            end
            domains
          end

          # @param text [String]
          # @param logger [Carbuncle::Resolver::Shared::JsonLogger, nil]
          # @param stats [Hash{Symbol=>Integer}, nil] counts rules whose
          #   domain is dropped (unsupported rules are warned per line instead)
          # @return [{block: Array<String>, allow: Array<String>}]
          def parse_adblock(text, logger: nil, stats: nil)
            block = []
            allow = []
            each_line(text).with_index do |line, idx|
              stripped = line.strip
              next if stripped.empty?
              next if stripped.start_with?("!")
              next if stripped.start_with?("#")
              if (m = stripped.match(/\A@@\|\|([^\^$\/]+)\^?\z/))
                normalized = normalize_domain(m[1])
                normalized ? allow << normalized : count_dropped(m[1], stats)
              elsif (m = stripped.match(/\A\|\|([^\^$\/]+)\^?\z/))
                normalized = normalize_domain(m[1])
                normalized ? block << normalized : count_dropped(m[1], stats)
              else
                logger&.warn("policy.adblock.unsupported_rule", line: stripped, line_no: idx + 1)
              end
            end
            {block: block, allow: allow}
          end

          # @param text [String]
          # @param suffix [Array<String>, nil] receives `*.` entries' bases
          # @param stats [Hash{Symbol=>Integer}, nil] counts dropped entries
          # @return [Array<String>]
          def parse_plain(text, suffix: nil, stats: nil)
            domains = []
            each_line(text) do |line|
              line = line.split("#", 2).first.to_s.strip
              next if line.empty?
              collect(line, domains, suffix, stats)
            end
            domains
          end

          # Sort one hosts / plain entry: a name, a `*.` suffix rule, or dropped.
          def collect(name, domains, suffix, stats)
            if name.start_with?("*.")
              base = normalize_domain(name.delete_prefix("*."))
              return suffix&.push(base) if base
              return count_dropped(name, stats)
            end
            normalized = normalize_domain(name)
            normalized ? domains << normalized : count_dropped(name, stats)
          end

          # A `*` anywhere but the leading `*.` (foo*.example.com) is invalid:
          # normalize_domain already rejects it, so only the reason is decided
          # here.
          def count_dropped(name, stats)
            return if stats.nil?
            key = name.dup.force_encoding(Encoding::UTF_8).ascii_only? ? :invalid : :non_ascii
            stats[key] += 1
          end

          # Lowercase, strip leading/trailing dots, ensure single trailing dot.
          # Rejects garbage (empty / spaces / illegal chars).
          def normalize_domain(name)
            return nil if name.nil?
            s = name.dup.force_encoding(Encoding::UTF_8)
            s = s.delete_prefix(BOM)
            s = s.strip
            return nil if s.empty?
            s = s.downcase
            s = s.delete_prefix(".")
            s = s.chomp(".")
            return nil if s.empty?
            return nil unless /\A[a-z0-9._-]+\z/.match?(s)
            "#{s}."
          end

          def each_line(text, &block)
            return enum_for(:each_line, text) unless block
            text = text.dup.force_encoding(Encoding::UTF_8)
            text = text.delete_prefix(BOM)
            text.each_line(chomp: true) do |line|
              line = line.chomp("\r")
              yield line
            end
          end
        end
      end
    end
  end
end
