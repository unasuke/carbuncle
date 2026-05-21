# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Policy
        # Parsers for the three supported blocklist input formats.
        # All loaders return Array<String> of normalized (ASCII-lowercase, trailing dot) domains.
        module Loader
          BOM = (+"\xEF\xBB\xBF").force_encoding(Encoding::UTF_8).freeze

          module_function

          # @param text [String]
          # @return [Array<String>]
          def parse_hosts(text)
            domains = []
            each_line(text) do |line|
              line = line.split("#", 2).first.to_s.strip
              next if line.empty?
              tokens = line.split(/\s+/)
              next if tokens.size < 2
              tokens.drop(1).each do |name|
                normalized = normalize_domain(name)
                domains << normalized if normalized
              end
            end
            domains
          end

          # @param text [String]
          # @param logger [Carbuncle::Resolver::Shared::JsonLogger, nil]
          # @return [{block: Array<String>, allow: Array<String>}]
          def parse_adblock(text, logger: nil)
            block = []
            allow = []
            each_line(text).with_index do |line, idx|
              stripped = line.strip
              next if stripped.empty?
              next if stripped.start_with?("!")
              next if stripped.start_with?("#")
              if (m = stripped.match(/\A@@\|\|([^\^$\/]+)\^?\z/))
                normalized = normalize_domain(m[1])
                allow << normalized if normalized
              elsif (m = stripped.match(/\A\|\|([^\^$\/]+)\^?\z/))
                normalized = normalize_domain(m[1])
                block << normalized if normalized
              else
                logger&.warn("policy.adblock.unsupported_rule", line: stripped, line_no: idx + 1)
              end
            end
            {block: block, allow: allow}
          end

          # @param text [String]
          # @return [Array<String>]
          def parse_plain(text)
            domains = []
            each_line(text) do |line|
              line = line.split("#", 2).first.to_s.strip
              next if line.empty?
              normalized = normalize_domain(line)
              domains << normalized if normalized
            end
            domains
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
