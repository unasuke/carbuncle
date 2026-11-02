# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Pure
      module Policy
        Snapshot = Data.define(
          :exact,
          :suffix_trie,
          :allow_exact,
          :allow_suffix_trie,
          :version,
          :block_mode
        )

        BLOCK_MODES = [:nxdomain, :null, :refused].freeze

        DEFAULT_BLOCK_MODE = :nxdomain

        # A blocklist / allowlist file larger than policy_max_file_bytes.
        class SourceTooLarge < StandardError; end

        BLOCK_DECISION = {
          nxdomain: :block_nxdomain,
          null: :block_null,
          refused: :block_refused
        }.freeze

        # Build a Snapshot from raw blocklist sources + an optional allowlist.
        # @param sources [Array<{type: :hosts|:adblock|:plain, path: String}>]
        # @param allowlist [{path: String}, nil]
        # @param block_mode [Symbol]
        # @param logger [Shared::JsonLogger, nil]
        # @param max_file_bytes [Integer, nil] a larger file fails the whole
        #   load with SourceTooLarge (limits.policy_max_file_bytes, F-4)
        # @return [Snapshot]
        def self.load(sources:, allowlist:, block_mode:, logger: nil, max_file_bytes: nil)
          raise ArgumentError, "unknown block_mode: #{block_mode}" unless BLOCK_MODES.include?(block_mode)

          exact = {}
          suffix = {}
          allow_exact = {}
          allow_suffix = {}

          sources.each do |src|
            text = read_source(src[:path], max_file_bytes)
            stats = {non_ascii: 0, invalid: 0}
            wild = []
            case src[:type]
            when :hosts
              Loader.parse_hosts(text, suffix: wild, stats: stats).each { |d| exact[d] = true }
            when :plain
              Loader.parse_plain(text, suffix: wild, stats: stats).each { |d| exact[d] = true }
            when :adblock
              parsed = Loader.parse_adblock(text, logger: logger, stats: stats)
              parsed[:block].each { |d| suffix_insert!(suffix, d) }
              parsed[:allow].each { |d| suffix_insert!(allow_suffix, d) }
            else
              raise ArgumentError, "unknown source type: #{src[:type]}"
            end
            wild.each { |d| suffix_insert!(suffix, d) }
            warn_skipped(logger, src[:path], stats)
          end

          if allowlist
            text = read_source(allowlist[:path], max_file_bytes)
            stats = {non_ascii: 0, invalid: 0}
            wild = []
            Loader.parse_plain(text, suffix: wild, stats: stats).each { |d| allow_exact[d] = true }
            wild.each { |d| suffix_insert!(allow_suffix, d) }
            warn_skipped(logger, allowlist[:path], stats)
          end

          Snapshot.new(
            exact: exact.freeze,
            suffix_trie: suffix.freeze,
            allow_exact: allow_exact.freeze,
            allow_suffix_trie: allow_suffix.freeze,
            version: 1,
            block_mode: block_mode
          )
        end

        # Phase 6 spec F-5 (R-40): one warn per source and load, only when
        # something was dropped.
        def self.warn_skipped(logger, path, stats)
          return if stats.values.sum.zero?
          logger&.warn("policy.lines_skipped", path: path, non_ascii: stats[:non_ascii], invalid: stats[:invalid])
        end

        # Read at most max_file_bytes + 1 bytes, so an oversized file (or one
        # still growing) is caught without reading all of it.
        def self.read_source(path, max_file_bytes)
          # A FIFO or a device would block or never end (set_config may name
          # any path, ADR-074).
          raise ArgumentError, "#{path} is not a regular file" unless File.file?(path)
          return File.binread(path) if max_file_bytes.nil?
          text = File.open(path, "rb") { |f| f.read(max_file_bytes + 1) } || "".b
          if text.bytesize > max_file_bytes
            raise SourceTooLarge, "#{path} is over policy_max_file_bytes (#{max_file_bytes})"
          end
          text
        end

        # Build a Snapshot directly from in-memory rule arrays (test helper / non-file path).
        def self.build(block_exact: [], block_suffix: [], allow_exact: [], allow_suffix: [], block_mode: DEFAULT_BLOCK_MODE)
          raise ArgumentError, "unknown block_mode: #{block_mode}" unless BLOCK_MODES.include?(block_mode)

          ex = {}
          su = {}
          ae = {}
          as = {}
          block_exact.each { |d| ex[normalize!(d)] = true }
          block_suffix.each { |d| suffix_insert!(su, normalize!(d)) }
          allow_exact.each { |d| ae[normalize!(d)] = true }
          allow_suffix.each { |d| suffix_insert!(as, normalize!(d)) }

          Snapshot.new(
            exact: ex.freeze,
            suffix_trie: su.freeze,
            allow_exact: ae.freeze,
            allow_suffix_trie: as.freeze,
            version: 1,
            block_mode: block_mode
          )
        end

        # @param snapshot [Snapshot]
        # @param qname [String] fully-qualified, lowercase (trailing dot required)
        # @return [:allow | :block_nxdomain | :block_null | :block_refused]
        def self.match(snapshot, qname)
          name = qname.end_with?(".") ? qname.downcase : "#{qname.downcase}."
          return :allow if snapshot.allow_exact[name]
          return :allow if suffix_match?(snapshot.allow_suffix_trie, name)
          return BLOCK_DECISION.fetch(snapshot.block_mode) if snapshot.exact[name]
          return BLOCK_DECISION.fetch(snapshot.block_mode) if suffix_match?(snapshot.suffix_trie, name)
          :allow
        end

        # Insert into a simple Hash-of-Hash trie keyed by reversed labels.
        # `example.com.` becomes `{"com" => {"example" => {leaf: true}}}`.
        def self.suffix_insert!(trie, domain)
          labels = domain.chomp(".").split(".").reverse
          node = trie
          labels.each do |label|
            node[label] ||= {}
            node = node[label]
          end
          node[:leaf] = true
        end

        def self.suffix_match?(trie, qname)
          labels = qname.chomp(".").split(".").reverse
          node = trie
          labels.each do |label|
            node = node[label]
            return false if node.nil?
            return true if node[:leaf]
          end
          false
        end

        def self.normalize!(name)
          normalized = Loader.normalize_domain(name)
          raise ArgumentError, "invalid domain: #{name.inspect}" if normalized.nil?
          normalized
        end
      end
    end
  end
end
