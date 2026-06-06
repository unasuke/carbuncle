# frozen_string_literal: true

require "optparse"
require "ipaddr"

module Carbuncle
  module Resolver
    module Reference
      module CLI
        DEFAULT_LISTEN = "127.0.0.1:5353"
        BLOCK_MODES = %w[nxdomain null refused].freeze
        LOG_LEVELS = %w[debug info warn error].freeze

        Options = Struct.new(
          :listen,
          :root_hints,
          :blocklists,
          :allowlist,
          :block_mode,
          :log_level,
          keyword_init: true
        )

        module_function

        # @param argv [Array<String>]
        # @param out [IO]
        # @param err [IO]
        # @return [Integer] exit status
        def run(argv, out: $stdout, err: $stderr)
          options = parse(argv, err: err)
          return 0 if options.nil?

          logger = Shared::JsonLogger.new(io: out, level: options.log_level.to_sym, component: "sync_driver")
          loader_logger = logger.with(component: "policy_loader")

          root_hints = load_root_hints(options.root_hints)
          policy_snapshot = Pure::Policy.load(
            sources: options.blocklists,
            allowlist: options.allowlist,
            block_mode: options.block_mode.to_sym,
            logger: loader_logger
          )
          cache = Pure::Cache::LRU.new(capacity: 10_000)
          driver = SyncDriver.new(
            listen: options.listen,
            root_hints: root_hints,
            limits: Shared::LIMITS_V0,
            policy_snapshot: policy_snapshot,
            cache: cache,
            logger: logger,
            block_mode: options.block_mode.to_sym
          )
          driver.start
          0
        rescue => e
          err.puts "carbuncle-sync-resolver: #{e.class}: #{e.message}"
          2
        end

        def parse(argv, err: $stderr)
          options = Options.new(
            listen: DEFAULT_LISTEN,
            root_hints: nil,
            blocklists: [],
            allowlist: nil,
            block_mode: "nxdomain",
            log_level: "info"
          )

          parser = OptionParser.new do |o|
            o.banner = "usage: carbuncle-sync-resolver [options]"
            o.on("--listen HOST:PORT", "address to bind (default #{DEFAULT_LISTEN})") { |v| options.listen = v }
            o.on("--root-hints PATH", "BIND-format named.root file") { |v| options.root_hints = v }
            o.on("--blocklist TYPE:PATH", "blocklist source: hosts|adblock|plain (repeatable)") do |v|
              type, path = v.split(":", 2)
              if type.nil? || path.nil? || path.empty?
                raise OptionParser::InvalidArgument, "--blocklist requires TYPE:PATH"
              end
              unless %w[hosts adblock plain].include?(type)
                raise OptionParser::InvalidArgument, "unknown blocklist TYPE: #{type}"
              end
              options.blocklists << {type: type.to_sym, path: path}
            end
            o.on("--allowlist PATH", "plain allowlist file") { |v| options.allowlist = {path: v} }
            o.on("--block-mode MODE", BLOCK_MODES, "nxdomain|null|refused") { |v| options.block_mode = v }
            o.on("--log-level LEVEL", LOG_LEVELS, "debug|info|warn|error") { |v| options.log_level = v }
            o.on("--version") do
              puts Carbuncle::VERSION
              return nil
            end
            o.on("--help") do
              puts o
              return nil
            end
          end

          parser.parse!(argv)
          options
        rescue OptionParser::ParseError => e
          err.puts "carbuncle-sync-resolver: #{e.message}"
          err.puts parser if defined?(parser)
          raise
        end

        # Parse a BIND-format root hints file with an optional Phase 0 extension:
        # a "; port 12345" comment after the A record line attaches a non-53 port
        # to the preceding glue record so tests can run against an ephemeral stub.
        def load_root_hints(path)
          raise ArgumentError, "--root-hints PATH is required" if path.nil? || path.empty?
          unless File.exist?(path)
            raise ArgumentError, "root hints file not found: #{path}"
          end

          ns_names = []
          glue = {} # name => [{addr:, port:}]
          last_glue_name = nil
          File.foreach(path) do |raw|
            stripped = raw.strip
            next if stripped.empty?
            if stripped.start_with?(";")
              if stripped =~ /;\s*port\s+(\d+)/ && last_glue_name
                glue[last_glue_name].last[:port] = Integer($1)
              end
              next
            end
            tokens = stripped.split(/\s+/)
            next if tokens.length < 4
            # Root hints come in two column layouts: "NAME TTL TYPE RDATA" (the
            # IANA named.root format, which omits the class) and the longer
            # "NAME TTL CLASS TYPE RDATA". RDATA is always the final token and
            # TYPE the one before it, so index from the end to accept both.
            name = tokens[0]
            type = tokens[-2]
            rdata = tokens[-1]
            case type.upcase
            when "NS"
              ns_names << rdata.downcase
            when "A", "AAAA"
              addr = IPAddr.new(rdata).freeze
              key = name.downcase
              key = "#{key}." unless key.end_with?(".")
              (glue[key] ||= []) << {addr: addr, port: 53}
              last_glue_name = key
            end
          end

          candidates = []
          ns_names.each do |name|
            key = name.end_with?(".") ? name : "#{name}."
            entries = glue[key] || []
            if entries.empty?
              candidates << Pure::Iterative::NSCandidate.new(
                name: key, addr: nil, ttl: 3600, zone_cut: "."
              )
            else
              entries.each do |g|
                addr = AddrPort.new(g[:addr], g[:port])
                candidates << Pure::Iterative::NSCandidate.new(
                  name: key, addr: addr, ttl: 3600, zone_cut: "."
                )
              end
            end
          end
          candidates
        end

        # Tiny value object wrapping (IPAddr, Integer port) so the sync driver can
        # send to non-53 ports when running against the stub authoritative server.
        class AddrPort
          attr_reader :ip, :port
          def initialize(ip, port)
            @ip = ip
            @port = port
          end

          def to_s
            @ip.to_s
          end

          def ipv6?
            @ip.ipv6?
          end
        end
      end
    end
  end
end
