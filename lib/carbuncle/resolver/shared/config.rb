# frozen_string_literal: true

require "yaml"
require "ipaddr"

module Carbuncle
  module Resolver
    module Shared
      # Phase 1 spec §6.19 / Q8 / Q30 / Q34 / Q42.
      # Plain Ruby Hash schema validator (no dry-schema/json-schema). Used by
      # exe/carbuncle-resolver and (Phase 2) by Control Plane set_config.
      class Config
        DEFAULT_CONTROL_SOCKET = "/run/carbuncle/control.sock"
        DEFAULT_CACHE_DIR = "/var/lib/carbuncle/blocklists"

        # Valid blocklist source types accepted in YAML `policy.blocklists` and
        # the CLI `--blocklist TYPE:PATH` flag. Mirrors Pure::Policy.load's case
        # branches (URL fetching is wired separately and not accepted here).
        BLOCKLIST_TYPES = %i[hosts adblock plain].freeze

        # Phase 5 DoH (RFC 8484 §4.1 uses /dns-query in its examples and it is
        # what every client defaults to).
        DEFAULT_DOH_PATH = "/dns-query"

        # Engine-facing struct: the duck Engines::Ractor::Engine expects.
        # All accessors return either explicit values from YAML or sensible
        # Phase 1 defaults.
        attr_reader :raw, :listen_specs, :limits, :initial_snapshot, :root_hints,
          :iterator_count, :workers_per_listener, :worker_local_size,
          :cache_max_entries, :refresh_interval, :log_level, :control_socket,
          :engine, :telemetry_db_path, :telemetry_retention_days, :query_log,
          :control_token_file, :policy_sources, :policy_allowlist, :policy_block_mode,
          :dnssec, :upstream, :doh_path, :local_zones

        # DNSSEC validation is enabled only when `dnssec.trust_anchor` is set
        # (Phase 4 / ADR-036). managed_keys_path holds the RFC 5011 read-write
        # state and defaults next to the bootstrap anchor.
        Dnssec = Data.define(:trust_anchor, :managed_keys_path, :enabled) do
          def enabled? = enabled
        end

        # Phase 5 ADoT (RFC 9539): opportunistic DoT to authoritative servers in
        # iterative mode. state_path is where the per-server state is persisted;
        # nil means in-memory only.
        Adot = Data.define(:enabled, :state_path) do
          def enabled? = enabled
        end
        Adot::DISABLED = Adot.new(enabled: false, state_path: nil)

        # Phase 5 DoT (ADR-044). Upstream forwarding config. mode :iterative
        # (default) keeps the recursive resolver; :forwarding sends queries to the
        # ordered `forwarders` over DoT. Data objects are frozen -> Ractor-shareable.
        Upstream = Data.define(:mode, :forwarders, :adot) do
          def forwarding? = mode == :forwarding
        end

        # Reopened rather than defined in the block above so Steep attributes
        # it to Upstream: `adot` is optional for callers that predate ADoT.
        class Upstream
          def initialize(mode:, forwarders:, adot: Adot::DISABLED) = super
        end

        # A single DoT upstream (ADR-046). `address` is an IP literal; `profile`
        # is :strict (PKIX+hostname and/or SPKI pin) or :opportunistic. spki_pins
        # are base64 SHA-256 SubjectPublicKeyInfo strings.
        Forwarder = Data.define(:address, :port, :auth_name, :spki_pins, :profile, :ca_file)

        def initialize(raw, listen_specs:, limits:, initial_snapshot:, root_hints:,
          iterator_count:, workers_per_listener:, worker_local_size:,
          cache_max_entries:, refresh_interval:, log_level:, control_socket:, engine:,
          telemetry_db_path: nil, telemetry_retention_days: 30, query_log: :blocked_only,
          control_token_file: nil, policy_sources: nil, policy_allowlist: nil,
          policy_block_mode: nil, dnssec: nil, upstream: nil, doh_path: DEFAULT_DOH_PATH,
          local_zones: Carbuncle::Resolver::Pure::LocalZones::DEFAULT)
          @raw = raw
          @listen_specs = listen_specs.freeze
          @limits = limits
          @initial_snapshot = initial_snapshot
          @root_hints = root_hints.freeze
          @iterator_count = iterator_count
          @workers_per_listener = workers_per_listener
          @worker_local_size = worker_local_size
          @cache_max_entries = cache_max_entries
          @refresh_interval = refresh_interval
          @log_level = log_level
          @control_socket = control_socket
          @engine = engine
          @telemetry_db_path = telemetry_db_path
          @telemetry_retention_days = telemetry_retention_days
          @query_log = query_log.to_sym
          @control_token_file = control_token_file
          # Phase 3 (ADR-032): the inputs to Pure::Policy.load, carried so a
          # blocklist refresh can replay the local-file load. nil when the
          # Config was built directly with an in-memory initial_snapshot.
          @policy_sources = policy_sources
          @policy_allowlist = policy_allowlist
          @policy_block_mode = policy_block_mode
          @doh_path = doh_path
          @local_zones = local_zones
          @dnssec = dnssec || Dnssec.new(trust_anchor: nil, managed_keys_path: nil, enabled: false)
          @upstream = upstream || Upstream.new(mode: :iterative, forwarders: [].freeze)
        end

        class ValidationError < StandardError
          attr_reader :errors

          def initialize(errors)
            @errors = errors
            super(errors.map { |e| "#{e[:path]}: #{e[:message]}" }.join("; "))
          end
        end

        SCHEMA = Ractor.make_shareable({
          engine: {required: false, type: String, in: %w[ractor fiber]},
          listen: {required: false, type: Hash},
          cache: {required: false, type: Hash},
          policy: {required: false, type: Hash},
          limits: {required: false, type: Hash},
          logging: {required: false, type: Hash},
          control: {required: false, type: Hash},
          dnssec: {required: false, type: Hash},
          telemetry: {required: false, type: Hash},
          upstream: {required: false, type: Hash},
          local_zones: {required: false, type: Hash}
        })

        # @param path [String]
        # @return [Hash{Symbol=>Object}] raw validated config (before Engine struct construction)
        def self.load_yaml(path)
          raw = YAML.load_file(path, aliases: true)
          raw = stringify_keys(raw)
          h = symbolize_top(raw)
          validate!(h)
          h
        end

        def self.validate!(hash)
          errors = []
          SCHEMA.each do |key, spec|
            value = hash[key]
            if spec[:required] && value.nil?
              errors << {path: key.to_s, message: "required"}
              next
            end
            next if value.nil?
            if spec[:type] && !value.is_a?(spec[:type])
              errors << {path: key.to_s, message: "expected #{spec[:type]}, got #{value.class}"}
              next
            end
            if spec[:in] && !spec[:in].include?(value)
              errors << {path: key.to_s, message: "must be one of #{spec[:in].inspect}"}
              next
            end
          end
          raise ValidationError.new(errors) unless errors.empty?
          hash
        end

        # @param hash [Hash{Symbol=>Object}] result of #load_yaml
        # @param overrides [Hash] CLI flags that take precedence over YAML
        # @param logger [JsonLogger, nil] receives what the startup blocklist
        #   load reports (policy.lines_skipped, policy.adblock.unsupported_rule;
        #   Phase 6 spec F-5). set_config builds a candidate without one, so
        #   checking it does not repeat them.
        # @return [Config]
        def self.build(hash, overrides: {}, logger: nil)
          # Production runs the FiberEngine; the RactorEngine's Supervisor is
          # never started, so it is opt-in only (ADR-073).
          engine = overrides[:engine] || hash[:engine] || "fiber"
          listen_specs = build_listen_specs(hash, overrides, engine)
          doh_path = build_doh_path(hash[:listen] || {})
          policy_block = hash[:policy] || {}
          cache_block = hash[:cache] || {}
          logging_block = hash[:logging] || {}
          limits_block = hash[:limits] || {}
          control_block = hash[:control] || {}

          limits = build_limits(limits_block, overrides)
          policy_inputs = policy_load_inputs(policy_block, overrides)
          initial_snapshot = Carbuncle::Resolver::Pure::Policy.load(**policy_inputs,
            max_file_bytes: limits.policy_max_file_bytes, logger: logger)
          root_hints = build_root_hints(hash[:upstream] || {}, overrides)

          telemetry_block = hash[:telemetry] || {}

          new(
            hash,
            listen_specs: listen_specs,
            limits: limits,
            initial_snapshot: initial_snapshot,
            root_hints: root_hints,
            iterator_count: overrides[:iterator_count] || (hash[:engine].is_a?(Hash) ? hash[:engine][:iterator_count] : nil),
            workers_per_listener: overrides[:workers] || (hash[:listen] && hash[:listen][:workers_per_listener]),
            worker_local_size: cache_block[:worker_local_size] || 1000,
            cache_max_entries: cache_block[:max_entries] || 100_000,
            refresh_interval: policy_block[:refresh_interval] || 86400,
            log_level: log_level_for(hash, overrides),
            control_socket: control_block[:ipc_socket] || DEFAULT_CONTROL_SOCKET,
            engine: engine,
            telemetry_db_path: overrides[:telemetry_db_path] || telemetry_block[:db_path],
            telemetry_retention_days: telemetry_block[:retention_days] || 30,
            query_log: (overrides[:query_log] || logging_block[:query_log] || "blocked_only").to_sym,
            control_token_file: overrides[:control_token_file] || control_block[:token_file],
            policy_sources: policy_inputs[:sources],
            policy_allowlist: policy_inputs[:allowlist],
            policy_block_mode: policy_inputs[:block_mode],
            dnssec: build_dnssec(hash[:dnssec] || {}, overrides),
            upstream: build_upstream(hash[:upstream] || {}, overrides, engine: engine,
              telemetry_db_path: overrides[:telemetry_db_path] || telemetry_block[:db_path]),
            doh_path: doh_path,
            local_zones: build_local_zones(hash[:local_zones] || {})
          )
        end

        # The level the engines log at: --log-level, then logging.level, then
        # info. exe/carbuncle-resolver needs it before #build, for the logger
        # it hands in.
        # @return [Symbol]
        def self.log_level_for(hash, overrides = {})
          (overrides[:log_level] || (hash[:logging] || {})[:level] || "info").to_sym
        end

        # RFC 6303 locally served zones (ADR-060). On by default; `rfc6303:
        # false` turns them all off and `disable:` hands individual zones back
        # to normal resolution (e.g. 168.192.in-addr.arpa when a forwarded-to
        # router serves LAN PTRs). A `disable` entry that is not an RFC 6303
        # zone is an error rather than a silent no-op, since a typo there
        # would otherwise leave the zone served.
        def self.build_local_zones(block)
          errors = []
          enabled = block.fetch(:rfc6303, true)
          unless enabled == true || enabled == false
            errors << {path: "local_zones.rfc6303", message: "must be true or false"}
          end
          raw = block[:disable] || []
          if raw.is_a?(Array)
            disabled = raw.map { |z| Carbuncle::Resolver::Pure::LocalZones.normalize(z) }
            disabled.each_with_index do |z, i|
              next if Carbuncle::Resolver::Pure::LocalZones::ZONES.include?(z)
              errors << {path: "local_zones.disable[#{i}]", message: "not an RFC 6303 zone: #{raw[i]}"}
            end
          else
            errors << {path: "local_zones.disable", message: "must be a list of zone names"}
          end
          raise ValidationError.new(errors) unless errors.empty?
          Carbuncle::Resolver::Pure::LocalZones.build(enabled: enabled, disabled: disabled)
        end

        # Phase 5 DoT (ADR-044). Build the upstream forwarding config. mode
        # defaults to :iterative (recursive). When :forwarding, `forwarders` must
        # be a non-empty list of DoT upstreams; each is validated (IP literal
        # address, port default 853, profile strict|opportunistic, and a strict
        # profile requires auth_name or spki_pins). In forwarding mode any
        # configured root hints are ignored by the engine.
        def self.build_upstream(upstream_block, _overrides, engine: nil, telemetry_db_path: nil)
          mode = (upstream_block[:mode] || "iterative").to_sym
          errors = []
          unless %i[iterative forwarding].include?(mode)
            errors << {path: "upstream.mode", message: "must be one of [\"iterative\", \"forwarding\"]"}
          end

          forwarders = []
          if mode == :forwarding
            raw = upstream_block[:forwarders]
            if !raw.is_a?(Array) || raw.empty?
              errors << {path: "upstream.forwarders", message: "forwarding mode requires a non-empty list"}
            else
              raw.each_with_index { |fwd, i| forwarders << build_forwarder(fwd, i, errors) }
            end
          end

          adot = build_adot(upstream_block[:adot], mode, engine, telemetry_db_path, errors)

          raise ValidationError.new(errors) unless errors.empty?
          Upstream.new(mode: mode, forwarders: forwarders.compact.freeze, adot: adot)
        end

        # Phase 5 ADoT (ADoT spec §4.3 / §4.4). Off unless `enabled: true`.
        # FiberEngine only (like DoH, ADR-056) and iterative mode only; either
        # mismatch is an error rather than silently sending cleartext.
        # state_path defaults next to the telemetry DB; with neither set the
        # state is kept in memory only.
        def self.build_adot(block, mode, engine, telemetry_db_path, errors)
          return Adot::DISABLED if block.nil?
          unless block.is_a?(Hash)
            errors << {path: "upstream.adot", message: "must be a mapping"}
            return Adot::DISABLED
          end
          enabled = block.fetch(:enabled, false)
          unless enabled == true || enabled == false
            errors << {path: "upstream.adot.enabled", message: "must be true or false"}
            return Adot::DISABLED
          end
          state_path = block[:state_path]
          if !state_path.nil? && !(state_path.is_a?(String) && !state_path.empty?)
            errors << {path: "upstream.adot.state_path", message: "must be a non-empty string"}
            return Adot::DISABLED
          end
          return Adot::DISABLED unless enabled
          if mode == :forwarding
            errors << {path: "upstream.adot.enabled", message: "ADoT applies to iterative mode only; remove it or set upstream.mode: iterative"}
          end
          if engine.to_s != "fiber"
            errors << {path: "upstream.adot.enabled", message: "upstream.adot requires engine: fiber (got #{engine.inspect})"}
          end
          state_path ||= File.join(File.dirname(telemetry_db_path.to_s), "adot-state.json") if telemetry_db_path
          Adot.new(enabled: true, state_path: state_path&.to_s&.freeze)
        end

        def self.build_forwarder(fwd, i, errors)
          unless fwd.is_a?(Hash)
            errors << {path: "upstream.forwarders[#{i}]", message: "must be a mapping"}
            return nil
          end
          address = fwd[:address]&.to_s
          if address.nil? || address.empty?
            errors << {path: "upstream.forwarders[#{i}].address", message: "required"}
          else
            begin
              IPAddr.new(address)
            rescue IPAddr::Error
              errors << {path: "upstream.forwarders[#{i}].address", message: "must be an IP literal (hostnames not allowed): #{address}"}
            end
          end
          port = fwd[:port] || 853
          errors << {path: "upstream.forwarders[#{i}].port", message: "must be an integer"} unless port.is_a?(Integer)
          profile = (fwd[:profile] || "strict").to_sym
          unless %i[strict opportunistic].include?(profile)
            errors << {path: "upstream.forwarders[#{i}].profile", message: "must be one of [\"strict\", \"opportunistic\"]"}
          end
          auth_name = fwd[:auth_name]&.to_s
          auth_name = nil if auth_name&.empty?
          spki_pins = Array(fwd[:spki_pins]).map(&:to_s).freeze
          ca_file = fwd[:ca_file]&.to_s
          ca_file = nil if ca_file&.empty?
          if profile == :strict && auth_name.nil? && spki_pins.empty?
            errors << {path: "upstream.forwarders[#{i}]", message: "strict profile requires auth_name or spki_pins"}
          end
          if ca_file && !File.exist?(ca_file)
            errors << {path: "upstream.forwarders[#{i}].ca_file", message: "file not found: #{ca_file}"}
          end
          Forwarder.new(address: address, port: port, auth_name: auth_name, spki_pins: spki_pins, profile: profile, ca_file: ca_file)
        end

        # Build the DNSSEC config. Validation is OFF unless `dnssec.trust_anchor`
        # is set (ADR-036). When set, the anchor file must exist and parse; the
        # managed-keys path (RFC 5011 read-write state) defaults next to it.
        def self.build_dnssec(dnssec_block, overrides)
          ta = overrides[:trust_anchor] || dnssec_block[:trust_anchor]
          return Dnssec.new(trust_anchor: nil, managed_keys_path: nil, enabled: false) if ta.nil? || ta.to_s.empty?
          ta = ta.to_s
          errors = []
          if !File.file?(ta)
            errors << {path: "dnssec.trust_anchor", message: "file not found or not a regular file: #{ta}"}
          else
            begin
              anchors = Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor.load_file(ta)
              errors << {path: "dnssec.trust_anchor", message: "no DNSKEY/DS records found"} if anchors.empty?
            rescue Carbuncle::Resolver::Pure::DNSSEC::TrustAnchor::ParseError => e
              errors << {path: "dnssec.trust_anchor", message: "parse error: #{e.message}"}
            end
          end
          raise ValidationError.new(errors) unless errors.empty?
          managed = overrides[:managed_keys_path] || dnssec_block[:managed_keys_path] ||
            File.join(File.dirname(File.expand_path(ta)), "carbuncle-managed-keys.json")
          Dnssec.new(trust_anchor: ta, managed_keys_path: managed.to_s, enabled: true)
        end

        def self.build_listen_specs(hash, overrides, engine = nil)
          if overrides[:listen]
            return parse_listen_entry(:udp, overrides[:listen]) + parse_listen_entry(:tcp, overrides[:listen])
          end
          listen_block = hash[:listen] || {}
          specs = []
          Array(listen_block[:udp] || []).each { |entry| specs.concat(parse_listen_entry(:udp, entry)) }
          Array(listen_block[:tcp] || []).each { |entry| specs.concat(parse_listen_entry(:tcp, entry)) }
          # Phase 5 DoT (ADR-047) / DoH (ADR-055): TLS cert/key live in a single
          # `listen.tls` block shared by every :dot and :doh listener; attach it
          # to each spec so the engine can build the server SSLContext.
          dot_entries = Array(listen_block[:dot] || [])
          doh_entries = Array(listen_block[:doh] || [])
          unless dot_entries.empty? && doh_entries.empty?
            tls = build_listen_tls(listen_block[:tls])
            dot_entries.each do |entry|
              parse_listen_entry(:dot, entry).each { |s| specs << s.merge(tls: tls) }
            end
            unless doh_entries.empty?
              # ADR-056: DoH is FiberEngine-only. Fail fast rather than binding
              # nothing — a silently missing listener is the worst outcome, and
              # quietly switching the engine would be worse still.
              if engine.to_s != "fiber"
                raise ValidationError.new([{path: "listen.doh",
                                            message: "listen.doh requires engine: fiber (got #{engine.inspect})"}])
              end
              path = build_doh_path(listen_block)
              doh_entries.each do |entry|
                parse_listen_entry(:doh, entry).each { |s| specs << s.merge(tls: tls, path: path) }
              end
            end
          end
          specs.empty? ? [{transport: :udp, host: "127.0.0.1", port: 5353}, {transport: :tcp, host: "127.0.0.1", port: 5353}] : specs
        end

        # Phase 5 DoH (ADR-055). The request path every :doh listener answers on,
        # matched exactly and case-sensitively by the listener. Percent-escapes
        # are NOT decoded here: the configured string is compared to the request
        # target verbatim, so writing one form and receiving the other is a 404
        # rather than a silent mismatch.
        def self.build_doh_path(listen_block)
          raw = listen_block[:doh_path]
          return DEFAULT_DOH_PATH if raw.nil?
          path = raw.to_s
          errors = []
          if path.length < 2 || path.length > 128
            errors << {path: "listen.doh_path", message: "must be 2-128 characters"}
          elsif !path.start_with?("/")
            errors << {path: "listen.doh_path", message: "must start with /"}
          elsif !/\A[\x21-\x7E]+\z/.match?(path)
            errors << {path: "listen.doh_path", message: "must be printable ASCII without spaces"}
          elsif path.include?("?") || path.include?("#") || path.include?("//")
            errors << {path: "listen.doh_path", message: "must not contain ?, # or //"}
          end
          raise ValidationError.new(errors) unless errors.empty?
          path
        end

        # Phase 5 DoT (ADR-047) / DoH (ADR-055). Validate the single shared
        # `listen.tls` block. Required (with existing files) whenever any
        # `listen.dot` or `listen.doh` entry is set.
        def self.build_listen_tls(tls_block)
          tls_block ||= {}
          errors = []
          cert = tls_block[:cert_path]&.to_s
          key = tls_block[:key_path]&.to_s
          if cert.nil? || cert.empty?
            errors << {path: "listen.tls.cert_path", message: "required when listen.dot or listen.doh is set"}
          elsif !File.exist?(cert)
            errors << {path: "listen.tls.cert_path", message: "file not found: #{cert}"}
          end
          if key.nil? || key.empty?
            errors << {path: "listen.tls.key_path", message: "required when listen.dot or listen.doh is set"}
          elsif !File.exist?(key)
            errors << {path: "listen.tls.key_path", message: "file not found: #{key}"}
          end
          # Optional (ADR-050): intermediates kept in their own file. When absent
          # they are expected inside cert_path, which is how ACME clients write
          # them; either way the server presents the full chain.
          chain = tls_block[:chain_path]&.to_s
          chain = nil if chain && chain.empty?
          if chain && !File.exist?(chain)
            errors << {path: "listen.tls.chain_path", message: "file not found: #{chain}"}
          end
          raise ValidationError.new(errors) unless errors.empty?
          {cert_path: cert, key_path: key, chain_path: chain}
        end

        def self.parse_listen_entry(transport, entry)
          host, port = entry.to_s.rpartition(":").then { |h, _, p| [h.empty? ? nil : h, p] }
          host = host.tr("[]", "") if host
          [{transport: transport, host: host || "127.0.0.1", port: Integer(port)}]
        end

        # Phase 6 spec F-2 (R-41): limits used to reach the engines unchecked,
        # so a 0, a negative or a string surfaced as a crash or a silent
        # misbehaviour far from the config. Keys not listed are Integers of at
        # least 1.
        LIMIT_RULES = {
          target_fetch_policy: :fetch_policy,
          max_response_bytes_no_edns: 512..65_535,
          max_response_bytes_edns: 512..65_535,
          nsec3_max_iterations: 0..,
          dnssec_max_rsa_bits: 1024..16_384
        }.freeze

        def self.build_limits(limits_block, _overrides)
          base = Carbuncle::Resolver::Shared::LIMITS_V0
          return base if limits_block.empty?
          known = base.to_h
          errors = limits_block.filter_map do |key, value|
            message = known.key?(key) ? limit_error(key, value) : "unknown key"
            {path: "limits.#{key}", message: message} if message
          end
          raise ValidationError.new(errors) unless errors.empty?
          Carbuncle::Resolver::Shared::Limits.new(**known.merge(limits_block))
        end

        # @return [String, nil] what is wrong with `value`, or nil if it is fine
        def self.limit_error(key, value)
          rule = LIMIT_RULES.fetch(key, 1..)
          if rule == :fetch_policy
            ok = value.is_a?(Array) && value.size == 5 && value.all? { |v| v.is_a?(Integer) && v >= 0 }
            return ok ? nil : "must be an array of 5 integers, each 0 or more"
          end
          return "must be an integer" unless value.is_a?(Integer)
          return nil if rule.cover?(value)
          rule.end ? "must be between #{rule.begin} and #{rule.end}" : "must be #{rule.begin} or more"
        end

        # Phase 3 (ADR-032): compute the inputs to Pure::Policy.load once so they
        # can both build the initial snapshot and be carried on the Config for
        # later refreshes. Returns {sources:, allowlist:, block_mode:}.
        def self.policy_load_inputs(policy_block, overrides)
          sources =
            if overrides[:blocklists]
              normalize_blocklist_sources(overrides[:blocklists])
            elsif policy_block[:blocklists]
              normalize_blocklist_sources(Array(policy_block[:blocklists]))
            else
              []
            end
          allowlist = nil
          if overrides[:allowlist_path]
            allowlist = {path: overrides[:allowlist_path]}
          elsif policy_block[:allowlist_file]
            allowlist = {path: policy_block[:allowlist_file]}
          end
          block_mode = (overrides[:block_mode] || policy_block[:block_mode] || "nxdomain").to_sym
          {sources: sources, allowlist: allowlist, block_mode: block_mode}
        end

        # Normalize blocklist entries (from YAML `policy.blocklists` or the CLI
        # `--blocklist` override) into `{type: Symbol, path: String}` hashes that
        # Pure::Policy.load understands, validating each entry. YAML values arrive
        # as strings (symbolize_top only touches keys), so `type` is coerced with
        # #to_sym here; a bare string entry is shorthand for a plain list.
        # Collects all problems and raises a single ValidationError.
        def self.normalize_blocklist_sources(entries)
          errors = []
          sources = Array(entries).each_with_index.map do |entry, i|
            if entry.is_a?(Hash)
              type = (entry[:type] || :plain).to_sym
              path = entry[:path]
            else
              type = :plain
              path = entry
            end
            path = path&.to_s

            unless BLOCKLIST_TYPES.include?(type)
              raw = entry.is_a?(Hash) ? entry[:type] : entry
              errors << {path: "policy.blocklists[#{i}]", message: "unknown type #{raw.inspect} (expected #{BLOCKLIST_TYPES.map(&:to_s).join("|")})"}
            end
            if path.nil? || path.empty?
              errors << {path: "policy.blocklists[#{i}]", message: "missing path"}
            elsif !File.file?(path)
              errors << {path: "policy.blocklists[#{i}]", message: "blocklist file not found or not a regular file: #{path}"}
            end

            {type: type, path: path}
          end
          raise ValidationError.new(errors) unless errors.empty?
          sources
        end

        def self.build_root_hints(_upstream_block, overrides)
          if overrides[:root_hints_path]
            Carbuncle::Resolver::Reference::CLI.load_root_hints(overrides[:root_hints_path])
          else
            []
          end
        end

        def self.stringify_keys(obj)
          case obj
          when Hash then obj.transform_keys(&:to_s).transform_values { |v| stringify_keys(v) }
          when Array then obj.map { |v| stringify_keys(v) }
          else obj
          end
        end

        def self.symbolize_top(obj)
          case obj
          when Hash then obj.transform_keys(&:to_sym).transform_values { |v| symbolize_top(v) }
          when Array then obj.map { |v| symbolize_top(v) }
          else obj
          end
        end
      end
    end
  end
end
