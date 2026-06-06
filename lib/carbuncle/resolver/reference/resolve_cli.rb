# frozen_string_literal: true

require "optparse"
require "json"
require "securerandom"

module Carbuncle
  module Resolver
    module Reference
      # One-shot iterative resolver CLI (`carbuncle-resolve`). Reuses
      # `SyncDriver#resolve` to resolve a single name from root hints without
      # binding a socket or applying any policy/blocklist. Output is dig-flavoured
      # text by default, or JSON with `--json`.
      module ResolveCLI
        DEFAULT_TYPE = "A"

        Options = Struct.new(
          :name,
          :type,
          :root_hints,
          :qmin,
          :json,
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

          qtype = parse_type(options.type)
          qname = normalize_name(options.name)
          query = build_query(qname, qtype)

          driver = build_driver(options)
          response = driver.resolve(query, qname_minimization: options.qmin)

          out.puts(options.json ? format_json(query, response) : format_text(query, response))
          0
        rescue OptionParser::ParseError
          # parse already printed the message + usage to err.
          2
        rescue ArgumentError => e
          err.puts "carbuncle-resolve: #{e.message}"
          2
        rescue => e
          err.puts "carbuncle-resolve: #{e.class}: #{e.message}"
          2
        end

        def parse(argv, err: $stderr)
          options = Options.new(name: nil, type: DEFAULT_TYPE, root_hints: nil, qmin: true, json: false)

          parser = OptionParser.new do |o|
            o.banner = "usage: carbuncle-resolve NAME [options]"
            o.on("--type TYPE", "record type (A default; name, number, or TYPEn)") { |v| options.type = v }
            o.on("--root-hints PATH", "BIND-format named.root file (required)") { |v| options.root_hints = v }
            o.on("--[no-]qmin", "QNAME minimization (default on)") { |v| options.qmin = v }
            o.on("--json", "emit JSON instead of dig-style text") { options.json = true }
            o.on("--version") do
              puts Carbuncle::VERSION
              return nil
            end
            o.on("--help") do
              puts o
              return nil
            end
          end

          rest = parser.parse!(argv)
          if rest.length != 1
            raise OptionParser::InvalidArgument, rest.empty? ? "NAME is required" : "only one NAME allowed"
          end
          options.name = rest.first
          options
        rescue OptionParser::ParseError => e
          err.puts "carbuncle-resolve: #{e.message}"
          err.puts parser if defined?(parser)
          raise
        end

        # Append the root label if the user typed a name without a trailing dot.
        def normalize_name(name)
          name.end_with?(".") ? name : "#{name}."
        end

        # Resolve a `--type` argument to a numeric qtype. Accepts a known type
        # name (A, AAAA, NS, ...), a bare decimal, or the `TYPEnnn` form.
        def parse_type(str)
          sym = str.upcase.to_sym
          return Pure::Wire::TYPE[sym] if Pure::Wire::TYPE.key?(sym)
          if (m = str.upcase.match(/\ATYPE(\d+)\z/))
            return Integer(m[1])
          end
          return Integer(str) if str.match?(/\A\d+\z/)
          raise ArgumentError, "unknown type: #{str}"
        end

        def build_query(qname, qtype)
          question = Pure::Wire::Question.new(qname: qname, qtype: qtype, qclass: Pure::Wire::CLASS_IN)
          header = Pure::Wire::Header.new(
            id: SecureRandom.random_number(0x10000),
            qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
            z: 0, ad: 0, cd: 0, rcode: 0,
            qd_count: 1, an_count: 0, ns_count: 0, ar_count: 0
          )
          Pure::Wire::Message.new(
            header: header,
            questions: [question].freeze,
            answers: [].freeze,
            authority: [].freeze,
            additional: [].freeze,
            edns: nil
          )
        end

        def build_driver(options)
          root_hints = CLI.load_root_hints(options.root_hints)
          policy = Pure::Policy.load(sources: [], allowlist: nil, block_mode: :nxdomain)
          SyncDriver.new(
            listen: "127.0.0.1:0",
            root_hints: root_hints,
            limits: Shared::LIMITS_V0,
            policy_snapshot: policy,
            cache: Pure::Cache::LRU.new(capacity: 1000),
            logger: Shared::JsonLogger.new(io: $stderr, level: :warn)
          )
        end

        # ---------- formatting ----------

        def format_text(query, response)
          q = query.questions.first
          blocks = []
          blocks << [
            ";; status: #{rcode_name(response.header.rcode)}",
            ";; QUESTION SECTION:",
            ";#{q.qname}\tIN\t#{type_label(q.qtype)}"
          ].join("\n")
          unless response.answers.empty?
            blocks << ([";; ANSWER SECTION:"] + response.answers.map { |rr| rr_line(rr) }).join("\n")
          end
          unless response.authority.empty?
            blocks << ([";; AUTHORITY SECTION:"] + response.authority.map { |rr| rr_line(rr) }).join("\n")
          end
          blocks.join("\n\n")
        end

        def format_json(query, response)
          q = query.questions.first
          JSON.pretty_generate({
            status: rcode_name(response.header.rcode),
            question: {name: q.qname, type: json_type(q.qtype)},
            answers: response.answers.map { |rr| rr_json(rr) },
            authority: response.authority.map { |rr| rr_json(rr) }
          })
        end

        def rr_line(rr)
          "#{rr.name}\t#{rr.ttl}\t#{rr_type_label(rr)}\t#{rdata_text(rr)}"
        end

        def rr_json(rr)
          {name: rr.name, ttl: rr.ttl, type: rr_json_type(rr), data: rdata_json(rr)}
        end

        # Symbol type name for a known RR class, or nil for Unknown.
        def rr_type_sym(rr)
          case rr
          when Pure::Wire::RR::A then :A
          when Pure::Wire::RR::AAAA then :AAAA
          when Pure::Wire::RR::NS then :NS
          when Pure::Wire::RR::CNAME then :CNAME
          when Pure::Wire::RR::SOA then :SOA
          when Pure::Wire::RR::PTR then :PTR
          when Pure::Wire::RR::MX then :MX
          when Pure::Wire::RR::TXT then :TXT
          when Pure::Wire::RR::SRV then :SRV
          end
        end

        # TYPE column for the text RR line: type name, or `TYPEn` for Unknown.
        def rr_type_label(rr)
          sym = rr_type_sym(rr)
          sym ? sym.to_s : "TYPE#{rr.type}"
        end

        # JSON `type`: type name string when known, numeric type when unknown.
        def rr_json_type(rr)
          sym = rr_type_sym(rr)
          sym ? sym.to_s : rr.type
        end

        # dig-style label for a question qtype (numeric): type name or `TYPEn`.
        def type_label(qtype)
          name = Pure::Wire::TYPE_NAMES[qtype]
          name ? name.to_s : "TYPE#{qtype}"
        end

        # JSON question type: type name string when known, numeric when unknown.
        def json_type(qtype)
          name = Pure::Wire::TYPE_NAMES[qtype]
          name ? name.to_s : qtype
        end

        def rcode_name(rcode)
          name = Pure::Wire::RCODE_NAMES[rcode]
          name ? name.to_s.upcase : "RCODE#{rcode}"
        end

        # dig-compatible rdata text.
        def rdata_text(rr)
          case rr
          when Pure::Wire::RR::A, Pure::Wire::RR::AAAA then rr.addr.to_s
          when Pure::Wire::RR::CNAME then rr.target
          when Pure::Wire::RR::NS then rr.nsdname
          when Pure::Wire::RR::PTR then rr.ptrdname
          when Pure::Wire::RR::MX then "#{rr.preference} #{rr.exchange}"
          when Pure::Wire::RR::SOA
            "#{rr.mname} #{rr.rname} #{rr.serial} #{rr.refresh} #{rr.retry} #{rr.expire} #{rr.minimum}"
          when Pure::Wire::RR::SRV then "#{rr.priority} #{rr.weight} #{rr.port} #{rr.target}"
          when Pure::Wire::RR::TXT then rr.strings.map { |s| "\"#{s}\"" }.join(" ")
          else rr.rdata.unpack1("H*")
          end
        end

        # Structured per-type JSON `data`.
        def rdata_json(rr)
          case rr
          when Pure::Wire::RR::A, Pure::Wire::RR::AAAA then rr.addr.to_s
          when Pure::Wire::RR::CNAME then rr.target
          when Pure::Wire::RR::NS then rr.nsdname
          when Pure::Wire::RR::PTR then rr.ptrdname
          when Pure::Wire::RR::MX then {preference: rr.preference, exchange: rr.exchange}
          when Pure::Wire::RR::SOA
            {mname: rr.mname, rname: rr.rname, serial: rr.serial, refresh: rr.refresh,
             retry: rr.retry, expire: rr.expire, minimum: rr.minimum}
          when Pure::Wire::RR::SRV
            {priority: rr.priority, weight: rr.weight, port: rr.port, target: rr.target}
          when Pure::Wire::RR::TXT then rr.strings
          else rr.rdata.unpack1("H*")
          end
        end
      end
    end
  end
end
