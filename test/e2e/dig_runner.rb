# frozen_string_literal: true

# Orchestrates the Phase 0 §2.3 E2E flow:
#   1. start the stub authoritative server (3 zones, ephemeral ports)
#   2. start the sync resolver in-process (no exe) with that root hint
#   3. shell out to `dig` for each test query
#   4. assert the rcode / answers match expectations
#   5. tear down everything
#
# Run with `bundle exec rake e2e:dig`. Requires `dig` on PATH; missing dig
# fails the task with a clear message per spec §2.3.
$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift File.expand_path("../support", __dir__)
require "carbuncle"
require "stub_authoritative"
require "open3"
require "shellwords"
require "stringio"
require "securerandom"

module E2EDigRunner
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  C = Carbuncle::Resolver::Pure::Cache
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference

  EXAMPLE_IP = "192.0.2.10"
  ALLOW_IP = "198.51.100.7"

  CASES = [
    {desc: "example.com A → IP", qname: "example.com", qtype: "A", expect_rcode: "NOERROR", expect_substring: EXAMPLE_IP},
    {desc: "example.com A +tcp → IP", qname: "example.com", qtype: "A", dig_opts: %w[+tcp], expect_rcode: "NOERROR", expect_substring: EXAMPLE_IP},
    {desc: "nonexistent → NXDOMAIN", qname: "nonexistent.example.com", qtype: "A", expect_rcode: "NXDOMAIN"},
    {desc: "blocked → NXDOMAIN (block_mode nxdomain)", qname: "blocked.example.com", qtype: "A", expect_rcode: "NXDOMAIN"},
    {desc: "allow precedence (ADR-009)", qname: "allow.example.com", qtype: "A", expect_rcode: "NOERROR", expect_substring: ALLOW_IP}
  ].freeze

  module_function

  def run!
    unless system("which dig > /dev/null 2>&1")
      abort "rake e2e:dig: dig: command not found (install dnsutils / bind-tools)"
    end

    stub = build_stub
    stub.start
    driver = build_driver(stub)
    thread = Thread.new { driver.start }
    100.times {
      break if driver.listen_port && driver.listen_port > 0
      sleep 0.01
    }
    sleep 0.05
    port = driver.listen_port

    failures = []
    begin
      CASES.each do |c|
        dig_args = ["@127.0.0.1", "-p", port.to_s, c[:qname], c[:qtype]]
        dig_args.concat(c[:dig_opts]) if c[:dig_opts]
        cmd = ["dig", *dig_args]
        out, _err, status = Open3.capture3(*cmd)
        unless status.success?
          failures << "[#{c[:desc]}] dig exited #{status.exitstatus}"
          next
        end
        unless out.include?("status: #{c[:expect_rcode]}")
          failures << "[#{c[:desc]}] expected #{c[:expect_rcode]}, dig output:\n#{out}"
          next
        end
        if c[:expect_substring] && !out.include?(c[:expect_substring])
          failures << "[#{c[:desc]}] expected substring #{c[:expect_substring].inspect}, dig output:\n#{out}"
        else
          puts "  ok #{c[:desc]}"
        end
      end
    ensure
      driver.stop
      begin
        thread.join(2)
      rescue
        nil
      end
      stub.stop
    end

    if failures.empty?
      puts "e2e:dig: #{CASES.length} cases passed"
    else
      abort "e2e:dig: #{failures.length} failures\n#{failures.join("\n")}"
    end
  end

  def build_stub
    soa = ->(name, mname) {
      W::RR::SOA.new(
        name: name, ttl: 3600, mname: mname, rname: "admin.#{name}",
        serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
      )
    }
    root = StubAuthoritative::Zone.new(
      name: ".", records: [], soa: soa.call(".", "a.root-servers.test."),
      referrals: {"com." => {ns: ["ns1.com."], glue: [{name: "ns1.com.", addr: "127.0.0.1"}]}}
    )
    com = StubAuthoritative::Zone.new(
      name: "com.", records: [], soa: soa.call("com.", "ns1.com."),
      referrals: {"example.com." => {ns: ["ns.example.com."], glue: [{name: "ns.example.com.", addr: "127.0.0.1"}]}}
    )
    example_records = [
      W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new(EXAMPLE_IP).freeze),
      W::RR::A.new(name: "allow.example.com.", ttl: 60, addr: IPAddr.new(ALLOW_IP).freeze),
      W::RR::A.new(name: "blocked.example.com.", ttl: 60, addr: IPAddr.new("198.51.100.8").freeze)
    ]
    example = StubAuthoritative::Zone.new(
      name: "example.com.", records: example_records,
      soa: soa.call("example.com.", "ns.example.com."), referrals: {}
    )
    StubAuthoritative.new(zones: [root, com, example])
  end

  def build_driver(stub)
    root_port = stub.ports["."][:udp]
    tld_port = stub.ports["com."][:udp]
    auth_port = stub.ports["example.com."][:udp]

    root_hints = [
      I::NSCandidate.new(
        name: "a.root-servers.test.",
        addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, root_port),
        ttl: 3600, zone_cut: "."
      )
    ]

    fixtures = File.expand_path("../support/fixtures", __dir__)
    policy = P.load(
      sources: [{type: :plain, path: "#{fixtures}/blocklist.txt"}],
      allowlist: {path: "#{fixtures}/allowlist.txt"},
      block_mode: :nxdomain
    )
    logger = S::JsonLogger.new(io: StringIO.new, level: :warn)
    cache = C::LRU.new(capacity: 100)

    SmartDigDriver.new(
      listen: "127.0.0.1:0",
      root_hints: root_hints,
      limits: S::LIMITS_V0,
      policy_snapshot: policy,
      cache: cache,
      logger: logger,
      port_for_ns: {
        "a.root-servers.test." => root_port,
        "ns1.com." => tld_port,
        "ns.example.com." => auth_port
      }
    )
  end

  class SmartDigDriver < R::SyncDriver
    def initialize(port_for_ns:, **kwargs)
      super(**kwargs)
      @port_for_ns = port_for_ns
    end

    private

    def run_state_machine(state)
      deadline = monotonic + (@limits.total_resolve_timeout_ms / 1000.0)
      loop do
        if monotonic > deadline
          return Carbuncle::Resolver::Pure::Iterative.fail_response(state, :servfail)
        end
        action = Carbuncle::Resolver::Pure::Iterative.next_action(state)
        case action.first
        when :cache_lookup
          entry = @cache.get(action[1], now: monotonic)
          state = Carbuncle::Resolver::Pure::Iterative.apply_cache_hit(state, entry, monotonic)
        when :delegation_lookup
          deleg = Carbuncle::Resolver::Pure::Cache.closest_delegation(
            @cache, qname: action[1], qclass: Carbuncle::Resolver::Pure::Wire::CLASS_IN, now: monotonic
          )
          state = Carbuncle::Resolver::Pure::Iterative.apply_delegation(state, deleg)
        when :cache_put
          send :cache_ns_rrset, action[1], action[2]
          state = Carbuncle::Resolver::Pure::Iterative.apply_cache_put_done(state)
        when :now
          state = Carbuncle::Resolver::Pure::Iterative.apply_clock(state, monotonic)
        when :random_bytes
          state = Carbuncle::Resolver::Pure::Iterative.apply_random_bytes(state, SecureRandom.bytes(action[1]))
        when :query_ns
          addr = action[1]
          packet = action[2]
          candidate = state.current_ns_candidates.find { |c| c.addr == addr }
          port = @port_for_ns[candidate&.name] || (addr.respond_to?(:port) ? addr.port : 53)
          ip = addr.respond_to?(:ip) ? addr.ip : addr
          bytes = udp_to(ip, port, packet, @limits.upstream_timeout_ms)
          state = Carbuncle::Resolver::Pure::Iterative.apply_response(state, bytes, addr)
        when :done
          send :cache_put_from, state, action[1]
          return action[1]
        when :fail
          return Carbuncle::Resolver::Pure::Iterative.fail_response(state, action[1])
        end
      end
    end

    def udp_to(ip, port, packet, timeout_ms)
      sock = UDPSocket.new(ip.ipv6? ? Socket::AF_INET6 : Socket::AF_INET)
      sock.send(packet, 0, ip.to_s, port)
      ready, = IO.select([sock], nil, nil, timeout_ms / 1000.0)
      return nil unless ready
      data, = sock.recvfrom(4096)
      data
    rescue
      nil
    ensure
      begin
        sock&.close
      rescue
        nil
      end
    end
  end
end
