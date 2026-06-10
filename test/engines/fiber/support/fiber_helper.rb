# frozen_string_literal: true

require "socket"
require "securerandom"

# Phase 3 spec §7 — shared helpers for FiberEngine tests: pick a port, build a
# single-zone stub authoritative, start the engine in a thread pointed at the
# stub via AddrPort root hints, and send queries.
module FiberHelper
  W = Carbuncle::Resolver::Pure::Wire
  P = Carbuncle::Resolver::Pure::Policy
  I = Carbuncle::Resolver::Pure::Iterative
  S = Carbuncle::Resolver::Shared
  R = Carbuncle::Resolver::Reference
  F = Carbuncle::Resolver::Engines::Fiber

  def pick_ephemeral_port
    s = UDPSocket.new
    s.bind("127.0.0.1", 0)
    port = s.addr[1]
    s.close
    port
  end

  def wait_until(timeout: 5)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      raise "wait_until timed out" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end

  def port_open_udp?(port)
    s = UDPSocket.new
    s.connect("127.0.0.1", port)
    true
  rescue
    false
  ensure
    s&.close
  end

  # Single-zone example.com stub: concurrent.example.com A + cname.example.com
  # CNAME -> concurrent.example.com.
  def build_example_stub
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 3600, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    records = [
      W::RR::A.new(name: "concurrent.example.com.", ttl: 60, addr: IPAddr.new("203.0.113.42").freeze),
      W::RR::A.new(name: "host.example.com.", ttl: 60, addr: IPAddr.new("203.0.113.10").freeze),
      W::RR::CNAME.new(name: "cname.example.com.", ttl: 60, target: "host.example.com.")
    ]
    StubAuthoritative.new(zones: [
      StubAuthoritative::Zone.new(name: "example.com.", records: records, soa: soa, referrals: {})
    ])
  end

  def root_hints_for(stub)
    [I::NSCandidate.new(
      name: "a.root-servers.test.",
      addr: R::CLI::AddrPort.new(IPAddr.new("127.0.0.1").freeze, stub.ports["example.com."][:udp]),
      ttl: 3600, zone_cut: "."
    )]
  end

  # @return [Array(Fiber::Engine, Integer, Thread)]
  def start_fiber_engine(stub:, policy_snapshot: nil, control_socket: nil, control_token_file: nil,
    telemetry_db_path: nil, query_log: :blocked_only, refresh_interval: 0,
    policy_sources: nil, policy_allowlist: nil, policy_block_mode: nil)
    port = pick_ephemeral_port
    config = S::Config.new(
      {engine: "fiber"},
      listen_specs: [{transport: :udp, host: "127.0.0.1", port: port}].freeze,
      limits: S::LIMITS_V0,
      initial_snapshot: policy_snapshot || P.build(block_exact: ["blocked.example.com"]),
      root_hints: root_hints_for(stub).freeze,
      iterator_count: 1,
      workers_per_listener: 1,
      worker_local_size: 100,
      cache_max_entries: 100,
      refresh_interval: refresh_interval,
      log_level: :error,
      control_socket: control_socket,
      engine: "fiber",
      telemetry_db_path: telemetry_db_path,
      query_log: query_log,
      control_token_file: control_token_file,
      policy_sources: policy_sources,
      policy_allowlist: policy_allowlist,
      policy_block_mode: policy_block_mode
    )
    engine = F::Engine.new(config)
    thread = Thread.new { engine.start }
    wait_until { port_open_udp?(port) }
    sleep 0.2
    [engine, port, thread]
  end

  def stop_fiber_engine(engine, thread)
    engine&.stop
    begin
      thread&.join(5)
    rescue
      nil
    end
  end

  def ask(port, qname, qtype, timeout: 5)
    packet = build_query_packet(qname, qtype)
    s = UDPSocket.new
    s.send(packet, 0, "127.0.0.1", port)
    ready, = IO.select([s], nil, nil, timeout)
    return nil unless ready
    data, = s.recvfrom(4096)
    W.decode(data)
  ensure
    s&.close
  end

  def build_query_packet(qname, qtype, qd_count: 1)
    questions = if qd_count == 2
      [
        W::Question.new(qname: "a.example.com.", qtype: qtype, qclass: W::CLASS_IN),
        W::Question.new(qname: "b.example.com.", qtype: qtype, qclass: W::CLASS_IN)
      ]
    else
      [W::Question.new(qname: qname, qtype: qtype, qclass: W::CLASS_IN)]
    end
    msg = W::Message.new(
      header: W::Header.new(
        id: SecureRandom.random_number(0xFFFF), qr: 0, opcode: 0, aa: 0, tc: 0, rd: 1, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: questions.size, an_count: 0, ns_count: 0, ar_count: 0
      ),
      questions: questions.freeze,
      answers: [].freeze, authority: [].freeze, additional: [].freeze, edns: nil
    )
    W.encode(msg)
  end
end
