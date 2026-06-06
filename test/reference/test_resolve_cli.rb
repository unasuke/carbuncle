# frozen_string_literal: true

require "test_helper"
require "stub_authoritative"
require "smart_driver"
require "json"
require "stringio"

class TestResolveCLI < Minitest::Test
  W = Carbuncle::Resolver::Pure::Wire
  R = Carbuncle::Resolver::Reference
  RC = Carbuncle::Resolver::Reference::ResolveCLI

  # ---------- resolution via the shared SmartDriver (no network) ----------

  def test_resolve_qmin_on
    with_stub do |driver|
      query = RC.build_query("example.com.", W::TYPE[:A])
      response = driver.resolve(query, qname_minimization: true)
      assert_equal W::RCODE[:noerror], response.header.rcode
      a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
      assert_equal SmartDriverHarness::EXAMPLE_IP, a.addr.to_s
    end
  end

  def test_resolve_qmin_off
    with_stub do |driver|
      query = RC.build_query("sub.example.com.", W::TYPE[:A])
      response = driver.resolve(query, qname_minimization: false)
      assert_equal W::RCODE[:noerror], response.header.rcode
      a = response.answers.find { |rr| rr.is_a?(W::RR::A) }
      assert_equal SmartDriverHarness::SUB_IP, a.addr.to_s
    end
  end

  # ---------- text formatter ----------

  def test_format_text_answer_chain
    query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
    response = WireBuilder.response(
      query: query,
      answers: [
        W::RR::CNAME.new(name: "example.com.", ttl: 60, target: "foo.example.net."),
        W::RR::A.new(name: "foo.example.net.", ttl: 30, addr: IPAddr.new("1.2.3.4"))
      ]
    )
    text = RC.format_text(query, response)
    assert_includes text, ";; status: NOERROR"
    assert_includes text, ";; QUESTION SECTION:"
    assert_includes text, ";example.com.\tIN\tA"
    assert_includes text, ";; ANSWER SECTION:"
    assert_includes text, "example.com.\t60\tCNAME\tfoo.example.net."
    assert_includes text, "foo.example.net.\t30\tA\t1.2.3.4"
  end

  def test_format_text_empty_answer_omits_heading
    query = WireBuilder.query(qname: "nx.example.com.", qtype: W::TYPE[:A])
    soa = W::RR::SOA.new(
      name: "example.com.", ttl: 300, mname: "ns.example.com.", rname: "admin.example.com.",
      serial: 1, refresh: 3600, retry: 600, expire: 1209600, minimum: 300
    )
    response = WireBuilder.response(query: query, authority: [soa], rcode: W::RCODE[:nxdomain])
    text = RC.format_text(query, response)
    assert_includes text, ";; status: NXDOMAIN"
    refute_includes text, ";; ANSWER SECTION:"
    assert_includes text, ";; AUTHORITY SECTION:"
    assert_includes text,
      "example.com.\t300\tSOA\tns.example.com. admin.example.com. 1 3600 600 1209600 300"
  end

  def test_format_text_unknown_type
    query = WireBuilder.query(qname: "x.example.com.", qtype: 65)
    response = WireBuilder.response(
      query: query,
      answers: [W::RR::Unknown.new(name: "x.example.com.", ttl: 10, type: 65, rdata: "\xDE\xAD\xBE\xEF".b)]
    )
    text = RC.format_text(query, response)
    assert_includes text, ";x.example.com.\tIN\tTYPE65"
    assert_includes text, "x.example.com.\t10\tTYPE65\tdeadbeef"
  end

  def test_format_text_txt_quotes_strings
    query = WireBuilder.query(qname: "t.example.com.", qtype: W::TYPE[:TXT])
    response = WireBuilder.response(
      query: query,
      answers: [W::RR::TXT.new(name: "t.example.com.", ttl: 10, strings: ["v=spf1", "all"])]
    )
    text = RC.format_text(query, response)
    assert_includes text, "t.example.com.\t10\tTXT\t\"v=spf1\" \"all\""
  end

  # ---------- json formatter ----------

  def test_format_json_structure
    query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:A])
    response = WireBuilder.response(
      query: query,
      answers: [W::RR::A.new(name: "example.com.", ttl: 60, addr: IPAddr.new("1.2.3.4"))]
    )
    json = JSON.parse(RC.format_json(query, response))
    assert_equal "NOERROR", json["status"]
    assert_equal({"name" => "example.com.", "type" => "A"}, json["question"])
    assert_equal 1, json["answers"].length
    answer = json["answers"].first
    assert_equal "example.com.", answer["name"]
    assert_equal 60, answer["ttl"]
    assert_equal "A", answer["type"]
    assert_equal "1.2.3.4", answer["data"]
    assert_empty json["authority"]
  end

  def test_format_json_structured_data
    query = WireBuilder.query(qname: "example.com.", qtype: W::TYPE[:MX])
    response = WireBuilder.response(
      query: query,
      answers: [
        W::RR::MX.new(name: "example.com.", ttl: 60, preference: 10, exchange: "mail.example.com."),
        W::RR::SRV.new(name: "_x._tcp.example.com.", ttl: 60, priority: 1, weight: 5, port: 443, target: "svc.example.com.")
      ]
    )
    json = JSON.parse(RC.format_json(query, response))
    mx = json["answers"][0]
    assert_equal "MX", mx["type"]
    assert_equal({"preference" => 10, "exchange" => "mail.example.com."}, mx["data"])
    srv = json["answers"][1]
    assert_equal({"priority" => 1, "weight" => 5, "port" => 443, "target" => "svc.example.com."}, srv["data"])
  end

  def test_format_json_unknown_type_is_numeric
    query = WireBuilder.query(qname: "x.example.com.", qtype: 65)
    response = WireBuilder.response(
      query: query,
      answers: [W::RR::Unknown.new(name: "x.example.com.", ttl: 10, type: 65, rdata: "\xDE\xAD".b)]
    )
    json = JSON.parse(RC.format_json(query, response))
    assert_equal 65, json["question"]["type"]
    assert_equal 65, json["answers"][0]["type"]
    assert_equal "dead", json["answers"][0]["data"]
  end

  # ---------- option parsing ----------

  def test_parse_basic
    options = RC.parse(["example.com", "--root-hints", "/tmp/named.root"])
    assert_equal "example.com", options.name
    assert_equal "A", options.type
    assert_equal "/tmp/named.root", options.root_hints
    assert_equal true, options.qmin
    assert_equal false, options.json
  end

  def test_parse_no_qmin_and_json
    options = RC.parse(["example.com", "--no-qmin", "--json"])
    assert_equal false, options.qmin
    assert_equal true, options.json
  end

  def test_parse_requires_exactly_one_name
    assert_raises(OptionParser::ParseError) { RC.parse([], err: StringIO.new) }
    assert_raises(OptionParser::ParseError) { RC.parse(%w[a.com b.com], err: StringIO.new) }
  end

  def test_normalize_name_appends_root_dot
    assert_equal "www.example.com.", RC.normalize_name("www.example.com")
    assert_equal "www.example.com.", RC.normalize_name("www.example.com.")
  end

  def test_parse_type_accepts_names_and_numbers
    assert_equal W::TYPE[:AAAA], RC.parse_type("AAAA")
    assert_equal W::TYPE[:AAAA], RC.parse_type("aaaa")
    assert_equal 65, RC.parse_type("65")
    assert_equal 65, RC.parse_type("TYPE65")
    assert_raises(ArgumentError) { RC.parse_type("BOGUS") }
  end

  private

  def with_stub
    stub = SmartDriverHarness.build_stub
    stub.start
    driver = SmartDriverHarness.build_driver(stub: stub)
    yield driver
  ensure
    stub&.stop
  end
end
