# frozen_string_literal: true

# Test-only helpers for constructing well-formed Wire::Message instances and
# raw byte packets without typing out the full Data.define call sites every time.
module WireBuilder
  W = Carbuncle::Resolver::Pure::Wire

  module_function

  def query(qname:, qtype: W::TYPE[:A], qclass: W::CLASS_IN, id: 0x1234, rd: 1, edns: nil)
    questions = [W::Question.new(qname: qname, qtype: qtype, qclass: qclass)]
    W::Message.new(
      header: W::Header.new(
        id: id, qr: 0, opcode: 0, aa: 0, tc: 0, rd: rd, ra: 0,
        z: 0, ad: 0, cd: 0, rcode: 0,
        qd_count: 1, an_count: 0, ns_count: 0, ar_count: edns ? 1 : 0
      ),
      questions: questions.freeze,
      answers: [].freeze,
      authority: [].freeze,
      additional: [].freeze,
      edns: edns
    )
  end

  def response(query:, answers: [], authority: [], additional: [], rcode: 0, aa: 1)
    q = query.questions.first
    W::Message.new(
      header: W::Header.new(
        id: query.header.id, qr: 1, opcode: 0, aa: aa, tc: 0, rd: query.header.rd, ra: 1,
        z: 0, ad: 0, cd: 0, rcode: rcode,
        qd_count: 1, an_count: answers.length, ns_count: authority.length, ar_count: additional.length
      ),
      questions: [q].freeze,
      answers: answers.freeze,
      authority: authority.freeze,
      additional: additional.freeze,
      edns: nil
    )
  end
end
