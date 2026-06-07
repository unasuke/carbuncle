# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      Limits = Data.define(
        :max_depth,
        :max_cname_chain,
        :sidequery_budget,
        :max_out_of_bailiwick_target,
        :target_fetch_policy,
        :max_response_bytes_no_edns,
        :max_response_bytes_edns,
        :max_rrs_per_message,
        :negative_max_ttl,
        :positive_max_ttl,
        :dnssec_max_sig_verify,
        :dnssec_max_key_try,
        :nsec3_max_iterations,
        :per_client_qps,
        :per_client_burst,
        :per_ns_inflight,
        :upstream_timeout_ms,
        :total_resolve_timeout_ms
      )

      LIMITS_V0 = Limits.new(
        max_depth: 30,
        max_cname_chain: 11,
        sidequery_budget: 32,
        max_out_of_bailiwick_target: 12,
        target_fetch_policy: [3, 2, 1, 0, 0].freeze,
        max_response_bytes_no_edns: 512,
        max_response_bytes_edns: 4096,
        max_rrs_per_message: 64,
        negative_max_ttl: 3600,
        positive_max_ttl: 86400,
        dnssec_max_sig_verify: 32,
        dnssec_max_key_try: 4,
        nsec3_max_iterations: 150,
        per_client_qps: 200,
        per_client_burst: 400,
        per_ns_inflight: 4,
        upstream_timeout_ms: 1500,
        # Deep cross-zone CNAME chains to glueless out-of-bailiwick NS (e.g.
        # global.console.aws.amazon.com: 7 hops, ~70 upstream queries since each
        # hop re-walks from root without delegation caching) take ~8s under QMIN.
        # 5s cut them off before :done, so the answer was never cached and they
        # stayed permanently unresolvable. Raised to 15s as a stopgap until
        # delegation/NS caching lands (see .claude/plans/delegation-cache.md).
        total_resolve_timeout_ms: 15000
      ).freeze
    end
  end
end
