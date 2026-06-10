# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Engines
      module Ractor
        # Phase 3 (ADR-031): the implementation moved to Shared::TokenBucket so
        # the FiberEngine listener can reuse it. This constant remains as an
        # alias so existing RactorEngine references (Listener Ractor block,
        # tests) keep resolving. Requires shared/token_bucket to be loaded first.
        TokenBucket = Carbuncle::Resolver::Shared::TokenBucket
      end
    end
  end
end
