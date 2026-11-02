# frozen_string_literal: true

require_relative "carbuncle/version"

module Carbuncle
  class Error < StandardError; end

  module Resolver
    module Pure
      module Wire
      end

      module Iterative
      end

      module Policy
      end

      module Cache
      end

      module Doh
      end
    end

    module Shared
    end

    module Reference
    end

    module Engines
      module Ractor
      end

      module Fiber
      end
    end
  end
end

require_relative "carbuncle/resolver/shared/limits"
require_relative "carbuncle/resolver/shared/json_logger"
require_relative "carbuncle/resolver/shared/contract"
require_relative "carbuncle/resolver/shared/telemetry_db"
require_relative "carbuncle/resolver/shared/telemetry_summary"
require_relative "carbuncle/resolver/shared/telemetry_writer"
require_relative "carbuncle/resolver/shared/token_bucket"
require_relative "carbuncle/resolver/shared/cache_write"
require_relative "carbuncle/resolver/shared/control_plane"
require_relative "carbuncle/resolver/shared/policy_refresh"
require_relative "carbuncle/resolver/shared/tls"
require_relative "carbuncle/resolver/pure/wire/message"
require_relative "carbuncle/resolver/pure/wire/edns"
require_relative "carbuncle/resolver/pure/wire/dnssec_rr"
require_relative "carbuncle/resolver/pure/wire/codec"
require_relative "carbuncle/resolver/pure/wire/rr_type"
require_relative "carbuncle/resolver/pure/wire/truncation"
require_relative "carbuncle/resolver/pure/doh"
require_relative "carbuncle/resolver/pure/forwarding/forwarder"
require_relative "carbuncle/resolver/shared/forwarder_pool"
require_relative "carbuncle/resolver/pure/cache/entry"
require_relative "carbuncle/resolver/pure/cache/lru"
require_relative "carbuncle/resolver/pure/cache/delegation"
require_relative "carbuncle/resolver/pure/dnssec/validator"
require_relative "carbuncle/resolver/pure/dnssec/trust_anchor"
require_relative "carbuncle/resolver/pure/dnssec/ede"
require_relative "carbuncle/resolver/pure/dnssec/denial"
require_relative "carbuncle/resolver/pure/dnssec/chain"
require_relative "carbuncle/resolver/pure/dnssec/managed_keys"
require_relative "carbuncle/resolver/pure/dnssec/aggressive_cache"
require_relative "carbuncle/resolver/pure/dnssec/bad_cache"
require_relative "carbuncle/resolver/pure/dnssec/response"
require_relative "carbuncle/resolver/shared/dnssec_validation"
require_relative "carbuncle/resolver/pure/policy/loader"
require_relative "carbuncle/resolver/pure/policy/matcher"
require_relative "carbuncle/resolver/pure/policy/fetcher"
require_relative "carbuncle/resolver/pure/iterative/delegation"
require_relative "carbuncle/resolver/pure/iterative/state_machine"
require_relative "carbuncle/resolver/pure/local_zones"
require_relative "carbuncle/resolver/pure/adot"
require_relative "carbuncle/resolver/reference/sync_driver"
require_relative "carbuncle/resolver/reference/cli"
require_relative "carbuncle/resolver/reference/resolve_cli"
require_relative "carbuncle/resolver/engines/base"
require_relative "carbuncle/resolver/engines/ractor/messages"
require_relative "carbuncle/resolver/engines/ractor/token_bucket"
require_relative "carbuncle/resolver/engines/ractor/telemetry_ractor"
require_relative "carbuncle/resolver/engines/ractor/fetch_limiter"
require_relative "carbuncle/resolver/engines/ractor/worker_local_cache"
require_relative "carbuncle/resolver/engines/ractor/cache_ractor"
require_relative "carbuncle/resolver/engines/ractor/policy_gate_ractor"
require_relative "carbuncle/resolver/engines/ractor/validator_pool"
require_relative "carbuncle/resolver/engines/ractor/iterator"
require_relative "carbuncle/resolver/engines/ractor/listener"
require_relative "carbuncle/resolver/engines/ractor/supervisor"
require_relative "carbuncle/resolver/engines/ractor/control_plane_ractor"
require_relative "carbuncle/resolver/engines/ractor/engine"
require_relative "carbuncle/resolver/engines/fiber/cache"
require_relative "carbuncle/resolver/engines/fiber/telemetry"
require_relative "carbuncle/resolver/engines/fiber/dot_pool"
require_relative "carbuncle/resolver/engines/fiber/fetch_limiter"
require_relative "carbuncle/resolver/engines/fiber/adot_state_store"
require_relative "carbuncle/resolver/engines/fiber/adot"
require_relative "carbuncle/resolver/engines/fiber/iterator"
require_relative "carbuncle/resolver/engines/fiber/listener_support"
require_relative "carbuncle/resolver/engines/fiber/listener"
require_relative "carbuncle/resolver/engines/fiber/doh_listener"
require_relative "carbuncle/resolver/engines/fiber/control_plane"
require_relative "carbuncle/resolver/engines/fiber/engine"
require_relative "carbuncle/resolver/shared/config"
