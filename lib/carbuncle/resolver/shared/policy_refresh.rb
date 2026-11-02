# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Phase 3 (ADR-032) — blocklist/allowlist refresh by re-reading the local
      # files and rebuilding a Pure::Policy::Snapshot. Shared by both engines:
      # the RactorEngine drives it from the PolicyGateRactor (sending the new
      # snapshot to Iterators), the FiberEngine swaps its single snapshot ref.
      #
      # Scope: **local files only**. URL fetching (Pure::Policy::Fetcher /
      # FetchCache / ETag) is deferred to Phase 4+. `sources` / `allowlist` /
      # `block_mode` are exactly the inputs Pure::Policy.load already accepts,
      # carried on the Config so a refresh can replay the load.
      #
      # All-or-nothing: Pure::Policy.load reads every source then builds one
      # Snapshot, so a mid-read failure (e.g. a deleted blocklist file) raises
      # before any new Snapshot exists. On failure we keep `prior` and log
      # policy.reload_failed — the resolver keeps serving the last good policy.
      module PolicyRefresh
        module_function

        # @param sources [Array<Hash>] [{type: Symbol, path: String}, ...]
        # @param allowlist [Hash, nil] {path: String} or nil
        # @param block_mode [Symbol] :nxdomain | :null | :refused
        # @param prior [Pure::Policy::Snapshot] snapshot to keep on failure
        # @param logger [#warn, #info, nil]
        # @return [Pure::Policy::Snapshot] the freshly loaded snapshot, or
        #   `prior` when sources are absent or a load error occurred
        # @param max_file_bytes [Integer, nil] limits.policy_max_file_bytes
        def reload(sources:, allowlist:, block_mode:, prior:, logger: nil, max_file_bytes: nil)
          return prior if sources.nil?
          snapshot = Carbuncle::Resolver::Pure::Policy.load(
            sources: sources, allowlist: allowlist, block_mode: block_mode, logger: logger,
            max_file_bytes: max_file_bytes
          )
          logger&.info("policy.reloaded", sources: sources.size, version: snapshot.version)
          snapshot
        rescue => e
          logger&.warn("policy.reload_failed", error: e.class.name, message: e.message)
          prior
        end
      end
    end
  end
end
