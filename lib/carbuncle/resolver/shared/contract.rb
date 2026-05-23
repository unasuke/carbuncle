# frozen_string_literal: true

module Carbuncle
  module Resolver
    module Shared
      # Phase 2 spec §6.1 / §4 (`control/`) / Q17 — IPC + Telemetry SQLite の
      # contract version。TelemetryDB の `meta.contract_version`、
      # Control Plane `engine_info` の `contract_version`、`control/openapi.yaml`
      # の `contract_version:` トップキーが本定数を参照する。
      #
      # Phase 2 で v1 として凍結。後方互換を破る変更が発生したら +1 し、
      # design doc §8.5 に互換マトリクスを追記する。
      module Contract
        VERSION = 1
      end
    end
  end
end
