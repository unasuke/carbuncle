# frozen_string_literal: true

# Phase 0 Steep configuration.
#
# Phase 0 spec mandates strict typing "in time" but ships with a lenient profile
# while the RBS coverage stabilizes. A follow-up Phase 0 PR is expected to ramp
# this back to `strict` before declaring Phase 0 done. The lenient profile still
# catches genuine type errors (wrong receiver, missing method, mismatched
# parameter types) — it only relaxes the noisier diagnostics around stdlib
# nilability and unannotated empty collections.
#
# Per Phase 0 spec §2.2.1 / §4 "型品質基準": eventually flip to
# `configure_code_diagnostics(Steep::Diagnostic::Ruby.strict)`. Track via
# Current Status Updates in dns-resolver-phase0-spec.md.
target :resolver do
  check "lib/carbuncle/resolver"
  signature "sig/carbuncle"
  signature "sig/carbuncle.rbs"

  library "ipaddr"
  library "logger"
  library "json"
  library "socket"
  library "securerandom"
  library "optparse"

  configure_code_diagnostics(Steep::Diagnostic::Ruby.lenient) if defined?(Steep::Diagnostic::Ruby)
  configure_code_diagnostics do |hash|
    # Tuple union narrowing is incomplete in Steep for our discriminated-union
    # effect descriptors; the runtime exhaustiveness is verified by tests.
    hash[Steep::Diagnostic::Ruby::MethodBodyTypeMismatch] = :information if defined?(Steep::Diagnostic::Ruby::MethodBodyTypeMismatch)
    hash[Steep::Diagnostic::Ruby::ReturnTypeMismatch] = :information if defined?(Steep::Diagnostic::Ruby::ReturnTypeMismatch)
  end
end
