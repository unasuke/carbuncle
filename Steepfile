# frozen_string_literal: true

# Phase 1.5 spec §6.8 — Steep configuration (transition toward strict).
#
# Phase 0 で lenient + 2 種 :information 降格で 0 errors を維持。
# Phase 1.5 で strict 化を試みた結果、現状で 249 errors (主に NoMethod /
# UnannotatedEmptyCollection / ArgumentTypeMismatch) を観測。これは Phase 1.5
# minimum スコープを超えるため、Steepfile 切替は **Phase 1.5 後続 PR** に
# 分割する:
#
#   PR 1: Pure 層 (~50 errors 想定) を strict 互換へ narrow 化
#   PR 2: Engines::Ractor 層 (~150 errors 想定) を strict 互換へ
#   PR 3: Reference / Shared 層 (~50 errors 想定) を strict 互換へ
#   PR 4: 本ファイルを strict に切替、:information 降格削除
#
# 各 PR で `rake steep` が green を維持する規律を守る。詳細は
# dns-resolver-phase1.5-spec.md §6.8 / Q15。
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
    hash[Steep::Diagnostic::Ruby::MethodBodyTypeMismatch] = :information if defined?(Steep::Diagnostic::Ruby::MethodBodyTypeMismatch)
    hash[Steep::Diagnostic::Ruby::ReturnTypeMismatch] = :information if defined?(Steep::Diagnostic::Ruby::ReturnTypeMismatch)
  end
end
