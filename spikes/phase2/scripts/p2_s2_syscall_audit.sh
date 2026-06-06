#!/usr/bin/env bash
# Spike P2-S2: collect SECCOMP denials for a sandboxed systemd unit and map the
# blocked syscall numbers to names, so they can be added to SystemCallFilter=.
#
# Run on the target (Raspberry Pi / aarch64) AFTER exercising the resolver's full
# workload (see ../p2_s2.md step 2). Tries the auditd path (ausearch/ausyscall,
# the route spec §2.8 names) first, then falls back to the kernel audit log in
# journald/dmesg for minimal hosts without auditd.
#
# Usage: sudo ./p2_s2_syscall_audit.sh [unit] [since]
#   unit  systemd unit name        (default: carbuncle-resolver)
#   since journalctl --since value (default: "15 min ago")
set -euo pipefail

UNIT="${1:-carbuncle-resolver}"
SINCE="${2:-15 min ago}"
ARCH="$(uname -m)"

echo "== P2-S2 syscall audit =="
echo "unit=${UNIT}  arch=${ARCH}  since=${SINCE}"
echo

map_syscall() {
  # $1 = decimal syscall number; print "<nr> <name>" using ausyscall when present.
  local nr="$1" name="?"
  if command -v ausyscall >/dev/null 2>&1; then
    name="$(ausyscall "${ARCH}" "${nr}" 2>/dev/null || ausyscall "${nr}" 2>/dev/null || echo '?')"
  fi
  printf '  syscall=%-5s name=%s\n' "${nr}" "${name}"
}

found=0

# --- Path A: auditd (ausearch). This is the auditctl/auditd route in spec §2.8. ---
if command -v ausearch >/dev/null 2>&1; then
  echo "[A] ausearch -m SECCOMP (auditd):"
  # ausearch prints "syscall=NN" fields; pull the distinct numbers.
  if nums="$(ausearch -m SECCOMP -ts recent 2>/dev/null \
      | grep -oE 'syscall=[0-9]+' | cut -d= -f2 | sort -un)"; then
    if [ -n "${nums}" ]; then
      while read -r nr; do map_syscall "${nr}"; found=1; done <<<"${nums}"
    fi
  fi
  [ "${found}" -eq 0 ] && echo "  (no SECCOMP records via ausearch)"
  echo
else
  echo "[A] ausearch not installed (no auditd) — skipping; using journald/dmesg."
  echo
fi

# --- Path B: kernel audit messages in journald (works without auditd). ---
echo "[B] journalctl SECCOMP audit (kernel):"
nums_b="$(journalctl -k --since "${SINCE}" 2>/dev/null \
  | grep -iE 'SECCOMP' | grep -oE 'syscall=[0-9]+' | cut -d= -f2 | sort -un || true)"
# Also catch unit-scoped seccomp messages systemd logs at start.
nums_u="$(journalctl -u "${UNIT}" --since "${SINCE}" 2>/dev/null \
  | grep -iE 'seccomp|SystemCallFilter' | grep -oE 'syscall=[0-9]+' | cut -d= -f2 | sort -un || true)"
nums_all="$(printf '%s\n%s\n' "${nums_b}" "${nums_u}" | grep -E '^[0-9]+$' | sort -un || true)"
if [ -n "${nums_all}" ]; then
  while read -r nr; do map_syscall "${nr}"; found=1; done <<<"${nums_all}"
else
  echo "  (no SECCOMP audit records in journald/dmesg)"
fi
echo

if [ "${found}" -eq 0 ]; then
  echo "RESULT: no SECCOMP denials observed — @system-service appears sufficient."
  echo "        (Confirm the workload actually ran: see ../p2_s2.md step 2.)"
else
  echo "RESULT: add the syscall name(s) above to a second SystemCallFilter= line"
  echo "        in ${UNIT}.service (keep @system-service), reload, and re-run."
fi
