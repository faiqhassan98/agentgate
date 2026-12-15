#!/usr/bin/env bash
# audit-anchor.sh — export and verify the agentgate audit chain head.
#
# Usage:
#   audit-anchor.sh export-head <dest-dir>
#       Queries the DB for the current chain head, writes it as a timestamped
#       JSON file to <dest-dir>/audit-head-<timestamp>.json.
#       Exit 0 on success, 2 on config error, 3 if the export cannot complete.
#
#   audit-anchor.sh verify <head-file>
#       Verifies the full audit chain against the DB and checks the given head
#       file. Exit 0 = valid, 1 = chain/head mismatch, 2 = config error,
#       3 if verification cannot complete.
#
# Required env vars:
#   DATABASE_URL          — connection string for the gateway DB (read-only user)
#   GATEWAY_DIR           — path to the gateway package (default: same dir as this script/../packages/gateway)
#
# Optional:
#   AUDIT_HMAC_KEYS, AUDIT_HMAC_ACTIVE_KEY_ID — forwarded to the CLI tools

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATEWAY_DIR="${GATEWAY_DIR:-"${SCRIPT_DIR}/../packages/gateway"}"

usage() {
  echo "Usage: audit-anchor.sh export-head <dest-dir>" >&2
  echo "       audit-anchor.sh verify <head-file>" >&2
  exit 2
}

check_config() {
  if [[ -z "${DATABASE_URL:-}" ]]; then
    echo "ERROR: DATABASE_URL is not set" >&2
    exit 2
  fi
  if [[ ! -d "${GATEWAY_DIR}" ]]; then
    echo "ERROR: GATEWAY_DIR '${GATEWAY_DIR}' does not exist" >&2
    exit 2
  fi
}

cmd_export_head() {
  local dest_dir="${1:-}"
  if [[ -z "${dest_dir}" ]]; then
    echo "ERROR: export-head requires <dest-dir>" >&2
    usage
  fi

  check_config

  if [[ ! -d "${dest_dir}" ]]; then
    echo "ERROR: destination directory '${dest_dir}' does not exist" >&2
    exit 3
  fi

  local timestamp
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  local out_file="${dest_dir}/audit-head-${timestamp}.json"

  # Run export-head CLI; it writes to the given path.
  if ! (cd "${GATEWAY_DIR}" && npm run export-head -- --output "${out_file}") 2>&1; then
    echo "ERROR: export-head failed" >&2
    exit 3
  fi

  echo "Exported audit chain head to: ${out_file}"
}

cmd_verify() {
  local head_file="${1:-}"
  if [[ -z "${head_file}" ]]; then
    echo "ERROR: verify requires <head-file>" >&2
    usage
  fi

  check_config

  if [[ ! -f "${head_file}" ]]; then
    echo "ERROR: head file '${head_file}' does not exist" >&2
    exit 3
  fi

  # Run verify-chain CLI; exit codes from that tool map directly.
  # 0 = valid, 1 = chain/head mismatch, 2 = config error.
  local exit_code=0
  (cd "${GATEWAY_DIR}" && npm run verify-chain -- --head "${head_file}") || exit_code=$?

  if [[ "${exit_code}" -eq 0 ]]; then
    echo "Audit chain verified successfully against: ${head_file}"
  elif [[ "${exit_code}" -eq 1 ]]; then
    echo "ERROR: audit chain verification FAILED (chain/head mismatch)" >&2
  elif [[ "${exit_code}" -eq 2 ]]; then
    echo "ERROR: verify-chain config error" >&2
  else
    echo "ERROR: verify-chain could not complete (exit ${exit_code})" >&2
    exit 3
  fi

  exit "${exit_code}"
}

if [[ $# -lt 1 ]]; then
  usage
fi

case "${1}" in
  export-head)
    shift
    cmd_export_head "${1:-}"
    ;;
  verify)
    shift
    cmd_verify "${1:-}"
    ;;
  *)
    echo "ERROR: unknown subcommand '${1}'" >&2
    usage
    ;;
esac
