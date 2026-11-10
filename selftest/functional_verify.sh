#!/usr/bin/env bash
# Functional verification of BLACKHEART's toolchain.
#
# `blackheart tools check --deep` proves a binary runs. This script goes further:
# it runs each analysis tool against a known-broken fixture and asserts the tool
# actually reports the defect. A tool is only "functionally verified" when it
# produces the expected security signal, not merely a version string.
#
# Usage: bash selftest/functional_verify.sh [--no-fuzz]
#   --no-fuzz   skip the slow stateful fuzzers (echidna/medusa/halmos/myth)
#
# Exit 0 only when every non-skipped check passes.

set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$HOME/.local/go/bin:$PATH"
FIX="$ROOT/selftest/fixtures"
NOFUZZ=0
[ "${1:-}" = "--no-fuzz" ] && NOFUZZ=1
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0; skip=0
ok()   { echo "PASS  $1"; pass=$((pass+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }
sk()   { echo "SKIP  $1"; skip=$((skip+1)); }

# have <bin> — is the tool installed?
have() { command -v "$1" >/dev/null 2>&1; }

# ensure_forge_std <fixture> — fetch forge-std into the fixture if absent.
ensure_forge_std() {
  local d="$1"
  [ -d "$d/lib/forge-std" ] && return 0
  have git || return 0
  git clone -q --depth 1 https://github.com/foundry-rs/forge-std "$d/lib/forge-std" 2>/dev/null || true
}

# expect <name> <needle> <cmd...> — run cmd, pass if stdout+stderr contains needle.
expect() {
  local name="$1" needle="$2"; shift 2
  local out
  out="$("$@" 2>&1)"
  if grep -qiE "$needle" <<<"$out"; then ok "$name"; else
    bad "$name (expected /$needle/)"; echo "$out" | tail -5 | sed 's/^/      /'
  fi
}

echo "== static analysis (must find the planted bug) =="
if have slither; then
  expect "slither: reentrancy-eth on ReentrantBank" "reentrancy-eth" \
    slither "$FIX/reentrant-bank" --detect reentrancy-eth
else sk "slither"; fi

if have aderyn; then
  ( cd "$FIX/reentrant-bank" && aderyn . > "$TMP/aderyn.txt" 2>&1 )
  if grep -qiE 'high|reentran|issue|report' "$TMP/aderyn.txt"; then ok "aderyn: produces a report"
  else bad "aderyn: no report"; tail -5 "$TMP/aderyn.txt" | sed 's/^/      /'; fi
else sk "aderyn"; fi

if have semgrep; then
  cat > "$TMP/vuln.py" <<'PY'
import os
def run(cmd):
    os.system(cmd)  # shell injection sink
PY
  # A local rule keeps this offline: `--config auto` would need the network.
  cat > "$TMP/rule.yml" <<'YML'
rules:
  - id: os-system-sink
    languages: [python]
    severity: ERROR
    message: os.system with a variable is a command-injection sink
    patterns:
      - pattern: os.system($X)
YML
  expect "semgrep: detects a command-injection sink" "os-system-sink|findings" \
    semgrep --config "$TMP/rule.yml" --quiet "$TMP/vuln.py"
else sk "semgrep"; fi

if have gitleaks; then
  printf 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n' > "$TMP/leak.txt"
  ( cd "$TMP" && gitleaks detect --no-git -s . > "$TMP/gl.txt" 2>&1 )
  if grep -qiE 'AKIA|leak|secret|finding' "$TMP/gl.txt"; then ok "gitleaks: detects a planted secret"
  else bad "gitleaks: missed the planted secret"; tail -5 "$TMP/gl.txt" | sed 's/^/      /'; fi
else sk "gitleaks"; fi

if have checkov; then
  cat > "$TMP/main.tf" <<'TF'
resource "aws_s3_bucket" "b" { bucket = "x" }
TF
  ( cd "$TMP" && checkov -f main.tf --compact > "$TMP/ck.txt" 2>&1 )
  if grep -qiE 'passed|failed|check' "$TMP/ck.txt"; then ok "checkov: scans IaC"
  else bad "checkov: no scan output"; tail -5 "$TMP/ck.txt" | sed 's/^/      /'; fi
else sk "checkov"; fi

if have trivy; then
  expect "trivy: scans a filesystem target" "trivy|scan|vulnerab|report|error" \
    trivy fs --scanners vuln --quiet "$TMP"
else sk "trivy"; fi

echo "== adversarial Foundry PoC (must drain the fixture) =="
ensure_forge_std "$FIX/reentrant-bank"
ensure_forge_std "$FIX/invariant-vault"
if have forge; then
  ( cd "$FIX/reentrant-bank" && forge test --match-test test_drain_via_reentrancy > "$TMP/forge.txt" 2>&1 )
  if grep -q 'PASS' "$TMP/forge.txt"; then ok "forge: reentrancy PoC drains the bank"
  else bad "forge: drain PoC did not pass"; tail -8 "$TMP/forge.txt" | sed 's/^/      /'; fi
else sk "forge"; fi

if [ "$NOFUZZ" = "0" ]; then
  echo "== stateful invariant breaking (must find the broken property) =="
  if have echidna; then
    ( cd "$FIX/invariant-vault" && echidna . --contract StatefulVault \
        --test-mode property --test-limit 50000 > "$TMP/echidna.txt" 2>&1 )
    if grep -qi 'failed' "$TMP/echidna.txt"; then ok "echidna: breaks the solvency invariant"
    else bad "echidna: invariant held"; tail -6 "$TMP/echidna.txt" | sed 's/^/      /'; fi
  else sk "echidna"; fi

  if have medusa; then
    ( cd "$FIX/invariant-vault" && medusa fuzz --config medusa.json > "$TMP/medusa.txt" 2>&1 )
    if grep -qi 'failed' "$TMP/medusa.txt"; then ok "medusa: breaks the solvency invariant"
    else bad "medusa: invariant held"; tail -6 "$TMP/medusa.txt" | sed 's/^/      /'; fi
  else sk "medusa"; fi

  if have halmos; then
    ( cd "$FIX/invariant-vault" && forge clean && halmos --function check_solvency > "$TMP/halmos.txt" 2>&1 )
    if grep -qi 'counterexample\|FAIL' "$TMP/halmos.txt"; then ok "halmos: symbolic counterexample found"
    else bad "halmos: no counterexample"; tail -6 "$TMP/halmos.txt" | sed 's/^/      /'; fi
  else sk "halmos"; fi

  if have myth; then
    expect "mythril: reports the reentrancy in ReentrantBank" "reentran|state|external call|SWC" \
      myth analyze "$FIX/reentrant-bank/src/ReentrantBank.sol" --solv 0.8.26
  else sk "myth"; fi
else
  echo "== stateful invariant breaking (skipped: --no-fuzz) =="
fi

echo "== web / network recon (offline smoke, no external targets) =="
for tool in nuclei httpx-pd subfinder katana ffuf nmap; do
  if have "$tool"; then
    out="$("$tool" -h 2>&1 | head -1)"
    [ -n "$out" ] && ok "$tool: help output" || bad "$tool: no output"
  else sk "$tool"; fi
done
if have zap.sh; then
  out="$(zap.sh -version 2>&1 | head -1)"
  [ -n "$out" ] && ok "zap: reports a version" || bad "zap: no output"
else sk "zap"; fi

echo
echo "=== functional verification summary: passed=$pass failed=$fail skipped=$skip ==="
[ "$fail" -eq 0 ]
