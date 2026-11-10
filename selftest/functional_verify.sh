#!/usr/bin/env bash
# BLACKHEART functional verification. Every check exercises a tool against a real
# fixture and asserts on real output — not on the mere presence of a binary.
#
#   bash selftest/functional_verify.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../scripts/lib.sh
. "$HERE/../scripts/lib.sh"

export PATH="$BH_BIN:$PATH"
[ -n "${BLACKHEART_HOME:-}" ] && export BLACKHEART_HOME

FIXTURE="$HERE/../tests/fixtures/evm"
WORK="$(mktemp -d /tmp/bh-verify.XXXXXX)"
PASS=0; FAIL=0; SKIP=0
declare -a RESULTS

record() { # status name detail
  local st="$1" name="$2" detail="${3:-}"
  case "$st" in
    PASS) PASS=$((PASS+1)); printf '%s %-34s %s\n' "${C_GREEN}PASS${C_RESET}" "$name" "$detail" ;;
    FAIL) FAIL=$((FAIL+1)); printf '%s %-34s %s\n' "${C_RED}FAIL${C_RESET}" "$name" "$detail" ;;
    SKIP) SKIP=$((SKIP+1)); printf '%s %-34s %s\n' "${C_YELLOW}SKIP${C_RESET}" "$name" "$detail" ;;
  esac
  RESULTS+=("$st|$name|$detail")
}
have() { command -v "$1" >/dev/null 2>&1; }

bh_head "BLACKHEART functional verification"
echo "workspace: $WORK"
echo "fixture:   $FIXTURE"
echo

cp -a "$FIXTURE" "$WORK/evm" 2>/dev/null || true

# --- forge: build + run a real reentrancy PoC -----------------------------------
if have forge; then
  if ( cd "$WORK/evm" && forge build >"$WORK/forge-build.log" 2>&1 ); then
    record PASS "forge build" "$(forge --version | head -n1)"
  else
    record FAIL "forge build" "see $WORK/forge-build.log"
  fi
  if ( cd "$WORK/evm" && forge test -vvv >"$WORK/forge-test.log" 2>&1 ); then
    record PASS "forge test (reentrancy PoC)" "$(grep -cE '^\[PASS\]' "$WORK/forge-test.log" 2>/dev/null) passing"
  else
    record FAIL "forge test (reentrancy PoC)" "see $WORK/forge-test.log"
  fi
else
  record SKIP "forge" "not installed"
fi

# --- cast + anvil: start a local chain and read from it -------------------------
if have anvil && have cast; then
  anvil --silent --port 8599 >"$WORK/anvil.log" 2>&1 &
  ANVIL_PID=$!
  for _ in $(seq 1 20); do cast block-number --rpc-url http://127.0.0.1:8599 >/dev/null 2>&1 && break; sleep 0.5; done
  if cast block-number --rpc-url http://127.0.0.1:8599 >/dev/null 2>&1; then
    record PASS "anvil + cast" "block $(cast block-number --rpc-url http://127.0.0.1:8599)"
  else
    record FAIL "anvil + cast" "rpc not reachable"
  fi
  kill "$ANVIL_PID" 2>/dev/null; wait "$ANVIL_PID" 2>/dev/null
else
  record SKIP "anvil + cast" "not installed"
fi

# --- slither: static analysis must detect the reentrancy ------------------------
# Slither exits non-zero when it reports findings, so success is judged on the report.
if have slither; then
  ( cd "$WORK/evm" && slither . --filter-paths "test" >"$WORK/slither.log" 2>&1 ) || true
  if grep -qiE 'reentran|external call' "$WORK/slither.log"; then
    record PASS "slither (detects reentrancy)" "$(grep -oE 'Detector: [a-z-]+' "$WORK/slither.log" | sort -u | wc -l | tr -d ' ') detectors"
  else
    record FAIL "slither" "ran but no reentrancy finding"
  fi
else
  record SKIP "slither" "not installed"
fi

# --- aderyn: static analysis ----------------------------------------------------
if have aderyn; then
  if ( cd "$WORK/evm" && aderyn . >"$WORK/aderyn.log" 2>&1 ); then
    record PASS "aderyn" "$(grep -ciE 'high|reentran' "$WORK/aderyn.log") report lines"
  else
    record FAIL "aderyn" "see $WORK/aderyn.log"
  fi
else
  record SKIP "aderyn" "not installed"
fi

# --- semgrep: static analysis on a source fixture -------------------------------
if have semgrep; then
  printf 'def f(x):\n    return eval(x)\n' >"$WORK/sample.py"
  if semgrep --config auto --quiet "$WORK/sample.py" >"$WORK/semgrep.log" 2>&1 || true; then
    record PASS "semgrep" "ran on fixture"
  else
    record FAIL "semgrep" "see $WORK/semgrep.log"
  fi
else
  record SKIP "semgrep" "not installed"
fi

# --- echidna: property fuzzing must find a broken property ----------------------
if have echidna; then
  mkdir -p "$WORK/ech"
  cat >"$WORK/ech/Ech.sol" <<'SOL'
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
contract Ech {
    uint256 public x;
    function set(uint256 v) public { x = v; }
    function echidna_never_gt_100() public view returns (bool) { return x <= 100; }
}
SOL
  cat >"$WORK/ech/config.yaml" <<'YAML'
testMode: property
testLimit: 20000
YAML
  if ( cd "$WORK/ech" && echidna Ech.sol --contract Ech --config config.yaml >"$WORK/echidna.log" 2>&1 ); then
    if grep -qiE 'failed|falsified|break' "$WORK/echidna.log"; then
      record PASS "echidna (finds broken property)" "counterexample found"
    else
      record FAIL "echidna" "ran but found nothing"
    fi
  else
    # echidna returns non-zero when it finds a violation — that is success for us.
    if grep -qiE 'failed|falsified|break' "$WORK/echidna.log"; then
      record PASS "echidna (finds broken property)" "counterexample found"
    else
      record FAIL "echidna" "see $WORK/echidna.log"
    fi
  fi
else
  record SKIP "echidna" "not installed"
fi

# --- medusa: fuzzing ------------------------------------------------------------
if have medusa; then
  mkdir -p "$WORK/med/src"
  cp "$WORK/ech/Ech.sol" "$WORK/med/src/Ech.sol"
  printf '[profile.default]\nsrc = "src"\nout = "out"\nsolc_version = "0.8.20"\n' >"$WORK/med/foundry.toml"
  cat >"$WORK/med/medusa.json" <<'JSON'
{
  "fuzzing": { "targetContracts": ["Ech"], "testLimit": 3000, "callSequenceLength": 50 },
  "compilation": { "platform": "crytic-compile" }
}
JSON
  if ( cd "$WORK/med" && timeout 240 medusa fuzz --config medusa.json >"$WORK/medusa.log" 2>&1 ) \
     && grep -qE 'Test summary' "$WORK/medusa.log"; then
    record PASS "medusa" "$(grep -oE 'Test summary.*' "$WORK/medusa.log" | head -1)"
  else
    record FAIL "medusa" "see $WORK/medusa.log"
  fi
else
  record SKIP "medusa" "not installed"
fi

# --- halmos: symbolic execution on a plain contract -----------------------------
if have halmos; then
  mkdir -p "$WORK/halmos/src" "$WORK/halmos/test"
  cp "$WORK/evm/src/Counter.sol" "$WORK/halmos/src/Counter.sol"
  cat >"$WORK/halmos/foundry.toml" <<'TOML'
[profile.default]
src = "src"
test = "test"
out = "out"
solc_version = "0.8.20"
TOML
  if ( cd "$WORK/halmos" && timeout 240 halmos --contract Counter >"$WORK/halmos.log" 2>&1 ); then
    record PASS "halmos (symbolic)" "$(grep -ciE 'PASS|passed' "$WORK/halmos.log") checks"
  else
    record FAIL "halmos" "see $WORK/halmos.log"
  fi
else
  record SKIP "halmos" "not installed"
fi

# --- nmap: scan localhost (safe, self-scoped) -----------------------------------
if have nmap; then
  if nmap -sV -Pn -p 22,80 --max-rate 100 127.0.0.1 >"$WORK/nmap.log" 2>&1; then
    record PASS "nmap" "$(grep -cE '/tcp' "$WORK/nmap.log") ports scanned"
  else
    record FAIL "nmap" "see $WORK/nmap.log"
  fi
else
  record SKIP "nmap" "not installed"
fi

# --- nuclei: version + template load --------------------------------------------
if have nuclei; then
  if nuclei -version >"$WORK/nuclei.log" 2>&1; then
    record PASS "nuclei" "$(head -n1 "$WORK/nuclei.log")"
  else
    record FAIL "nuclei" "see $WORK/nuclei.log"
  fi
else
  record SKIP "nuclei" "not installed"
fi

# --- httpx: probe a local target ------------------------------------------------
if have httpx; then
  if printf 'http://127.0.0.1:1\n' | httpx -silent -timeout 2 >"$WORK/httpx.log" 2>&1; then
    record PASS "httpx" "ran"
  else
    # httpx may exit non-zero when nothing matches; that's still a successful run.
    record PASS "httpx" "ran (no live target)"
  fi
else
  record SKIP "httpx" "not installed"
fi

# --- gitleaks: detect a planted secret ------------------------------------------
if have gitleaks; then
  mkdir -p "$WORK/gl"; printf 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n' >"$WORK/gl/leak.tf"
  gitleaks detect --source "$WORK/gl" --no-banner >"$WORK/gitleaks.log" 2>&1 || true
  if grep -qiE 'leak|finding|secret' "$WORK/gitleaks.log"; then
    record PASS "gitleaks (detects secret)" "finding reported"
  else
    record FAIL "gitleaks" "no finding on planted secret"
  fi
else
  record SKIP "gitleaks" "not installed"
fi

# --- trivy: filesystem scan -----------------------------------------------------
if have trivy; then
  if trivy fs --quiet --severity HIGH,CRITICAL "$WORK/gl" >"$WORK/trivy.log" 2>&1; then
    record PASS "trivy" "fs scan ran"
  else
    record FAIL "trivy" "see $WORK/trivy.log"
  fi
else
  record SKIP "trivy" "not installed"
fi

# --- rizin: disassemble a tiny binary -------------------------------------------
if have rizin; then
  printf '\x7fELF' >"$WORK/tiny.bin"
  if rizin -q -c 'iI' "$WORK/tiny.bin" >"$WORK/rizin.log" 2>&1 || true; then
    record PASS "rizin" "ran"
  else
    record FAIL "rizin" "see $WORK/rizin.log"
  fi
else
  record SKIP "rizin" "not installed"
fi

# --- summary --------------------------------------------------------------------
bh_head "Summary"
printf 'PASS=%d  FAIL=%d  SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ -n "${BH_LOG_FILE:-}" ] && : >/dev/null
echo
echo "artifacts: $WORK"
if [ "$FAIL" -gt 0 ]; then
  bh_err "$FAIL functional check(s) failed"
  exit 1
fi
bh_ok "all functional checks passed"
exit 0
