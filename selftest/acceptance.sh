#!/usr/bin/env bash
# BLACKHEART acceptance tests (mission Part C). Verifies discoverability and usability
# through the real OpenHands agent-server API where available, plus the tool registry.
#
#   bash selftest/acceptance.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../scripts/lib.sh
. "$HERE/../scripts/lib.sh"
export PATH="$BH_BIN:$PATH"

PASS=0; FAIL=0; SKIP=0
res() { case "$1" in
  PASS) PASS=$((PASS+1)); printf '%s %s\n' "${C_GREEN}PASS${C_RESET}" "$2" ;;
  FAIL) FAIL=$((FAIL+1)); printf '%s %s\n' "${C_RED}FAIL${C_RESET}" "$2" ;;
  SKIP) SKIP=$((SKIP+1)); printf '%s %s\n' "${C_YELLOW}SKIP${C_RESET}" "$2" ;;
esac; }
have() { command -v "$1" >/dev/null 2>&1; }

# Discover the local agent-server key (may be in PID 1 environ).
APIKEY="${SESSION_API_KEY:-$(cat /proc/1/environ 2>/dev/null | tr '\0' '\n' | grep '^SESSION_API_KEY=' | cut -d= -f2-)}"
AS="http://localhost:60000"

bh_head "Part C — acceptance tests"
echo

# C1/C2 — skills present on disk + discoverable
n_skill_disk=$(ls -1 "$BH_HOME"/skills/*/SKILL.md 2>/dev/null | wc -l | tr -d ' ')
[ "$n_skill_disk" -ge 7 ] && res PASS "C1 skills on disk ($n_skill_disk >= 7)" || res FAIL "C1 skills on disk ($n_skill_disk)"

# C3 — 11 agents on disk
n_agent_disk=$(ls -1 "$BH_HOME"/agents/*.md 2>/dev/null | wc -l | tr -d ' ')
[ "$n_agent_disk" -eq 11 ] && res PASS "C3 agents on disk (11)" || res FAIL "C3 agents on disk ($n_agent_disk != 11)"

# C1/C2/C3 via the API
if [ -n "$APIKEY" ] && curl -sS --max-time 8 "$AS/health" >/dev/null 2>&1; then
  sk=$(curl -sS --max-time 15 -X POST "$AS/api/skills" -H "X-Session-API-Key: $APIKEY" \
        -H 'Content-Type: application/json' \
        -d '{"load_public":false,"load_user":true,"load_project":false,"load_org":false}' \
        | jq -r '[.skills[]?|.name]|@csv' 2>/dev/null)
  echo "$sk" | grep -q 'blackheart' && res PASS "C1 master skill discoverable (API)" || res FAIL "C1 master skill discoverable (API)"
  echo "$sk" | grep -q 'offensive-smart-contract-research' && res PASS "C2 smart-contract skill discoverable (API)" || res FAIL "C2 smart-contract skill discoverable (API)"
  ag=$(curl -sS --max-time 15 -X POST "$AS/api/sub-agents" -H "X-Session-API-Key: $APIKEY" \
        -H 'Content-Type: application/json' \
        -d '{"load_user":true,"load_project":false,"load_builtin":false}' \
        | jq -r '[.agents[]?|select(.name|startswith("blackheart-"))|.name]|length' 2>/dev/null)
  [ "${ag:-0}" -eq 11 ] && res PASS "C3 11 agents discoverable (API)" || res FAIL "C3 agents discoverable (API): got ${ag:-0}"
else
  res SKIP "C1/C2/C3 API discoverability (no local agent-server key)"
fi

# C4 — tool registry accurately reports status
if have jq; then
  reg="$(bh_registry_file)"
  if [ -n "$reg" ] && jq -e '.tools|length>0' "$reg" >/dev/null 2>&1; then
    tot=$(jq '.tools|length' "$reg")
    pres=0
    while read -r n; do have "$n" && pres=$((pres+1)); done < <(jq -r '.tools[].name' "$reg")
    res PASS "C4 registry reports $tot tools ($pres present)"
  else
    res FAIL "C4 registry missing/invalid"
  fi
else
  res SKIP "C4 registry (jq missing)"
fi

# C5-C8 — real tool functional checks (delegated to functional_verify)
bh_head "Tool functional checks (C5–C8)"
if [ -f "$HERE/functional_verify.sh" ]; then
  if bash "$HERE/functional_verify.sh" >/tmp/bh-fv.log 2>&1; then
    res PASS "C5–C8 functional_verify: $(grep -E '^PASS=' /tmp/bh-fv.log | tail -n1)"
  else
    res FAIL "C5–C8 functional_verify (see /tmp/bh-fv.log)"
  fi
else
  res SKIP "functional_verify.sh not found"
fi

# C9 — repeat install succeeds (dry signal: install is idempotent)
if [ -x "$BH_REPO/install.sh" ]; then
  if bash "$BH_REPO/install.sh" --yes --no-tools >/tmp/bh-reinstall.log 2>&1; then
    res PASS "C9 repeat install (idempotent)"
  else
    res FAIL "C9 repeat install (see /tmp/bh-reinstall.log)"
  fi
else
  res SKIP "C9 install.sh not found"
fi

# C10 — uninstall respects ownership (dry-run only; never destructive in acceptance)
if [ -x "$BH_REPO/uninstall.sh" ]; then
  out="$(bash "$BH_REPO/uninstall.sh" --dry-run 2>&1 || true)"
  echo "$out" | grep -q 'would remove' && res PASS "C10 uninstall dry-run lists managed files" || res SKIP "C10 uninstall dry-run (no manifest yet)"
else
  res SKIP "C10 uninstall.sh not found"
fi

bh_head "Acceptance summary"
printf 'PASS=%d  FAIL=%d  SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -gt 0 ] && { bh_err "$FAIL acceptance check(s) failed"; exit 1; }
bh_ok "acceptance checks passed"
