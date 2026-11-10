#!/usr/bin/env bash
# BLACKHEART acceptance run.
#
# Runs the real acceptance checks against the self-owned fixture and writes the raw
# output to research/private/acceptance/. Every check is a real invocation; nothing is
# simulated. Exits non-zero if any check fails.
#
# Usage: scripts/acceptance.sh [out-dir]

set -u
set -o pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$HERE/research/private/acceptance}"
mkdir -p "$OUT"
export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$PATH"
cd "$HERE"

FAILED=0
run() {
    local name="$1"; shift
    printf '\n===== %s =====\n$ %s\n' "$name" "$*"
    if "$@" > "$OUT/$name.txt" 2>&1; then
        printf '[PASS] %s\n' "$name"
    else
        printf '[FAIL] %s (see %s/%s.txt)\n' "$name" "$OUT" "$name"
        FAILED=1
    fi
}

run tests              python3 -m unittest discover -s tests -t .
run tools              python3 -m blackheart.cli tools --out "$OUT/toolchain.json"
run authorize          python3 -m blackheart.cli authorize fixture-vault
run objectives         python3 -m blackheart.cli objectives fixture-vault --solidity blackheart/harness/foundry/src/Vault.sol
run chains             python3 -m blackheart.cli chains fixture-vault
run surface            python3 -m blackheart.cli surface --solidity blackheart/harness/foundry/src/Vault.sol
run hunt_vulnerable    python3 -m blackheart.cli hunt fixture-vault --runs 500 --steps 25
run hunt_fixed         python3 -m blackheart.cli hunt fixture-vault --runs 500 --steps 25 --fixed
run ledger             python3 -m blackheart.cli ledger fixture-vault

if command -v forge >/dev/null 2>&1; then
    ( cd "$HERE/blackheart/harness/foundry" && forge test -vv ) > "$OUT/forge_test.txt" 2>&1
    if grep -q "1 failing test" "$OUT/forge_test.txt" && grep -q "4 tests passed" "$OUT/forge_test.txt"; then
        printf '\n[PASS] forge (vulnerable invariant fails as designed; fixed passes)\n'
    else
        printf '\n[FAIL] forge — unexpected result, see %s/forge_test.txt\n' "$OUT"
        FAILED=1
    fi
fi

check_discoverable() {
    # Every skill and agent must have frontmatter with a name and description.
    local bad=0
    for f in "$HERE"/skills/*/SKILL.md "$HERE"/agents/*.md; do
        [ -f "$f" ] || continue
        if ! head -20 "$f" | grep -q "^name:" || ! head -20 "$f" | grep -q "description"; then
            printf '[FAIL] %s lacks name/description frontmatter\n' "${f#$HERE/}"
            bad=1
        fi
    done
    local nskills nagents
    nskills=$(ls -d "$HERE"/skills/*/ 2>/dev/null | wc -l)
    nagents=$(ls "$HERE"/agents/*.md 2>/dev/null | wc -l)
    printf 'discoverable: %s skills, %s agents\n' "$nskills" "$nagents"
    if [ "$bad" != "0" ] || [ "$nskills" -lt 5 ] || [ "$nagents" -lt 12 ]; then
        return 1
    fi
    return 0
}

printf '\n===== discoverability =====\n'
if check_discoverable > "$OUT/discoverability.txt" 2>&1; then
    printf '[PASS] discoverability\n'
else
    printf '[FAIL] discoverability — see %s/discoverability.txt\n' "$OUT"
    FAILED=1
fi

printf '\n===== acceptance summary =====\n'
if [ "$FAILED" = "0" ]; then
    printf 'ALL ACCEPTANCE CHECKS PASSED (artifacts in %s)\n' "$OUT"
else
    printf 'SOME ACCEPTANCE CHECKS FAILED (artifacts in %s)\n' "$OUT"
fi
exit "$FAILED"
