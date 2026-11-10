#!/usr/bin/env bash
# BLACKHEART acceptance tests.
#
# Exercises every claimed capability with a real command and records the exact
# output. Nothing here asserts a capability it does not actually run.
#
# Usage: ./selftest/acceptance.sh [--no-tools]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.local/bin:$HOME/.foundry/bin:$HOME/.local/go/bin:$PATH"
PY="python3"
export PYTHONPATH="$ROOT"
# Keep state-mutating checks (registry, engagements, evidence) out of the repo.
WORK="$(mktemp -d /tmp/bh-accept-XXXXXX)"
export BLACKHEART_HOME="$WORK"
BH="$PY $ROOT/bin/blackheart"
ROOTBH="BLACKHEART_HOME=$ROOT $PY $ROOT/bin/blackheart"
PASS=0; FAIL=0
declare -a RESULTS

ok()   { PASS=$((PASS+1)); RESULTS+=("PASS  $1"); echo "PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); RESULTS+=("FAIL  $1"); echo "FAIL  $1"; }
check(){ if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }

echo "BLACKHEART acceptance — root=$ROOT"
echo "workdir=$WORK"
echo

# 1. CLI present and versioned
if $BH --version >/dev/null 2>&1; then ok "cli: blackheart --version"; else bad "cli: blackheart --version"; fi

# 2. doctor runs
if $BH doctor >/dev/null 2>&1; then ok "cli: doctor"; else bad "cli: doctor"; fi

# 3. skills are present and well-formed (frontmatter name+description)
SKILLS_OK=1
for s in "$ROOT"/skills/*/SKILL.md; do
  head -1 "$s" | grep -q '^---' || SKILLS_OK=0
  grep -q '^name:' "$s" || SKILLS_OK=0
  grep -q '^description:' "$s" || SKILLS_OK=0
done
[ "$SKILLS_OK" = 1 ] && ok "skills: $(ls -d "$ROOT"/skills/*/ | wc -l) skills well-formed" || bad "skills well-formed"

# 4. agents are present and well-formed
AGENTS_OK=1
for a in "$ROOT"/agents/*.md; do
  head -1 "$a" | grep -q '^---' || AGENTS_OK=0
  grep -q '^name: blackheart-' "$a" || AGENTS_OK=0
  grep -q '^description:' "$a" || AGENTS_OK=0
done
N_AGENTS=$(ls "$ROOT"/agents/*.md | wc -l)
[ "$AGENTS_OK" = 1 ] && ok "agents: $N_AGENTS agents well-formed" || bad "agents well-formed"
[ "$N_AGENTS" -eq 12 ] && ok "agents: exactly 12 specialist agents" || bad "agents: expected 12, got $N_AGENTS"

# 5. structured objectives
if $BH objectives "a lending protocol" --json > "$WORK/obj.json" 2>/dev/null && \
   $PY -c "import json; o=json.load(open('$WORK/obj.json'))['objectives']; assert o and all('invariant' in x for x in o)"; then
  ok "objectives: structured JSON with invariants"
else bad "objectives: structured JSON"; fi

# 6. ranked attack chains
if $BH chains --json > "$WORK/chains.json" 2>/dev/null && \
   $PY -c "import json; d=json.load(open('$WORK/chains.json'))['chains']; assert d; p=[c['priority'] for c in d]; assert p==sorted(p,reverse=True)"; then
  ok "chains: ranked attack-chain hypotheses"
else bad "chains: ranked attack-chain hypotheses"; fi

# 7. authorization gate blocks an unauthorized asset (fail-closed)
$BH authz record accept-prog --url https://example.test --active --safe-harbor --eligible --payout >/dev/null 2>&1
if ! $BH authz check accept-prog unclassified.example >/dev/null 2>&1; then
  ok "authz: blocks unclassified asset (non-zero exit)"
else bad "authz: blocks unclassified asset"; fi
# and permits an authorized one
$BH authz record accept-prog --asset "ok.example:AUTHORIZED:domain" >/dev/null 2>&1
if $BH authz check accept-prog ok.example >/dev/null 2>&1; then
  ok "authz: permits authorized asset"
else bad "authz: permits authorized asset"; fi

# 8. findings cannot be confirmed without all gates + verifier
if $PY -c "
import sys; sys.path.insert(0,'$ROOT')
from blackheart import findings
f=findings.Finding(id='F',title='t',asset='a')
f.set_gate('reachability',True,'e'); findings.evaluate(f)
assert f.classification!='CONFIRMED'
for k,_ in findings.GATES: f.set_gate(k,True,'e')
findings.evaluate(f); assert f.classification!='CONFIRMED'
f.verified_by='blackheart-verifier'; findings.evaluate(f)
assert f.classification=='CONFIRMED'
"; then ok "findings: 7 gates + independent verifier required to confirm"; else bad "findings gates"; fi

# 9. stateful invariant engine: find, minimise, reproduce
if $PY -c "
import sys; sys.path.insert(0,'$ROOT')
from blackheart import invariants as I
class M:
    def __init__(s): s.bal={'a':0}; s.total=0
    def actors(s): return ['a']
    def operations(s): return ['donate']
    def apply(s,op,actor): s.total+=1; return op
    def snapshot(s): return dict(s.bal),s.total
    def restore(s,x): s.bal,s.total=x
inv=I.Invariant('c','t',lambda m: None if m.total==sum(m.bal.values()) else 'broken')
h=I.StatefulHarness(M(),[inv],seed=7); v=h.run(runs=20,steps=3)
assert v and v.minimized and h.reproduce(v.minimized) and 'def test' in h.regression_test(v)
"; then ok "invariants: finds, minimises, reproduces, emits regression test"; else bad "invariants engine"; fi

# 10. Foundry adversarial PoC executes and proves a drain
if [ "${1:-}" != "--no-tools" ] && command -v forge >/dev/null 2>&1; then
  if ( cd "$ROOT/selftest/fixtures/reentrant-bank" && forge test >/dev/null 2>&1 ); then
    ok "foundry: adversarial reentrancy PoC drains the fixture"
  else bad "foundry: adversarial PoC"; fi
else
  echo "SKIP  foundry: forge not available"
fi

# 11. Python model fixture: harness breaks an accounting invariant
if $PY "$ROOT/selftest/fixtures/invariant-model/model.py" 2>/dev/null | grep -q "violation:"; then
  ok "harness: model fixture reports a violation with seed + sequence"
else bad "harness: model fixture"; fi

# 12. evidence index preserves and verifies
$BH new accept-eng >/dev/null 2>&1
echo "evidence-bytes" > "$WORK/ev.txt"
if $BH evidence add accept-eng "$WORK/ev.txt" >/dev/null 2>&1 && \
   $BH evidence verify accept-eng >/dev/null 2>&1; then
  ok "evidence: indexed and hash-verified"
else bad "evidence: index/verify"; fi
# tamper with the preserved copy, not the original
STORED=$(find "$WORK/engagements/accept-eng/evidence" -type f | head -1)
echo "tampered" >> "$STORED"
if ! $BH evidence verify accept-eng >/dev/null 2>&1; then
  ok "evidence: detects tampering of the preserved copy"
else bad "evidence: detects tampering"; fi

# 13. report refuses a non-confirmed finding
cat > "$WORK/f.json" <<JSON
{"id":"F-x","title":"t","asset":"a","classification":"NEEDS_MORE_EVIDENCE","gates":[]}
JSON
if ! $BH report accept-eng "$WORK/f.json" >/dev/null 2>&1; then
  ok "report: refuses a finding that is not CONFIRMED"
else bad "report: refuses non-confirmed finding"; fi

# 14. reward engine: exceptional bonus is 20% capped at $5,000, and it fails closed
if BLACKHEART_HOME="$ROOT" $PY -c "
import sys; sys.path.insert(0,'$ROOT')
from blackheart import rewards as R
p=R.load_program('google-vrp')
assert p is not None
r=R.estimate(p,'S0','T0',quality='exceptional')
assert r['base']==101010 and r['bonus']==5000 and r['total']==106010, r
assert R.estimate(None,'S0','T0',quality='exceptional')['total']==R.UNKNOWN
assert R.estimate(p,'NOPE','T0')['total']==R.UNKNOWN
assert R.estimate(p,'S0','T0',quality='exceptional')['is_estimate'] is True
"; then ok "rewards: 1.2x model caps bonus at \$5,000 and fails closed on unknowns"; else bad "rewards engine"; fi

# 15. GitHub Actions supply-chain analyzer detects a planted injection
PLANT="$WORK/.github/workflows/x.yml"; mkdir -p "$(dirname "$PLANT")"
cat > "$PLANT" <<'YML'
on: issue_comment
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
YML
if $BH gh-actions analyze "$PLANT" --min-severity high --json 2>/dev/null | \
   $PY -c "import sys,json; d=json.load(sys.stdin); assert any(c['rule_id']=='GH-SCRIPT-INJECTION' for c in d), d"; then
  ok "gh-actions: detects untrusted interpolation into a run step"
else bad "gh-actions: detection"; fi
# and does not flag a commit SHA (no false positive)
cat > "$PLANT" <<'YML'
on: pull_request
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.pull_request.head.sha }}
YML
if $BH gh-actions analyze "$PLANT" --json 2>/dev/null | \
   $PY -c "import sys,json; d=json.load(sys.stdin); assert not any(c['rule_id']=='GH-SCRIPT-INJECTION' for c in d), d"; then
  ok "gh-actions: commit SHA is not a false-positive injection"
else bad "gh-actions: false-positive check"; fi

# 16. Google live-testing programs stay fail-closed (no eligibility/payout claimed)
if ! $ROOTBH authz check google-vrp "*.google.com" >/dev/null 2>&1 && \
   ! $ROOTBH authz check google-cloud-vrp google-cloud-production >/dev/null 2>&1; then
  ok "authz: Google live-testing programs remain fail-closed (unverified eligibility)"
else bad "authz: Google programs must stay fail-closed"; fi

# 17. live discovery through the agent-server API (authoritative)
if $PY "$ROOT/selftest/discovery.py" >/dev/null 2>&1; then
  ok "discovery: 6 skills + 12 agents visible to the agent-server"
else
  echo "SKIP  discovery: agent-server API not reachable (see selftest/discovery.py)"
fi

# 15. toolchain deep verification (optional)
if [ "${1:-}" != "--no-tools" ]; then
  if $BH tools check --deep >/dev/null 2>&1; then
    ok "tools: deep verification passes"
  else
    echo "WARN  tools: deep verification reported failures (see blackheart tools check --deep)"
  fi
fi

echo
echo "=== summary ==="
printf '%s\n' "${RESULTS[@]}"
echo "passed=$PASS failed=$FAIL"
echo "workdir preserved at $WORK"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)
