# Delivery: the theorem, the artifact, the incentive check

Three things separate "the tool found something" from "someone can act on it":

1. a **statement** a reviewer can check — not "I found nothing" but "no attack
   for this actor up to this bound, over this alphabet";
2. a **reproduction** an independent party can re-run — the exact commands, the
   input digests and the environment;
3. a **mechanism check** — is any deviation in the declared space profitable,
   net of gas and bribe?

Each is a layer over an engine that already exists. None of them is a finding.

---

## 1. `blackheart adversary prove` — the bounded theorem

`adversary/prove.py` runs `search_for_profile` (the same bounded-exhaustive
certifier every other caller uses) and states its result as a theorem with the
model printed:

```
blackheart adversary prove --target vulnerable --profile organized --depth 2
# NO ATTACK: no sequence of at most 2 transaction(s) over the declared alphabet
# (20 symbol(s), 420 sequence(s) enumerated) lets an actor with capability
# {flash-capital, sustained-capital} ... violate a declared invariant of
# vulnerable-vault. This is a theorem about the model, not about a deployment.
```

The next bound refutes it — which is the point of a bound:

```
blackheart adversary prove --target vulnerable --profile organized --depth 3
# ATTACK: ... breaks no-material-attacker-profit on vulnerable-vault in 3 step(s):
# attacker:deposit -> attacker:donate -> victim:deposit
```

`NO_ATTACK` requires all of: an exhaustive certificate, an empty reproducible
witness set, and a non-empty alphabet. A truncated space, an unreproducible
witness or an actor filter that emptied the alphabet is `UNKNOWN` with the
reason — a bounded negative is not a theorem.

---

## 2. `blackheart repro write|verify` — proof-carrying reproduction

A transcript is a claim that a reproduction happened. An artifact makes the claim
checkable: the exact argv (no shell), the SHA-256 of every input, the environment
(python, blackheart, system, machine), and the verdict it established.

```
blackheart repro write --name demo --verdict "PROVEN over the domain" \
  --command '["python3","-c","print(\"PROVEN over the domain\")"]' \
  --expect "PROVEN over the domain" --input Fixture.sol --out artifact.json

blackheart repro verify artifact.json
# REPRODUCED -- 1 command(s) re-ran with the recorded result; inputs and
# environment unchanged
```

| status | meaning |
|---|---|
| `REPRODUCED` | inputs and environment unchanged, every command produced the recorded result |
| `MISMATCH` | an input digest, the environment, an exit code or the expected line changed — the artifact says which |
| `UNAVAILABLE` | a command's tool is not installed here; neither a pass nor a failure |

Commands are argv lists run without a shell, so a recorded command can never
become an injection. This is the deterministic-artifact form of a
proof-carrying reproduction; a zero-knowledge proof of execution is a different,
much heavier mechanism and is not claimed.

---

## 3. `blackheart financial incentives` — is any deviation profitable?

The market sandbox prices one scenario. The mechanism question is whether *any*
deviation in a declared space is profitable net of gas and bribe. The space is
the operator's declaration, and it is the assumption.

```
blackheart financial incentives --scenario sandwich.json \
  --space '1:amount=1000000,10000000000000000000000000'
# PROFITABLE DEVIATION on constant_product: 1:amount=10000000000000000000000000
# nets 5450928114862725988253238 over 3 declared strategies; 2 profitable of them
```

A lone swap is `NO_PROFITABLE_DEVIATION` (the fee is a real cost). An unpriced
asset is `INCOMPLETE`, never "unprofitable" — a price was missing, not an attack.
A space above the limit is refused, not sampled.

A profitable deviation is a lead about the mechanism, never a finding: it is
priced on a model, and the model has to be the deployed one before it means money.

---

## What this layer does not prove

* The theorem is about the model and the declared alphabet. An operation or a
  parameter value outside the alphabet is not covered.
* An artifact proves the reproduction re-runs here; it does not prove the
  finding is right.
* An incentive check prices the declared space. A mechanism that pays an
  undeclared strategy is invisible to it.

Acceptance bars: `tests/test_adversary_theorem.py`,
`tests/test_repro_artifact.py`, `tests/test_incentives.py`.
