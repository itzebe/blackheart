# Post-quantum signature misuse

The primitive is not where the bugs are. ML-KEM and ML-DSA are heavily reviewed;
the failures appear in the state around them — a one-time key signed twice, a leaf
counter that is not persisted, a hybrid handshake that lets the PQ half be
stripped.

## Why stateful hash signatures come first

XMSS and LMS are built from hash chains. That makes them **fully executable here**
with nothing but `hashlib`, and it makes their one failure mode a matter of
arithmetic rather than opinion:

> A one-time key signs exactly one message. Sign twice and the private chain is
> recoverable, which is a universal forgery for that key.

`blackheart/pqc/wots.py` is a small WOTS+ you can run. `forge_from_reuse` takes two
signatures over one key and produces a valid signature for a **third** message
whose digits fall inside the disclosed window. `tests/test_pqc.py` proves it, and
proves the window is upward only — a single signature discloses nothing before its
own digits.

## The modelled targets

| target | flaw |
|---|---|
| `xmss-ots-reuse` | the leaf counter is never advanced |
| `xmss-restart-reuse` | the advanced counter is never persisted, so a restart reuses a leaf |
| `pq-hybrid-downgrade` | the acceptor never checks that the PQ share is present |
| `pq-key-rotation-replay` | a signature made before a key rotation is accepted after it |
| `pq-legacy-key-claim` | a legacy key binds a PQ key with no authorization and no proof of possession |
| `pq-verifier-domain` | the verifier checks the signature but not its domain or algorithm |

Each has a guarded twin that differs in exactly one control, and each detects at
`--runs 10` with its twin clean. `blackheart pqc models` lists the pairs.

## Migration code is the exploitable surface today

The quantum computer is not the risk. The migration is: a hybrid verifier that
accepts one half, a rotation that forgets an epoch, a bridge that lets a legacy key
claim a PQ key, a verifier with no domain separation. Those bugs are exploitable
now, against a deployed protocol.

`blackheart pqc scan <tree>` finds the shapes and names, for each, the executable
model that can prove it. It reads only files that mention a PQ primitive, counts
what it skipped, and reports `NO_LEADS_IN_SCOPE` rather than "clean". A lead is a
shape, not a finding; the model is the proof.

## Honest limits

- **No lattice fault or timing model.** ML-DSA's real failures are nonce bias,
  masking faults and rejection-sampling faults. Those need fault injection and a
  timing model; this engine has neither, and does not pretend to.
- **No primitive analysis.** These targets model *usage*. A break in the primitive
  itself is out of scope.
- **A model is a representative.** Detecting `xmss-ots-reuse` says the shape is
  reachable, never that a given deployment is vulnerable.
