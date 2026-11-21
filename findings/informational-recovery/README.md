# findings/informational-recovery

Mission archive for the **informal / informational findings recovery** mission,
2026-11-21. Recovers and re-classifies security-relevant observations from
BLACKHEART's prior investigations.

**Across Protocol is entirely excluded from this archive.** It appears exactly
once, in `TARGET_INVENTORY.md`, marked excluded. No Across evidence, hypothesis,
PoC or score is present.

**Eligibility rule (revision 3):** the official, program-specific bounty policy
is the sole authority on whether a candidate may be submitted. Internal research
scores are prioritisation metadata and are never an acceptance test. Every
disposition is produced by `blackheart.bounty.gate`; rebuild them with
`python3 findings/informational-recovery/build_records.py`. Each candidate also
carries the derived payment determination — `PAYABLE`, `POTENTIALLY PAYABLE`,
`NOT PAYABLE` or `UNRESOLVED` — so a reassessment reports one word and the policy
clause it rests on, never a score.

## Read in this order

| File | What it answers |
| --- | --- |
| [`EXECUTIVE_SUMMARY.md`](EXECUTIVE_SUMMARY.md) | The result in one page |
| [`FINAL_REPORT.md`](FINAL_REPORT.md) | The full deliverable, all thirteen required items |
| [`TARGET_INVENTORY.md`](TARGET_INVENTORY.md) | Every previously investigated target, what exists, what does not |
| [`CANDIDATE_REGISTER.md`](CANDIDATE_REGISTER.md) | Every candidate, its official policy evidence, and its computed gate disposition |
| [`RECOVERED_HYPOTHESES.md`](RECOVERED_HYPOTHESES.md) | What each investigation proposed and how it was disposed of |
| [`SCOPE_AND_ELIGIBILITY.md`](SCOPE_AND_ELIGIBILITY.md) | Program policies quoted verbatim, and the eligibility test for each candidate |
| [`REJECTION_REASONS.md`](REJECTION_REASONS.md) | How a triager would turn each candidate down, written as they would write it |

## The candidate

| | |
| --- | --- |
| [`candidates/UMA-SUPERBOND-01/FINDING.md`](candidates/UMA-SUPERBOND-01/FINDING.md) | Triager-ready write-up: issue, impact, prerequisites, evidence, fix |
| [`candidates/UMA-SUPERBOND-01/REPRODUCTION.md`](candidates/UMA-SUPERBOND-01/REPRODUCTION.md) | Exact commands, pins and expected output |
| [`candidates/UMA-SUPERBOND-01/evidence/`](candidates/UMA-SUPERBOND-01/evidence/) | Raw run output, source excerpts, deployment and novelty checks, both test sources |

## Reproduce it in four commands

```bash
cp -r harnesses/uma-protocol /tmp/uma-harness && cd /tmp/uma-harness && ./fetch.sh
forge test --match-contract SuperbondEscalationAttacks -vv      # the defect
cp <this archive>/candidates/UMA-SUPERBOND-01/evidence/SuperbondControl.t.sol test/uma/
forge test --match-contract SuperbondControl -vv                # the differential control
```

Expected: the defect test passes with `asserter delta 2000000000`,
`disputer profit 1000000000`; the control passes with the money flowing the
other way.

## Integrity

`SHA256SUMS.txt` covers every file in this archive except itself. Verify with:

```bash
cd findings/informational-recovery && sha256sum -c SHA256SUMS.txt
```

## Status

Nothing here has been submitted, published, merged or deployed. The repository's
existing research (`research/`, `findings/BH-M12-*`) is unmodified.

## Provenance of the evidence

* Upstream source: `UMAprotocol/protocol` @ `00e962161d9c123de16e3c86c0500a530eaa319b`,
  cloned by `harnesses/uma-protocol/fetch.sh`. Licence AGPL-3.0-only; used only
  as a locally built, git-ignored test target, never redistributed.
* Toolchain: Foundry `1.10.0` from the official release tarball, SHA-256
  `90729233bd9a683b872783ae2e3217fb56876fa2a3c37185f13e39dca8525041`.
* No paid infrastructure, no API key, no mainnet transaction.
