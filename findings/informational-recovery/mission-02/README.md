# Mission 02 — UMA adversarial exploit discovery

Result: **no payable candidate**. One class-C observation, one hypothesis rejected by follow-up
evidence, one class-F lead, three deployment-verified contracts, eleven fork tests against live
Polygon state.

**Classification is by seven mandatory gates, never by a score.** There is no 80/100 bar: that was
an invented threshold, removed on 2026-11-21 (see the revision record).

Start with `MISSION02_EXECUTIVE_REPORT.md`. The documents map to the mission brief as follows.

| brief | file |
|---|---|
| 1 | `MISSION02_EXECUTIVE_REPORT.md` |
| 2 | `MISSION02_METHODOLOGY_CORRECTION.md` |
| 3 | `MISSION02_SCOPE_MATRIX.md` |
| 4 | `MISSION02_DEPLOYMENT_VERIFICATION.md` |
| 5 | `MISSION02_ATTACK_SURFACE_MAP.md` |
| 6 | `MISSION02_HYPOTHESIS_LEDGER.md` |
| 7 | `MISSION02_AUDIT_AND_NOVELTY_REVIEW.md` |
| 8 | `MISSION02_EXPLOIT_EVIDENCE.md` |
| 9 | `MISSION02_TEST_RESULTS.md` |
| 10 | `MISSION02_FINAL_BOUNTY_GATE.md` |
| 11 | `SHA256SUMS.txt` |
| rev 2 | `MISSION02_METHODOLOGY_REVISION.md` — removes the invented 80/100 bar; seven mandatory gates, five classifications |
| follow-up | `MISSION02_FOLLOWUP_DIRECTIONS.md` — `SignedProposer` deployment search (blocked); the Polymarket retry (O-2 rejected) |
| both surfaces | `MISSION02_VOTINGV2_AND_POLYMARKET.md` — VotingV2 slashing escape (killed on freeze ordering); Polymarket resolution is atomic with settlement |
| harder push | `MISSION02_HARDER_PUSH.md` — the DVM pre-emption attack (killed twice), the float drain (killed), C-4 (outcome validation gap) |
| delta | `MISSION02_POSTAUDIT_DELTA.md` — the 309-line post-audit delta read hard; C-3 (post-expiry disputes, fork-proven), F-2 (latent reward asymmetry) |

Supporting material:

- `evidence/` — policy capture, manifests, deployed sources, audit capture, source diffs,
  `deployment_facts.json`, `forge_test_output.txt`, `pytest_output.txt`.
- `poc/` — the fork test suite and `foundry.toml` (runnable copy; the live harness is
  `harnesses/managed-oracle-m2/`).

This directory is additive. The Mission 01 archive (`../CANDIDATE_REGISTER.md`,
`../FINAL_REPORT.md`, `../candidates/UMA-SUPERBOND-01/`) is unchanged and its checksums still
verify; this mission's dispositions are recorded here and in `MISSION02_FINAL_BOUNTY_GATE.md`.
