# Recruit: from no target to a program that is ready to work

`blackheart recruit` answers the question a mission starts with: **which
published program can I work on right now, and what exactly may I do?**

It is the intake layer over the existing engines. It finds candidate programs,
reads each one's *official* policy, decides from that policy alone whether the
program may be worked on, materializes the in-scope repository read-only, builds
the program's known-issue corpus from its own documents, and hands the result to
`blackheart mission`. It adds no search engine.

```
blackheart recruit list  [--registry PATH] [--file programs.json] [--group A] [--limit N] [--json]
blackheart recruit plan  --slug NAME [--registry PATH] [--file programs.json] [--out DIR] [--json]
blackheart recruit run   --slug NAME [--file programs.json] [--out DIR] [--contract NAME] \
                         [--severity LEVEL] [--allow-unscanned LANG] [--json]
```

## Where programs come from

| source | what it is |
| --- | --- |
| the watchlist registry (`blackheart/watch/targets.json`) | 82 independent target records: official policy URLs, scope URLs, repositories, contracts, participation facts, known issues |
| an operator file (`--file`) | `{"programs": [ ... ]}` in the candidate's own shape, for a program the registry does not know |

Every candidate keeps its **own** documents. Nothing is shared between programs,
because combining two programs' scope is how a researcher ends up working on
something nobody authorized.

## The decision, and its three refusals

| status | meaning |
| --- | --- |
| `READY` | the official policy was read, it does not forbid automated analysis of the source, and the scope names a repository |
| `BLOCKED_POLICY` | no policy could be read (`BLOCKED — OFFICIAL BOUNTY POLICY NOT VERIFIED`), or the program is closed/staged/unverified |
| `BLOCKED_AUTOMATION` | the policy forbids automated analysis **of the source** |
| `NO_SOURCE` | the scope names only live URLs or addresses; deployment-only analysis is not automated, so there is nothing to read |

The automation restriction is read from the sentence it appears in:

* "automated analysis of the source code is prohibited" → blocks source review;
* "automated scanning of live production endpoints is prohibited" → a *testing*
  restriction; source review is unaffected, and the decision is read-only;
* an unclear ban is treated as a source restriction, because an unclear ban is
  not a permission.

The decision records the permission. `ACTIVE_TESTING` is granted when the program
permits submission and does not restrict live testing; `READ_ONLY_SOURCE_REVIEW`
is the fallback when it restricts live testing or does not permit submission.
Every action still passes the per-asset authorization record and the noise
governor.

## What a run does

1. `preflight` reads the program's documents and writes its known-issue corpus —
   a mission does not start before the program's own issues are excluded;
2. the in-scope repository is cloned **read-only** (`git clone --depth 1
   --no-tags --single-branch`), pinned to the commit that was read, with a
   sha256 digest over the tree; a non-HTTPS spec (`file://`, `ssh://`, a local
   path) is refused, because it would read the operator's host, not the program's
   published code;
3. the existing `mission` runs the source pipeline and the bounty gate under the
   program's own policy.

A source-only run has no bound deployment, so its ceiling is `POTENTIALLY
PAYABLE`. The artifacts say so rather than implying more.

## Contract ranking

When the tree is larger than the pipeline's sweep bound, `recruit run` ranks the
contracts it would screen and records the ranking (`contract_choice`). The
ranking is **information, not a decision**: the pipeline's own pick is used
unless the operator names one with `--contract`.

Two signals matter and only one is safe alone. Ranking by model fit alone chose
`ERC20BurnableUpgradeable` — a fully modelled OpenZeppelin base — over the
bridge that was the actual target. Ranking by size alone chose a bridge whose
`initialize` is assembly-heavy and left the model at 6 of 20 operations. So the
ranking reports both, and a run that cannot reach a modelled share of 0.6 says
so: *the model cannot certify this tree yet*, rather than presenting a bounded
negative as a clean result.

## Measured

On `whitechain-labs/bridge-contracts` (a live program in the registry, read-only):

```
$ blackheart recruit plan --slug whitechain
whitechain: READY (READ_ONLY_SOURCE_REVIEW)
  policy: https://hackenproof.com/programs/whitechain-bridge sha256:7a657b781a07ca21
  target: whitechain-labs/bridge-contracts
  - submission and active testing are not permitted by the recorded participation facts
  - the program's document mentions a proof-of-concept requirement

$ blackheart recruit run --slug whitechain
  source: whitechain-labs/bridge-contracts @ a9b7a82ee115 (143 files, sha256 c8d52fd51413841f)
  corpus: READY (9 known issue(s))
  mission: INCOMPLETE finding  ()
  payable: UNRESOLVED (F_NOT_ASSESSED)
  blocker: no reproduction: the run produced no witness to assess
```

Language coverage `FULL` (Solidity 65 files), belief `TESTED`, `Bridge` modelled
6 of 20 operations, certify `INCOMPLETE` with 34 reachable items outside the
model. That is the honest output: it did the work and named the wall.

## Tests

`tests/test_recruit.py` — offline; the policy reader, the cloner and the mission
are injected where a real one would touch the network. What is *not* mocked is
the decision logic, the corpus builder or the mission itself.
