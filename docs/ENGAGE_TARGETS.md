# Targets: supply one, or ask for one, then keep working

A target reaches BLACKHEART one of two ways, and both land in the same durable
ledger:

```bash
# 1. The operator supplies the details
blackheart engage target add --name acme-vault \
  --repo https://github.com/acme/vault --authorized \
  --program Acme --policy program.json --scope Vault --scope Router

# 2. The operator names a target and asks BLACKHEART to find it
blackheart engage target add --name acme --discover --sources github,defillama

# 3. A deployed address, or an authorized HTTP service
blackheart engage target add --name vault --address 0x... --authorized \
  --program Acme --policy program.json --scope 0x...
blackheart engage target add --name api --service https://api.acme.example \
  --authorized --authorization authorization.json --scope https://api.acme.example
```

A discovered candidate is registered as a **lead**: `authorized` is `False`, the
notes say so, and the target cannot be run until the operator confirms scope and
re-registers it with `--authorized`. Discovery is a search, never an
authorization.

## Model it

```bash
blackheart engage target run acme-vault
blackheart engage target show acme-vault      # the same record as Markdown
blackheart engage target list
```

`run` composes the engines that exist, in the order the doctrine requires, and
records what was *actually* modelled:

| step | engine | what it establishes |
|---|---|---|
| `intake` | `blackheart.intake` | every file is classified; a language it cannot open is a gap |
| `scan` | `blackheart.scan` | the fail-closed rule pack, 23 code languages **and 7 infrastructure kinds** |
| `infra` | `blackheart.scan.infra` | container, compose, Kubernetes, Terraform, nginx, CI, systemd |
| `surface` | `ingest.*` | contracts / modules / packages / classes for Solidity, Vyper, Rust, Go, Java |
| `policy` | `program_intel` | the program's scope and its uncertainties |
| `service` | `environments.http-service` | a read-only HTTP inspection of an authorized endpoint |
| `deployment` | `deployment_fetch` | a read-only deployment read for an address target |

Every step is `MODELLED`, `PARTIAL`, `UNMODELLED`, `BLOCKED` or
`NOT_APPLICABLE`, with its reason. A language with no pack is `BLOCKED`; a
language with a rule pack but no executable surface engine is `PARTIAL`. Neither
is ever rendered as clean.

Infrastructure is part of the model because it is part of the attack surface: a
container with the Docker socket mounted, a Kubernetes pod with
`privileged: true`, a security group open to `0.0.0.0/0`, an S3 bucket with a
public ACL, a CI workflow on `pull_request_target` with an unpinned action, an
nginx upstream in plaintext, a systemd unit running a shell. Each rule maps to a
category in `objectives._OBJECTIVE_CATALOG` and has a guarded twin in
`tests/test_scan_infra.py`. A flag is a lead, never a finding.

## Keep working

```bash
blackheart engage target continue acme-vault --depth 4 --poc
```

`continue` re-models the target and then runs the deepest engine the model
supports — the source pipeline (certifier, value engine, independent verifier)
— and records the engine's **own** verdict in the run. It never upgrades it.

A service target is inspected only with the operator's own verified
`AuthorizationRecord` (`--authorization authorization.json`): the central gate
refuses a synthesised one, and without it the step is `UNMODELLED` with that
reason. The inspection is a single read-only GET through the pinned transport;
a private/loopback destination needs the explicit `--allow-private` opt-in, which
is recorded in the egress audit trail.

`next_action` is a concrete command, not advice. When the model is executable it
names the mission that goes on to a bounty determination:

```
blackheart mission --source <tree> --contract <NAME> --poc \
  --control-source <patched tree> --policy <program.json> \
  --known-issues <corpus.json> --review
```

When it is not, it names the gap (the missing pack, the absent control, the
unbound deployment) and the run stays `PARTIAL`/`UNMODELLED`.

## Where the record lives

`research/private/targets/<id>/target.json` — the spec, its state and every run,
append-only — and `runs/<timestamp>.json` per run. `research/private/` is
git-ignored: a target's data is never committed.

## What this is not

- It does not submit. Submission is the operator's, and every path to it goes
  through `blackheart bounty gate`.
- It does not invent an authorization, a control or a finding.
- It does not call a scanned tree clean: the coverage ledger decides, and a
  missing pack, an unread file or an unmodelled language is a named gap.

Acceptance bar: `tests/test_engage_targets.py`, `tests/test_scan_infra.py`.
