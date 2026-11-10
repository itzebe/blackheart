# Architecture

BLACKHEART is a thin, portable layer over two things OpenHands already supports: **skills**
and **sub-agents**. It adds an installer, a toolchain, a CLI and an authorization policy — no
invented plugin API.

## Layers

```
                         ┌───────────────────────────────────────┐
  user / automation ──▶  │  OpenHands conversation (any workspace)│
                         └───────────────┬───────────────────────┘
                                         │ discovers (user level)
             ┌───────────────────────────┼───────────────────────────┐
             ▼                           ▼                           ▼
   ~/.openhands/skills/*        ~/.openhands/agents/*        ~/.blackheart/bin/blackheart
   (7 skills)                   (11 sub-agents)              (CLI: doctor/tools/new/report)
             │                           │                           │
             └───────────┬───────────────┘                           │
                         ▼                                           ▼
              policy/AUTHORIZATION_POLICY.md                registry/tool-registry.json
                         │                                           │
                         └───────────────┬───────────────────────────┘
                                         ▼
                              ~/.blackheart/{bin,venv}  ← the verified toolchain
```

## OpenHands mechanisms (verified against agent-server v1.60.1)

- **Skills** load from `{workspace}/.openhands/skills/<name>/SKILL.md` (project, highest
  precedence) and `~/.openhands/skills/` (user). Frontmatter: `name`, `description`, `paths`.
- **Sub-agents** load from `{workspace}/.agents/agents/*.md` and `{workspace}/.openhands/agents/*.md`
  (project) and `~/.agents/agents`, `~/.openhands/agents` (user). Frontmatter: `name`,
  `description`, `model` (default `inherit`), `color`, `tools[]`, `skills[]`,
  `max_iteration_per_run`, `permission_mode`, `mcp_config`. The Markdown **body is the system
  prompt**. Unknown keys are ignored (collected into `metadata`).
- Read-only discovery endpoints: `POST /api/skills`, `POST /api/sub-agents`.

`install.sh` places files in these directories, so discovery is native — no registration step.

## Why user-level by default

Installing into `~/.openhands/` makes the toolkit available from **every** workspace and
conversation, which is what "portable and reusable" requires. `--project` installs into the
repo instead when a self-contained checkout is wanted.

## Component responsibilities

| Component | Responsibility |
|-----------|----------------|
| `skills/` | Methodology and rules, injected when relevant. |
| `agents/` | Delegatable specialists with a single role and evidence-based handoff. |
| `policy/` | The mandatory authorization gate every action must pass. |
| `registry/` | Tool metadata (source of truth for install + status). |
| `scripts/install-tools.sh` | OS/arch detection, download/extract, isolated venv for pip tools. |
| `bin/blackheart` | Doctor, tool status, engagement/report scaffolding. |
| `selftest/` | Structural validation, per-tool functional checks, Part C acceptance. |
| `research/` | Sanitized ledger (committed) + private evidence (git-ignored). |

## Data flow for a campaign

1. `blackheart new <eng>` scaffolds the authorization gate + private dirs.
2. Fill the gate from the official brief; record evidence + date.
3. Delegate recon → specialists; each returns evidence, not conclusions.
4. `blackheart-exploit-dev` builds a minimal PoC in an isolated environment.
5. `blackheart-verifier` independently reproduces and classifies.
6. CONFIRMED + in-scope → `blackheart report <eng> <slug>` → 15-section report (private).
7. Update the sanitized ledger. The user submits.

## Safety boundaries in the design

- The gate is a file, not a habit: it must be filled before testing.
- Evidence is separated: sanitized ledger is committed, target evidence is git-ignored.
- The verifier is a separate agent with an explicit falsification duty.
- The installer never uses root except for two optional, clearly-scoped steps.
