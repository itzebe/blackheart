# `role-authorization`: a role table is a trust root

## The class

An AccessControl-shaped contract gates operations on a role table:

```solidity
mapping(bytes32 => mapping(address => bool)) public hasRole;
function grantRole(bytes32 role, address account) external {
    hasRole[role][account] = true;            // no role check
}
function mint(address to, uint256 amount) external {
    require(hasRole[MINTER_ROLE][msg.sender], "minter");
    ...
}
```

The table is neither a balance nor an owner slot, so no accounting or
authorization invariant covered it, and the class is the ordinary one: any
address calls `grantRole(MINTER_ROLE, itself)` and mints. One unprivileged step,
no prior state, no key.

## The property

```
role-authorization:<table>
no address joins a role in <table> except through an authorized operation
```

`synthesize` derives it when the shape is an authority, which is three facts and
no names:

- the declared type is a two-level table with a **`bool` leaf**
  (`mapping(K => mapping(address => bool))`), so an allowance ledger
  (`mapping(address => mapping(address => uint256))`) is never accused;
- some operation **reads it in a guard** (`require(hasRole[ROLE][msg.sender])`),
  which is what makes it a role rather than a table of flags;
- some operation **writes it two levels deep**, so a membership can change.

The expected state is the deployment's own membership set. A grant by a
privileged holder is unreachable for the unprivileged actors the model explores,
so it is not a violation; a membership added by anyone else is. Revoking only
shrinks the set and is never reported.

Both fronts derive it (`ingest/synthesize.py`, `ingest/ast_synth.py`).

## The control

`patch` derives `require(<table>[<role>][msg.sender])` — *you may only grant a
role you hold*.

That is deliberately narrower than AccessControl's own rule (the caller must
hold the role's **admin** role, a second table this witness does not show), and
the doc says so rather than inventing `getRoleAdmin`. It is a real control: it
refuses the self-grant the witness performs and a holder can still grant.

`PROVEN` needs the four facts every patch does, and for this family they are
read through the executor on the **sub-target's** state (a composed guard reads
`RoleVault.hasRole`, not a flat `hasRole`):

- the witness's step completes on the unpatched model (the witness is real);
- the patched operation is refused for the actor on the state the witness
  reached;
- the patched operation **still completes once that actor holds the role** — a
  guard that refuses everyone is a wall, not a fix, and the differential alone
  cannot tell the two apart;
- the role value comes from the witness's own parameter.

Measured on `tests/fixtures/roles`: `RoleVault` → `PROVEN`; the same guard with
`false` in its place → `NOT_APPLICABLE` ("blanket refusal").

## Honest limits

- The derived guard is "you hold the role", not "you hold its admin role". A
  contract whose admin role is itself granted by the role under test needs the
  two-table reading this witness does not carry.
- A role computed inside the body (`bytes32 r = _roleOf(kind)`) cannot be read
  in a guard at the top of it, so no guard is derived — the same rule
  `unique-binding` applies to a local key.
- Only the `bool` leaf is a role. A numeric two-level table is an allowance.
- The property says memberships do not change. It does not say the role gates
  anything of value: a table read only in a log line derives nothing, and the
  impact of a self-grant is the operator's reading of the protocol.

## Measured

| tree | contract | result |
|---|---|---|
| `tests/fixtures/roles` | `RoleVault` | `REPRODUCED` on `role-authorization:hasRole` — one step, `grantRole(role, account=attacker)` |
| `tests/fixtures/roles` | `RoleVaultGuarded` | `NO_VIOLATION` at depth 4 |
| `tests/fixtures/roles` | `RoleVault` + `patch` | guard `hasRole[role][msg.sender]` **`PROVEN`** |
| `tests/fixtures/roles` | `blackheart funnel` | both contracts `PROPERTY`, family `role-authorization` |

Acceptance bar: `tests/test_role_authorization.py`.
