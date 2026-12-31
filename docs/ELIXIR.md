# Elixir — the ledger model

Elixir was `LEADS_ONLY`: a rule pack could flag it and nothing could run it. The
language this matters for is the explorer class — Blockscout's core is 15 MB of
Elixir — where the classes a program pays for (business logic, access control)
live in code no model reached.

Elixir now derives the **shared ledger model** (`ingest/ledger_synth.py`), the
same statement grammar every ledger dialect uses, so the models cannot drift.

## What is read

A `defmodule` body, and each `def` clause inside it:

| Elixir | the shared grammar |
|---|---|
| `Map.put(state.balances, k, v)` | `balances.set(k, v)` |
| `Map.get(state.balances, k, 0)` | `balances.get(k)` |
| `Map.update!(state.balances, k, &(&1 + v))` | `balances.set(k, balances.get(k) + v)` |
| `%{state \| total: state.total + v}` | `total = total + v` |
| `def f(state, who, amount) when cond do` | `if (!(cond)) throw` |
| `if cond do raise ... end` | `if (cond) throw` |
| `unless cond do raise ... end` | `if (!(cond)) throw` |

The first argument is the ledger the clause returns, not an input, so it is
dropped from the operation's parameters. A `when` clause **proceeds on true**, so
its abort is its negation — a wrong sign would silently invert every guard (it
did, and the guarded twin fired until it was fixed).

The invariants are the model's own: `conservation` (`sum(balances) == total`) and
`supply-authorization` (a mint-named clause that raises the total with no guard).
A `deposit` that raises the total is legitimate and is not flagged.

## What is not read

A GenServer callback routed through `handle_call` with a construct outside the
grammar (a tuple-wrapped `{:ok, ...}`, a pipe into a framework function, a
`Repo` call) is **named `UNMODELLED`**, never guessed. Phoenix route
reachability is not modelled, so an Elixir rule-pack lead is still a lead and
`REMOTE`/`DB_INTERNAL` triage over Elixir is `UNKNOWN`.

## Measured

`tests/fixtures/elixir_wallet/{vulnerable,guarded}`: the unguarded `mint` breaks
`supply-authorization` at depth 2 and the `when amount > 0` twin holds;
`depth-scan` answers `DEEP` for an Elixir tree. Acceptance bar:
`tests/test_elixir_model.py`.

Honest limit: a reference model of the accounting shape, not the program — the
initial balances are declared, not read from storage.


## The request-authorization model (`ingest/phoenix.py`)

The ledger shape is one family; the second is the one a web program pays for: a
**mutating route that runs without an authentication gate**. It is derived from
the tree's own router and controllers and it is a state machine, not a static
check: an unauthenticated write is a reachable state.

| read | from |
|---|---|
| `pipeline :x do plug ... end` | the router |
| `pipe_through [:a]` / `pipe_through(:a)` | the scope a route sits in |
| `get "/x", C, :a` / `get("/x", C, :a)` | the route |
| `plug :x` / `plug(X)` / `plug :x when action in [...]` | the controller |
| an **auth plug**, by structure | a plug that halts or redirects while reading the session |
| a **login action**, by structure | a body that writes the session (`put_session`/`sign_in`/`assign(:current_user`) |
| a **mutating action** | `create`/`update`/`delete`, or a body that writes (`Repo.insert`/`update`/`delete`, `Ecto.Multi`) |

The invariant is `request-authorization`: no unauthenticated actor reaches a
mutating action. The search tries every actor, so an unguarded action breaks it
on the first step and a guarded one can only run after `login`.

Precision rules: the login action is the way in, not a mutating action; a route
that cannot mutate is not an operation; and a tree with **no** login action says
so -- its guarded actions are unreachable, so a clean search over them is not a
proof.

Measured on Blockscout (282 routes, 14 pipelines): the reader resolves the
router's pipelines and names **two** mutating routes, both on the `:api`
pipeline and both unguarded -- `POST /contract_verifications` and
`POST /verified_smart_contracts`. That is a **lead**, not a finding: a public
contract-verification submission is the product's public feature, so "unguarded"
there is a design decision to read, not a defect to report.

Two forms cost a measurement each, and both are pinned by tests: a route written
with parentheses and a `pipe_through(:api)` are the same statements as their bare
forms, and `lib/` is build output in a JS tree but the **source** directory of an
Elixir one -- the shared hygiene rule excluded every Phoenix file and reported
"no route" about a router full of them.


## Object-level authorization (`object-authorization`)

A route that addresses **one record** by an identifier from the request and looks
it up by id alone lets any authenticated actor reach another actor's record --
IDOR. It is the same Phoenix state machine with a second invariant, over
`owners × access`:

- a record route is a route with a path parameter whose action **binds** it
  (`%{"id" => id}`, `%{"address_hash" => h}`) and touches stored data
  (`Repo.`, `Chain.`, `Identity.find_identity`, `WatchlistAddress.delete`, ...);
- it is an object-level operation only where a session can exist: a record route
  with no auth plug is **named** ("public record route"), never modelled as IDOR;
- `guarded` reads a gate in a pipeline **or in the action**:
  `with {:auth, %{id: uid}} <- {:auth, current_user(conn)}` is how a controller
  refuses an anonymous caller when no plug carries the session;
- `owns` is the session scoping of the lookup: `Repo.get_by(..., user_id:
  current_user.id)`, `Ecto.assoc(current_user, ...)`, `authorize(`, `Guardian`,
  `Bodyguard`, `Canada`, `permit(`, `current_user` -- including in a same-module
  helper the action calls, and **one hop of resolved callees**, so a context that
  scopes internally (`Invoices.get!(user_id, id)` ->
  `Repo.get_by(..., user_id: user_id)`) counts even when the controller never
  spells the session. One hop on purpose: a deep call graph is a different claim.

Measured on Blockscout: 40 record routes, **12 behind auth, all 12 scoped, 0
unscoped** -- no IDOR candidate in its account routes. The bound is honest:
`owns` is a token test over the action and its same-module helpers, so a
controller that reads `current_user` for display while looking up by id alone
would be a false negative, and a context that scopes internally without the
caller naming the user is not seen.
