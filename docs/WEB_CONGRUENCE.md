# Web congruence: the gate must not depend on how a request is spelled

`blackheart web-congruence URL --authorization RECORD`

Every other web scanner tests one URL per object and matches a signature
database. This engine tests a **relation** instead, which is why it needs no
signatures, no payload list and no guessed endpoint:

- **Same-gate.** Two requests a correct server must treat as the same resource
  -- the same path with a trailing slash, a doubled slash, a dot segment, a
  trailing dot, a path parameter, one percent-encoded character, a different
  method, or routed through a rewrite header -- must receive the same
  authorization decision. When one spelling is allowed and another is refused,
  the allowed one is a bypass and the pair of requests is the reproduction.
- **Different-gate.** One request read by the object's owner and by a second
  identity must *not* receive the same answer when the object is private. When
  it does, that is object-level authorization failure (BOLA/IDOR), shown by the
  response the second identity actually received.

The bug shape is the ordinary one: the authorization middleware matches the path
as it arrived, and the router normalises it afterwards. `/obj/1` is gated and
`/obj/1/` is not. Nothing in a signature database describes that, and the pair
does.

## Axes

| axis | variants | the bug it reaches |
|---|---|---|
| `path` | trailing slash, doubled slash, `/./`, trailing `.`, `;` path parameter, one percent-encoded character | auth middleware that matches before the router rewrites the path |
| `method` | `HEAD`, `POST` with `X-HTTP-Method-Override: GET` | a static or cache layer that answers a method the gate never sees |
| `header` | `X-Original-URL`, `X-Rewrite-URL` at the origin root | a front proxy that routes on the header while the backend skips its check |
| `identity` | the same request under a second identity (`--other-header`) | object-level authorization failure (BOLA/IDOR) |

## Verdicts, and the three rules that keep them honest

| verdict | meaning | lead |
|---|---|---|
| `CONGRUENT` | the same decision (both allowed, or both refused) | no |
| `BYPASS` | one spelling allowed (2xx), the other explicitly denied (401/403) | **yes** |
| `BOLA` | a second identity read the same object the owner read | **yes** |
| `INCONSISTENT` | the answers differ, but not as an authorization decision | no |
| `NORMALISED` | a redirect, to the same place the canonical request redirects | no |
| `UNSUPPORTED` | the method is not implemented (405/501) | no |
| `NOT_ROUTED` | the spelling is not routed (404) while the canonical one is served | no |
| `VOLATILE` | the same request answered differently twice; nothing is concluded | no |
| `BLOCKED` | the request was refused before it was sent, with the reason | no |

1. **Stability before a verdict.** Every observation is sent `--replicate` times
   (default 2) and compared only when the repeats agree. A page with a
   timestamp, a CSRF token or a rotating element is `VOLATILE`, and no
   conclusion is drawn from it. This is the rule that stops a dynamic page from
   being reported as a bypass.
2. **A routing difference is not an authorization difference.** A 404 does not
   establish a gate: many servers answer it for a spelling they do not route, so
   `BYPASS` requires an explicit 401/403 on one side and a 2xx on the other. A
   redirect that lands where the canonical request's redirect lands is
   `NORMALISED`; a method the endpoint genuinely does not implement is
   `UNSUPPORTED`.
3. **Only a gate disagreement is a lead.** Two allowed responses whose bodies
   merely differ are `INCONSISTENT`: recorded, never reported as a bypass.

## Authorization

Every request goes through the same gate as the rest of the web layer
(`blackheart.web.gate.authorize`), and every request is paced through the noise
governor when `BLACKHEART_NOISE_PROFILE` is set.

The declared URL is the single authority. A variant may inherit that decision
only when it is provably a **spelling** of the declared resource: same origin,
same query, and a decoded path that normalises to the declared path without
introducing `..` or a backslash. Anything else -- another origin, another path,
another query -- is `BLOCKED` before it is sent, an explicit exclusion or deny
pattern still wins, and a record whose declared URL is not authorized sends
nothing at all. `blackheart.web.congruence._covered_by` is the single predicate
that decides this, and it is unit-tested against the escapes.

## Use

```bash
# one declared resource, all three axes
blackheart web-congruence https://target.example/api/orders/1 \
    --authorization auth.json --header 'Cookie: session=...' \
    --marker 'order-1' --json

# object-level authorization: the owner's session vs a second identity
blackheart web-congruence https://target.example/api/orders/1 \
    --authorization auth.json --header 'Cookie: session=owner' \
    --other-header 'Cookie: session=other' --marker 'order-1'

# record the leads through the one evidence-gated recorder
blackheart web-congruence ... --record
```

A result is a lead, never a finding. `BYPASS` and `BOLA` become findings only
through the same reproduction, evidence and independent-verification gate as
every other observation (`docs/WEB.md`).

## Honest limits

- The axes are the ones listed. A normalisation the engine does not generate (a
  framework-specific rewrite rule, a middleware that decodes twice) is not
  tested, and `CONGRUENT` over this set is not "the gate is correct".
- `--replicate 1` turns the stability rule off. It is faster and it can report a
  dynamic page as `INCONSISTENT`; it can never report one as `BYPASS`.
- The second-identity relation needs a marker (or an identical body) to conclude
  `BOLA`. Without either it reports `INCONSISTENT`, because two allowed
  responses that differ are not proof of the same object.
