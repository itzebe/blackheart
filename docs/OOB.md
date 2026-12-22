# Out-of-band callbacks (`blackheart oob`)

A blind SSRF or blind XSS only shows up when the target calls back to a URL you
control. `blackheart/oob.py` (standard library only) allocates an opaque
callback token bound to one task, so a callback proves the target reached it and
cannot be read across task boundaries. Ported from ARTEX's `oob`.

## Safety

- **Opt-in** — the listener opens a port only when `OobListener.start()` is
  called; `blackheart oob allocate` opens none.
- **Task-scoped** — every token is bound to one task; `interactions(task)` never
  returns another task's callbacks.
- **HMAC-bound** — the token is `oob_` + HMAC-SHA256(secret, task|label|seq); a
  shared secret makes `allocate` deterministic across processes.
- **Bounded** — at most 1024 probes, 128 per task, 256 interactions per token;
  the callback path (256 B) and method (16 B) are truncated; the body is
  discarded.

## Commands

```bash
blackheart oob allocate --task T [--label L] --base https://oob.example [--secret HEX]
```

The `OobListener` (library) receives the callbacks and records them.

## Acceptance bar

`tests/test_oob.py`: allocation and validity; HMAC determinism per secret; task
isolation; an unknown token is `None`; the per-task limit; and the opt-in
listener records a real callback (204) and rejects an unknown token (404).
