# Evidence — Mission 08 release

Raw artifacts behind the claims in `../REVIEW.md`.

| File | What it shows |
|---|---|
| `provider-liveness.txt` | A real `health()` request to every configured provider. Only the primary is configured; gemini returns HTTP 429 (quota) and groq HTTP 403, and the other eleven providers have no key. **No independent reviewer was available**, which is why the review is labelled `SAME_MODEL` only. |

`provider-liveness.txt` is a negative result and is kept for the same reason a positive
one would be: so the provenance claim in the review can be checked rather than trusted.
A key that is present but fails its probe is reported as `configured`, never
`available` — see `blackheart models reviewer`.

To reproduce:

```sh
python3 -m blackheart models reviewer        # available / configured / verified
python3 - <<'PY'
import os
from blackheart.providers.registry import all_providers
from blackheart.providers.adapters import OpenAICompatibleProvider
for spec in all_providers():
    if not spec.env_key:
        continue
    if not os.environ.get(spec.env_key):
        print(f"{spec.name:12s} NO KEY SET")
        continue
    h = OpenAICompatibleProvider(spec).health(timeout=12)
    print(f"{spec.name:12s} healthy={h.healthy} {h.detail}")
PY
```
