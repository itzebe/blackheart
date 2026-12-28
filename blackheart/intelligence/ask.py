"""Standing external-help policy: BLACKHEART asks the keyless providers by default.

``ask(question)`` uses the keyless default order, and ``provider_order()`` honours
``BLACKHEART_INTEL_ORDER`` so a deployment can reorder or narrow providers without
code changes.
"""

from __future__ import annotations

import os
from typing import Optional

from .providers import DEFAULT_ORDER, ProviderRegistry, RoutedSearch, SearchRouter

ORDER_ENV = "BLACKHEART_INTEL_ORDER"


def provider_order() -> tuple[str, ...]:
    """The keyless default; ``BLACKHEART_INTEL_ORDER`` (comma list) overrides it."""
    raw = os.environ.get(ORDER_ENV, "").strip()
    if raw:
        return tuple(p.strip() for p in raw.split(",") if p.strip())
    return DEFAULT_ORDER


def ask(
    question: str,
    *,
    count: int = 10,
    registry: Optional[ProviderRegistry] = None,
    cross_check: bool = False,
) -> RoutedSearch:
    """Ask the intelligence router (keyless by default)."""
    router = SearchRouter(registry)
    return router.search(question, count=count, order=provider_order(),
                         cross_check=cross_check)
