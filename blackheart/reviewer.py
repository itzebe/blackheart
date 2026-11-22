"""Use a genuinely independent reviewer when one is available.

Resolution already distinguishes a configured key from a verified, distinct
model. This module makes the *use* first-class: it asks the resolved provider
directly, records the real independence, and returns ``UNAVAILABLE`` rather than
quietly substituting the primary model. A caller that wants a same-model review
must ask for it explicitly and record ``SAME_MODEL``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .models import ReviewIndependence
from .providers.router import ReviewerModel, resolve_reviewer_model

STATUSES = ("INDEPENDENT", "UNAVAILABLE", "ERROR")


@dataclass
class ReviewOutcome:
    status: str
    independence: ReviewIndependence
    provider: str = ""
    model: str = ""
    text: str = ""
    reason: str = ""
    configured: bool = False
    verified: bool = False

    @property
    def independent(self) -> bool:
        return self.status == "INDEPENDENT" and self.independence is ReviewIndependence.INDEPENDENT_MODEL

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "independence": self.independence.value,
            "provider": self.provider,
            "model": self.model,
            "text": self.text,
            "reason": self.reason,
            "configured": self.configured,
            "verified": self.verified,
        }


def independent_review(
    router: Any,
    prompt: str,
    *,
    primary: str = "",
    data_class: str = "public",
    preferred: Optional[list[str]] = None,
    probe: bool = True,
    timeout: int = 60,
    system: str = "",
) -> ReviewOutcome:
    """Run a review on the resolved distinct model, or say why it could not."""
    reviewer: ReviewerModel = resolve_reviewer_model(
        router, primary=primary, data_class=data_class, preferred=preferred,
        probe=probe, timeout=min(timeout, 30),
    )
    if not reviewer.available:
        return ReviewOutcome(
            "UNAVAILABLE", ReviewIndependence.SAME_MODEL,
            reviewer.provider, reviewer.model, reason=reviewer.reason,
            configured=reviewer.configured, verified=reviewer.verified,
        )
    result = router.complete_with(
        reviewer.provider, prompt, model=reviewer.model, data_class=data_class,
        system=system, timeout=timeout,
    )
    if not result.ok:
        return ReviewOutcome(
            "ERROR", ReviewIndependence.SAME_MODEL, reviewer.provider,
            reviewer.model, reason=result.error, configured=reviewer.configured,
            verified=reviewer.verified,
        )
    return ReviewOutcome(
        "INDEPENDENT", reviewer.independence, result.provider, result.model,
        result.text, "reviewed by a distinct, verified model",
        reviewer.configured, reviewer.verified,
    )
