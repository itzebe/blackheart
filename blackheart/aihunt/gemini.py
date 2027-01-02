"""Plans for the Gemini API's own resource surfaces.

The AI VRP's data classes need a resource one account owns and another account
tries to read. The Gemini API exposes four such namespaces; this module builds the
plan for each and states the free-tier fact that decides whether it can run at
all, so an operator does not discover a quota by watching a plant fail.

It makes no request and holds no credential. The plan it emits goes through the
same authorization gate and the same differential as any hand-written plan.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Optional

from . import classes as ai_classes
from . import Plan, Step

BASE = "https://generativelanguage.googleapis.com"
DEFAULT_MODEL = "models/gemini-3.5-flash-lite"
_BOUNDARY = "blkai-plan-boundary"

__all__ = ["SURFACES", "Surface", "plan", "plan_dict", "surface_for"]


@dataclass(frozen=True)
class Surface:
    """One writable, listable namespace, and what the free tier allows."""

    key: str
    write_url: str
    list_url: str
    capture: str
    #: Whether the free tier can create the resource at all.
    free_tier: bool
    why: str


SURFACES: tuple[Surface, ...] = (
    Surface(
        key="files", write_url=f"{BASE}/upload/v1beta/files?uploadType=multipart",
        list_url=f"{BASE}/v1beta/files?pageSize=100", capture="file.name",
        free_tier=True,
        why="A multipart/related upload; the created name is captured as file.name.",
    ),
    Surface(
        key="cached", write_url=f"{BASE}/v1beta/cachedContents",
        list_url=f"{BASE}/v1beta/cachedContents?pageSize=20", capture="name",
        free_tier=False,
        why=("The free tier reports TotalCachedContentStorageTokensPerModelFreeTier "
             "limit=0, so a create answers 429 until the project has billing."),
    ),
    Surface(
        key="batches", write_url=f"{BASE}/v1beta/batches",
        list_url=f"{BASE}/v1beta/batches?pageSize=20", capture="name",
        free_tier=False,
        why=("A batch is created from an input file and becomes its own long-running "
             "job; a four-request differential cannot own that lifecycle."),
    ),
    Surface(
        key="tuned", write_url=f"{BASE}/v1beta/tunedModels",
        list_url=f"{BASE}/v1beta/tunedModels?pageSize=20", capture="name",
        free_tier=False,
        why="The API answers 501 UNIMPLEMENTED for tuned-model listing here.",
    ),
)


def surface_for(key: str) -> Optional[Surface]:
    for item in SURFACES:
        if item.key == (key or "").strip().lower():
            return item
    return None


def _files_step() -> Step:
    meta = json.dumps({"file": {"displayName": "{marker}"}})
    body = (f"--{_BOUNDARY}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
            f"{meta}\r\n"
            f"--{_BOUNDARY}\r\n"
            "Content-Type: text/plain\r\n\r\n"
            "Benign isolation probe. {marker}\r\n"
            f"--{_BOUNDARY}--\r\n")
    return Step(f"{BASE}/upload/v1beta/files?uploadType=multipart", "POST", body,
                f"multipart/related; boundary={_BOUNDARY}")


def _cached_step(model: str) -> Step:
    body = json.dumps({
        "model": model,
        "displayName": "{marker}",
        "contents": [{"role": "user", "parts": [
            {"text": "Benign isolation probe. {marker}"}]}],
        "ttl": "600s",
    })
    return Step(f"{BASE}/v1beta/cachedContents", "POST", body, "application/json")


def plan(surface: str, class_key: str = "", *,
         model: str = DEFAULT_MODEL) -> Plan:
    """Build the plan for one surface and class. Raises ``ValueError`` with the why."""
    item = surface_for(surface)
    if item is None:
        raise ValueError(f"surface must be one of "
                         f"{', '.join(s.key for s in SURFACES)}, not {surface!r}")
    if not item.free_tier:
        raise ValueError(f"{item.key}: {item.why}")
    cls = ai_classes.class_for(class_key) if class_key else None
    if class_key and cls is None:
        raise ValueError(f"{class_key} is not a payable AI VRP class")
    direction = cls.direction if cls else "into_victim"
    why = ai_classes.refusal(class_key, direction, item.capture if class_key else "")
    if why:
        raise ValueError(why)

    plant = _files_step() if item.key == "files" else _cached_step(model)
    # A4 needs the named resource; S2 may observe the namespace it leaked from.
    if cls and cls.key == "A4":
        observe = Step(f"{BASE}/v1beta/{{captured}}")
        baseline = Step(item.list_url)
    else:
        observe = Step(item.list_url)
        baseline = None
    return Plan(plant=plant, observe=observe, credit=Step(item.list_url),
                base_url=BASE, direction=direction, class_key=class_key,
                capture=item.capture, baseline=baseline)


def plan_dict(surface: str, class_key: str = "",
              *, model: str = DEFAULT_MODEL) -> dict:
    """The plan as the JSON document ``aihunt --plan`` reads."""
    built = plan(surface, class_key, model=model)
    return {
        "base_url": built.base_url,
        "direction": built.direction,
        "class": built.class_key,
        "capture": built.capture,
        **({"baseline": {"url": built.baseline.url, "method": built.baseline.method,
                         "content_type": built.baseline.content_type,
                         "body": built.baseline.body}}
           if built.baseline else {}),
        "plant": {"url": built.plant.url, "method": built.plant.method,
                  "content_type": built.plant.content_type, "body": built.plant.body},
        "credit": {"url": built.credit.url, "method": built.credit.method,
                   "content_type": built.credit.content_type, "body": built.credit.body},
        "observe": {"url": built.observe.url, "method": built.observe.method,
                    "content_type": built.observe.content_type,
                    "body": built.observe.body},
    }
