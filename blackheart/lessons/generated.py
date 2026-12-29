"""The generated-model store: a proven pair, kept outside the core registry.

A synthetic model is written here only after it has been *proven*: the vulnerable
class breaks an invariant an unprivileged actor can reach, the guarded class
shares that invariant and does not break it, and the guarded search is exhaustive
to the stated depth. The store is the registration point for that proof; the core
``invariants.registry`` stays static, so a generated model can never silently
change the engine's own corpus.

Every entry is content-addressed by the model source. ``make_target`` can load a
stored entry by name after the proof has been recorded.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any, Optional

INDEX = "index.json"


def default_root() -> Path:
    return Path(os.environ.get("BLACKHEART_GENERATED_MODELS",
                               "~/.blackheart/generated-models")).expanduser()


@dataclass(frozen=True)
class GeneratedModel:
    name: str
    vulnerable: str
    guarded: str
    path: str
    invariant_id: str
    control_change: str
    tactic_id: str = ""
    sha256: str = ""

    def to_dict(self) -> dict:
        return {"name": self.name, "vulnerable": self.vulnerable,
                "guarded": self.guarded, "path": self.path,
                "invariant_id": self.invariant_id,
                "control_change": self.control_change,
                "tactic_id": self.tactic_id, "sha256": self.sha256}


def _read_index(root: Path) -> list[dict]:
    path = root / INDEX
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return [entry for entry in payload if isinstance(entry, dict)]


def list_generated(root: Optional[str | Path] = None) -> list[GeneratedModel]:
    base = Path(root).expanduser() if root else default_root()
    out: list[GeneratedModel] = []
    for entry in _read_index(base):
        try:
            out.append(GeneratedModel(
                name=str(entry["name"]), vulnerable=str(entry["vulnerable"]),
                guarded=str(entry["guarded"]), path=str(entry["path"]),
                invariant_id=str(entry.get("invariant_id", "")),
                control_change=str(entry.get("control_change", "")),
                tactic_id=str(entry.get("tactic_id", "")),
                sha256=str(entry.get("sha256", ""))))
        except (KeyError, TypeError):
            continue
    return out


def _load_module(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        f"blackheart_generated_{hashlib.sha256(str(path).encode()).hexdigest()[:12]}",
        path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load generated model {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_generated_target(name: str, root: Optional[str | Path] = None) -> Any:
    """Instantiate a stored generated target by its registered name.

    A name may be the model name, the vulnerable class name or the guarded class
    name. An absent name raises ``KeyError`` so the core registry can keep its
    own honest "unknown target" message.
    """
    for entry in list_generated(root):
        if name not in (entry.name, entry.vulnerable, entry.guarded):
            continue
        path = Path(entry.path)
        if entry.sha256 and hashlib.sha256(path.read_bytes()).hexdigest() != entry.sha256:
            raise ValueError(f"generated model {entry.name!r} failed its content hash")
        module = _load_module(path)
        class_name = entry.guarded if name == entry.guarded else entry.vulnerable
        cls = getattr(module, class_name, None)
        if cls is None:
            raise KeyError(f"generated model {entry.name!r} does not define {class_name!r}")
        return cls()
    raise KeyError(name)


def register(root: str | Path, *, source: str, model_name: str,
             vulnerable: str, guarded: str, invariant_id: str,
             control_change: str, tactic_id: str = "",
             manifest_extra: Optional[dict] = None) -> GeneratedModel:
    """Persist a *proven* model module and append it to the index.

    ``source`` is the already-validated module text. The caller must have run the
    proof gate first; this function does not re-run it and refuses an empty
    invariant id, because an entry with no invariant is not a model.
    """
    if not invariant_id.strip():
        raise ValueError("a generated model must name the invariant it proves")
    base = Path(root).expanduser()
    slug = "".join(ch if ch.isalnum() or ch in "-_" else "-"
                   for ch in model_name.lower()).strip("-") or "generated"
    target = base / slug
    if (target / "model.py").exists():
        raise FileExistsError(f"generated model {slug!r} already exists")
    target.mkdir(parents=True, exist_ok=False)
    path = target / "model.py"
    path.write_text(source, encoding="utf-8")
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    entry = GeneratedModel(
        name=model_name, vulnerable=vulnerable, guarded=guarded,
        path=str(path), invariant_id=invariant_id,
        control_change=control_change, tactic_id=tactic_id, sha256=digest)
    payload = entry.to_dict()
    payload.update(manifest_extra or {})
    (target / "manifest.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    index = _read_index(base)
    index = [row for row in index if row.get("name") != model_name]
    index.append(payload)
    base.mkdir(parents=True, exist_ok=True)
    (base / INDEX).write_text(
        json.dumps(index, indent=2, sort_keys=True), encoding="utf-8")
    return entry
