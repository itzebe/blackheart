"""Fail-closed target authorization for the Chromium harness.

The harness drives a real browser, and ``Chromium.run_probe`` used to accept
*any* URL -- so a caller could point the local test browser at a third-party
system. This module is the choke point that decides which targets may be loaded.
It fails closed:

* By default only **loopback** origins (``127.0.0.0/8``, ``::1``,
  ``localhost``) over ``http``/``https`` are allowed -- the harness's documented
  scope ("local loopback origins we control; they never touch a third-party
  system").
* A non-loopback host is allowed only when it is (a) explicitly listed in the
  allowlist (``BLACKHEART_BROWSER_ALLOW_HOSTS``), (b) explicitly opted into with
  ``BLACKHEART_BROWSER_ALLOW_ANY=1``, or (c) classified ``AUTHORIZED`` by
  BLACKHEART's own authorization gate
  (:func:`blackheart.authz.authorize_active_testing`) for the supplied
  :class:`~blackheart.models.AuthorizationRecord`.
* Nothing is allowed silently: every decision records its reason, and the
  ``allow_any`` override is reported by :meth:`TargetPolicy.describe`.

Browser fingerprint or stealth changes are never treated as authorization. A
host is allowed because it is loopback, allowlisted, or authorized in a record --
never because a browser can be made to "look" like a normal client.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit


class TargetNotAllowed(RuntimeError):
    """Raised when a URL is outside the harness's authorized navigation set."""


#: Schemes the harness may navigate to. ``about:blank`` is handled separately
#: (it opens no network connection and is always safe).
ALLOWED_SCHEMES = frozenset({"http", "https"})

#: Hostnames that always denote the local machine.
LOOPBACK_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _is_loopback(host: str) -> bool:
    """True for 127.0.0.0/8, ::1 and the ``localhost`` names."""
    h = host.strip("[]").strip().lower()
    if not h:
        return False
    if h in LOOPBACK_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class TargetDecision:
    """The outcome of a policy check, recorded alongside evidence."""

    allowed: bool
    url: str
    host: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "url": self.url,
            "host": self.host,
            "reason": self.reason,
        }


@dataclass
class TargetPolicy:
    """Decide whether the harness may navigate to a URL (fail-closed).

    ``authorization_record`` is an optional
    :class:`~blackheart.models.AuthorizationRecord`; when supplied, a
    non-loopback host is allowed only if BLACKHEART's authorization gate marks it
    ``AUTHORIZED`` and every program-level check passes. The gate is imported
    lazily so this module has no import-time dependency on the authz package.
    """

    allow_loopback: bool = True
    allowed_hosts: frozenset[str] = frozenset()
    allow_any: bool = False
    authorization_record: Optional[Any] = field(default=None, repr=False)

    @classmethod
    def from_env(cls, authorization_record: Optional[Any] = None) -> "TargetPolicy":
        """Build a policy from the environment.

        ``BLACKHEART_BROWSER_ALLOW_HOSTS`` -- comma-separated extra hosts.
        ``BLACKHEART_BROWSER_ALLOW_ANY``   -- ``1``/``true``/``yes``/``on`` to
        allow any host. This override is explicit and is reported by
        :meth:`describe`; it is never inferred.
        """
        raw = os.environ.get("BLACKHEART_BROWSER_ALLOW_HOSTS", "")
        hosts = frozenset(
            h.strip().strip("[]").lower() for h in raw.split(",") if h.strip()
        )
        allow_any = (
            os.environ.get("BLACKHEART_BROWSER_ALLOW_ANY", "").strip().lower() in _TRUTHY
        )
        return cls(
            allowed_hosts=hosts,
            allow_any=allow_any,
            authorization_record=authorization_record,
        )

    def describe(self) -> dict:
        """A JSON-able description of the active policy, for evidence/audit."""
        return {
            "allow_loopback": self.allow_loopback,
            "allowed_hosts": sorted(self.allowed_hosts),
            "allow_any": self.allow_any,
            "authorization_record": (
                None
                if self.authorization_record is None
                else getattr(self.authorization_record, "program", None)
            ),
            "default_scope": "loopback-only",
        }

    def check(self, url: str) -> TargetDecision:
        """Return an allowed decision for ``url`` or raise :class:`TargetNotAllowed`."""
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()

        if scheme == "about" and parts.path.lower() == "blank":
            return TargetDecision(True, url, "", "about:blank opens no network target")

        if scheme not in ALLOWED_SCHEMES:
            raise TargetNotAllowed(
                f"refusing to navigate to {url!r}: scheme {scheme or '(none)'!r} "
                f"is not one of {sorted(ALLOWED_SCHEMES)}"
            )

        host = (parts.hostname or "").lower()
        if not host:
            raise TargetNotAllowed(f"refusing to navigate to {url!r}: no host in URL")

        if self.allow_loopback and _is_loopback(host):
            return TargetDecision(True, url, host, "loopback origin (default scope)")

        if host in self.allowed_hosts:
            return TargetDecision(
                True,
                url,
                host,
                "host is on the explicit allowlist (BLACKHEART_BROWSER_ALLOW_HOSTS)",
            )

        if self.authorization_record is not None:
            decision = self._authorized_by_record(host)
            if decision is not None and decision.allowed:
                return TargetDecision(
                    True,
                    url,
                    host,
                    "host authorized by record: " + "; ".join(decision.reasons),
                )

        if self.allow_any:
            return TargetDecision(
                True,
                url,
                host,
                "explicit BLACKHEART_BROWSER_ALLOW_ANY override (recorded)",
            )

        raise TargetNotAllowed(
            f"refusing to navigate to {url!r}: host {host!r} is not loopback, not on "
            f"BLACKHEART_BROWSER_ALLOW_HOSTS, and not AUTHORIZED in the authorization "
            f"record (fail-closed)"
        )

    def _authorized_by_record(self, host: str):
        """Ask the authz gate about ``host``; a broken record must deny, not allow."""
        from ..authz import authorize_active_testing  # lazy: avoid an import cycle

        record = self.authorization_record
        if record is None:
            return None
        try:
            return authorize_active_testing(record, host)
        except Exception:  # noqa: BLE001 - fail closed on any malformed record
            return None


__all__ = [
    "ALLOWED_SCHEMES",
    "LOOPBACK_HOSTNAMES",
    "TargetDecision",
    "TargetNotAllowed",
    "TargetPolicy",
]
