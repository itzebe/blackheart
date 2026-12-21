"""A Solana transaction plan: the constraints a serialised transaction must meet.

Three classes live in the transaction's *assembly*, not in a program's state:

* an address lookup table that is not frozen can be extended after the fact, so
  the accounts a signed message resolves to are not the accounts it was
  simulated with;
* a signer supplied through a writable lookup table is a substitution the wallet
  cannot show;
* a batch that does not fit the 1232-byte packet limit (or the 64-account lock
  limit) is a transaction that fails or is silently truncated -- the
  transaction-buffer denial of service.

The check reads a declared plan, so it needs no RPC and no validator. A plan is
the honest input: the accounts, whether an ALT is used and frozen, whether it
supplies a signer, the serialised size and the instruction count.
"""

from __future__ import annotations

import base64
import binascii

from . import BLOCKED, LEAD, NO_LEADS, CheckResult, Lead, result

#: A Solana packet is 1232 bytes; a message may lock at most 64 accounts.
PACKET_LIMIT = 1232
ACCOUNT_LIMIT = 64


def check_plan(plan: dict) -> CheckResult:
    """Check a transaction plan for the ALT, size and account-limit classes."""
    if not isinstance(plan, dict):
        return result("solana-txcheck", BLOCKED,
                      detail={"error": "the plan must be an object"})
    leads: list[Lead] = []
    alt = plan.get("alt") or {}
    if alt.get("used"):
        if alt.get("frozen") is False:
            leads.append(Lead(
                "solana-tx:alt-not-frozen",
                "the transaction uses an address lookup table that is not frozen, "
                "so the resolved accounts can change after signing",
                {"table": alt.get("address", ""), "frozen": False}, "high"))
        if alt.get("supplies_signer"):
            leads.append(Lead(
                "solana-tx:alt-supplies-signer",
                "a signer is supplied through a writable lookup table, so the "
                "wallet cannot show which key authorises the transaction",
                {"table": alt.get("address", "")}, "high"))

    size = plan.get("serialized_size")
    if size is None and plan.get("message_base64"):
        try:
            size = len(base64.b64decode(plan["message_base64"], validate=True))
        except (ValueError, binascii.Error):
            return result("solana-txcheck", BLOCKED,
                          detail={"error": "message_base64 is not base64"})
    if isinstance(size, int) and size > PACKET_LIMIT:
        leads.append(Lead(
            "solana-tx:oversized",
            f"the serialised transaction is {size} bytes, over the {PACKET_LIMIT}-byte packet limit",
            {"size": size, "limit": PACKET_LIMIT}, "medium"))

    accounts = plan.get("accounts")
    if isinstance(accounts, int) and accounts > ACCOUNT_LIMIT:
        leads.append(Lead(
            "solana-tx:account-limit",
            f"the transaction locks {accounts} accounts, over the {ACCOUNT_LIMIT}-account limit",
            {"accounts": accounts, "limit": ACCOUNT_LIMIT}, "medium"))

    status = LEAD if leads else NO_LEADS
    return result("solana-txcheck", status, leads,
                  detail={"size": size, "accounts": accounts,
                          "alt_used": bool(alt.get("used"))})
