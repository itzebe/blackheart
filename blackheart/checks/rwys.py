"""Read what you sign: compare a transaction to the action it was presented as.

A wallet, a Blink, an agent or a dApp shows one thing and signs another. The
display is not in the artifact, so the check works from the *declared intent*:
what the interface said the transaction would do. It then decodes the
transaction and reports every field that does not match -- a selector the intent
did not name, an argument the intent did not state, a program the action never
mentioned.

The EVM side decodes the 4-byte selector and the 32-byte words. The Solana side
decodes a legacy message (signatures, header, keys, blockhash, instructions) by
hand, so a base64 transaction can be read with no SDK and no RPC.

A mismatch is a lead: it says the transaction does not match the intent it is
being checked against, which is the phishing shape, not proof of theft.
"""

from __future__ import annotations

import base64
import binascii

from . import BLOCKED, INCOMPLETE, LEAD, NO_LEADS, CheckResult, Lead, result

#: Selectors whose effect is a standing grant, so an intent that does not name
#: them is worth a lead even when the calldata matches.
APPROVE = "095ea7b3"
SET_APPROVAL_FOR_ALL = "a22cb465"
UNLIMITED = (1 << 256) - 1


def _hex_bytes(text: str) -> bytes:
    body = text[2:] if text.startswith("0x") else text
    if len(body) % 2:
        raise ValueError("odd-length hex")
    return bytes.fromhex(body)


def _word_matches(word: bytes, declared: object) -> bool:
    if isinstance(declared, int):
        return int.from_bytes(word, "big") == declared
    text = str(declared).strip()
    try:
        return int.from_bytes(word, "big") == int(text, 0)
    except ValueError:
        pass
    if text.startswith("0x") and len(text) == 42:  # an address is the low 20 bytes
        return word[12:] == _hex_bytes(text)
    if text.lower() in {"true", "false"}:
        return int.from_bytes(word, "big") == (1 if text.lower() == "true" else 0)
    return word.rstrip(b"\0") == text.encode()


def check_evm(calldata: str, intent: dict) -> CheckResult:
    """Compare EVM calldata to ``intent``: selector, arguments, standing grants."""
    try:
        raw = _hex_bytes(calldata)
    except ValueError as exc:
        return result("rwys-evm", BLOCKED, detail={"error": f"calldata is not hex: {exc}"})
    if len(raw) < 4:
        return result("rwys-evm", BLOCKED,
                      detail={"error": "calldata carries no selector"})
    selector = raw[:4].hex()
    words = [raw[i:i + 32] for i in range(4, len(raw), 32)]
    leads: list[Lead] = []

    declared_selector = str(intent.get("selector", "")).lower().removeprefix("0x")
    if declared_selector and declared_selector != selector:
        leads.append(Lead(
            "rwys:selector-mismatch",
            f"the intent names selector 0x{declared_selector} but the calldata calls 0x{selector}",
            {"declared": declared_selector, "actual": selector}, "high"))

    for index, declared in enumerate(intent.get("args") or []):
        if index >= len(words):
            leads.append(Lead(
                "rwys:missing-argument",
                f"the intent declares argument {index} but the calldata is short",
                {"index": index}, "medium"))
            continue
        if not _word_matches(words[index], declared):
            leads.append(Lead(
                "rwys:argument-mismatch",
                f"argument {index} does not match the intent",
                {"index": index, "declared": str(declared),
                 "actual": "0x" + words[index].hex()}, "high"))

    if intent.get("policy") == "no-unlimited-approval":
        if selector == APPROVE and len(words) >= 2 \
                and int.from_bytes(words[1], "big") == UNLIMITED:
            leads.append(Lead(
                "rwys:unlimited-approval",
                "the calldata grants an unlimited allowance",
                {"spender": "0x" + words[0][12:].hex(), "amount": "2**256-1"},
                "high"))
        if selector == SET_APPROVAL_FOR_ALL and words \
                and int.from_bytes(words[0], "big") == 1:
            leads.append(Lead(
                "rwys:approval-for-all",
                "the calldata grants an operator every token in the collection",
                {"operator": "0x" + words[1][12:].hex() if len(words) > 1 else ""},
                "high"))

    status = LEAD if leads else NO_LEADS
    return result("rwys-evm", status, leads,
                  detail={"selector": selector, "words": len(words)})


# --------------------------------------------------------------------------- #
# Solana: decode a legacy message by hand
# --------------------------------------------------------------------------- #

def _shortvec(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated shortvec")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7
        if shift > 28:
            raise ValueError("shortvec too long")


def decode_legacy_message(message: bytes) -> dict:
    """Decode a serialised legacy message: header, keys, blockhash, instructions."""
    from ..svm.wire import b58encode

    if message and message[0] & 0x80:
        # A versioned message (v0) carries a version prefix this decoder does
        # not read; guessing would misreport every account.
        raise ValueError("versioned message: only a legacy message is decoded")
    sig_count, offset = _shortvec(message, 0)
    offset += 64 * sig_count
    if offset + 3 > len(message):
        raise ValueError("truncated header")
    required, readonly_signed, readonly_unsigned = message[offset:offset + 3]
    offset += 3
    key_count, offset = _shortvec(message, offset)
    keys = []
    for _ in range(key_count):
        if offset + 32 > len(message):
            raise ValueError("truncated account key")
        keys.append(b58encode(message[offset:offset + 32]))
        offset += 32
    if offset + 32 > len(message):
        raise ValueError("truncated blockhash")
    blockhash = message[offset:offset + 32].hex()
    offset += 32
    ix_count, offset = _shortvec(message, offset)
    instructions = []
    for _ in range(ix_count):
        if offset >= len(message):
            raise ValueError("truncated instruction")
        program_index = message[offset]
        offset += 1
        account_count, offset = _shortvec(message, offset)
        accounts = list(message[offset:offset + account_count])
        offset += account_count
        data_len, offset = _shortvec(message, offset)
        data = message[offset:offset + data_len]
        offset += data_len
        instructions.append({
            "program": keys[program_index] if program_index < len(keys) else "",
            "program_index": program_index,
            "accounts": accounts,
            "data": data.hex(),
        })
    return {"required_signatures": required,
            "readonly_signed": readonly_signed,
            "readonly_unsigned": readonly_unsigned,
            "keys": keys, "blockhash": blockhash, "instructions": instructions,
            "trailing_bytes": len(message) - offset}


def check_solana(transaction: str, intent: dict) -> CheckResult:
    """Compare a base64 legacy transaction to the action it was presented as.

    ``intent`` names the programs and instructions the action promised, e.g.
    ``{"programs": [id], "instructions": [{"program": id, "data_prefix": "hex"}]}``.
    """
    try:
        raw = base64.b64decode(transaction, validate=True)
        message = decode_legacy_message(raw)
    except (ValueError, binascii.Error) as exc:
        return result("rwys-solana", BLOCKED,
                      detail={"error": f"not a decodable legacy transaction: {exc}"})
    declared_programs = {p.lower() for p in intent.get("programs") or []}
    declared_ix = [(str(ix.get("program", "")).lower(),
                    str(ix.get("data_prefix", "")).lower())
                   for ix in intent.get("instructions") or []]
    leads: list[Lead] = []
    for index, ix in enumerate(message["instructions"]):
        program = ix["program"].lower()
        if declared_programs and program not in declared_programs:
            leads.append(Lead(
                "rwys:undeclared-program",
                f"instruction {index} calls a program the action never named",
                {"index": index, "program": program}, "high"))
            continue
        if declared_ix:
            matched = any(program == p and ix["data"].startswith(prefix)
                          for p, prefix in declared_ix)
            if not matched:
                leads.append(Lead(
                    "rwys:undeclared-instruction",
                    f"instruction {index} does not match any instruction the action named",
                    {"index": index, "program": program,
                     "data": ix["data"][:64]}, "high"))
    status = LEAD if leads else NO_LEADS
    return result("rwys-solana", status, leads,
                  detail={"instructions": len(message["instructions"]),
                          "keys": len(message["keys"]),
                          "trailing_bytes": message["trailing_bytes"]})
