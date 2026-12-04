"""TLS 1.3 style PSK binder checking with a toy transcript.

A client hello carries the ticket identifier, an obfuscated age, optional
early data and a binder.  The server walks five ordered stages -- parse,
ticket, psk, binder, verdict -- and refuses at the first stage that fails.

The early secret is extracted from the ticket key, the binder key and the
finished key come from labelled derivation with the transcript hash, and the
binder itself is an HMAC over the truncated transcript.  The ticket book
records the last accepted age and the tickets already used, and only the
verdict stage writes to it.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid psk hello"

MAGIC = b"CH13"
VERSION = 0x03
MODE_PSK = 0
MODE_PSK_DHE = 1
TICKET_LEN = 8
BINDER_LEN = 32
HASH_LEN = 32
MAX_EARLY = 1024
STAGES = ["parse", "ticket", "psk", "binder", "verdict"]


def parameters():
    """Wire constants, windows and stage names."""
    return {
        "magic": MAGIC,
        "version": VERSION,
        "modes": {"psk": MODE_PSK, "psk_dhe": MODE_PSK_DHE},
        "ticket_len": TICKET_LEN,
        "binder_len": BINDER_LEN,
        "hash_len": HASH_LEN,
        "max_early": MAX_EARLY,
        "stages": list(STAGES),
    }


def _hkdf_expand(prk, info, length):
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(prk), block + bytes(info) + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def hkdf_expand_label(secret, label, context, length):
    """TLS 1.3 style expansion: length word, label prefix and context."""
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError(ERROR)
    if length > 0xFFFF:
        raise ValueError(ERROR)
    label = bytes(label)
    context = bytes(context)
    if len(label) + 6 > 0xFF or len(context) > 0xFF:
        raise ValueError(ERROR)
    body = (
        length.to_bytes(2, "big")
        + bytes([6 + len(label)])
        + b"tls13 "
        + label
        + bytes([len(context)])
        + context
    )
    return _hkdf_expand(secret, body, length)


def derive_secret(secret, label, messages):
    """Labelled derivation over a transcript hash."""
    return hkdf_expand_label(
        secret, label, hashlib.sha256(bytes(messages)).digest(), HASH_LEN
    )


def _early_secret(psk):
    """Extract step with an empty salt."""
    return hmac.new(b"", bytes(psk), hashlib.sha256).digest()


def _binder_key(psk):
    """Binder key for a ticket."""
    return derive_secret(_early_secret(psk), b"res binder", b"")


def _finished_key(secret):
    """Finished key from any traffic secret."""
    return hkdf_expand_label(secret, b"finished", b"", HASH_LEN)


def make_binder(psk, transcript):
    """Binder over the truncated transcript."""
    finished = _finished_key(_binder_key(psk))
    return hmac.new(finished, hashlib.sha256(bytes(transcript)).digest(), hashlib.sha256).digest()


def build_client_hello(ticket, mode, obfuscated_age, early_data, transcript, psk):
    """Wire form of one client hello with a computed binder."""
    if not isinstance(ticket, (bytes, bytearray)) or len(ticket) != TICKET_LEN:
        raise ValueError(ERROR)
    if mode not in (MODE_PSK, MODE_PSK_DHE):
        raise ValueError(ERROR)
    if not isinstance(early_data, (bytes, bytearray)) or len(early_data) > MAX_EARLY:
        raise ValueError(ERROR)
    if not isinstance(obfuscated_age, int) or not 0 <= obfuscated_age <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    binder = make_binder(psk, transcript)
    return (
        MAGIC
        + bytes([VERSION, mode])
        + bytes(ticket)
        + obfuscated_age.to_bytes(4, "big")
        + len(early_data).to_bytes(2, "big")
        + bytes(early_data)
        + binder
    )


def parse_client_hello(blob):
    """Strict decode with the binder length fixed."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError(ERROR)
    raw = bytes(blob)
    if len(raw) < 18 + BINDER_LEN or raw[:4] != MAGIC:
        raise ValueError(ERROR)
    if raw[4] != VERSION:
        raise ValueError(ERROR)
    mode = raw[5]
    if mode not in (MODE_PSK, MODE_PSK_DHE):
        raise ValueError(ERROR)
    early_len = int.from_bytes(raw[18:20], "big")
    total = 20 + early_len + BINDER_LEN
    if len(raw) != total:
        raise ValueError(ERROR)
    return {
        "version": raw[4],
        "mode": mode,
        "ticket": raw[6:14],
        "obfuscated_age": int.from_bytes(raw[14:18], "big"),
        "early_data": raw[20 : 20 + early_len],
        "binder": raw[20 + early_len :],
    }


def new_state():
    """Ticket book: known tickets, used tickets and a counter."""
    return {"tickets": {}, "used": [], "count": 0}


def register_ticket(state, ticket, psk, start, lifetime, early=True):
    """Add one ticket to the book."""
    if not isinstance(state, dict) or not isinstance(state.get("tickets"), dict):
        raise ValueError(ERROR)
    if not isinstance(ticket, (bytes, bytearray)) or len(ticket) != TICKET_LEN:
        raise ValueError(ERROR)
    if not isinstance(psk, (bytes, bytearray)) or not psk:
        raise ValueError(ERROR)
    if not isinstance(start, int) or not isinstance(lifetime, int) or lifetime <= 0:
        raise ValueError(ERROR)
    state["tickets"][bytes(ticket)] = {
        "psk": bytes(psk),
        "start": start,
        "lifetime": lifetime,
        "last_age": 0,
        "early": bool(early),
    }
    return state


def open_client_hello(state, blob, transcript, now):
    """Five ordered stages; the ticket book moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "bad_hello",
        "stages": ["parse"],
        "ticket": None,
        "binder_ok": False,
        "digest": None,
    }
    if not isinstance(state, dict) or not isinstance(state.get("tickets"), dict):
        raise ValueError(ERROR)
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise ValueError(ERROR)
    try:
        hello = parse_client_hello(blob)
    except ValueError:
        return result
    ticket = hello["ticket"]

    result["stage"] = "ticket"
    record = state["tickets"].get(ticket)
    if record is None:
        result["stages"] = STAGES[:2]
        result["reason"] = "unknown_ticket"
        return result
    age = hello["obfuscated_age"] - record["start"]
    if age > record["lifetime"]:
        result["stages"] = STAGES[:2]
        result["reason"] = "stale_ticket"
        return result
    if age > now - record["start"]:
        result["stages"] = STAGES[:2]
        result["reason"] = "future_age"
        return result
    if age < record["last_age"]:
        result["stages"] = STAGES[:2]
        result["reason"] = "age_rollback"
        return result

    result["stage"] = "psk"
    expected = make_binder(record["psk"], transcript)

    result["stage"] = "binder"
    if not hmac.compare_digest(hello["binder"], expected):
        result["stages"] = STAGES[:4]
        result["reason"] = "bad_binder"
        return result

    result["stage"] = "verdict"
    if ticket in state["used"]:
        result["stages"] = STAGES[:5]
        result["reason"] = "replay_ticket"
        return result
    if hello["early_data"] and not record["early"]:
        result["stages"] = STAGES[:5]
        result["reason"] = "early_not_allowed"
        return result
    record["last_age"] = age
    state["used"].append(ticket)
    state["count"] = state.get("count", 0) + 1
    result["state"] = "accepted"
    result["stage"] = "verdict"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["ticket"] = ticket
    result["binder_ok"] = True
    result["digest"] = hashlib.sha256(expected + ticket + bytes(transcript)).digest()
    return result