"""Public smoke tests for the TLS 1.3 PSK binder desk."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from tls13psk import (
    BINDER_LEN,
    HASH_LEN,
    MAGIC,
    MAX_EARLY,
    MODE_PSK,
    MODE_PSK_DHE,
    STAGES,
    TICKET_LEN,
    VERSION,
    build_client_hello,
    derive_secret,
    hkdf_expand_label,
    make_binder,
    new_state,
    open_client_hello,
    parameters,
    parse_client_hello,
    register_ticket,
)

TICKET = b"ticket01"
PSK = b"ticket-key-one"
TRANSCRIPT = b"transcript-bytes"
START = 1000
LIFETIME = 5000


def spec_expand(secret, label, context, length):
    body = (
        length.to_bytes(2, "big")
        + bytes([6 + len(label)])
        + b"tls13 "
        + label
        + bytes([len(context)])
        + context
    )
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(secret), block + body + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def spec_derive(secret, label, messages):
    return spec_expand(secret, label, hashlib.sha256(bytes(messages)).digest(), HASH_LEN)


def spec_binder(psk, transcript):
    early = hmac.new(b"", psk, hashlib.sha256).digest()
    key = spec_derive(early, b"res binder", b"")
    finished = spec_expand(key, b"finished", b"", HASH_LEN)
    return hmac.new(finished, hashlib.sha256(bytes(transcript)).digest(), hashlib.sha256).digest()


def book():
    state = new_state()
    register_ticket(state, TICKET, PSK, START, LIFETIME, True)
    return state


def hello(age=1500, early=b"", mode=MODE_PSK_DHE, transcript=TRANSCRIPT):
    return build_client_hello(TICKET, mode, START + age, early, transcript, PSK)


def test_expansion_and_derivation() -> None:
    assert parameters()["hash_len"] == HASH_LEN == 32
    secret = bytes(32)
    assert hkdf_expand_label(secret, b"key", b"", 16) == spec_expand(secret, b"key", b"", 16)
    assert hkdf_expand_label(secret, b"iv", b"\x01\x02", 12) == spec_expand(secret, b"iv", b"\x01\x02", 12)
    assert len(hkdf_expand_label(secret, b"x", b"", 48)) == 48
    assert derive_secret(secret, b"res binder", b"") == spec_derive(secret, b"res binder", b"")
    assert derive_secret(secret, b"res binder", TRANSCRIPT) == spec_derive(secret, b"res binder", TRANSCRIPT)
    assert derive_secret(secret, b"res binder", TRANSCRIPT) != derive_secret(secret, b"res binder", b"")
    with pytest.raises(ValueError):
        hkdf_expand_label(secret, b"key", b"", 0)


def test_binder_derivation() -> None:
    assert BINDER_LEN == 32
    assert make_binder(PSK, TRANSCRIPT) == spec_binder(PSK, TRANSCRIPT)
    assert make_binder(PSK, TRANSCRIPT) != make_binder(PSK, b"other transcript")
    assert make_binder(PSK, TRANSCRIPT) != make_binder(b"other-key", TRANSCRIPT)
    assert make_binder(PSK, TRANSCRIPT) == bytes.fromhex(
        "23146b1751bbf631f377ab683db3c4026abaddda9ba51fa7fd1c7706e6793afe"
    )
    assert len(make_binder(PSK, b"")) == BINDER_LEN


def test_wire_and_ticket_window() -> None:
    assert parameters()["magic"] == MAGIC and parameters()["version"] == VERSION == 3
    blob = hello()
    assert len(blob) == 52 and blob[:4] == MAGIC
    parsed = parse_client_hello(blob)
    assert parsed["ticket"] == TICKET and parsed["mode"] == MODE_PSK_DHE
    assert parsed["obfuscated_age"] == START + 1500 and parsed["early_data"] == b""
    assert parsed["binder"] == make_binder(PSK, TRANSCRIPT)

    state = book()
    assert open_client_hello(state, hello(age=0), TRANSCRIPT, START)["state"] == "accepted"
    refused = open_client_hello(book(), hello(age=LIFETIME + 1), TRANSCRIPT, START + LIFETIME + 1)
    assert (refused["stage"], refused["reason"]) == ("ticket", "stale_ticket")
    refused = open_client_hello(book(), hello(age=2000), TRANSCRIPT, START + 10)
    assert (refused["stage"], refused["reason"]) == ("ticket", "future_age")
    assert open_client_hello(book(), hello(age=LIFETIME), TRANSCRIPT, START + LIFETIME)["state"] == "accepted"


def test_binder_binding_and_early_data() -> None:
    state = book()
    wrong_transcript = hello(transcript=b"another transcript")
    refused = open_client_hello(state, wrong_transcript, TRANSCRIPT, START + 2000)
    assert (refused["stage"], refused["reason"]) == ("binder", "bad_binder")
    assert refused["stages"] == STAGES[:4]
    tampered = bytearray(hello())
    tampered[-1] ^= 0x01
    assert open_client_hello(book(), bytes(tampered), TRANSCRIPT, START + 2000)["reason"] == "bad_binder"
    with_early = hello(early=b"early bytes")
    verdict = open_client_hello(book(), with_early, TRANSCRIPT, START + 2000)
    assert verdict["state"] == "accepted" and verdict["binder_ok"] is True

    no_early_state = new_state()
    register_ticket(no_early_state, TICKET, PSK, START, LIFETIME, False)
    plain = open_client_hello(no_early_state, hello(), TRANSCRIPT, START + 2000)
    assert plain["state"] == "accepted"
    second_state = new_state()
    register_ticket(second_state, TICKET, PSK, START, LIFETIME, False)
    denied = open_client_hello(second_state, hello(early=b"x"), TRANSCRIPT, START + 2000)
    assert (denied["stage"], denied["reason"]) == ("verdict", "early_not_allowed")


def test_replay_rollback_and_mode() -> None:
    state = book()
    blob = hello()
    assert open_client_hello(state, blob, TRANSCRIPT, START + 1500)["state"] == "accepted"
    replay = open_client_hello(state, blob, TRANSCRIPT, START + 1500)
    assert (replay["stage"], replay["reason"]) == ("verdict", "replay_ticket")
    assert state["count"] == 1 and len(state["used"]) == 1

    fresh = book()
    bad_mode = bytearray(hello())
    bad_mode[5] = 2
    refused = open_client_hello(fresh, bytes(bad_mode), TRANSCRIPT, START + 1500)
    assert (refused["stage"], refused["reason"]) == ("parse", "bad_hello")
    assert fresh["used"] == [] and fresh["count"] == 0

    wrong_binder = bytearray(hello())
    wrong_binder[-1] ^= 0x80
    refused = open_client_hello(fresh, bytes(wrong_binder), TRANSCRIPT, START + 1500)
    assert refused["reason"] == "bad_binder"
    assert fresh["used"] == [] and fresh["count"] == 0
    assert open_client_hello(fresh, blob, TRANSCRIPT, START + 1500)["state"] == "accepted"