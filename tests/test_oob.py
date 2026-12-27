import urllib.error
import urllib.request

import pytest

from blackheart.oob import (
    MAX_TASK_PROBES,
    TOKEN_HEX,
    TOKEN_PREFIX,
    OobListener,
    OobStore,
)


def test_allocate_and_valid():
    store = OobStore("https://oob.example")
    p = store.allocate("task-1", "ssrf")
    assert p.token.startswith(TOKEN_PREFIX)
    assert len(p.token) == len(TOKEN_PREFIX) + TOKEN_HEX
    assert p.callback_url == f"https://oob.example/oob/{p.token}"
    assert store.valid_token(p.token)
    assert not store.valid_token("oob_" + "0" * TOKEN_HEX)


def test_task_isolation():
    store = OobStore("https://oob.example")
    a = store.allocate("task-a")
    store.allocate("task-b")
    store.record_callback(a.token, "GET", "/oob/" + a.token, "1.1.1.1")
    assert len(store.interactions("task-a")) == 1
    assert len(store.interactions("task-b")) == 0


def test_record_callback_unknown_token_is_none():
    store = OobStore("https://oob.example")
    assert store.record_callback("oob_" + "0" * TOKEN_HEX, "GET", "/", "x") is None


def test_hmac_binding_is_secret_dependent():
    s1 = OobStore("https://oob.example", secret=b"k" * 32)
    s2 = OobStore("https://oob.example", secret=b"k" * 32)
    s3 = OobStore("https://oob.example", secret=b"z" * 32)
    assert s1.allocate("t").token == s2.allocate("t").token
    assert s1.allocate("t").token != s3.allocate("t").token


def test_task_probe_limit():
    store = OobStore("https://oob.example")
    for _ in range(MAX_TASK_PROBES):
        store.allocate("t")
    with pytest.raises(ValueError):
        store.allocate("t")


def test_listener_records_callback_and_is_opt_in():
    store = OobStore("http://127.0.0.1")
    listener = OobListener(store, "127.0.0.1:0")
    host, port = listener.start()
    try:
        probe = store.allocate("t")
        with urllib.request.urlopen(f"http://{host}:{port}/oob/{probe.token}", timeout=5) as resp:
            assert resp.status == 204
        assert len(store.interactions("t")) == 1
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://{host}:{port}/oob/oob_{'0' * TOKEN_HEX}", timeout=5)
    finally:
        listener.close()
