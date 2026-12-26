"""Chain runtimes and documentation-derived adapters: what is ready, what is not.

Both halves answer the same question honestly: *can this host execute, and does
the thing answer unattended?* The runtime probes here are driven through the
injected resolver/runner seam (host state, not code under test); the descriptor
proposer, the draft validation, the probe-only status and the Move harness's
action qualification all run for real.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from blackheart.universal import runtimes as rt
from blackheart.universal.adapters import (AdapterFactory, descriptor_from_dict)
from blackheart.universal.propose import (extract_commands, propose_descriptor,
                                          read_docs, render_draft)

ROOT = Path(__file__).resolve().parents[1]


# -- documentation -> a draft descriptor --------------------------------- #

DOCS = """# Local chain testing

Install the CLI:

```
pip install toncli
```

Create a project and run the tests:

```
toncli start wallet
toncli run_tests
```

Check the version:

```
toncli --version
```
"""


def test_commands_are_read_from_fenced_blocks_only():
    commands = extract_commands(DOCS)
    rendered = [c.render() for c in commands]
    assert "toncli run_tests" in rendered
    assert "pip install toncli" not in rendered, "an install line is not a runtime probe"
    assert all("|" not in c.render() for c in commands)


def test_the_dominant_tool_and_its_version_command_become_the_probe(tmp_path):
    path = tmp_path / "ton.md"
    path.write_text(DOCS)
    text, ref = read_docs(str(path))
    draft = propose_descriptor(text, name="ton-cli", ecosystem="ton", docs_ref=ref)
    assert draft["tool"] == "toncli"
    assert draft["probe"] == ["toncli", "--version"]
    assert draft["status"] == "DRAFT"
    assert draft["operations"] == [], "no operation is executable from prose"
    assert draft["execute"] == {}
    assert set(draft["unimplemented"]) == {"inspect", "execute", "reproduce"}
    assert "PROBE_ONLY" in " ".join(draft["limitations"])


def test_a_fallback_probe_when_the_page_shows_no_version_command():
    draft = propose_descriptor("```\nscarb build\n```", name="scarb",
                               ecosystem="starknet-cairo")
    assert draft["probe"] == ["scarb", "--help"]


def test_a_page_with_no_command_is_refused_with_the_reason():
    with pytest.raises(ValueError, match="no runnable command"):
        propose_descriptor("This page is prose about a chain.", name="x")


def test_a_draft_with_no_probe_is_refused_by_the_descriptor_reader():
    with pytest.raises(ValueError, match="probe"):
        descriptor_from_dict({"name": "x", "ecosystem": "ton",
                              "target_type": "test-environment",
                              "evidence_tier": "static-only", "status": "DRAFT"})


def test_a_non_draft_without_an_execute_mapping_is_refused():
    with pytest.raises(ValueError, match="missing execute"):
        descriptor_from_dict({"name": "x", "ecosystem": "ton",
                              "target_type": "test-environment",
                              "operations": ["inspect"], "evidence_tier": "static-only",
                              "probe": ["python3", "--version"]})


def test_a_draft_reaches_probe_only_and_is_never_registered(tmp_path):
    draft = propose_descriptor(
        "```\npython3 --version\n```", name="python-runtime",
        ecosystem="unknown", docs_ref="file:inline")
    factory = AdapterFactory(store_root=tmp_path / "store")
    build = factory.build(draft, write_tests=False, allow_probe_only=True)
    assert build.status == "PROBE_ONLY"
    assert not build.validated
    assert not build.registered
    assert factory.load_registry().get("python-runtime") is None


def test_the_same_draft_without_probe_only_support_is_unvalidated(tmp_path):
    draft = propose_descriptor("```\npython3 --version\n```", name="python-runtime")
    build = AdapterFactory(store_root=tmp_path / "store").build(draft,
                                                               write_tests=False)
    assert build.status == "UNVALIDATED"
    assert not build.registered


def test_a_draft_whose_probe_fails_is_rejected(tmp_path):
    draft = propose_descriptor("```\ndefinitely-not-a-binary --version\n```",
                               name="ghost")
    build = AdapterFactory(store_root=tmp_path / "store").build(
        draft, write_tests=False, allow_probe_only=True)
    assert build.status == "REJECTED"
    assert build.failed_check == "probe"


def test_the_draft_renders_what_it_left_out():
    draft = propose_descriptor(DOCS, name="ton-cli", ecosystem="ton",
                               docs_ref="file:ton.md")
    rendered = render_draft(draft)
    assert "not modelled: execute" in rendered
    assert "file:ton.md" in rendered


# -- runtimes: READY only when the program answers ----------------------- #

def _spec(monkeypatch, *, chain="ton", tool="tinytool", probe=("tinytool", "--version")):
    spec = rt.RuntimeSpec(chain=chain, tool=tool, probe=probe,
                          replay="", docs="https://example.invalid")
    monkeypatch.setitem(rt.RUNTIMES, chain, spec)
    return spec


def test_a_missing_runtime_is_absent_with_its_docs(monkeypatch):
    _spec(monkeypatch)
    status = rt.runtime_status("ton", resolver=lambda name: None)[0]
    assert status.status == "ABSENT"
    assert not status.ready
    assert "not installed" in status.reason


def test_a_runtime_that_answers_is_ready(monkeypatch):
    _spec(monkeypatch)
    status = rt.runtime_status(
        "ton", resolver=lambda name: f"/opt/{name}",
        runner=lambda argv: (0, "tinytool 1.2.3\n"))[0]
    assert status.status == "READY"
    assert status.version == "tinytool 1.2.3"


def test_a_runtime_that_prompts_is_unusable_not_ready(monkeypatch):
    _spec(monkeypatch)
    status = rt.runtime_status(
        "ton", resolver=lambda name: "/opt/tinytool",
        runner=lambda argv: (1, "Path: "))[0]
    assert status.status == "UNUSABLE"
    assert "exit 1" in status.reason


def test_a_runtime_that_times_out_says_so(tmp_path):
    """A probe that never answers is UNUSABLE with the timeout named, not READY."""
    spec = rt.RuntimeSpec(chain="slow", tool="sleep-forever",
                          probe=(sys.executable, "-c",
                                 "import time; time.sleep(30)"), docs="")
    rt.RUNTIMES["slow"] = spec
    try:
        status = rt.runtime_status("slow", timeout=1,
                                   resolver=lambda name: sys.executable)[0]
    finally:
        rt.RUNTIMES.pop("slow", None)
    assert status.status == "UNUSABLE"
    assert "interactive prompt" in status.reason

    code, output, timed_out = rt._probe(
        (sys.executable, "-c", "import time; time.sleep(5)"), timeout=1)
    assert timed_out and code == 124 and "interactive prompt" in output


def test_an_unregistered_chain_is_named_not_guessed():
    status = rt.runtime_status("no-such-chain", resolver=lambda name: None)[0]
    assert status.status == "ABSENT"
    assert "no runtime is registered" in status.reason


def test_every_registered_runtime_names_its_replay_or_says_none():
    support = rt.replay_support()
    assert set(support) == set(rt.RUNTIMES)
    for chain, value in support.items():
        assert value, chain
        if value == "NO_REPLAY":
            assert not rt.RUNTIMES[chain].replay


def test_installing_an_unregistered_chain_is_refused():
    record = rt.install_runtime("no-such-chain")
    assert record["installed"] is False
    assert "no runtime is registered" in record["reason"]


def test_a_runtime_with_no_pinned_recipe_names_the_docs_instead():
    record = rt.install_runtime("stellar")
    assert record["installed"] is False
    if "no pinned recipe" in record["reason"]:
        assert record["docs"].startswith("https://")


# -- the Move harness qualifies the call itself -------------------------- #

def test_the_move_harness_strips_a_qualified_action_name():
    from blackheart.repro.lang import LanguageReproSpec
    from blackheart.repro.move import render_package

    source = (ROOT / "tests" / "fixtures" / "universal_move_exec" / "sources"
              / "token.move").read_text()
    spec = LanguageReproSpec(language="move", source="unused", class_name="token",
                             steps=({"action": "treasury::token::mint", "args": [50]},))
    _, test = render_package(spec, source)
    assert "token::mint(&mut token, 50)" in test
    assert "token::treasury" not in test


@pytest.mark.slow
def test_a_move_witness_reproduces_on_the_real_aptos_vm():
    """The real Move VM, when installed: the mint breaks conservation for real."""
    from blackheart.repro.lang import LanguageReproSpec
    from blackheart.repro.move import run_move_repro

    if rt.runtime_status("move-aptos")[0].status != "READY":
        pytest.skip("aptos is not installed on this host")
    spec = LanguageReproSpec(
        language="move",
        source=str(ROOT / "tests" / "fixtures" / "universal_move_exec" / "sources"
                   / "token.move"),
        class_name="token", steps=({"action": "mint", "args": [50]},))
    outcome = run_move_repro(spec)
    assert outcome.status == "REPRODUCED", outcome.detail
