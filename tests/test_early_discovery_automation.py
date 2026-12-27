"""Acceptance tests for the early-discovery OpenHands automation.

The automation is a thin wrapper around the real discovery module, so these
tests check the three things that matter and nothing else:

* authorization is exact (a name similarity is never a match);
* only an authorized candidate is handed to an engine;
* the wrapper is zero-dependency and has no submission or transaction path.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
MAIN = REPO_ROOT / "automations" / "early-discovery" / "main.py"


def _load():
    spec = importlib.util.spec_from_file_location("early_discovery_main", MAIN)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _feed(tmp_path: Path, records: list[dict]) -> Path:
    path = tmp_path / "feed.json"
    path.write_text(json.dumps(records), encoding="utf-8")
    return path


def _run(module, tmp_path: Path, feed: Path, authorized: list[dict], monkeypatch=None,
         auto: dict | None = None, feed_kind: str | None = None):
    auth = tmp_path / "authorized.json"
    payload = {"programs": authorized}
    if auto is not None:
        payload["auto_authorize"] = auto
    auth.write_text(json.dumps(payload), encoding="utf-8")
    calls: list[dict] = []
    if monkeypatch is not None:
        def fake(program, candidate, *, repo_root, workdir, timeout):
            calls.append({"program": program, "candidate": candidate})
            return {"ok": True, "program": program.get("name", "")}

        monkeypatch.setattr(module, "run_engage", fake)
    out = tmp_path / "out"
    args = [
        "--source", "feed",
        "--feed", f"test={feed}",
        "--no-network",
        "--no-publish",
        "--authorized", str(auth),
        "--workdir", str(tmp_path / "work"),
        "--out", str(out),
        "--json",
    ]
    if feed_kind:
        args += ["--feed-kind", feed_kind]
    code = module.main(args)
    return code, calls, out


def test_authorized_file_is_read_and_malformed_is_empty(tmp_path):
    module = _load()
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"programs": [{"name": "A", "repo": "https://github.com/a/b"}]}))
    assert module.load_authorized(good) == [{"name": "A", "repo": "https://github.com/a/b"}]

    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert module.load_authorized(bad) == []
    assert module.load_authorized(tmp_path / "missing.json") == []


def test_match_program_requires_an_exact_repository_or_address():
    module = _load()
    candidate = SimpleNamespace(
        repo_url="https://github.com/acme/vault", address="", name="Acme Vault"
    )
    programs = [
        {"name": "Acme by name only", "repo": "https://github.com/acme/other"},
        {"name": "Acme exact", "repo": "https://github.com/acme/vault"},
    ]
    match = module.match_program(candidate, programs)
    assert match is not None and match["name"] == "Acme exact"

    assert module.match_program(
        SimpleNamespace(repo_url="https://github.com/acme/unknown", address="", name="Acme"),
        programs,
    ) is None


def test_unauthorized_candidate_is_never_opened(tmp_path, monkeypatch):
    module = _load()
    feed = _feed(tmp_path, [{
        "name": "Acme Vault",
        "repo_url": "https://github.com/acme/vault",
        "url": "https://acme.test",
    }])
    code, calls, out = _run(module, tmp_path, feed, authorized=[], monkeypatch=monkeypatch)
    assert code == 0
    assert calls == []
    assert (out / "LEADS.md").is_file()
    assert "Only repositories you listed" in (out / "LEADS.md").read_text()


def test_authorized_candidate_runs_the_engine_once(tmp_path, monkeypatch):
    module = _load()
    feed = _feed(tmp_path, [{
        "name": "Acme Vault",
        "repo_url": "https://github.com/acme/vault",
        "url": "https://acme.test",
    }])
    code, calls, out = _run(
        module, tmp_path, feed,
        authorized=[{"name": "Acme", "repo": "https://github.com/acme/vault"}],
        monkeypatch=monkeypatch,
    )
    assert code == 0
    assert len(calls) == 1
    assert calls[0]["program"]["name"] == "Acme"
    digest = (out / "LEADS.md").read_text()
    assert "Opened by an authorized program" in digest
    assert "Acme: OK" in digest


def test_digest_always_carries_the_lead_boundary_and_gaps():
    module = _load()
    report = SimpleNamespace(new=[], gaps=[{"source": "defillama", "reason": "503"}])
    digest = module.render_digest(report, [], [])
    assert "lead, never a finding" in digest
    assert "not a clean sweep" in digest
    assert "defillama: 503" in digest


def test_wrapper_is_zero_dependency_and_has_no_submission_path():
    text = MAIN.read_text(encoding="utf-8")
    assert "pip install" not in text
    assert "eth_sendRawTransaction" not in text
    assert "sendTransaction" not in text
    assert "subprocess.run" in text  # the engine hand-off is explicit


def test_default_output_is_compact(tmp_path, monkeypatch, capsys):
    """The runner forwards stdout in its callback, so it must stay small."""
    module = _load()
    feed = _feed(tmp_path, [{
        "name": f"Repo {i}",
        "repo_url": f"https://github.com/acme/repo-{i}",
        "url": f"https://acme.test/{i}",
    } for i in range(50)])
    auth = tmp_path / "authorized.json"
    auth.write_text(json.dumps({"programs": []}), encoding="utf-8")
    code = module.main([
        "--source", "feed", "--feed", f"test={feed}", "--no-network",
        "--no-publish",
        "--authorized", str(auth),
        "--workdir", str(tmp_path / "work"), "--out", str(tmp_path / "out"),
    ])
    assert code == 0
    out = capsys.readouterr().out
    assert len(out) < 2000
    assert "early-discovery" in out and "45 more" in out


def test_kv_blob_round_trips_in_chunks(monkeypatch):
    """A single KV value has a size limit; the ledger must be chunked."""
    module = _load()
    store: dict = {}

    def fake_set(key, value):
        store[key] = value

    def fake_get(key):
        if key not in store:
            raise module.urllib.error.HTTPError(key, 404, "not found", None, None)
        return store[key]

    monkeypatch.setattr(module, "kv_set", fake_set)
    monkeypatch.setattr(module, "kv_get", fake_get)
    text = "x" * (module.KV_CHUNK * 2 + 123)
    module.kv_set_blob("ledger", text)
    assert store["ledger:meta"]["chunks"] == 3
    assert all(len(json.dumps(v)) < module.KV_CHUNK + 200 for v in store.values())
    assert module.kv_get_blob("ledger") == text


def test_configured_ref_reads_the_service_config(tmp_path, monkeypatch):
    module = _load()
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"ref": "feat/early-discovery"}), encoding="utf-8")
    monkeypatch.setenv("AUTOMATION_CONFIG_PATH", str(config))
    assert module.configured_ref() == "feat/early-discovery"
    monkeypatch.setenv("AUTOMATION_CONFIG_PATH", str(tmp_path / "missing.json"))
    monkeypatch.delenv("BLACKHEART_REF", raising=False)
    assert module.configured_ref() == "main"


def test_plugin_manifest_is_a_script_runner_with_a_six_hourly_trigger():
    manifest = json.loads(
        (MAIN.parent / ".plugin" / "plugin.json").read_text(encoding="utf-8")
    )
    automation = manifest["automation"]
    assert automation["schema_version"] == "openhands.automation.plugin.v1"
    assert automation["entrypoint"]["runner"] == "script"
    assert automation["entrypoint"]["command"] == "python3 main.py"
    assert automation["suggested_trigger"]["type"] == "cron"
    assert automation["suggested_trigger"]["schedule"] == "13 */6 * * *"
    assert automation["config_schema"]["properties"]["ref"]["default"] == "main"


def test_publish_issue_creates_then_updates_one_rolling_issue():
    module = _load()
    calls = []

    def created(method, url, token, payload=None, timeout=30):
        calls.append((method, url, payload))
        if method == "GET":
            return []
        return {"html_url": "https://github.com/itzebe/blackheart/issues/1"}

    url = module.publish_issue("# digest", token="t", repo="itzebe/blackheart",
                               request=created)
    assert url.endswith("/issues/1")
    posts = [call for call in calls if call[0] == "POST"]
    assert posts and posts[-1][2]["title"] == module.ISSUE_TITLE

    calls.clear()

    def existing(method, url, token, payload=None, timeout=30):
        calls.append((method, url, payload))
        if method == "GET":
            return [{"number": 7}]
        return {"html_url": "https://github.com/itzebe/blackheart/issues/7"}

    url = module.publish_issue("# digest", token="t", repo="itzebe/blackheart",
                               request=existing)
    assert url.endswith("/issues/7")
    patches = [call for call in calls if call[0] == "PATCH"]
    assert patches and patches[-1][1].endswith("/issues/7")


def _candidate(**kw):
    base = dict(
        name="New Protocol", venue="defillama", kind="protocol",
        tvl_usd=2_000_000.0, repo_url="https://github.com/acme/new-protocol",
        url="https://acme.test", address="", policy_url="", source="defillama",
        dedupe_key="key-1",
    )
    base.update(kw)
    return SimpleNamespace(**base)


def test_auto_authorize_matches_a_scannable_protocol():
    module = _load()
    auto = {"venues": ["defillama"], "kinds": ["protocol"],
            "min_tvl_usd": 100_000, "require_repo": True, "severity_floor": "low"}
    program = module.match_program(_candidate(), [], auto)
    assert program is not None
    assert program["repo"] == "https://github.com/acme/new-protocol"
    assert program["authorization"] == "auto:defillama"


def test_auto_authorize_requires_a_repository_or_address():
    module = _load()
    auto = {"venues": ["defillama"], "require_repo": True}
    assert module.match_program(_candidate(repo_url=""), [], auto) is None
    assert module.match_program(_candidate(repo_url="", address="0xabc"), [], auto) is not None


def test_auto_authorize_respects_the_tvl_floor_and_venue():
    module = _load()
    auto = {"venues": ["defillama"], "min_tvl_usd": 1_000_000, "require_repo": True}
    assert module.match_program(_candidate(tvl_usd=500_000), [], auto) is None
    assert module.match_program(_candidate(venue="bugcrowd"), [], auto) is None


def test_auto_authorize_hands_a_scannable_candidate_to_the_engine(tmp_path, monkeypatch):
    module = _load()
    feed = _feed(tmp_path, [{
        "name": "Fresh Protocol", "url": "https://fresh.test",
        "repo_url": "https://github.com/acme/fresh", "tvl_usd": 2_000_000,
    }])
    auto = {"venues": ["test"], "kinds": ["protocol"],
            "min_tvl_usd": 100_000, "require_repo": True}
    code, calls, _ = _run(module, tmp_path, feed, [], monkeypatch,
                          auto=auto, feed_kind="protocol")
    assert code == 0
    assert len(calls) == 1
    assert calls[0]["program"]["repo"] == "https://github.com/acme/fresh"


def test_leads_json_is_written_for_the_next_stage(tmp_path):
    module = _load()
    feed = _feed(tmp_path, [{
        "name": "Fresh", "url": "https://fresh.test",
        "repo_url": "https://github.com/acme/fresh",
    }])
    code, _, out = _run(module, tmp_path, feed, [])
    assert code == 0
    data = json.loads((out / "LEADS.json").read_text(encoding="utf-8"))
    assert data["counts"]["new"] == 1
    assert data["new"][0]["name"] == "Fresh"


def test_queue_keeps_a_seen_candidate_once(tmp_path):
    module = _load()
    queue = {"version": 1, "items": []}
    record = SimpleNamespace(candidate=_candidate(), first_seen="2026-12-08")
    module.merge_queue(queue, [record])
    module.merge_queue(queue, [record])
    assert len(queue["items"]) == 1
    assert queue["items"][0]["status"] == "PENDING"


def test_queue_skips_a_candidate_without_a_repository(tmp_path):
    module = _load()
    queue = {"version": 1, "items": [{
        "key": "k", "name": "No Repo", "repo_url": "", "address": "",
        "kind": "bug_bounty", "venue": "bugcrowd", "tvl_usd": 0.0,
        "status": "PENDING", "verdict": "",
    }]}
    module.process_queue(queue, [], None, repo_root=tmp_path, work=tmp_path,
                         timeout=1, max_runs=3)
    assert queue["items"][0]["status"] == "SKIPPED"
    assert "no repository" in queue["items"][0]["verdict"]


def test_queue_scans_an_authorized_candidate(tmp_path, monkeypatch):
    module = _load()
    queue = {"version": 1, "items": [{
        "key": "k", "name": "Fresh", "repo_url": "https://github.com/acme/fresh",
        "address": "", "kind": "protocol", "venue": "defillama",
        "tvl_usd": 2_000_000.0, "status": "PENDING", "verdict": "",
    }]}
    auto = {"venues": ["defillama"], "kinds": ["protocol"],
            "min_tvl_usd": 100_000, "require_repo": True}
    calls = []

    def fake(program, candidate, *, repo_root, workdir, timeout):
        calls.append(program)
        return {"ok": True, "program": program.get("name", "")}

    monkeypatch.setattr(module, "run_engage", fake)
    runs = module.process_queue(queue, [], auto, repo_root=tmp_path, work=tmp_path,
                                timeout=1, max_runs=3)
    assert len(runs) == 1
    assert calls[0]["repo"] == "https://github.com/acme/fresh"
    assert queue["items"][0]["status"] == "SCANNED"


def test_render_queue_lists_open_items_first():
    module = _load()
    queue = {"version": 1, "items": [
        {"key": "a", "name": "Done", "url": "https://done", "status": "SCANNED",
         "first_seen": "2026-12-01"},
        {"key": "b", "name": "Open", "url": "https://open", "status": "PENDING",
         "first_seen": "2026-12-02"},
    ]}
    body = module.render_queue(queue)
    assert body.index("Open") < body.index("Done")


def test_queue_marks_every_no_repo_candidate_skipped(tmp_path):
    module = _load()
    queue = {"version": 1, "items": [
        {"key": "a", "name": "A", "repo_url": "", "address": "",
         "status": "PENDING", "verdict": ""},
        {"key": "b", "name": "B", "repo_url": "", "address": "",
         "status": "PENDING", "verdict": ""},
    ]}
    module.process_queue(queue, [], None, repo_root=tmp_path, work=tmp_path,
                         timeout=1, max_runs=1)
    assert all(item["status"] == "SKIPPED" for item in queue["items"])


def test_render_queue_shows_bounty_programs():
    module = _load()
    queue = {"version": 1, "items": [
        {"key": "a", "name": "Acme Bounty", "url": "https://acme",
         "kind": "bug_bounty", "venue": "bugcrowd", "status": "SKIPPED",
         "verdict": "no repository or address in the feed"},
    ]}
    body = module.render_queue(queue)
    assert "## Bounty programs" in body
    assert "Acme Bounty" in body
