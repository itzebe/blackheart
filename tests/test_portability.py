"""Cross-project portability of the keyless external-intelligence capability.

A project initialised or provisioned through BLACKHEART receives the keyless
configuration, reports availability honestly, and never has a secret written into
its files. These tests drive the lifecycle on isolated, clean project roots.
"""

from __future__ import annotations

import json
from pathlib import Path

from blackheart.intelligence.bootstrap import bootstrap_project, load_project_config
from blackheart.intelligence.providers import ProviderRegistry


def _assert_env_template_secretless(root: Path) -> str:
    env = root / ".openhands" / "intelligence.env.example"
    assert env.is_file(), "the env template was not written"
    text = env.read_text(encoding="utf-8")
    assert "keyless" in text.lower()
    assert "YDC_API_KEY" not in text
    assert "ydc-" not in text
    return text


def test_two_clean_roots_each_receive_the_capability(tmp_path):
    root_a = tmp_path / "proj-a"
    root_b = tmp_path / "proj-b"
    root_a.mkdir()
    root_b.mkdir()
    res_a = bootstrap_project(root_a)
    res_b = bootstrap_project(root_b)
    assert res_a.env_example_written and res_b.env_example_written
    _assert_env_template_secretless(root_a)
    _assert_env_template_secretless(root_b)
    for root in (root_a, root_b):
        for f in root.rglob("*"):
            if f.is_file():
                assert "ydc-" not in f.read_text(encoding="utf-8", errors="ignore")


def test_env_example_names_the_optional_knobs(tmp_path, monkeypatch):
    monkeypatch.setenv("YDC_API_KEY", "ydc-should-not-be-written")
    bootstrap_project(tmp_path)
    env = (tmp_path / ".openhands" / "intelligence.env.example").read_text()
    assert "GITHUB_TOKEN" in env
    assert "BLACKHEART_STACKEXCHANGE_SITE" in env
    assert "ydc-should-not-be-written" not in env


def test_no_secret_is_written_when_a_key_is_present(tmp_path, monkeypatch):
    monkeypatch.setenv("YDC_API_KEY", "ydc-live-secret-abcdef")
    monkeypatch.setenv("GITHUB_TOKEN", "gh-live-secret-abcdef")
    bootstrap_project(tmp_path)
    for f in (tmp_path / ".openhands").rglob("*"):
        if f.is_file():
            text = f.read_text(errors="ignore")
            assert "ydc-live-secret-abcdef" not in text
            assert "gh-live-secret-abcdef" not in text


def test_repeated_bootstrap_is_idempotent(tmp_path):
    bootstrap_project(tmp_path)
    first = (tmp_path / ".openhands" / "intelligence.env.example").read_text()
    res = bootstrap_project(tmp_path)
    second = (tmp_path / ".openhands" / "intelligence.env.example").read_text()
    assert first == second
    assert res.env_example_written is False


def test_preexisting_openhands_dir_is_preserved(tmp_path):
    oh = tmp_path / ".openhands"
    oh.mkdir()
    (oh / "intelligence.json").write_text(json.dumps({"disable": {}}))
    (oh / "notes.txt").write_text("keep me")
    bootstrap_project(tmp_path)
    assert (oh / "notes.txt").read_text() == "keep me"
    assert (oh / "intelligence.env.example").is_file()
    assert not (oh / "mcp.json").exists()


def test_recovery_after_a_failed_bootstrap(tmp_path, monkeypatch):
    real_write = Path.write_text
    calls = {"n": 0}

    def flaky_write(self, *a, **k):
        if self.name == "intelligence.env.example" and calls["n"] == 0:
            calls["n"] += 1
            raise OSError("disk full")
        return real_write(self, *a, **k)

    monkeypatch.setattr(Path, "write_text", flaky_write)
    try:
        bootstrap_project(tmp_path)
    except OSError:
        pass
    monkeypatch.setattr(Path, "write_text", real_write)
    res = bootstrap_project(tmp_path)
    assert res.env_example_written is True
    _assert_env_template_secretless(tmp_path)


def test_install_into_a_path_with_spaces(tmp_path):
    root = tmp_path / "my project with spaces"
    root.mkdir()
    res = bootstrap_project(root)
    assert res.env_example_written
    _assert_env_template_secretless(root)


def test_project_reports_keyless_availability_not_fake(tmp_path):
    bootstrap_project(tmp_path)
    reg = ProviderRegistry(project_root=str(tmp_path))
    for name in ("github", "nvd", "stackexchange", "hackernews",
                 "duckduckgo", "wikipedia"):
        assert reg.get(name).available() is True


def test_project_uses_an_env_token_without_copying_it(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "gh-from-env")
    bootstrap_project(tmp_path)
    reg = ProviderRegistry(project_root=str(tmp_path))
    assert reg.get("github").available() is True
    for f in (tmp_path / ".openhands").rglob("*"):
        if f.is_file():
            assert "gh-from-env" not in f.read_text(errors="ignore")


def test_project_disable_requires_an_explicit_reason(tmp_path):
    cfg = tmp_path / ".openhands" / "intelligence.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"disable": {"github": "   ", "wikipedia": "policy"}}))
    loaded = load_project_config(tmp_path)
    assert "github" not in loaded["disable"]
    assert loaded["disable"]["wikipedia"] == "policy"


def test_registry_honours_explicit_project_disable(tmp_path):
    cfg = tmp_path / ".openhands" / "intelligence.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"disable": {"github": "project policy"}}))
    reg = ProviderRegistry(project_root=str(tmp_path))
    assert "github" not in reg.names()
    assert "github" in reg.disabled
