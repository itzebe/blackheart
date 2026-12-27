"""A large-tree scan can resume from a per-file checkpoint without losing leads."""

from __future__ import annotations

import json

from blackheart.scan import scan_tree

VULNERABLE = ("contract C { function f() public { require(tx.origin == owner); } }\n")
GUARDED = ("contract C { function f() public { require(msg.sender == owner); } }\n")


def _tree(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a.sol").write_text(VULNERABLE, encoding="utf-8")
    (tree / "b.sol").write_text(VULNERABLE, encoding="utf-8")
    return tree


def test_checkpoint_reuses_unchanged_files_and_rescans_changed_ones(tmp_path):
    tree = _tree(tmp_path)
    checkpoint = tree / "scan.jsonl"

    first = scan_tree(tree, checkpoint=checkpoint)
    assert len(first.flags) == 2
    assert first.reused_files == 0
    assert checkpoint.exists()
    assert all(flag.path != str(checkpoint) for flag in first.flags)

    second = scan_tree(tree, checkpoint=checkpoint, resume=True)
    assert second.reused_files == 2
    assert len(second.flags) == len(first.flags)

    (tree / "b.sol").write_text(GUARDED, encoding="utf-8")
    third = scan_tree(tree, checkpoint=checkpoint, resume=True)
    assert third.reused_files == 1
    assert len(third.flags) == 1
    assert all(not flag.path.endswith("b.sol") for flag in third.flags)

    (tree / "c.sol").write_text(VULNERABLE, encoding="utf-8")
    fourth = scan_tree(tree, checkpoint=checkpoint, resume=True)
    assert fourth.reused_files == 2
    assert len(fourth.flags) == 2


def test_a_truncated_checkpoint_resumes_from_the_last_complete_line(tmp_path):
    tree = _tree(tmp_path)
    checkpoint = tree / "scan.jsonl"
    first = scan_tree(tree, checkpoint=checkpoint)
    lines = checkpoint.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    checkpoint.write_text(lines[0] + "\n{not json", encoding="utf-8")

    resumed = scan_tree(tree, checkpoint=checkpoint, resume=True)
    assert resumed.reused_files == 1
    assert len(resumed.flags) == len(first.flags)


def test_cli_reports_checkpoint_reuse(tmp_path, capsys):
    from blackheart.cli import main

    tree = _tree(tmp_path)
    checkpoint = tree / "scan.jsonl"
    assert main(["scan", str(tree), "--checkpoint", str(checkpoint),
                 "--json"]) == 0
    first = json.loads(capsys.readouterr().out)
    assert first["checkpoint"] == str(checkpoint)
    assert first["reused_files"] == 0

    assert main(["scan", str(tree), "--checkpoint", str(checkpoint),
                 "--resume", "--json"]) == 0
    second = json.loads(capsys.readouterr().out)
    assert second["reused_files"] == 2
    assert second["flag_count"] == first["flag_count"]
