"""The three lessons as code: digest, formulate, exercise, backlog, feeds.

The bars these tests hold:

* a digest is an inventory -- it never guesses an unattributed file's chain;
* a conjecture is a question with a model, never a finding;
* a model run reports what it did, including a defective pair;
* a learned name with no mechanism is not an implementation task;
* a feed is a document a human can open, so it must be https and credential-free.
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path

import pytest

from blackheart.chains.matrix import ChainReport, CompoundLead
from blackheart.lessons import (Digest, FeedRefused, FeedSpec, backlog, digest,
                                exercise, formulate, load_feed_specs,
                                merged_feeds, name_only)
from blackheart.lessons.certify import certify_plan
from blackheart.lessons.reach import reach
from blackheart.lessons.scaffold import scaffold, scaffolded_tactics
from blackheart.lessons.plan import Conjecture, Plan
from blackheart.tactics import TacticCorpus
from blackheart.tactics.extract import category_for
from blackheart.tactics.model import UNMAPPED, USABLE, Provenance, Tactic

SOL = """pragma solidity ^0.8.0;
contract Vault {
    function withdraw(uint256 amount) external {
        require(amount <= balance[msg.sender]);
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok);
        balance[msg.sender] -= amount;
    }
    function sweep(address token, address to) external onlyOwner {
        IERC20(token).transfer(to, IERC20(token).balanceOf(address(this)));
    }
}
"""

SOLANA = """use anchor_lang::prelude::*;
#[program]
pub mod staking {
    pub fn claim(ctx: Context<Claim>) -> Result<()> {
        let reward = ctx.accounts.stake.pending_reward;
        **ctx.accounts.vault.try_borrow_mut_lamports()? -= reward;
        Ok(())
    }
}
#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(mut)]
    pub stake: AccountInfo<'info>,
}
"""


def _tactic(tactic_id: str, category: str, signal: str, *, family: str = "accounting") -> Tactic:
    return Tactic(
        id=tactic_id, name=f"lesson {tactic_id}", family=family,
        mechanism=f"a mechanism whose fingerprint is {signal}", category=category,
        signals=(signal,), probe=f"probe {signal}",
        provenance=Provenance.of("test", f"doc {tactic_id}"), status=USABLE,
    )


# --------------------------------------------------------------------------- #
# digest: an inventory, never a verdict
# --------------------------------------------------------------------------- #

def test_the_digest_inventories_languages_sinks_and_gates(tmp_path):
    (tmp_path / "Vault.sol").write_text(SOL)
    (tmp_path / "stake.rs").write_text(SOLANA)

    report = digest(tmp_path)

    assert report.files == 2
    assert report.by_language == {"Solidity": 1, "Rust/Substrate": 1}
    assert set(report.chains) == {"evm", "solana"}
    assert any(s.chain == "evm" and s.label == "token transfer" for s in report.sinks())
    assert any(s.chain == "evm" and s.label == "role modifier" for s in report.gates())
    assert any(s.chain == "solana" and s.label == "lamport mutation" for s in report.sinks())
    assert report.verdict == "SURFACES"


def test_an_unattributed_file_is_not_guessed(tmp_path):
    # A .sol file with no contract and no pragma is not attributable to a chain.
    (tmp_path / "notes.sol").write_text("IERC20(token).transfer(to, 1);\n")

    report = digest(tmp_path)

    assert report.files == 1
    assert report.surfaces == []
    assert report.chains == []
    assert report.verdict == "NO_SURFACES"


def test_a_missing_root_is_an_error_not_an_empty_digest(tmp_path):
    with pytest.raises(FileNotFoundError):
        digest(tmp_path / "absent")


def test_the_digest_carries_the_chain_matrix_verdict(tmp_path):
    (tmp_path / "stake.rs").write_text(SOLANA)

    report = digest(tmp_path)

    assert report.chain_report is not None
    assert report.chain_report.verdict == "CHAIN_LEADS"


# --------------------------------------------------------------------------- #
# plan: a conjecture is a question with a model
# --------------------------------------------------------------------------- #

def test_a_compound_becomes_a_conjecture_with_its_model(tmp_path):
    source = tmp_path / "stake.rs"
    source.write_text(SOLANA)
    report = ChainReport(root=str(tmp_path))
    report.compound_leads.append(CompoundLead(
        chain="solana", chain_rule="solana-account-owner-unchecked",
        primitive="AccountInfo whose owner is never checked",
        business_rule="reward-credit", business_category="reward-manipulation",
        path=str(source), chain_line=4, business_line=5,
        question="Does the unchecked account reach the reward path?",
    ))

    plan = formulate(Digest(root=str(tmp_path), chain_report=report))

    assert len(plan.conjectures) == 1
    item = plan.conjectures[0]
    assert item.origin == "compound"
    assert item.category == "reward-manipulation"
    assert item.model and item.guarded.endswith("-guarded")
    assert item.model != item.guarded
    assert item.status == "CONJECTURE"
    assert "Does the unchecked account" in item.question


def test_a_matched_tactic_becomes_a_conjecture(tmp_path):
    (tmp_path / "Vault.sol").write_text(SOL)
    tactic = _tactic("t-reentry", "callback-reentrancy", ".call")

    plan = formulate(digest(tmp_path), tactics=[tactic])

    tactic_items = [c for c in plan.conjectures if c.origin == "tactic"]
    assert len(tactic_items) == 1
    assert tactic_items[0].category == "callback-reentrancy"
    assert tactic_items[0].line == 5
    assert tactic_items[0].model


def test_an_undeclared_pair_is_labelled_a_conjecture(tmp_path):
    (tmp_path / "Vault.sol").write_text(SOL + "\n// alpha beta\n")
    first = _tactic("t-a", "denial-of-service", "alpha")
    second = _tactic("t-b", "asset-theft", "beta")

    plan = formulate(digest(tmp_path), tactics=[first, second])

    pairs = [c for c in plan.conjectures if c.origin == "undeclared-pair"]
    assert len(pairs) == 1
    assert pairs[0].category in {"asset-theft", "denial-of-service"}
    assert "asset-theft" in pairs[0].question and "denial-of-service" in pairs[0].question
    assert "not pair them" in pairs[0].question
    assert "conjecture" in pairs[0].question


def test_a_declared_pair_is_not_reported_as_new(tmp_path):
    (tmp_path / "Vault.sol").write_text(SOL + "\n// alpha beta\n")
    first = _tactic("t-oracle", "oracle-manipulation", "alpha")
    second = _tactic("t-theft", "asset-theft", "beta")

    plan = formulate(digest(tmp_path), tactics=[first, second])

    assert not [c for c in plan.conjectures if c.origin == "undeclared-pair"]


def test_a_pair_two_documents_agree_on_is_not_called_new(tmp_path):
    from blackheart.tactics.extract import ObservedPair

    (tmp_path / "Vault.sol").write_text(SOL + "\n// alpha beta\n")
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.observe([
        ObservedPair("asset-theft", "denial-of-service", "doc-a"),
        ObservedPair("asset-theft", "denial-of-service", "doc-b"),
    ])
    first = _tactic("t-a", "denial-of-service", "alpha")
    second = _tactic("t-b", "asset-theft", "beta")

    plan = formulate(digest(tmp_path), tactics=[first, second], corpus=corpus)

    assert not [c for c in plan.conjectures if c.origin == "undeclared-pair"]


def test_an_empty_plan_says_why_it_is_empty(tmp_path):
    (tmp_path / "Vault.sol").write_text(SOL)

    plan = formulate(digest(tmp_path))

    assert plan.verdict == "NO_CONJECTURES"
    assert any("lessons sync" in note for note in plan.notes)


# --------------------------------------------------------------------------- #
# exercise: the model run reports what it did
# --------------------------------------------------------------------------- #

def _plan_for(category: str, model: str, guarded: str) -> Plan:
    return Plan(root=".", conjectures=[Conjecture(
        id="c1", origin="tactic", chain="", category=category, path="x", line=1,
        evidence="e", question="q", model=model, guarded=guarded)])


def test_a_sound_pair_reports_that_the_model_fires():
    runs = exercise(_plan_for("callback-reentrancy", "callback-reentrancy",
                              "callback-guarded"), runs=6, steps=6)

    assert [r.status for r in runs] == ["MODEL_FIRES"]


def test_an_unmodelled_class_is_reported_as_such():
    runs = exercise(_plan_for("asset-theft", "", ""))

    assert [r.status for r in runs] == ["UNMODELLED"]


def test_a_defective_pair_is_reported_not_hidden():
    # Both names are vulnerable models, so the "guarded" side breaks too.
    runs = exercise(_plan_for("callback-reentrancy", "callback-reentrancy",
                              "readonly-reentrancy"), runs=10, steps=8)

    assert [r.status for r in runs] == ["MODEL_UNGUARDED"]


# --------------------------------------------------------------------------- #
# backlog: a lesson with no model is a task, a name is not
# --------------------------------------------------------------------------- #

def test_backlog_turns_a_mechanism_into_a_task(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([_tactic("t-unmapped", "", "getReserves")])

    tasks = backlog(corpus)

    assert len(tasks) == 1
    task = tasks[0]
    assert task.tactic_id == "t-unmapped"
    assert any("registry.py" in step for step in task.steps)
    assert any("guarded" in step.lower() for step in task.steps)
    assert "differential" in task.acceptance


def test_a_name_without_a_mechanism_is_not_a_task(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    named = Tactic(id="incident-1", name="SomeProtocol (20260101)", family="accounting",
                   mechanism="a heading, not a mechanism",
                   provenance=Provenance.of("index", "a list"), signals=())
    corpus.merge([named])

    assert backlog(corpus) == []
    assert name_only(corpus) == ("incident-1",)


# --------------------------------------------------------------------------- #
# feeds: a document a human can open
# --------------------------------------------------------------------------- #

def test_a_feed_must_be_https():
    with pytest.raises(FeedRefused):
        FeedSpec(id="x", url="http://example.com/a.md")


def test_a_feed_must_not_carry_credentials():
    with pytest.raises(FeedRefused):
        FeedSpec(id="x", url="https://user:pass@example.com/a.md")


def test_an_unknown_feed_kind_is_refused():
    with pytest.raises(FeedRefused):
        FeedSpec(id="x", url="https://example.com/a.md", kind="binary")


def test_an_absent_feeds_file_is_no_feeds(tmp_path):
    assert load_feed_specs(tmp_path / "absent.json") == ()


def test_operator_feeds_are_appended_once(tmp_path):
    path = tmp_path / "feeds.json"
    path.write_text(json.dumps([
        {"id": "op", "url": "https://example.com/op.md"},
        {"id": "dup", "url": "https://example.com/op.md"},
    ]))

    feeds = merged_feeds(("https://example.com/one-off.md",), path)

    urls = [feed.url for feed in feeds]
    assert len(urls) == len(set(urls))
    assert "https://example.com/op.md" in urls
    assert "https://example.com/one-off.md" in urls


# --------------------------------------------------------------------------- #
# the chain vocabulary makes a non-EVM lesson usable
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("text,expected", [
    ("A missing signer check lets anyone claim.", "auth-bypass"),
    ("The account owner is never validated.", "access-control"),
    ("An arbitrary CPI target can be substituted.", "cross-protocol-trust"),
    ("A storage TTL that is never extended.", "denial-of-service"),
    ("A copyable capability hands out authority.", "privilege-escalation"),
])
def test_chain_vocabulary_maps_to_a_modelled_class(text, expected):
    assert category_for(text) == expected


# --------------------------------------------------------------------------- #
# the CLI wires it and never claims a clean result
# --------------------------------------------------------------------------- #

def test_the_cli_digests_and_plans(tmp_path, capsys):
    from blackheart.cli import main

    (tmp_path / "Vault.sol").write_text(SOL)
    corpus = tmp_path / "corpus.json"

    assert main(["lessons", "digest", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "source digest" in out and "not a verdict" in out

    assert main(["lessons", "plan", str(tmp_path), "--corpus", str(corpus)]) == 0
    out = capsys.readouterr().out
    assert "attack plan" in out and "never a finding" in out


def test_the_cli_exits_two_when_no_feed_can_be_read(tmp_path, capsys):
    from blackheart.cli import main

    code = main(["lessons", "sync", "--corpus", str(tmp_path / "c.json"),
                 "--cache", str(tmp_path / "cache"), "--offline", "--json"])

    assert code == 2
    assert "SOURCE_UNAVAILABLE" in capsys.readouterr().err


def test_the_cli_daily_exits_two_when_no_feed_can_be_read(tmp_path, capsys):
    from blackheart.cli import main

    code = main(["lessons", "daily", "--corpus", str(tmp_path / "c.json"),
                 "--cache", str(tmp_path / "cache"), "--offline", "--json"])

    assert code == 2
    assert "SOURCE_UNAVAILABLE" in capsys.readouterr().err


def test_daily_with_no_feeds_is_an_empty_but_honest_loop(tmp_path):
    from blackheart.lessons.daily import daily

    corpus = TacticCorpus.load(str(tmp_path / "c.json"))
    rep = daily(corpus, cache_dir=str(tmp_path / "cache"))

    assert rep.lessons == 0
    assert rep.tasks == []
    assert rep.unavailable == []
    assert "no unmapped mechanism" in rep.render()


def test_the_guide_names_lessons():
    from blackheart.product import COMMAND_GROUPS

    names = {name for group in COMMAND_GROUPS.values() for name in group}
    assert "lessons" in names


# --------------------------------------------------------------------------- #
# universal: every chain, every tree shape, and a walk that does not lie
# --------------------------------------------------------------------------- #

CHAIN_SOURCES = {
    "evm": ("V.sol", SOL),
    "solana": ("p.rs", SOLANA),
    "stellar": ("s.rs", "use soroban_sdk::{contractimpl, Env};\n"
                        "#[contractimpl]\nimpl T { pub fn f(env: Env, a: Address) "
                        "{ a.require_auth(); token::transfer(&env, &a, &b, 1); } }\n"),
    "ton": ("t.fc", "() recv_internal(int v, cell m, slice b) impure {\n"
                    "  send_raw_message(b, 1);\n}\n"),
    "cosmos": ("m.go", "package keeper\nimport sdk \"github.com/cosmos/cosmos-sdk/types\"\n"
                       "func (k Keeper) Send(ctx sdk.Context, msg *MsgSend) error {\n"
                       "  return k.bankKeeper.SendCoins(ctx, msg.From, msg.To, msg.Amount)\n}\n"),
    "aptos": ("a.move", "module 0x1::v {\n use aptos_framework::coin;\n"
                        " public entry fun take(s: &signer, n: u64) { coin::transfer<C>(s, @0x1, n); }\n}\n"),
    "sui": ("s.move", "module v::v {\n use sui::transfer;\n"
                      " public entry fun take(c: Coin) { transfer::public_transfer(c, @0x1); }\n}\n"),
}


@pytest.mark.parametrize("chain", sorted(CHAIN_SOURCES))
def test_every_chain_gets_a_digest_surface(tmp_path, chain):
    name, text = CHAIN_SOURCES[chain]
    (tmp_path / name).write_text(text)

    report = digest(tmp_path)

    assert chain in report.chains
    assert any(s.chain == chain and s.kind == "sink" for s in report.surfaces)


def test_the_walk_prunes_vendored_trees(tmp_path):
    vendored = tmp_path / "node_modules" / "pkg"
    vendored.mkdir(parents=True)
    (vendored / "V.sol").write_text(SOL)
    (tmp_path / "Own.sol").write_text(SOL)

    report = digest(tmp_path)

    assert report.files == 1


def test_an_unreadable_directory_is_reported_not_hidden(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can read a chmod-000 directory")
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    (blocked / "V.sol").write_text(SOL)
    os.chmod(blocked, 0)
    try:
        report = digest(tmp_path)
    finally:
        os.chmod(blocked, 0o755)

    assert report.files == 0
    assert report.unreadable_dirs


def test_binary_and_non_utf8_sources_do_not_crash(tmp_path):
    (tmp_path / "bin.sol").write_bytes(bytes(range(256)) * 4)
    (tmp_path / "raw.sol").write_bytes(b"pragma solidity ^0.8.0;\ncontract A { /* \xff\xfe */ }")

    report = digest(tmp_path)

    assert report.files == 2


def test_the_plan_reads_past_two_hundred_files(tmp_path):
    for index in range(250):
        (tmp_path / f"f{index:03}.sol").write_text(SOL.replace("withdraw", f"w{index}"))
    (tmp_path / "zz.sol").write_text(SOL + "\n// late-marker\n")
    tactic = _tactic("t-late", "asset-theft", "late-marker")

    plan = formulate(digest(tmp_path), tactics=[tactic])

    files = {Path(c.path).name for c in plan.conjectures}
    assert "zz.sol" in files
    assert plan.coverage["files_scanned"] == plan.coverage["files_available"] == 251
    assert plan.coverage["truncated"] is False


def test_the_plan_says_when_it_read_only_part_of_the_tree(tmp_path):
    for index in range(20):
        (tmp_path / f"f{index:02}.sol").write_text(SOL)
    tactic = _tactic("t-any", "asset-theft", ".call{value:")

    plan = formulate(digest(tmp_path), tactics=[tactic], max_files=5)

    assert plan.coverage["files_scanned"] == 5
    assert plan.coverage["files_available"] == 20
    assert plan.coverage["truncated"] is True
    assert any("not evidence of absence" in note for note in plan.notes)


def test_a_tactic_matches_move_and_ton_sources(tmp_path):
    (tmp_path / "v.move").write_text(CHAIN_SOURCES["sui"][1])
    (tmp_path / "t.fc").write_text(CHAIN_SOURCES["ton"][1])
    move = _tactic("t-move", "asset-theft", "transfer::public_transfer")
    ton = _tactic("t-ton", "asset-theft", "send_raw_message")

    plan = formulate(digest(tmp_path), tactics=[move, ton])

    files = {Path(c.path).name for c in plan.conjectures if c.origin == "tactic"}
    assert files == {"v.move", "t.fc"}


def test_the_plan_is_deterministic(tmp_path):
    (tmp_path / "V.sol").write_text(SOL)
    tactic = _tactic("t-reentry", "callback-reentrancy", ".call")

    first = formulate(digest(tmp_path), tactics=[tactic]).to_dict()
    second = formulate(digest(tmp_path), tactics=[tactic]).to_dict()

    assert first == second


def test_a_corrupt_corpus_is_refused(tmp_path, capsys):
    from blackheart.cli import main

    bad = tmp_path / "corpus.json"
    bad.write_text("{not json")

    assert main(["lessons", "plan", str(tmp_path), "--corpus", str(bad)]) == 2
    assert "CORPUS_UNREADABLE" in capsys.readouterr().err


def test_a_single_file_can_be_digested(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text(SOL)

    report = digest(source)

    assert report.files == 1
    assert any(s.label == "token transfer" for s in report.sinks())


# --------------------------------------------------------------------------- #
# reach: a sink exists is not a sink is reachable
# --------------------------------------------------------------------------- #

def _plan_at(path: Path, line: int, *, chain: str = "", category: str = "asset-theft",
             origin: str = "tactic", model: str = "") -> Plan:
    return Plan(root=str(path), conjectures=[Conjecture(
        id="c1", origin=origin, chain=chain, category=category, path=str(path),
        line=line, evidence="test", question="test", model=model,
        guarded=f"{model}-guarded" if model else "")])


def test_a_tainted_transfer_is_reachable(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text('''pragma solidity ^0.8.0;
contract V {
    IERC20 token;
    function pull(address to, uint256 n) external { token.transferFrom(msg.sender, to, n); }
}
''')

    report = reach(_plan_at(source, 4))

    assert [row.status for row in report.rows] == ["REACHABLE"]
    assert report.rows[0].precision == "ssa"


def test_an_owner_gate_makes_the_same_sink_gated(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text('''pragma solidity ^0.8.0;
contract V {
    address owner;
    IERC20 token;
    function sweep(address to, uint256 n) external {
        require(msg.sender == owner);
        token.transfer(to, n);
    }
}
''')

    report = reach(_plan_at(source, 7))

    assert [row.status for row in report.rows] == ["GATED"]
    assert "msg.sender == owner" in report.rows[0].gate


def test_a_constant_only_sink_is_unreachable(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text('''pragma solidity ^0.8.0;
contract V {
    IERC20 token;
    function burn() external { token.transfer(address(0), 1); }
}
''')

    report = reach(_plan_at(source, 4))

    assert [row.status for row in report.rows] == ["UNREACHABLE"]


def test_a_solana_sink_without_a_signer_check_is_reachable(tmp_path):
    source = tmp_path / "p.rs"
    source.write_text(SOLANA)

    report = reach(_plan_at(source, 6, chain="solana"))

    row = report.rows[0]
    assert row.status == "REACHABLE"
    assert row.precision == "approximate"


def test_a_solana_signer_check_makes_it_gated(tmp_path):
    source = tmp_path / "p.rs"
    source.write_text('''use anchor_lang::prelude::*;
#[program]
pub mod staking {
    pub fn claim(ctx: Context<Claim>) -> Result<()> {
        require!(ctx.accounts.authority.is_signer, E::NoSigner);
        **ctx.accounts.vault.try_borrow_mut_lamports()? -= 1;
        Ok(())
    }
}
''')

    report = reach(_plan_at(source, 7, chain="solana"))

    assert [row.status for row in report.rows] == ["GATED"]
    assert "is_signer" in report.rows[0].gate


def test_a_move_entry_without_a_signer_is_reachable(tmp_path):
    source = tmp_path / "v.move"
    source.write_text('''module v::v {
    use sui::transfer;
    public entry fun take(c: Coin) { transfer::public_transfer(c, @0x1); }
}
''')

    report = reach(_plan_at(source, 3, chain="sui"))

    assert [row.status for row in report.rows] == ["REACHABLE"]


def test_a_move_signer_assertion_makes_it_gated(tmp_path):
    source = tmp_path / "v.move"
    source.write_text('''module v::v {
    use sui::transfer;
    public entry fun take(s: &signer, c: Coin) {
        assert!(signer::address_of(s) == @0x1, 0);
        transfer::public_transfer(c, @0x1);
    }
}
''')

    report = reach(_plan_at(source, 5, chain="sui"))

    assert [row.status for row in report.rows] == ["GATED"]


def test_a_ton_handler_with_a_throw_is_gated(tmp_path):
    source = tmp_path / "t.fc"
    source.write_text('''() recv_internal(int v, cell m, slice b) impure {
  throw_unless(1, 401);
  send_raw_message(b, 1);
}
''')

    report = reach(_plan_at(source, 3, chain="ton"))

    assert [row.status for row in report.rows] == ["GATED"]


def test_an_unanalysed_file_type_is_unsupported_not_clean(tmp_path):
    source = tmp_path / "v.vy"
    source.write_text("@external\ndef f():\n    raw_call(msg.sender, b'')\n")

    report = reach(_plan_at(source, 3))

    assert [row.status for row in report.rows] == ["UNSUPPORTED"]
    assert any("not clean" in note for note in report.notes)


def test_reach_reports_counts_and_the_doctrine(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text(SOL)

    report = reach(_plan_at(source, 8))

    payload = report.to_dict()
    assert sum(payload["counts"].values()) == 1
    assert "still has to be made to move value" in payload["doctrine"]


# --------------------------------------------------------------------------- #
# certify: a compound objective, proven broken-and-guarded to a depth
# --------------------------------------------------------------------------- #

def test_a_compound_objective_is_certified_broken(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text(SOL)
    plan = Plan(root=str(tmp_path), conjectures=[Conjecture(
        id="c1", origin="compound", chain="evm", category="silent-transfer-failure",
        path=str(source), line=2, evidence="chain rule + business rule",
        question="q", model="silent-transfer-failure", guarded="silent-transfer-guarded")])

    report = certify_plan(plan, depth=3)

    assert [row.status for row in report.rows] == ["CERTIFIED_BREAK"]
    assert report.rows[0].objective == "evm:silent-transfer-failure:silent-transfer-failure"
    assert report.rows[0].sequences > 0


def test_certify_says_unmodelled_without_a_model(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text(SOL)
    plan = Plan(root=str(tmp_path), conjectures=[Conjecture(
        id="c1", origin="compound", chain="evm", category="not-a-class",
        path=str(source), line=2, evidence="e", question="q")])

    report = certify_plan(plan, depth=2)

    assert [row.status for row in report.rows] == ["UNMODELLED"]


def test_certify_with_no_compound_says_so(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text(SOL)
    plan = Plan(root=str(tmp_path), conjectures=[Conjecture(
        id="c1", origin="tactic", chain="", category="asset-theft", path=str(source),
        line=2, evidence="e", question="q", model="vault-zero-deposit")])

    report = certify_plan(plan)

    assert report.rows == []
    assert any("no compound" in note for note in report.notes)


def test_certify_all_origins_covers_a_tactic(tmp_path):
    source = tmp_path / "V.sol"
    source.write_text(SOL)
    plan = Plan(root=str(tmp_path), conjectures=[Conjecture(
        id="c1", origin="tactic", chain="", category="asset-theft", path=str(source),
        line=2, evidence="e", question="q", model="vault-zero-deposit",
        guarded="vault-zero-deposit-guarded")])

    report = certify_plan(plan, depth=2, only_compounds=False)

    assert len(report.rows) == 1
    assert report.rows[0].status in {"CERTIFIED_BREAK", "CERTIFIED_SAFE", "INCOMPLETE"}


# --------------------------------------------------------------------------- #
# scaffold: a test that fails until the model exists
# --------------------------------------------------------------------------- #

def _unmodelled_corpus(tmp_path) -> TacticCorpus:
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([dataclasses.replace(_tactic("t-new", "asset-theft", "unique-signal-xyz"),
                                      status=UNMAPPED)])
    corpus.save()
    return TacticCorpus.load(corpus.path)


def test_scaffold_writes_a_test_that_fails_first(tmp_path):
    corpus = _unmodelled_corpus(tmp_path)

    result = scaffold(corpus, "t-new", out=tmp_path / "scaffolds")

    assert result.status == "SCAFFOLDED"
    written = Path(result.path)
    assert written.exists()
    namespace: dict = {}
    exec(compile(written.read_text(), str(written), "exec"), namespace)
    with pytest.raises(KeyError):
        namespace["test_the_model_pair_is_registered"]()


def test_scaffold_refuses_to_overwrite_without_force(tmp_path):
    corpus = _unmodelled_corpus(tmp_path)
    out = tmp_path / "scaffolds"

    first = scaffold(corpus, "t-new", out=out)
    second = scaffold(corpus, "t-new", out=out)
    forced = scaffold(corpus, "t-new", out=out, force=True)

    assert first.status == "SCAFFOLDED"
    assert second.status == "REFUSED"
    assert forced.status == "SCAFFOLDED"


def test_a_scaffolded_tactic_is_not_proposed_again(tmp_path):
    corpus = _unmodelled_corpus(tmp_path)
    out = tmp_path / "scaffolds"
    scaffold(corpus, "t-new", out=out)

    assert "t-new" in scaffolded_tactics(out)
    assert backlog(corpus, scaffolded=scaffolded_tactics(out)) == []
    assert [task.tactic_id for task in backlog(corpus)] == ["t-new"]


def test_scaffold_refuses_a_name_with_no_mechanism(tmp_path):
    corpus = TacticCorpus(path=tmp_path / "corpus.json")
    corpus.merge([dataclasses.replace(_tactic("t-nameless", "asset-theft", "x"),
                                      signals=(), status=UNMAPPED)])
    corpus.save()
    corpus = TacticCorpus.load(corpus.path)

    result = scaffold(corpus, "t-nameless", out=tmp_path / "scaffolds")

    assert result.status == "NAME_ONLY"
    assert not (tmp_path / "scaffolds").exists()


def test_the_chain_is_chosen_by_sink_shape_not_extension():
    from blackheart.lessons.reach import _best_chain

    assert _best_chain("invoke_signed(&ix, accounts, seeds, signer)",
                       ["solana", "stellar"]) == "solana"
    assert _best_chain("token::transfer_from(&env, &from, &to, 1)",
                       ["solana", "stellar"]) == "stellar"


# --------------------------------------------------------------------------- #
# lessons audit: the fresh-bug-type radar
# --------------------------------------------------------------------------- #

def test_lessons_audit_offline_without_cache_is_a_gap(tmp_path, capsys):
    from blackheart.cli import main

    code = main(["lessons", "audit", "--corpus", str(tmp_path / "c.json"),
                 "--cache", str(tmp_path / "cache"), "--offline", "--json"])
    assert code == 2
    assert "SOURCE_UNAVAILABLE" in capsys.readouterr().err


def test_lessons_audit_reads_a_cached_report_and_names_new_mechanisms(
        tmp_path, capsys):
    from blackheart.cli import main
    from blackheart.tactics.feeds import FEEDS, FeedCache

    feed = next(f for f in FEEDS if f.id == "sherlock-audit")
    cache = FeedCache(tmp_path / "cache")
    cache.put(feed.url, body=json.dumps({"items": [
        {"id": 7, "status": "FINISHED", "title": "Example Contest"}]}))
    cache.put("https://audits.sherlock.xyz/api/contests/7", body=json.dumps({
        "report": "# Issue H-1: Withdraw has no owner check\n\n"
                  "`withdraw(uint256)` pays `msg.sender` without checking owner. "
                  "The function never compares the position owner with the caller, "
                  "so any unprivileged caller can drain the position.\n"}))
    code = main(["lessons", "audit", "--corpus", str(tmp_path / "c.json"),
                 "--cache", str(tmp_path / "cache"), "--offline", "--limit", "2",
                 "--source", "tests/fixtures/solvency", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["feeds"]["feeds"][0]["status"] == "CACHED"
    assert payload["mapped"].get("access-control") == 1
    assert payload["plan"] is not None


# --------------------------------------------------------------------------- #
# lessons auto: install the stack, derive the model, generate relations
# --------------------------------------------------------------------------- #

def test_auto_ingest_derives_a_relation_model_without_installing(tmp_path):
    from blackheart.lessons.auto import auto_ingest

    result = auto_ingest("tests/fixtures/solvency", depth=2, budget=3000,
                         install_tools=False)
    assert result.install["install"] is False
    assert result.install["languages"] == ["Solidity"]
    assert result.model_derived
    assert result.status != "BLIND"


def test_auto_ingest_reports_a_tree_with_no_model_as_blind(tmp_path):
    from blackheart.lessons.auto import auto_ingest

    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "README.md").write_text("# nothing to model\n", encoding="utf-8")
    result = auto_ingest(str(empty), install_tools=False)
    assert result.status == "BLIND"
    assert not result.model_derived
    assert result.detail


def test_auto_ingest_can_run_the_pinned_installer(tmp_path):
    from blackheart.lessons.auto import auto_ingest

    calls: list[str] = []

    def runner(command: str) -> int:
        calls.append(command)
        return 0

    result = auto_ingest("tests/fixtures/solvency", depth=1, budget=500,
                         install_tools=True, runner=runner,
                         resolver=lambda _tool: False)
    assert result.install["install"] is True
    assert calls, "the pinned installer must be invoked when tools are missing"
    assert result.install["ran"]


def test_lessons_auto_cli_is_one_command(tmp_path, capsys):
    from blackheart.cli import main

    code = main(["lessons", "auto", "--source", "tests/fixtures/solvency",
                 "--no-install-tools", "--depth", "2", "--budget", "3000",
                 "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["model_derived"] is True
    assert payload["install"]["install"] is False
