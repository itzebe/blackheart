"""The AST statement walk models what the lexer's brace matcher cannot.

The bar: a literal-bound loop whose body contains a nested if/else is unmodelled
by the lexer and fully modelled by the AST walk; a guarded twin keeps its guard;
and the AST path never silently treats an unlowered construct as a no-op.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.ingest.ast_synth import synthesize_ast_units
from blackheart.ingest.ast_surface import surfaces_from_ast
from blackheart.ingest.synthesize import synthesize

ROOT = Path(__file__).resolve().parent.parent

SOURCE = """contract Loop {
    uint256 public total;
    mapping(address => uint256) public balances;

    function bump(uint256 n) external {
        for (uint256 i = 0; i < 3; i++) {
            if (n > 0) {
                total += 1;
            } else {
                total += 2;
            }
        }
    }
}
"""

GUARDED = """contract Loop {
    address public owner;
    uint256 public total;
    mapping(address => uint256) public balances;

    function bump(uint256 n) external {
        require(msg.sender == owner);
        for (uint256 i = 0; i < 3; i++) {
            if (n > 0) {
                total += 1;
            } else {
                total += 2;
            }
        }
    }
}
"""


def _span(source: str, text: str) -> str:
    start = source.index(text)
    return f"{start}:{len(text)}:0"


def _param(name: str, typ: str) -> dict:
    return {"nodeType": "VariableDeclaration", "name": name,
            "typeDescriptions": {"typeString": typ}}


def _expr(source: str, text: str) -> dict:
    return {"nodeType": "ExpressionStatement", "src": _span(source, text),
            "expression": {}}


def _expr_at(source: str, text: str, index: int) -> dict:
    return {"nodeType": "ExpressionStatement", "src": _span_at(source, text, index),
            "expression": {}}


def _if(source: str) -> dict:
    return {
        "nodeType": "IfStatement",
        "src": _span(source, "if (n > 0) {\n                total += 1;\n            } else {\n                total += 2;\n            }"),
        "condition": {
            "nodeType": "BinaryOperation", "operator": ">",
            "src": _span(source, "n > 0"),
            "left": {"nodeType": "Identifier", "name": "n"},
            "right": {"nodeType": "Literal", "value": "0"},
        },
        "trueBody": {"nodeType": "Block", "statements": [
            _expr(source, "total += 1;"),
        ]},
        "falseBody": {"nodeType": "Block", "statements": [
            _expr(source, "total += 2;"),
        ]},
    }


def _loop(source: str) -> dict:
    loop_text = ("for (uint256 i = 0; i < 3; i++) {\n"
                 "            if (n > 0) {\n"
                 "                total += 1;\n"
                 "            } else {\n"
                 "                total += 2;\n"
                 "            }\n"
                 "        }")
    return {
        "nodeType": "ForStatement",
        "src": _span(source, loop_text),
        "condition": {
            "nodeType": "BinaryOperation", "operator": "<",
            "src": _span(source, "i < 3"),
            "left": {"nodeType": "Identifier", "name": "i"},
            "right": {"nodeType": "Literal", "value": "3"},
        },
        "body": {"nodeType": "Block", "statements": [_if(source)]},
    }


def _ast(source: str, *, guarded: bool = False) -> dict:
    contract_text = source[source.index("contract Loop"):].rstrip()
    nodes: list[dict] = [
        {"nodeType": "VariableDeclaration", "name": "total",
         "stateVariable": True, "src": _span(source, "uint256 public total;"),
         "typeDescriptions": {"typeString": "uint256"}},
        {"nodeType": "VariableDeclaration", "name": "balances",
         "stateVariable": True,
         "src": _span(source, "mapping(address => uint256) public balances;"),
         "typeDescriptions": {"typeString": "mapping(address => uint256)"}},
    ]
    if guarded:
        nodes.insert(0, {
            "nodeType": "VariableDeclaration", "name": "owner",
            "stateVariable": True,
            "src": _span(source, "address public owner;"),
            "typeDescriptions": {"typeString": "address"}})
    function_text = source[source.index("function bump"):source.rindex("}") + 1]
    body_statements: list[dict] = []
    if guarded:
        body_statements.append(_expr(source, "require(msg.sender == owner);"))
    body_statements.append(_loop(source))
    nodes.append({
        "nodeType": "FunctionDefinition", "name": "bump", "kind": "function",
        "visibility": "external", "stateMutability": "nonpayable",
        "src": _span(source, function_text),
        "parameters": {"parameters": [_param("n", "uint256")]},
        "returnParameters": {"parameters": []},
        "modifiers": [],
        "body": {"nodeType": "Block", "src": _span(source, function_text),
                 "statements": body_statements},
    })
    return {"nodeType": "SourceUnit", "nodes": [
        {"nodeType": "ContractDefinition", "name": "Loop", "contractKind": "contract",
         "src": _span(source, contract_text), "baseContracts": [], "nodes": nodes},
    ]}


def test_the_lexer_cannot_model_a_loop_with_a_nested_branch():
    surfaces = surfaces_from_ast(_ast(SOURCE), {"Loop.sol": SOURCE})
    contract = next(c for c in surfaces if c.name == "Loop")
    _target, report = synthesize(contract)
    assert "bump" not in report.modelled_ops
    assert "bump" in report.unmodelled_ops
    assert report.unmodelled_statements


def test_the_ast_walk_models_the_same_loop_completely():
    target, report = synthesize_ast_units(
        [("Loop.sol", _ast(SOURCE))], {"Loop.sol": SOURCE}, contract_name="Loop")
    assert report.modelled_ops == ("bump",)
    assert report.unmodelled_ops == ()
    assert report.unmodelled_statements == ()
    model = target.op_model("bump")
    assert model is not None
    assert model.modelled
    assert len(model.effects) == 6  # 3 iterations x (then + else)
    assert model.guards == ()


def test_the_guarded_twin_keeps_its_guard():
    target, report = synthesize_ast_units(
        [("Loop.sol", _ast(GUARDED, guarded=True))],
        {"Loop.sol": GUARDED}, contract_name="Loop")
    assert report.modelled_ops == ("bump",)
    model = target.op_model("bump")
    assert model is not None
    assert model.guards
    assert any("owner" in str(guard) for guard in model.guards)


def test_inline_assembly_is_named_not_silently_dropped():
    source = """contract Asm {
    uint256 public total;
    function bump() external {
        assembly { let x := 1 }
        total += 1;
    }
}
"""
    ast = {"nodeType": "SourceUnit", "nodes": [
        {"nodeType": "ContractDefinition", "name": "Asm",
         "contractKind": "contract",
         "src": _span(source, source[source.index("contract Asm"):].rstrip()),
         "baseContracts": [],
         "nodes": [
             {"nodeType": "VariableDeclaration", "name": "total",
              "stateVariable": True, "src": _span(source, "uint256 public total;"),
              "typeDescriptions": {"typeString": "uint256"}},
             {"nodeType": "FunctionDefinition", "name": "bump", "kind": "function",
              "visibility": "external", "stateMutability": "nonpayable",
              "src": _span(source, "function bump() external {\n        assembly { let x := 1 }\n        total += 1;\n    }"),
              "parameters": {"parameters": []},
              "returnParameters": {"parameters": []}, "modifiers": [],
              "body": {"nodeType": "Block", "statements": [
                  {"nodeType": "InlineAssembly",
                   "src": _span(source, "assembly { let x := 1 }")},
                  _expr(source, "total += 1;"),
              ]}},
         ]},
    ]}
    _target, report = synthesize_ast_units(
        [("Asm.sol", ast)], {"Asm.sol": source}, contract_name="Asm")
    assert report.unmodelled_ops == ("bump",)
    assert any("assembly" in statement.lower()
               for statement in report.unmodelled_statements)


def test_cli_ast_synth(tmp_path: Path):
    ast_path = tmp_path / "ast.json"
    source_path = tmp_path / "Loop.sol"
    ast_path.write_text(json.dumps(_ast(SOURCE)), encoding="utf-8")
    source_path.write_text(SOURCE, encoding="utf-8")
    run = subprocess.run(
        [sys.executable, "-m", "blackheart", "ast-synth", "--ast", str(ast_path),
         "--source", str(source_path), "--contract", "Loop", "--json"],
        capture_output=True, text=True, cwd=ROOT)
    assert run.returncode == 0, run.stderr
    payload = json.loads(run.stdout)
    assert payload["modelled_ops"] == ["bump"]
    assert payload["unmodelled_ops"] == []


BREAK_SOURCE = """contract Loop {
    uint256 public total;
    function bump() external {
        for (uint256 i = 0; i < 3; i++) {
            total += 1;
            break;
        }
    }
}
"""

CONTINUE_SOURCE = """contract Loop {
    uint256 public total;
    function bump() external {
        for (uint256 i = 0; i < 3; i++) {
            total += 1;
            continue;
            total += 2;
        }
    }
}
"""


def _loop_control_ast(source: str, statements: list[dict]) -> dict:
    contract_text = source[source.index("contract Loop"):].rstrip()
    loop_start = source.index("for (")
    loop_text = source[loop_start:source.index("}", loop_start) + 1]
    function_text = source[source.index("function bump"):source.rindex("}") + 1]
    loop = {
        "nodeType": "ForStatement",
        "src": _span(source, loop_text),
        "condition": {"nodeType": "BinaryOperation", "operator": "<",
                      "src": _span(source, "i < 3"),
                      "left": {"nodeType": "Identifier", "name": "i"},
                      "right": {"nodeType": "Literal", "value": "3"}},
        "body": {"nodeType": "Block", "src": "0:0:0", "statements": statements},
    }
    return {"nodeType": "SourceUnit", "nodes": [
        {"nodeType": "ContractDefinition", "name": "Loop",
         "contractKind": "contract", "src": _span(source, contract_text),
         "baseContracts": [], "nodes": [
             {"nodeType": "VariableDeclaration", "name": "total",
              "stateVariable": True, "src": _span(source, "uint256 public total;"),
              "typeDescriptions": {"typeString": "uint256"}},
             {"nodeType": "FunctionDefinition", "name": "bump", "kind": "function",
              "visibility": "external", "stateMutability": "nonpayable",
              "src": _span(source, function_text),
              "parameters": {"parameters": []},
              "returnParameters": {"parameters": []}, "modifiers": [],
              "body": {"nodeType": "Block", "src": _span(source, function_text),
                       "statements": [loop]}},
         ]},
    ]}


def test_a_top_level_break_stops_the_unroll():
    statements = [
        _expr(BREAK_SOURCE, "total += 1;"),
        {"nodeType": "Break", "src": _span(BREAK_SOURCE, "break;")},
    ]
    target, report = synthesize_ast_units(
        [("Loop.sol", _loop_control_ast(BREAK_SOURCE, statements))],
        {"Loop.sol": BREAK_SOURCE}, contract_name="Loop")
    assert report.modelled_ops == ("bump",)
    model = target.op_model("bump")
    assert model is not None and model.modelled
    assert len(model.effects) == 1


def test_a_top_level_continue_skips_the_rest_of_each_iteration():
    statements = [
        _expr(CONTINUE_SOURCE, "total += 1;"),
        {"nodeType": "Continue", "src": _span(CONTINUE_SOURCE, "continue;")},
        _expr(CONTINUE_SOURCE, "total += 2;"),
    ]
    target, report = synthesize_ast_units(
        [("Loop.sol", _loop_control_ast(CONTINUE_SOURCE, statements))],
        {"Loop.sol": CONTINUE_SOURCE}, contract_name="Loop")
    assert report.modelled_ops == ("bump",)
    model = target.op_model("bump")
    assert model is not None and model.modelled
    assert len(model.effects) == 3


UNKNOWN_SOURCE = """contract Loop {
    uint256 public total;
    function bump(uint256 n) external {
        total += FOO;
    }
}
"""


def _unknown_ast(source: str) -> dict:
    contract_text = source[source.index("contract Loop"):].rstrip()
    function_text = source[source.index("function bump"):source.rindex("}") + 1]
    return {"nodeType": "SourceUnit", "nodes": [
        {"nodeType": "ContractDefinition", "name": "Loop", "contractKind": "contract",
         "src": _span(source, contract_text), "baseContracts": [], "nodes": [
             {"nodeType": "VariableDeclaration", "name": "total",
              "stateVariable": True,
              "src": _span(source, "uint256 public total;"),
              "typeDescriptions": {"typeString": "uint256"}},
             {"nodeType": "FunctionDefinition", "name": "bump", "kind": "function",
              "visibility": "external", "stateMutability": "nonpayable",
              "src": _span(source, function_text),
              "parameters": {"parameters": [_param("n", "uint256")]},
              "returnParameters": {"parameters": []}, "modifiers": [],
              "body": {"nodeType": "Block", "src": _span(source, function_text),
                       "statements": [_expr(source, "total += FOO;")]}},
         ]},
    ]}


def test_the_ast_walk_fails_closed_on_an_unknown_identifier():
    # The lexer path refuses an identifier it cannot resolve; the AST path must
    # run the same audit, or ``FOO`` would be read as a quantity that exists.
    target, report = synthesize_ast_units(
        [("Loop.sol", _unknown_ast(UNKNOWN_SOURCE))], {"Loop.sol": UNKNOWN_SOURCE},
        contract_name="Loop")
    assert "bump" in report.unmodelled_ops
    assert any("FOO" in statement for statement in report.unmodelled_statements)


TRY_SOURCE = """contract Loop {
    uint256 public total;
    function bump(address token) external {
        try token.transfer(address(0), 1) {
            total += 1;
        } catch {
            total -= 1;
        }
    }
}
"""

TRY_TEXT = """try token.transfer(address(0), 1) {
            total += 1;
        } catch {
            total -= 1;
        }"""


def _try_ast(source: str) -> dict:
    contract_text = source[source.index("contract Loop"):].rstrip()
    function_text = source[source.index("function bump"):source.rindex("}") + 1]
    try_node = {
        "nodeType": "TryStatement",
        "src": _span(source, TRY_TEXT),
        "externalCall": {
            "nodeType": "FunctionCall",
            "src": _span(source, "token.transfer(address(0), 1)"),
            "expression": {}, "arguments": [],
        },
        "clauses": [
            {"nodeType": "TryCatchClause", "block": {
                "nodeType": "Block",
                "statements": [_expr(source, "total += 1;")]}},
            {"nodeType": "TryCatchClause", "errorName": "Error", "block": {
                "nodeType": "Block",
                "statements": [_expr(source, "total -= 1;")]}},
        ],
    }
    return {"nodeType": "SourceUnit", "nodes": [
        {"nodeType": "ContractDefinition", "name": "Loop", "contractKind": "contract",
         "src": _span(source, contract_text), "baseContracts": [], "nodes": [
             {"nodeType": "VariableDeclaration", "name": "total",
              "stateVariable": True, "src": _span(source, "uint256 public total;"),
              "typeDescriptions": {"typeString": "uint256"}},
             {"nodeType": "FunctionDefinition", "name": "bump", "kind": "function",
              "visibility": "external", "stateMutability": "nonpayable",
              "src": _span(source, function_text),
              "parameters": {"parameters": [_param("token", "address")]},
              "returnParameters": {"parameters": []}, "modifiers": [],
              "body": {"nodeType": "Block", "src": _span(source, function_text),
                       "statements": [try_node]}},
         ]},
    ]}


def test_a_try_catch_explores_both_branches_on_the_call_outcome():
    target, report = synthesize_ast_units(
        [("Loop.sol", _try_ast(TRY_SOURCE))], {"Loop.sol": TRY_SOURCE},
        contract_name="Loop")
    assert report.modelled_ops == ("bump",)
    model = target.op_model("bump")
    assert model is not None
    kinds = {(e.kind, e.target) for e in model.effects if hasattr(e, "kind")}
    assert ("add", "total") in kinds          # the try body
    assert ("sub", "total") in kinds          # the catch body
    # The two branches are complementary, not the same condition.
    conditions = [e.condition for e in model.effects if e.condition is not None]
    assert any("opaque" in repr(c) for c in conditions)


RETURN_SOURCE = """contract Ret {
    uint256 public total;

    function take(uint256 n) external returns (uint256) {
        total += n;
        return total;
    }
}
"""


def _return_ast(source: str) -> dict:
    contract_text = source[source.index("contract Ret"):].rstrip()
    function_text = source[source.index("function take"):source.rindex("}") + 1]
    return {
        "nodeType": "SourceUnit",
        "nodes": [{
            "nodeType": "ContractDefinition", "name": "Ret",
            "contractKind": "contract", "src": _span(source, contract_text),
            "baseContracts": [],
            "nodes": [
                {"nodeType": "VariableDeclaration", "name": "total",
                 "stateVariable": True,
                 "src": _span(source, "uint256 public total;"),
                 "typeDescriptions": {"typeString": "uint256"}},
                {
                    "nodeType": "FunctionDefinition", "name": "take",
                    "kind": "function", "visibility": "external",
                    "stateMutability": "nonpayable",
                    "src": _span(source, function_text),
                    "parameters": {"parameters": [_param("n", "uint256")]},
                    "returnParameters": {"parameters": [_param("", "uint256")]},
                    "modifiers": [],
                    "body": {"nodeType": "Block",
                             "src": _span(source, function_text),
                             "statements": [
                                 _expr(source, "total += n;"),
                                 {"nodeType": "Return",
                                  "src": _span(source, "return total;"),
                                  "expression": {}},
                             ]},
                },
            ],
        }],
    }


def test_the_ast_walk_lowers_a_return_statement():
    # solc emits ``Return``; the walker used to match only ``ReturnStatement``,
    # so every function with a return came back unmodelled on real source.
    target, report = synthesize_ast_units(
        [("Ret.sol", _return_ast(RETURN_SOURCE))], {"Ret.sol": RETURN_SOURCE},
        contract_name="Ret")
    assert report.modelled_ops == ("take",)
    model = target.op_model("take")
    assert model is not None and model.modelled and not model.unmodelled


EMDASH_SOURCE = """contract Em {
    uint256 public total;

    // a note \u2014 with an em dash
    function add(uint256 n) external {
        total += n;
    }
}
"""


def _byte_span(source: str, text: str) -> str:
    ci = source.index(text)
    return f"{len(source[:ci].encode('utf-8'))}:{len(text.encode('utf-8'))}:0"


def _emdash_ast(source: str) -> dict:
    contract_text = source[source.index("contract Em"):].rstrip()
    function_text = source[source.index("function add"):source.rindex("}") + 1]
    return {
        "nodeType": "SourceUnit",
        "nodes": [{
            "nodeType": "ContractDefinition", "name": "Em",
            "contractKind": "contract", "src": _byte_span(source, contract_text),
            "baseContracts": [],
            "nodes": [
                {"nodeType": "VariableDeclaration", "name": "total",
                 "stateVariable": True,
                 "src": _byte_span(source, "uint256 public total;"),
                 "typeDescriptions": {"typeString": "uint256"}},
                {
                    "nodeType": "FunctionDefinition", "name": "add",
                    "kind": "function", "visibility": "external",
                    "stateMutability": "nonpayable",
                    "src": _byte_span(source, function_text),
                    "parameters": {"parameters": [_param("n", "uint256")]},
                    "returnParameters": {"parameters": []},
                    "modifiers": [],
                    "body": {"nodeType": "Block",
                             "src": _byte_span(source, function_text),
                             "statements": [
                                 {"nodeType": "ExpressionStatement",
                                  "src": _byte_span(source, "total += n;"),
                                  "expression": {}},
                             ]},
                },
            ],
        }],
    }


def test_a_multibyte_comment_does_not_shift_the_byte_offset_slice():
    # solc's ``src`` is a UTF-8 byte offset. ``strip_noise`` preserves character
    # length, so blanking the em dash shortens the byte length; slicing the
    # original text (not the blanked text) keeps the offset exact.
    target, report = synthesize_ast_units(
        [("Em.sol", _emdash_ast(EMDASH_SOURCE))], {"Em.sol": EMDASH_SOURCE},
        contract_name="Em")
    assert report.modelled_ops == ("add",)
    model = target.op_model("add")
    assert model is not None and model.modelled and not model.unmodelled


LICENCE_HEADER = """/*
 * Copyright (C) 2015, 2016, 2017 Dapphub
 * Released under the GNU General Public License v3
 * <https://www.gnu.org/licenses/gpl-3.0.html>.
 */

"""


def _legacy_ast(source: str) -> dict:
    """A pre-0.4.21 contract: event emission is a bare call, fallback unnamed."""
    body_deposit = "balanceOf[msg.sender] += msg.value;"
    body_emit = "Paid(msg.sender, msg.value);"
    body_call = "deposit();"
    dep_fn = ("function deposit() public payable { " + body_deposit + " "
              + body_emit + " }")
    fb_fn = "function () public payable { " + body_call + " }"

    def stmt(text: str, callee: str = "") -> dict:
        node: dict = {"nodeType": "ExpressionStatement", "src": _span(source, text),
                      "expression": {}}
        if callee:
            node["expression"] = {
                "nodeType": "FunctionCall",
                "expression": {"nodeType": "Identifier", "name": callee},
            }
        return node

    def fn(name: str, whole: str, statements: list[dict]) -> dict:
        return {
            "nodeType": "FunctionDefinition",
            "kind": "function",
            "name": name,
            "visibility": "public",
            "stateMutability": "payable",
            "src": _span(source, whole),
            "parameters": {"nodeType": "ParameterList", "parameters": []},
            "returnParameters": {"nodeType": "ParameterList", "parameters": []},
            "body": {"nodeType": "Block", "statements": statements},
        }

    return {
        "nodeType": "SourceUnit",
        "src": f"0:{len(source)}:0",
        "nodes": [{
            "nodeType": "ContractDefinition",
            "name": "Wallet",
            "contractKind": "contract",
            "src": _span(source, source[source.index("contract Wallet"):]),
            "nodes": [
                {"nodeType": "EventDefinition", "name": "Paid",
                 "src": _span(source, "event Paid(address who, uint amount);")},
                {"nodeType": "VariableDeclaration", "name": "balanceOf",
                 "stateVariable": True,
                 "typeDescriptions": {"typeString": "mapping(address => uint256)"},
                 "src": _span(source, "mapping(address => uint) public balanceOf;")},
                fn("deposit", dep_fn, [stmt(body_deposit), stmt(body_emit, "Paid")]),
                fn("", fb_fn, [stmt(body_call, "deposit")]),
            ],
        }],
    }


LEGACY_SOURCE = LICENCE_HEADER + """contract Wallet {
    event Paid(address who, uint amount);
    mapping(address => uint) public balanceOf;

    function deposit() public payable { balanceOf[msg.sender] += msg.value; Paid(msg.sender, msg.value); }

    function () public payable { deposit(); }
}
"""


def test_the_surface_path_is_a_file_name_never_its_source_text():
    ast = _legacy_ast(LEGACY_SOURCE)
    surface = surfaces_from_ast(ast, [LEGACY_SOURCE], paths=["Wallet.sol"])[0]
    assert surface.path == "Wallet.sol"
    # Without a name the fallback must be a placeholder, never the licence text.
    unnamed = surfaces_from_ast(ast, [LEGACY_SOURCE])[0]
    assert "GNU General Public License" not in unnamed.path


def test_a_pre_0_4_21_event_emission_is_a_log_not_an_unmodelled_statement():
    ast = _legacy_ast(LEGACY_SOURCE)
    surface = surfaces_from_ast(ast, [LEGACY_SOURCE], paths=["Wallet.sol"])[0]
    assert surface.events == ("Paid",)
    target, report = synthesize_ast_units(
        [("Wallet.sol", ast)], {"Wallet.sol": LEGACY_SOURCE}, contract_name="Wallet")
    assert "deposit" in report.modelled_ops, report.unmodelled_ops
    assert not any("Paid(" in s for s in report.unmodelled_statements)


def test_an_unnamed_legacy_fallback_keeps_its_lexer_name_and_delegation():
    ast = _legacy_ast(LEGACY_SOURCE)
    surface = surfaces_from_ast(ast, [LEGACY_SOURCE], paths=["Wallet.sol"])[0]
    assert [f.name for f in surface.functions] == ["deposit", "fallback"]
    target, report = synthesize_ast_units(
        [("Wallet.sol", ast)], {"Wallet.sol": LEGACY_SOURCE}, contract_name="Wallet")
    assert "fallback" in report.modelled_ops, report.unmodelled_ops
    assert not report.unmodelled_statements


def test_the_ast_walk_still_fails_closed_on_a_while_loop():
    source = """contract Loop {
    uint256 public total;

    function spin(uint256 n) external {
        while (n > 0) {
            total += 1;
        }
    }
}
"""
    loop_text = "while (n > 0) {\n            total += 1;\n        }"
    ast = {"nodeType": "SourceUnit", "src": f"0:{len(source)}:0", "nodes": [{
        "nodeType": "ContractDefinition", "name": "Loop", "contractKind": "contract",
        "src": _span(source, source[source.index("contract Loop"):]),
        "nodes": [
            {"nodeType": "VariableDeclaration", "name": "total", "stateVariable": True,
             "typeDescriptions": {"typeString": "uint256"},
             "src": _span(source, "uint256 public total;")},
            {"nodeType": "FunctionDefinition", "kind": "function", "name": "spin",
             "visibility": "external",
             "src": _span(source, source[source.index("function spin"):]),
             "parameters": {"nodeType": "ParameterList", "parameters": [
                 _param("n", "uint256")]},
             "returnParameters": {"nodeType": "ParameterList", "parameters": []},
             "body": {"nodeType": "Block", "statements": [{
                 "nodeType": "WhileStatement", "src": _span(source, loop_text),
                 "condition": {}}]}},
        ],
    }]}
    target, report = synthesize_ast_units(
        [("Loop.sol", ast)], {"Loop.sol": source}, contract_name="Loop")
    assert "spin" in report.unmodelled_ops
    assert any("while" in s for s in report.unmodelled_statements)


COMMENTED = """contract Bank {
    address public token;
    mapping(address => uint256) public balanceOf;
    uint256 public totalAssets;

    function withdraw(uint256 amount) external {
        require(balanceOf[msg.sender] >= amount);
        // BUG: the balance is not decremented, so the same deposit pays twice.
        token.transfer(msg.sender, amount);
        totalAssets -= amount;
    }
}
"""


def test_a_comment_before_a_call_does_not_delete_the_call():
    """A comment is whitespace, not an ignored statement.

    The statement splitter joins a ``//`` line to the statement that follows it
    (a comment carries no ``;``). The lexer parser then read the joined text as
    an ignored prefix and dropped the call, so the operation modelled as a no-op
    and the target read clean. This is the AST front's failure mode too: its
    surface feeds the same parser.
    """
    ast = {
        "nodeType": "SourceUnit", "src": f"0:{len(COMMENTED)}:0", "nodes": [{
            "nodeType": "ContractDefinition", "name": "Bank",
            "contractKind": "contract",
            "src": _span(COMMENTED, COMMENTED[COMMENTED.index("contract Bank"):]),
            "nodes": [
                {"nodeType": "VariableDeclaration", "name": "token",
                 "stateVariable": True,
                 "typeDescriptions": {"typeString": "contract Token"},
                 "src": _span(COMMENTED, "address public token;")},
                {"nodeType": "VariableDeclaration", "name": "balanceOf",
                 "stateVariable": True,
                 "typeDescriptions": {"typeString": "mapping(address => uint256)"},
                 "src": _span(COMMENTED, "mapping(address => uint256) public balanceOf;")},
                {"nodeType": "VariableDeclaration", "name": "totalAssets",
                 "stateVariable": True,
                 "typeDescriptions": {"typeString": "uint256"},
                 "src": _span(COMMENTED, "uint256 public totalAssets;")},
                {"nodeType": "FunctionDefinition", "name": "withdraw",
                 "kind": "function", "visibility": "external",
                 "stateMutability": "nonpayable",
                 "src": _span(COMMENTED, COMMENTED[COMMENTED.index("function withdraw"):]),
                 "parameters": {"nodeType": "ParameterList", "parameters": [
                     _param("amount", "uint256")]},
                 "returnParameters": {"nodeType": "ParameterList", "parameters": []},
                 "modifiers": [],
                 "body": {"nodeType": "Block", "statements": [
                     _expr(COMMENTED, "require(balanceOf[msg.sender] >= amount);"),
                     _expr(COMMENTED, "token.transfer(msg.sender, amount);"),
                     _expr(COMMENTED, "totalAssets -= amount;"),
                 ]}},
            ],
        }],
    }
    surface = surfaces_from_ast(ast, [COMMENTED], paths=["Bank.sol"])[0]
    assert "// BUG" in surface.functions[0].body
    target, report = synthesize(surface)
    op = target._op_models["withdraw"]
    assert [(call.receiver, call.op) for call in op.calls] == [("token", "transfer")], (
        report.unmodelled_statements)
    # The compiler spelling is normalised to the surface's own vocabulary, so the
    # same link resolver serves both fronts.
    assert dict(surface.state_types)["token"] == "Token"


def test_a_block_comment_before_a_statement_is_not_a_no_op():
    surface_text = """contract Bank {
    uint256 public total;
    function bump(uint256 n) external {
        /* a plan for later */ total += n;
    }
}
"""
    ast = {
        "nodeType": "SourceUnit", "src": f"0:{len(surface_text)}:0", "nodes": [{
            "nodeType": "ContractDefinition", "name": "Bank",
            "contractKind": "contract",
            "src": _span(surface_text, surface_text[surface_text.index("contract Bank"):]),
            "nodes": [
                {"nodeType": "VariableDeclaration", "name": "total",
                 "stateVariable": True,
                 "typeDescriptions": {"typeString": "uint256"},
                 "src": _span(surface_text, "uint256 public total;")},
                {"nodeType": "FunctionDefinition", "name": "bump", "kind": "function",
                 "visibility": "external", "stateMutability": "nonpayable",
                 "src": _span(surface_text, surface_text[surface_text.index("function bump"):]),
                 "parameters": {"nodeType": "ParameterList", "parameters": [
                     _param("n", "uint256")]},
                 "returnParameters": {"nodeType": "ParameterList", "parameters": []},
                 "modifiers": [],
                 "body": {"nodeType": "Block", "statements": [
                     _expr(surface_text, "/* a plan for later */ total += n;"),
                 ]}},
            ],
        }],
    }
    surface = surfaces_from_ast(ast, [surface_text], paths=["Bank.sol"])[0]
    target, report = synthesize(surface)
    op = target._op_models["bump"]
    assert [effect.kind for effect in op.effects] == ["add"], report.unmodelled_statements


def _span_at(source: str, text: str, index: int) -> str:
    start = source.index(text)
    return f"{start}:{len(text)}:{index}"


def test_each_ast_unit_is_sliced_against_its_own_file():
    """A unit's ``src`` index is a position in the compilation, not in our list.

    Units arrive sorted by path; the compiler numbers its sources in its own
    order. Resolving a unit's text by that index against the sorted list handed
    the unit another file's text, every statement slice came back empty, and the
    operation was refused as ``if ()`` -- the single-contract AST path silently
    lost the statements of every unit whose index did not match its position.
    """
    zero = "contract Z { uint256 public n; function bump() external { n += 1; } }"
    one = ("contract B {\n    address public token;\n"
           "    function send() external { token.call(\"\"); }\n}")
    ast_zero = {"absolutePath": "Z.sol", "nodeType": "SourceUnit",
                "src": _span_at(zero, zero, 0), "nodes": [{
                    "nodeType": "ContractDefinition", "name": "Z",
                    "contractKind": "contract",
                    "src": _span_at(zero, zero, 0),
                    "baseContracts": [],
                    "nodes": [
                        {"nodeType": "VariableDeclaration", "name": "n",
                         "stateVariable": True, "src": _span_at(zero, "uint256 public n;", 0),
                         "typeDescriptions": {"typeString": "uint256"}},
                        {"nodeType": "FunctionDefinition", "name": "bump",
                         "kind": "function", "visibility": "external",
                         "stateMutability": "nonpayable",
                         "src": _span_at(zero, "function bump() external { n += 1; }", 0),
                         "parameters": {"parameters": []},
                         "returnParameters": {"parameters": []},
                         "modifiers": [],
                         "body": {"nodeType": "Block", "statements": [
                             _expr_at(zero, "n += 1;", 0)]}},
                    ]}]}
    call_text = 'token.call("");'
    ast_one = {"absolutePath": "B.sol", "nodeType": "SourceUnit",
               "src": _span_at(one, one, 1), "nodes": [{
                   "nodeType": "ContractDefinition", "name": "B",
                   "contractKind": "contract",
                   "src": _span_at(one, one, 1),
                   "baseContracts": [],
                   "nodes": [
                       {"nodeType": "VariableDeclaration", "name": "token",
                        "stateVariable": True,
                        "src": _span_at(one, "address public token;", 1),
                        "typeDescriptions": {"typeString": "address"}},
                       {"nodeType": "FunctionDefinition", "name": "send",
                        "kind": "function", "visibility": "external",
                        "stateMutability": "nonpayable",
                        "src": _span_at(one, 'function send() external { token.call(""); }', 1),
                        "parameters": {"parameters": []},
                        "returnParameters": {"parameters": []},
                        "modifiers": [],
                        "body": {"nodeType": "Block", "statements": [
                            _expr_at(one, call_text, 1)]}},
                   ]}]}
    files = {"Z.sol": zero, "B.sol": one}
    # Sorted by path, ``B.sol`` comes first -- the position the compiler gave ``Z``.
    target, report = synthesize_ast_units(
        sorted([("Z.sol", ast_zero), ("B.sol", ast_one)]), files,
        contract_name="B")
    assert not report.unmodelled_statements, report.unmodelled_statements
    assert "send" in report.modelled_ops
    assert [call.op for call in target._op_models["send"].calls] == ["call"]


def test_a_named_return_parameter_is_a_local_the_body_writes():
    """The AST path models a body that fills a named return parameter.

    The surface used to carry the return *type* only, so ``left = ...`` wrote an
    identifier the model had never declared and the whole operation was refused.
    """
    src = ("contract Bank {\n"
           "    mapping(address => uint256) public balanceOf;\n"
           "    function withdraw(uint256 amount) external returns (uint256 left) {\n"
           "        balanceOf[msg.sender] -= amount;\n"
           "        left = balanceOf[msg.sender];\n"
           "    }\n"
           "}")
    ast = {"absolutePath": "Bank.sol", "nodeType": "SourceUnit",
           "src": _span_at(src, src, 0), "nodes": [{
               "nodeType": "ContractDefinition", "name": "Bank",
               "contractKind": "contract", "baseContracts": [],
               "src": _span_at(src, src, 0),
               "nodes": [
                   {"nodeType": "VariableDeclaration", "name": "balanceOf",
                    "stateVariable": True,
                    "src": _span_at(src, "mapping(address => uint256) public balanceOf;", 0),
                    "typeDescriptions": {"typeString": "mapping(address => uint256)"}},
                   {"nodeType": "FunctionDefinition", "name": "withdraw",
                    "kind": "function", "visibility": "external",
                    "stateMutability": "nonpayable",
                    "src": _span_at(
                        src,
                        "function withdraw(uint256 amount) external returns (uint256 left) {\n"
                        "        balanceOf[msg.sender] -= amount;\n"
                        "        left = balanceOf[msg.sender];\n"
                        "    }", 0),
                    "parameters": {"parameters": [_param("amount", "uint256")]},
                    "returnParameters": {"parameters": [_param("left", "uint256")]},
                    "modifiers": [],
                    "body": {"nodeType": "Block", "statements": [
                        _expr_at(src, "balanceOf[msg.sender] -= amount;", 0),
                        _expr_at(src, "left = balanceOf[msg.sender];", 0)]}},
               ]}]}
    target, report = synthesize_ast_units(
        [("Bank.sol", ast)], {"Bank.sol": src}, contract_name="Bank")
    assert not report.unmodelled_statements, report.unmodelled_statements
    assert "withdraw" in report.modelled_ops


WHILE_SOURCE = """contract WhileLoop {
    uint256 public total;

    function spin(uint256 n) external {
        uint256 i;
        while (true) {
            if (i >= n) { break; }
            total += 1;
            i += 1;
        }
    }
}
"""


def _while_ast(source: str) -> dict:
    function_text = source[source.index("function spin"):source.rindex("}") + 1]
    while_text = ("while (true) {\n"
                  "            if (i >= n) { break; }\n"
                  "            total += 1;\n"
                  "            i += 1;\n"
                  "        }")
    body = {
        "nodeType": "Block",
        "src": _span(source, while_text[while_text.index("{"):]),
        "statements": [
            {"nodeType": "IfStatement",
             "src": _span(source, "if (i >= n) { break; }"),
             "condition": {
                 "nodeType": "BinaryOperation", "operator": ">=",
                 "src": _span(source, "i >= n"),
                 "left": {"nodeType": "Identifier", "name": "i"},
                 "right": {"nodeType": "Identifier", "name": "n"},
             },
             "trueBody": {"nodeType": "Block",
                          "src": _span(source, "break;"),
                          "statements": [{"nodeType": "Break",
                                          "src": _span(source, "break;")}]},
             "falseBody": None},
            _expr(source, "total += 1;"),
            _expr(source, "i += 1;"),
        ],
    }
    while_node = {
        "nodeType": "WhileStatement",
        "src": _span(source, while_text),
        "condition": {"nodeType": "Literal", "value": "true",
                      "src": _span(source, "true")},
        "body": body,
    }
    return {"nodeType": "SourceUnit", "nodes": [
        {"nodeType": "ContractDefinition", "name": "WhileLoop",
         "contractKind": "contract",
         "src": _span(source, source[source.index("contract WhileLoop"):].rstrip()),
         "baseContracts": [],
         "nodes": [
             {"nodeType": "VariableDeclaration", "name": "total",
              "stateVariable": True, "src": _span(source, "uint256 public total;"),
              "typeDescriptions": {"typeString": "uint256"}},
             {"nodeType": "FunctionDefinition", "name": "spin", "kind": "function",
              "visibility": "external", "stateMutability": "nonpayable",
              "src": _span(source, function_text),
              "parameters": {"parameters": [_param("n", "uint256")]},
              "returnParameters": {"parameters": []},
              "modifiers": [],
              "body": {"nodeType": "Block", "src": _span(source, function_text),
                       "statements": [
                           {"nodeType": "VariableDeclarationStatement",
                            "src": _span(source, "uint256 i;"),
                            "declarations": [{"nodeType": "VariableDeclaration",
                                              "name": "i",
                                              "typeDescriptions": {"typeString": "uint256"}}],
                            "initialValue": None},
                           while_node,
                       ]}},
         ]},
    ]}


def test_a_while_true_with_a_conditional_break_is_modelled():
    """`while (true) { if (c) break; ... }` is a loop, not a wall.

    The break is inside an `if`, so the `for` unroller's top-level-only rule
    refuses it. The loop carries a flag: the break sets it under its own
    condition, and later statements and iterations are guarded by its negation.
    """
    target, report = synthesize_ast_units(
        [("WhileLoop.sol", _while_ast(WHILE_SOURCE))],
        {"WhileLoop.sol": WHILE_SOURCE}, contract_name="WhileLoop")
    assert report.modelled_ops == ("spin",), (
        report.modelled_ops, report.unmodelled_ops, report.unmodelled_statements)
    model = target.op_model("spin")
    assert model is not None and model.modelled
    state = target.reset()
    assert target.step(state, "spin", "attacker", {"n": 2}) is True, (
        target.last_failure, model.params)
    assert state["total"] == 2
    # A break on the first pass stops the loop: nothing is added.
    state = target.reset()
    assert target.step(state, "spin", "attacker", {"n": 0}) is True
    assert state["total"] == 0
