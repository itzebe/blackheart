"""The compiler AST is a first-class source of the same ContractSurface model."""

from __future__ import annotations

from blackheart.ingest.ast_surface import surfaces_from_ast
from blackheart.ingest.synthesize import synthesize

SOURCE = """contract Base {
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
}

contract Vault is Base {
    struct Acct { uint256 bal; uint256 debt; }
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
        totalSupply += amount;
    }

    function ownerOf(address who) external view returns (uint256) {
        return balanceOf[who];
    }
}
"""


def _span(text: str) -> str:
    start = SOURCE.index(text)
    return f"{start}:{len(text)}:0"



def _param(name: str, typ: str):
    return {"nodeType": "VariableDeclaration", "name": name,
            "typeDescriptions": {"typeString": typ}}


def _ast():
    return {"nodeType": "SourceUnit", "nodes": [
        {
            "nodeType": "ContractDefinition", "name": "Base",
            "contractKind": "contract", "src": _span("contract Base {\n    address public owner;\n    modifier onlyOwner() { require(msg.sender == owner); _; }\n}"),
            "baseContracts": [],
            "nodes": [
                {"nodeType": "VariableDeclaration", "name": "owner",
                 "stateVariable": True, "src": _span("address public owner;"),
                 "typeDescriptions": {"typeString": "address"}},
                {"nodeType": "ModifierDefinition", "name": "onlyOwner",
                 "src": _span("modifier onlyOwner() { require(msg.sender == owner); _; }")},
            ],
        },
        {
            "nodeType": "ContractDefinition", "name": "Vault",
            "contractKind": "contract",
            "src": _span("contract Vault is Base {\n    struct Acct { uint256 bal; uint256 debt; }\n    mapping(address => uint256) public balanceOf;\n    uint256 public totalSupply;\n\n    function deposit(uint256 amount) external {\n        balanceOf[msg.sender] += amount;\n        totalSupply += amount;\n    }\n\n    function ownerOf(address who) external view returns (uint256) {\n        return balanceOf[who];\n    }\n}"),
            "baseContracts": [{"baseName": {"name": "Base"}}],
            "nodes": [
                {"nodeType": "StructDefinition", "name": "Acct",
                 "src": _span("struct Acct { uint256 bal; uint256 debt; }"),
                 "members": [
                     {"nodeType": "VariableDeclaration", "name": "bal",
                      "typeDescriptions": {"typeString": "uint256"}},
                     {"nodeType": "VariableDeclaration", "name": "debt",
                      "typeDescriptions": {"typeString": "uint256"}},
                 ]},
                {"nodeType": "VariableDeclaration", "name": "balanceOf",
                 "stateVariable": True,
                 "src": _span("mapping(address => uint256) public balanceOf;"),
                 "typeDescriptions": {"typeString": "mapping(address => uint256)"}},
                {"nodeType": "VariableDeclaration", "name": "totalSupply",
                 "stateVariable": True, "src": _span("uint256 public totalSupply;"),
                 "typeDescriptions": {"typeString": "uint256"}},
                {"nodeType": "FunctionDefinition", "name": "deposit",
                 "kind": "function", "visibility": "external",
                 "stateMutability": "nonpayable",
                 "src": _span("function deposit(uint256 amount) external {\n        balanceOf[msg.sender] += amount;\n        totalSupply += amount;\n    }"),
                 "parameters": {"parameters": [_param("amount", "uint256")]},
                 "returnParameters": {"parameters": []},
                 "modifiers": []},
                {"nodeType": "FunctionDefinition", "name": "ownerOf",
                 "kind": "function", "visibility": "external",
                 "stateMutability": "view",
                 "src": _span("function ownerOf(address who) external view returns (uint256) {\n        return balanceOf[who];\n    }"),
                 "parameters": {"parameters": [_param("who", "address")]},
                 "returnParameters": {"parameters": [_param("", "uint256")]},
                 "modifiers": [{"modifierName": {"name": "onlyOwner"}}]},
            ],
        },
    ]}


def test_the_ast_surface_matches_the_scanner_shape():
    contracts = surfaces_from_ast(_ast(), {"Vault.sol": SOURCE})
    assert [c.name for c in contracts] == ["Base", "Vault"]
    base, vault = contracts
    assert base.modifiers_defined == ("onlyOwner",)
    assert base.state_types == (("owner", "address"),)
    assert vault.bases == ("Base",)
    assert vault.state_types == (
        ("balanceOf", "mapping(address => uint256)"),
        ("totalSupply", "uint256"),
    )
    assert vault.structs == (("Acct", (("bal", "uint256"), ("debt", "uint256"))),)
    deposit = next(f for f in vault.functions if f.name == "deposit")
    assert deposit.signature == "deposit(uint256)"
    assert deposit.params == ("uint256 amount",)
    assert "balanceOf[msg.sender] += amount" in deposit.body
    assert deposit.line == 11
    owner_of = next(f for f in vault.functions if f.name == "ownerOf")
    assert owner_of.returns == ("uint256",)
    assert owner_of.modifiers == ("onlyOwner",)
    assert "return balanceOf[who]" in owner_of.body


def test_an_unresolvable_body_stays_empty_instead_of_guessed():
    ast = _ast()
    ast["nodes"][1]["nodes"][3]["src"] = "999999:10:0"
    vault = surfaces_from_ast(ast, {"Vault.sol": SOURCE})[1]
    assert next(f for f in vault.functions if f.name == "deposit").body == ""


INTERFACE_SOURCE = """interface I {
    function ping() external;
    receive() external payable;
}
"""


def _interface_ast():
    def span(text: str) -> str:
        start = INTERFACE_SOURCE.index(text)
        return f"{start}:{len(text)}:0"

    return {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "I",
        "contractKind": "interface",
        "src": span(INTERFACE_SOURCE.strip()),
        "baseContracts": [],
        "nodes": [
            {"nodeType": "FunctionDefinition", "name": "ping",
             "kind": "function", "visibility": "external",
             "stateMutability": "nonpayable", "implemented": False,
             "src": span("function ping() external;"),
             "parameters": {"parameters": []},
             "returnParameters": {"parameters": []}, "modifiers": []},
            {"nodeType": "FunctionDefinition", "name": "",
             "kind": "receive", "visibility": "external",
             "stateMutability": "payable", "implemented": False,
             "src": span("receive() external payable;"),
             "parameters": {"parameters": []},
             "returnParameters": {"parameters": []}, "modifiers": []},
        ],
    }]}


def test_an_ast_declaration_without_a_body_is_not_a_modelled_operation():
    interface = surfaces_from_ast(_interface_ast(), {"I.sol": INTERFACE_SOURCE})[0]
    by_name = {f.name: f for f in interface.functions}
    assert set(by_name) == {"ping", "receive"}
    assert all(f.declaration_only for f in by_name.values())


def test_a_slice_uses_solc_byte_offsets_not_character_offsets():
    """solc's ``src`` is a byte offset; a multi-byte character before a statement
    (an em dash in a comment) must not shift the slice and truncate its front --
    the ``require(x, "y")`` -> ``e(x, " ")`` corruption."""
    from blackheart.ingest.ast_surface import _line, _slice

    src = "// \u2014 em dash\nrequire(x > 0, \"zero\");\n"
    stmt = 'require(x > 0, "zero");'
    start = src.encode("utf-8").find(stmt.encode("utf-8"))
    nsrc = f"{start}:{len(stmt.encode('utf-8'))}:0"
    assert _slice(src, nsrc) == stmt
    assert _line(src, nsrc) == 2


def test_a_source_unit_resolves_its_own_text_not_a_guessed_order():
    """A ``src`` offset is relative to its own file.

    The pipeline used to hand each artifact a list of every compiled file's text
    in an order it guessed, so ``FunctionSurface.body`` came back empty for
    contracts whose file was not first. Link inference then saw a contract that
    calls nothing, and the protocol composition collapsed to the target and its
    bases -- a whole-tree model that never composed the protocol.
    """
    ast = _ast()
    ast["absolutePath"] = "src/Vault.sol"
    # The correct file is *not* the first one, so an index-only resolver picks
    # the wrong text (or nothing).
    contracts = surfaces_from_ast(
        ast, {"A.sol": "contract Other {}", "src/Vault.sol": SOURCE})
    vault = next(c for c in contracts if c.name == "Vault")
    assert vault.path == "src/Vault.sol"
    deposit = next(f for f in vault.functions if f.name == "deposit")
    assert "balanceOf[msg.sender] += amount;" in deposit.body



def test_a_constants_only_unit_is_surfaced_with_its_file_constants():
    """Solarity's ``Globals.sol`` declares no contract but importers read it."""
    source = "pragma solidity ^0.8.20;\n\nuint256 constant PRECISION = 10 ** 25;\n"

    def span(text: str) -> str:
        start = source.index(text)
        return f"{start}:{len(text)}:0"

    ast = {
        "absolutePath": "Globals.sol",
        "nodes": [
            {"nodeType": "PragmaDirective", "name": "solidity", "value": "^0.8.20"},
            {
                "nodeType": "VariableDeclaration",
                "name": "PRECISION",
                "constant": True,
                "stateVariable": False,
                "src": span("uint256 constant PRECISION = 10 ** 25;"),
                "typeDescriptions": {"typeString": "uint256"},
                "value": {"nodeType": "BinaryOperation", "src": span("10 ** 25")},
            },
        ],
    }
    surfaces = surfaces_from_ast(ast, {"Globals.sol": source})
    assert [s.kind for s in surfaces] == ["file"]
    assert surfaces[0].file_constants == (("PRECISION", "10 ** 25"),)
    assert surfaces[0].functions == ()


def test_an_ast_modifier_carries_its_body_and_the_file_imports():
    """A guard modifier is what it *does*; a name alone models no guard."""
    src = ('import "./Guard.sol";\n'
           'contract Base {\n'
           '    modifier gated() { _; }\n'
           '}\n')
    body = "{ _; }"
    contract_src = src[src.index("contract"):].rstrip("\n")
    ast = {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "Base",
        "contractKind": "contract",
        "src": f"{src.index('contract')}:{len(contract_src)}:0",
        "baseContracts": [],
        "nodes": [{
            "nodeType": "ModifierDefinition", "name": "gated",
            "src": f"{src.index('modifier')}:{len('modifier gated() ' + body)}:0",
            "body": {"nodeType": "Block",
                     "src": f"{src.index(body)}:{len(body)}:0"},
        }],
    }]}
    (base,) = surfaces_from_ast(ast, {"Base.sol": src})
    assert base.imports == ("./Guard.sol",)
    assert dict(base.modifier_bodies)["gated"].strip() == "{ _; }"


def test_an_ast_modifier_invocation_carries_its_arguments_to_the_model():
    """A parameterised modifier must bind at the call site, not leak its name.

    ``deposit(..., tokenIn, ...) onlyValidToken(tokenIn)`` was refused with
    "revert ?: unknown identifier(s) token": the AST front end recorded the
    modifier *name* and dropped the argument, so the inlined body still spoke of
    the modifier's own parameter. The lexer front end carried the invocation all
    along, which is why the same tree modelled on one front and not the other.
    """
    src = """contract Pool {
    address public stableToken;
    address public yieldToken;
    uint256 public totalStableToken;
    modifier onlyValidToken(address token) {
        if (token != stableToken && token != yieldToken) { revert("bad token"); }
        _;
    }
    function deposit(address tokenIn, uint256 amount) external onlyValidToken(tokenIn) {
        totalStableToken = amount;
    }
}
"""
    mod_text = ('modifier onlyValidToken(address token) {\n'
                '        if (token != stableToken && token != yieldToken) { revert("bad token"); }\n'
                '        _;\n    }')
    mod_body = ('{\n        if (token != stableToken && token != yieldToken) '
                '{ revert("bad token"); }\n        _;\n    }')
    fn_text = ('function deposit(address tokenIn, uint256 amount) external '
               'onlyValidToken(tokenIn) {\n        totalStableToken = amount;\n    }')
    fn_body = '{\n        totalStableToken = amount;\n    }'

    def span(text: str) -> str:
        return f"{src.index(text)}:{len(text)}:0"

    ast = {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "Pool",
        "contractKind": "contract",
        "src": span(src[src.index("contract"):].rstrip("\n")),
        "baseContracts": [],
        "nodes": [
            {"nodeType": "VariableDeclaration", "name": "stableToken",
             "stateVariable": True, "src": span("address public stableToken;"),
             "typeDescriptions": {"typeString": "address"}},
            {"nodeType": "VariableDeclaration", "name": "yieldToken",
             "stateVariable": True, "src": span("address public yieldToken;"),
             "typeDescriptions": {"typeString": "address"}},
            {"nodeType": "VariableDeclaration", "name": "totalStableToken",
             "stateVariable": True, "src": span("uint256 public totalStableToken;"),
             "typeDescriptions": {"typeString": "uint256"}},
            {"nodeType": "ModifierDefinition", "name": "onlyValidToken",
             "src": span(mod_text),
             "body": {"nodeType": "Block", "src": span(mod_body)},
             "parameters": {"parameters": [_param("token", "address")]}},
            {"nodeType": "FunctionDefinition", "name": "deposit",
             "kind": "function", "visibility": "external",
             "stateMutability": "nonpayable", "src": span(fn_text),
             "body": {"nodeType": "Block", "src": span(fn_body)},
             "parameters": {"parameters": [_param("tokenIn", "address"),
                                            _param("amount", "uint256")]},
             "returnParameters": {"parameters": []},
             "modifiers": [{"modifierName": {"name": "onlyValidToken"},
                            "arguments": [{"src": span("tokenIn")}]}]},
        ],
    }]}
    (pool,) = surfaces_from_ast(ast, {"Pool.sol": src})
    deposit = next(f for f in pool.functions if f.name == "deposit")
    assert deposit.modifier_calls == ("onlyValidToken(tokenIn)",)
    _target, report = synthesize(pool, registry={"Pool": pool})
    assert "deposit" in report.modelled_ops
    assert not report.unmodelled_statements


def test_an_ast_named_return_parameter_keeps_its_name():
    """``returns (uint256 amount)`` declares a local the body writes.

    With the type alone the model had no local ``amount``, so the assignment that
    fills it read an unknown identifier and the whole function was refused --
    on the real f(x) pool that was every operation built on a struct-returning
    helper. The surface must carry the declaration exactly as the lexer does.
    """
    ast = {"absolutePath": "Bank.sol", "nodeType": "SourceUnit",
           "nodes": [{
               "nodeType": "ContractDefinition", "name": "Bank",
               "contractKind": "contract", "baseContracts": [],
               "nodes": [{
                   "nodeType": "FunctionDefinition", "name": "withdraw",
                   "kind": "function", "visibility": "external",
                   "stateMutability": "nonpayable",
                   "src": _span("function ownerOf(address who)"),
                   "parameters": {"parameters": [_param("amount", "uint256")]},
                   "returnParameters": {"parameters": [_param("left", "uint256")]},
                   "modifiers": [],
                   "body": {"nodeType": "Block", "statements": []}}]}]}
    surface = surfaces_from_ast(ast, [SOURCE], paths=["Bank.sol"])[0]
    (func,) = surface.functions
    assert func.returns == ("uint256 left",)


def test_an_ast_struct_return_type_is_spelled_like_the_lexer():
    """``struct Pool.Info`` is ``Info`` in the surface's vocabulary.

    The struct index is keyed by the bare name, so a qualified spelling made
    every literal of that type unreadable and the operation unmodelled.
    """
    ast = {"absolutePath": "Bank.sol", "nodeType": "SourceUnit",
           "nodes": [{
               "nodeType": "ContractDefinition", "name": "Bank",
               "contractKind": "contract", "baseContracts": [],
               "nodes": [{
                   "nodeType": "FunctionDefinition", "name": "withdraw",
                   "kind": "function", "visibility": "external",
                   "stateMutability": "nonpayable",
                   "src": _span("function ownerOf(address who)"),
                   "parameters": {"parameters": [_param("amount", "uint256")]},
                   "returnParameters": {"parameters": [
                       _param("op", "struct Bank.Info")]},
                   "modifiers": [],
                   "body": {"nodeType": "Block", "statements": []}}]}]}
    surface = surfaces_from_ast(ast, [SOURCE], paths=["Bank.sol"])[0]
    (func,) = surface.functions
    assert func.returns == ("Info op",)


def test_a_multibyte_comment_does_not_shift_a_sliced_body():
    """solc's ``src`` is a byte offset; a char slice shifts past an em dash.

    An em dash (``\u2014``) is one character but three UTF-8 bytes, so every
    ``src`` after it is ahead of its character index. Slicing the modifier body
    or a state initialiser by character read ``}`` (the tail of the block)
    instead of the statement, so a modified function on any real contract with a
    non-ASCII comment was reported unmodelled. The slice must decode the bytes.
    """
    source = (
        "contract C {\n"
        "    // \u2014 an em dash is three UTF-8 bytes, one character\n"
        "    bool public paused;\n"
        "    uint256 public start = 7;\n"
        "    modifier whenNotPaused() { require(!paused); _; }\n"
        "    function deposit() external whenNotPaused { paused = true; }\n"
        "}\n"
    )
    data = source.encode("utf-8")

    def bspan(text: str) -> str:
        start = data.index(text.encode("utf-8"))
        return f"{start}:{len(text.encode('utf-8'))}:0"

    ast = {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "C", "contractKind": "contract",
        "src": bspan(source[source.index("contract C"):].rstrip()),
        "nodes": [
            {"nodeType": "VariableDeclaration", "name": "paused",
             "stateVariable": True, "src": bspan("bool public paused;"),
             "typeDescriptions": {"typeString": "bool"}},
            {"nodeType": "VariableDeclaration", "name": "start",
             "stateVariable": True, "src": bspan("uint256 public start = 7;"),
             "value": {"nodeType": "Literal", "src": bspan("7"), "value": "7"},
             "typeDescriptions": {"typeString": "uint256"}},
            {"nodeType": "ModifierDefinition", "name": "whenNotPaused",
             "body": {"nodeType": "Block", "src": bspan("require(!paused); _;")},
             "parameters": {"parameters": []}},
            {"nodeType": "FunctionDefinition", "name": "deposit",
             "kind": "function", "visibility": "external",
             "stateMutability": "nonpayable", "parameters": {"parameters": []},
             "modifiers": [{"modifierName": {"name": "whenNotPaused"}}],
             "body": {"nodeType": "Block", "src": bspan("{ paused = true; }")}},
        ],
    }]}
    (surface,) = surfaces_from_ast(ast, [source])
    assert dict(surface.modifier_bodies)["whenNotPaused"].strip() == "require(!paused); _;"
    assert dict(surface.state_inits)["start"].strip() == "7"


def test_an_ast_enum_declaration_is_read():
    """A guard compares against an enum member, and it folds only if known.

    ``Types.MarketPermission.ACTIVE`` in a modifier left the identifier
    unresolved and refused every function the modifier guarded, because the AST
    reader collected structs but never enums.
    """
    source = "library Types { enum Status { NONE, ACTIVE } }"
    ast = {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "Types",
        "contractKind": "library", "baseContracts": [], "src": "0:45:0",
        "nodes": [
            {"nodeType": "EnumDefinition", "name": "Status", "src": "16:27:0",
             "members": [{"name": "NONE"}, {"name": "ACTIVE"}]},
        ],
    }]}
    surfaces = surfaces_from_ast(ast, {"<source>": source})
    assert [s.name for s in surfaces] == ["Types"]
    assert surfaces[0].enums == (("Status", ("NONE", "ACTIVE")),)


def test_a_contract_node_with_no_readable_content_is_not_a_surface():
    """An empty surface shadows the real declaration in the registry.

    A compiled unit emitted without its text produced a ``Types`` surface with
    no functions and no enums; because the registry keeps one surface per name,
    it replaced the lexer's real library and every enum comparison broke.
    """
    ast = {"nodeType": "SourceUnit", "nodes": [{
        "nodeType": "ContractDefinition", "name": "Types",
        "contractKind": "library", "baseContracts": [], "src": "0:10:0",
        "nodes": [],
    }]}
    assert surfaces_from_ast(ast, {"<source>": "library Types {}"}) == ()
