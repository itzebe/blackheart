"""Provision the verified toolchain a stack needs, and say exactly what is missing.

BLACKHEART's doctrine is language-aware: no engine runs before the stack is
identified and each tool's compatibility is verified. The registry
(:mod:`blackheart.toolchain`) knows *which* tools a language needs and *why*; the
installers (``engines bootstrap``, :mod:`blackheart.toolchain.solc_install`,
``install.sh``, and the official package managers) know *how* to put them on the
host. This module is the missing orchestration between the two:

    ingest / detect the stack  ->  resolve the required tools
        ->  check which are installed  ->  (with consent) install the missing ones
        ->  re-check and report READY / MISSING / BLOCKED, fail-closed.

It never invents an install command. A tool with a known recipe carries it; a tool
with none is ``manual`` and the operator gets its official docs URL. Auto-install
(``install=True``) is the explicit consent gate for a supply-chain action and runs
only the pinned / hash-verified / official-package-manager recipes -- never a raw
``curl | bash`` from an unreviewed source.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import resolve_language
from .detect import detect_stack


@dataclass(frozen=True)
class ProvisionSpec:
    """How to tell a tool is present, and how the repo knows to install it."""

    binaries: tuple[str, ...]  # executables that mean "installed"; empty = library
    kind: str                  # solc | engines | pip | npm | cargo | go | apt | install.sh | manual | library
    command: str               # the install command (informational; run only for safe kinds)
    docs: str = ""


#: The install recipe for each tool the repo knows how to provision. A tool absent
#: here (or with no ``binaries``) is not binary-checkable -- it is reported, never
#: gated on, because a missing *library* is the project's own dependency.
PROVISION_SPECS: dict[str, ProvisionSpec] = {
    "foundry": ProvisionSpec(("forge", "cast", "anvil"), "engines",
                             "python3 -m blackheart engines bootstrap",
                             "https://book.getfoundry.sh/"),
    "solc": ProvisionSpec(("solc",), "engines",
                          "python3 -m blackheart engines bootstrap",
                          "https://docs.soliditylang.org/"),
    "slither": ProvisionSpec(("slither",), "engines",
                             "python3 -m blackheart engines bootstrap",
                             "https://github.com/crytic/slither"),
    "echidna": ProvisionSpec(("echidna",), "engines",
                             "python3 -m blackheart engines bootstrap",
                             "https://github.com/crytic/echidna"),
    "medusa": ProvisionSpec(("medusa",), "engines",
                            "python3 -m blackheart engines bootstrap",
                            "https://github.com/crytic/medusa"),
    "halmos": ProvisionSpec(("halmos",), "engines",
                            "python3 -m blackheart engines bootstrap",
                            "https://github.com/a16z/halmos"),
    "semgrep": ProvisionSpec(("semgrep",), "pip", "pip install semgrep",
                             "https://semgrep.dev/docs/"),
    # CodeQL is ``manual`` on purpose: the official CLI bundle is a licence
    # acceptance a human must make (free for open-source code only), so no
    # recipe here downloads it. ``blackheart engines run --engine codeql``
    # reports MISSING with this URL until the operator installs it.
    "codeql": ProvisionSpec(("codeql",), "manual",
                            "download the CLI bundle from github.com/github/"
                            "codeql-cli-binaries/releases (accepting its licence)",
                            "https://github.com/github/codeql-cli-binaries"),
    "vyper": ProvisionSpec(("vyper",), "pip", "pip install vyper",
                           "https://docs.vyperlang.org/"),
    "titanoboa": ProvisionSpec(("boa",), "pip", "pip install titanoboa",
                               "https://github.com/vyperlang/titanoboa"),
    "cargo": ProvisionSpec(("cargo",), "manual", "install Rust via rustup (rustup.rs)",
                           "https://doc.rust-lang.org/cargo/"),
    "cargo-fuzz": ProvisionSpec(("cargo-fuzz",), "cargo", "cargo install cargo-fuzz",
                                "https://rust-fuzz.github.io/book/cargo-fuzz.html"),
    "cargo-audit": ProvisionSpec(("cargo-audit",), "cargo", "cargo install cargo-audit",
                                 "https://rustsec.org/"),
    "go test": ProvisionSpec(("go",), "manual", "install Go (go.dev/dl)",
                             "https://pkg.go.dev/testing"),
    "gosec": ProvisionSpec(("gosec",), "go",
                           "go install github.com/securego/gosec/v2/cmd/gosec@latest",
                           "https://github.com/securego/gosec"),
    "govulncheck": ProvisionSpec(("govulncheck",), "go",
                                 "go install golang.org/x/vuln/cmd/govulncheck@latest",
                                 "https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck"),
    "staticcheck": ProvisionSpec(("staticcheck",), "go",
                                 "go install honnef.co/go/tools/cmd/staticcheck@latest",
                                 "https://staticcheck.dev/"),
    "cppcheck": ProvisionSpec(("cppcheck",), "apt", "apt-get install cppcheck",
                              "https://cppcheck.sourceforge.io/"),
    "clang-tidy": ProvisionSpec(("clang-tidy",), "apt", "apt-get install clang-tidy",
                                "https://clang.llvm.org/extra/clang-tidy/"),
    "bandit": ProvisionSpec(("bandit",), "pip", "pip install bandit",
                            "https://bandit.readthedocs.io/"),
    "pytest": ProvisionSpec(("pytest",), "pip", "pip install pytest",
                            "https://docs.pytest.org/"),
    "pip-audit": ProvisionSpec(("pip-audit",), "pip", "pip install pip-audit",
                               "https://pypi.org/project/pip-audit/"),
    "njsscan": ProvisionSpec(("njsscan",), "pip", "pip install njsscan",
                             "https://github.com/ajinabraham/njsscan"),
    "retire": ProvisionSpec(("retire",), "npm", "npm install -g retire",
                            "https://retirejs.github.io/retire.js/"),
    "scarb": ProvisionSpec(("scarb",), "manual", "install Scarb (docs.swmansion.com/scarb)",
                           "https://docs.swmansion.com/scarb/"),
    "starknet foundry": ProvisionSpec(("snforge",), "manual",
                                      "install Starknet Foundry (foundry-rs.github.io/starknet-foundry)",
                                      "https://foundry-rs.github.io/starknet-foundry/"),
    "aptos": ProvisionSpec(("aptos",), "manual", "install the Aptos CLI (aptos.dev)",
                           "https://aptos.dev/"),
    "sui": ProvisionSpec(("sui",), "manual", "install the Sui CLI (docs.sui.io)",
                         "https://docs.sui.io/"),
    "maven": ProvisionSpec(("mvn",), "apt", "apt-get install maven",
                           "https://maven.apache.org/"),
    "gradle": ProvisionSpec(("gradle",), "apt", "apt-get install gradle",
                            "https://gradle.org/"),
    "composer": ProvisionSpec(("composer",), "apt", "apt-get install composer",
                              "https://getcomposer.org/"),
    "dotnet cli": ProvisionSpec(("dotnet",), "apt", "apt-get install dotnet-sdk-8.0",
                                "https://learn.microsoft.com/dotnet/core/tools/"),
    "native test frameworks": ProvisionSpec(("node",), "manual",
                                            "install Node.js (nodejs.org)", "https://nodejs.org/"),
    "clippy": ProvisionSpec(("cargo-clippy",), "manual",
                            "rustup component add clippy",
                            "https://doc.rust-lang.org/clippy/"),
    "myth": ProvisionSpec(("myth",), "pip", "pip install mythril",
                          "https://github.com/ConsenSysDiligence/mythril"),
}

#: Kinds safe to auto-run from the official package managers. ``install.sh`` (a
#: remote shell), ``manual`` (no recipe) and ``library`` are reported, never run.
_AUTO_RUN_KINDS = {"pip", "npm", "cargo", "go", "apt", "solc", "engines"}

#: How to compile each language into the artifact the model reads from source. This
#: is the "from-source compile" recipe a run needs before it can model compiled
#: code; it is reported (a build is the project's own), never auto-run.
COMPILE_RECIPES: dict[str, str] = {
    "Solidity": "forge build --json --ast  (or: blackheart ingest --source <path> --compile)",
    "Vyper": "forge build with the pinned vyper  (or: blackheart ingest --source <path> --language vyper)",
    "Rust/Substrate": "cargo build  /  cargo test --no-run",
    "Python": "python -m compileall .",
    "Go": "go build ./...",
    "C/C++": "cmake --build build  (with -fsanitize=address,undefined for the fuzzing build)",
    "Move": "aptos move build  /  sui move build",
    "Cairo": "scarb build",
    "JavaScript/TypeScript": "npm install && npm run build  (or: npx tsc --noEmit)",
    "Java": "mvn -q -DskipTests package  /  gradle build",
    "PHP": "composer install --no-dev",
    "C#": "dotnet build",
}


@dataclass
class ProvisionStep:
    tool: str
    language: str
    installed: Optional[bool]  # None = not binary-checkable (library / manual-only)
    spec: Optional[ProvisionSpec]
    confirmed: bool = True

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "language": self.language,
            "installed": self.installed,
            "kind": self.spec.kind if self.spec else "manual",
            "command": self.spec.command if self.spec else "",
            "docs": self.spec.docs if self.spec else "",
            "confirmed": self.confirmed,
        }


@dataclass
class ProvisionPlan:
    source: str
    languages: list[str]
    steps: list[ProvisionStep]
    status: str  # READY | MISSING | BLOCKED
    notes: list[str] = field(default_factory=list)
    compile: list[dict] = field(default_factory=list)  # per-language build recipe

    @property
    def missing(self) -> list[ProvisionStep]:
        return [s for s in self.steps if s.installed is False]

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "languages": self.languages,
            "status": self.status,
            "missing": [s.to_dict() for s in self.missing],
            "steps": [s.to_dict() for s in self.steps],
            "compile": list(self.compile),
            "notes": self.notes,
        }


def _default_resolver(binary: str) -> bool:
    from ..engines.solidity.base import resolve_tool
    return resolve_tool(binary) is not None


def plan_provision(source: str,
                   *, resolver: Optional[Callable[[str], bool]] = None) -> ProvisionPlan:
    """Detect ``source``'s stack and resolve every registered tool each language needs.

    ``status`` is fail-closed: ``READY`` only when every binary-checkable tool is
    present; ``MISSING`` when one is absent; ``BLOCKED`` when a language has no
    verified toolchain or nothing was detected. A library tool is reported, not
    gated on -- its absence is the project's own dependency.
    """
    resolve = resolver or _default_resolver
    report = detect_stack(source)
    notes = list(report.limitations())
    steps: list[ProvisionStep] = []
    blocked = False

    for ev in report.languages:
        chain = resolve_language(ev.language)
        if chain is None:
            steps.append(ProvisionStep(tool="", language=ev.language, installed=None,
                                       spec=None, confirmed=ev.confirmed))
            notes.append(f"{ev.language}: no verified toolchain registered")
            blocked = True
            continue
        for tool in chain.tools:
            spec = PROVISION_SPECS.get(tool.name.casefold())
            if spec is None or not spec.binaries:
                steps.append(ProvisionStep(tool.name, ev.language, None, spec, ev.confirmed))
                continue
            installed = any(resolve(b) for b in spec.binaries)
            steps.append(ProvisionStep(tool.name, ev.language, installed, spec, ev.confirmed))

    languages = [e.language for e in report.languages]
    compile_recipes = [{"language": ev.language, "command": COMPILE_RECIPES[ev.language]}
                       for ev in report.languages if ev.language in COMPILE_RECIPES]
    if blocked:
        status = "BLOCKED"
    elif not languages:
        status = "BLOCKED"
        notes.append("no source languages detected")
    elif any(s.installed is False for s in steps):
        status = "MISSING"
    else:
        status = "READY"
    return ProvisionPlan(source=str(source), languages=languages, steps=steps,
                         status=status, notes=notes, compile=compile_recipes)


def apply_provision(plan: ProvisionPlan, *, install: bool = False,
                    runner: Optional[Callable[[str], int]] = None) -> dict:
    """Install the missing tools the repo can install safely, or report the plan.

    Without ``install`` this is a dry run that returns the commands. With
    ``install`` it runs only the safe, official-package-manager kinds; a
    ``manual``/``install.sh`` tool is reported with its command, never executed.
    """
    commands = [{"tool": s.tool, "kind": s.spec.kind, "command": s.spec.command}
                for s in plan.missing if s.spec]
    ran: list[dict] = []
    if install:
        run = runner or _run_command
        seen: set[str] = set()
        for entry in commands:
            if entry["command"] in seen:
                continue
            seen.add(entry["command"])
            if entry["kind"] in _AUTO_RUN_KINDS:
                code = run(entry["command"])
                ran.append({"tool": entry["tool"], "command": entry["command"],
                            "exit": code, "ran": True})
            else:
                ran.append({"tool": entry["tool"], "command": entry["command"],
                            "ran": False, "reason": f"{entry['kind']} is not auto-run"})
    return {"status": plan.status, "install": install, "commands": commands, "ran": ran}


def _run_command(command: str) -> int:
    try:
        return subprocess.run(command, shell=True, check=False,
                              capture_output=True).returncode
    except Exception:  # noqa: BLE001 -- a missing shell/tool is a non-zero exit, not a crash
        return 127
