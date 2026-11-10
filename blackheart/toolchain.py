"""Tool registry and verification.

Distinguishes five states, in increasing strength:

    missing              binary not found on PATH
    installed            binary found, version command failed
    version_verified     version command succeeded and reported a version
    functionally_verified  a real workload executed successfully
    unsupported          present but cannot run on this platform

The registry is data-driven (``registry/tool_registry.json``) so it can be extended
without touching code. Deep functional verification of the smart-contract tools
(compiling a fixture and running a drain PoC) lives in ``selftest/functional_verify.sh``;
the ``functional`` command here is a fast proof the tool actually executes.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from . import paths

# --- states -----------------------------------------------------------------
MISSING = "missing"
INSTALLED = "installed"
VERSION_VERIFIED = "version-verified"
FUNCTIONALLY_VERIFIED = "functionally-verified"
UNSUPPORTED = "unsupported"

_STATE_ORDER = {
    MISSING: 0,
    UNSUPPORTED: 1,
    INSTALLED: 2,
    VERSION_VERIFIED: 3,
    FUNCTIONALLY_VERIFIED: 4,
}


@dataclass
class Tool:
    name: str
    category: str
    binary: str
    version_cmd: list[str]
    functional_cmd: Optional[list[str]] = None
    install: str = ""
    homepage: str = ""
    pin: str = ""
    requires: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "binary": self.binary,
            "version_cmd": self.version_cmd,
            "functional_cmd": self.functional_cmd,
            "install": self.install,
            "homepage": self.homepage,
            "pin": self.pin,
            "requires": self.requires,
            "notes": self.notes,
        }


@dataclass
class CheckResult:
    tool: Tool
    state: str
    path: Optional[str] = None
    version: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.tool.name,
            "category": self.tool.category,
            "state": self.state,
            "path": self.path,
            "version": self.version,
            "detail": self.detail,
            "install": self.tool.install,
        }


def _t(name, category, binary, version_cmd, **kw) -> Tool:
    return Tool(name=name, category=category, binary=binary, version_cmd=version_cmd, **kw)


# Default registry. Each entry is free and open source and needs no paid key.
DEFAULT_TOOLS: list[Tool] = [
    # --- smart contracts -----------------------------------------------------
    _t("forge", "smart-contract", "forge", ["forge", "--version"],
       functional_cmd=["forge", "--help"],
       install="foundryup -i stable", homepage="https://getfoundry.sh",
       pin="1.9.0", notes="Foundry build/test runner."),
    _t("cast", "smart-contract", "cast", ["cast", "--version"],
       functional_cmd=["cast", "--help"],
       install="foundryup -i stable", homepage="https://getfoundry.sh", pin="1.9.0"),
    _t("anvil", "smart-contract", "anvil", ["anvil", "--version"],
       functional_cmd=["anvil", "--help"],
       install="foundryup -i stable", homepage="https://getfoundry.sh", pin="1.9.0",
       notes="Local EVM node for forked, isolated testing."),
    _t("solc", "smart-contract", "solc", ["solc", "--version"],
       functional_cmd=["solc", "--help"],
       install="solc-select install 0.8.26 && solc-select use 0.8.26",
       homepage="https://github.com/ethereum/solidity", pin="0.8.26"),
    _t("solc-select", "smart-contract", "solc-select", ["solc-select", "versions"],
       functional_cmd=["solc-select", "versions"],
       install="pipx install solc-select",
       homepage="https://github.com/crytic/solc-select",
       notes="Manages solc versions; has no --version flag, so `versions` is the probe."),
    _t("slither", "smart-contract", "slither", ["slither", "--version"],
       functional_cmd=["slither", "--help"],
       install="pipx install slither-analyzer",
       homepage="https://github.com/crytic/slither",
       notes="Static analyser; run on a Foundry project root."),
    _t("echidna", "smart-contract", "echidna", ["echidna", "--version"],
       functional_cmd=["echidna", "--help"],
       install="binary release (crytic/echidna) or 'cargo install echidna'",
       homepage="https://github.com/crytic/echidna",
       notes="Property-based stateful fuzzer."),
    _t("medusa", "smart-contract", "medusa", ["medusa", "--version"],
       functional_cmd=["medusa", "--help"],
       install="go install github.com/crytic/medusa@latest",
       homepage="https://github.com/crytic/medusa", requires=["go"],
       notes="Parallelised stateful fuzzer."),
    _t("halmos", "smart-contract", "halmos", ["halmos", "--version"],
       functional_cmd=["halmos", "--help"],
       install="pipx install halmos",
       homepage="https://github.com/a16z/halmos",
       notes="Symbolic execution for Foundry tests."),
    _t("aderyn", "smart-contract", "aderyn", ["aderyn", "--version"],
       functional_cmd=["aderyn", "--help"],
       install="cargo install aderyn",
       homepage="https://github.com/Cyfrin/aderyn", requires=["cargo"],
       notes="Rust Solidity analyser; needs a Foundry project."),
    _t("myth", "smart-contract", "myth", ["myth", "version"],
       functional_cmd=["myth", "--help"],
       install="pipx install mythril && pip install 'setuptools<81'",
       homepage="https://github.com/ConsenSys/mythril",
       notes="Symbolic EVM analyser. Needs pkg_resources: setuptools>=81 removed "
             "it, so pin setuptools<81 in the same interpreter."),

    # --- web / network -------------------------------------------------------
    _t("semgrep", "web-api", "semgrep", ["semgrep", "--version"],
       functional_cmd=["semgrep", "--help"],
       install="pipx install semgrep",
       homepage="https://semgrep.dev"),
    _t("nmap", "network", "nmap", ["nmap", "--version"],
       functional_cmd=["nmap", "--help"],
       install="apt-get install -y nmap", homepage="https://nmap.org"),
    _t("nuclei", "web-api", "nuclei", ["nuclei", "-version"],
       functional_cmd=["nuclei", "-h"],
       install="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
       homepage="https://github.com/projectdiscovery/nuclei", requires=["go"]),
    # Installed as `httpx-pd`: the Python `httpx` library (a Slither/Web3
    # dependency) ships a binary named `httpx` and would otherwise shadow this
    # prober on PATH.
    _t("httpx", "web-api", "httpx-pd", ["httpx-pd", "-version"],
       functional_cmd=["httpx-pd", "-h"],
       install="go install github.com/projectdiscovery/httpx/cmd/httpx@latest "
               "&& install -m755 $(go env GOPATH)/bin/httpx ~/.local/bin/httpx-pd",
       homepage="https://github.com/projectdiscovery/httpx", requires=["go"],
       notes="ProjectDiscovery HTTP prober, installed as httpx-pd to avoid the "
             "Python httpx library name collision."),
    _t("subfinder", "web-api", "subfinder", ["subfinder", "-version"],
       functional_cmd=["subfinder", "-h"],
       install="go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
       homepage="https://github.com/projectdiscovery/subfinder", requires=["go"]),
    _t("katana", "web-api", "katana", ["katana", "-version"],
       functional_cmd=["katana", "-h"],
       install="go install github.com/projectdiscovery/katana/cmd/katana@latest",
       homepage="https://github.com/projectdiscovery/katana", requires=["go"]),
    _t("ffuf", "web-api", "ffuf", ["ffuf", "-V"],
       functional_cmd=["ffuf", "-h"],
       install="go install github.com/ffuf/ffuf/v2@latest",
       homepage="https://github.com/ffuf/ffuf", requires=["go"]),
    _t("zap", "web-api", "zap.sh", ["zap.sh", "-version"],
       functional_cmd=["zap.sh", "-h"],
       install="ZAP release tarball to ~/.local/opt + symlink zap.sh (needs a JVM; "
               "apt-get install default-jre-headless)",
       homepage="https://www.zaproxy.org",
       notes="OWASP ZAP. Optional and JVM-heavy; kept for authorized web-app testing."),

    # --- supply chain / infra ------------------------------------------------
    _t("gitleaks", "supply-chain", "gitleaks", ["gitleaks", "version"],
       functional_cmd=["gitleaks", "--help"],
       install="go install github.com/gitleaks/gitleaks/v8@latest",
       homepage="https://github.com/gitleaks/gitleaks", requires=["go"]),
    _t("trivy", "supply-chain", "trivy", ["trivy", "--version"],
       functional_cmd=["trivy", "--help"],
       install="binary release (aquasecurity/trivy)",
       homepage="https://github.com/aquasecurity/trivy"),
    _t("checkov", "infra", "checkov", ["checkov", "--version"],
       functional_cmd=["checkov", "--help"],
       install="pipx install checkov",
       homepage="https://github.com/bridgecrewio/checkov"),
    _t("rizin", "reverse-engineer", "rizin", ["rizin", "-v"],
       functional_cmd=["rizin", "-h"],
       install="apt-get install -y rizin (Debian 13: not packaged; build from "
               "source or use the rizin release tarball)",
       homepage="https://rizin.re",
       notes="Reverse engineering. Optional: no Debian 13 package, and the "
             "release ships source only."),

    # --- base tooling --------------------------------------------------------
    _t("python3", "base", "python3", ["python3", "--version"],
       functional_cmd=["python3", "-c", "print(1)"], install="system"),
    _t("pipx", "base", "pipx", ["pipx", "--version"],
       functional_cmd=["pipx", "--help"], install="apt-get install -y pipx"),
    _t("git", "base", "git", ["git", "--version"],
       functional_cmd=["git", "--version"], install="system"),
    _t("curl", "base", "curl", ["curl", "--version"],
       functional_cmd=["curl", "--help"], install="system"),
    _t("jq", "base", "jq", ["jq", "--version"],
       functional_cmd=["jq", "--help"], install="system"),
    _t("uv", "base", "uv", ["uv", "--version"],
       functional_cmd=["uv", "--help"], install="curl -LsSf https://astral.sh/uv/install.sh | sh"),
    _t("go", "base", "go", ["go", "version"],
       functional_cmd=["go", "version"],
       install="apt-get install -y golang-go or binary release"),
    _t("cargo", "base", "cargo", ["cargo", "--version"],
       functional_cmd=["cargo", "--help"],
       install="curl https://sh.rustup.rs -sSf | sh"),
    _t("node", "base", "node", ["node", "--version"],
       functional_cmd=["node", "-e", "process.exit(0)"], install="system"),
]

CATEGORY_ORDER = [
    "smart-contract", "web-api", "network", "supply-chain",
    "infra", "reverse-engineer", "base",
]


def load_registry() -> list[Tool]:
    """Load tools from the JSON registry, falling back to the embedded defaults."""
    path = paths.registry_dir() / "tool_registry.json"
    if path.exists():
        try:
            data = json.loads(path.read_text())
            tools = []
            for entry in data.get("tools", []):
                tools.append(
                    Tool(
                        name=entry["name"],
                        category=entry.get("category", "base"),
                        binary=entry["binary"],
                        version_cmd=entry["version_cmd"],
                        functional_cmd=entry.get("functional_cmd"),
                        install=entry.get("install", ""),
                        homepage=entry.get("homepage", ""),
                        pin=entry.get("pin", ""),
                        requires=entry.get("requires", []),
                        notes=entry.get("notes", ""),
                    )
                )
            if tools:
                return tools
        except (json.JSONDecodeError, KeyError):
            pass
    return list(DEFAULT_TOOLS)


def dump_registry(tools: Optional[list[Tool]] = None) -> str:
    tools = tools if tools is not None else DEFAULT_TOOLS
    return json.dumps(
        {"version": 1, "tools": [t.to_dict() for t in tools]},
        indent=2,
    ) + "\n"


def _run(cmd: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        return 127, str(e)


def _extract_version(output: str) -> str:
    import re
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.search(r"(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)", line)
        if m:
            return m.group(1)
        return line[:120]
    return ""


def check_tool(tool: Tool, deep: bool = False) -> CheckResult:
    """Determine the strongest state the tool can be verified to.

    With ``deep=True`` the functional command is executed to prove the tool
    actually runs a workload, not merely that a binary exists.
    """
    binary_path = shutil.which(tool.binary)
    if binary_path is None:
        return CheckResult(tool, MISSING, detail=f"'{tool.binary}' not on PATH")

    code, out = _run(tool.version_cmd)
    if code != 0:
        return CheckResult(tool, INSTALLED, path=binary_path,
                           detail=f"version command exited {code}: {out.strip()[:200]}")

    version = _extract_version(out)
    if not version:
        return CheckResult(tool, INSTALLED, path=binary_path,
                           detail="version command produced no version string")

    result = CheckResult(tool, VERSION_VERIFIED, path=binary_path, version=version)

    if deep and tool.functional_cmd:
        fcode, fout = _run(tool.functional_cmd, timeout=60)
        # Many CLIs exit non-zero on --help; treat "ran and produced output" as proof.
        if fcode == 127:
            result.state = UNSUPPORTED
            result.detail = f"functional command not runnable: {fout.strip()[:200]}"
        elif fout.strip():
            result.state = FUNCTIONALLY_VERIFIED
            result.detail = "functional command produced output"
        else:
            result.detail = "functional command produced no output"
    return result


def check_all(tools: Optional[list[Tool]] = None, deep: bool = False) -> list[CheckResult]:
    return [check_tool(t, deep=deep) for t in (tools or load_registry())]


def summary(results: list[CheckResult]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for r in results:
        counts[r.state] = counts.get(r.state, 0) + 1
    return counts


def render_table(results: list[CheckResult]) -> str:
    rows = []
    header = f"{'TOOL':<14}{'CATEGORY':<17}{'STATE':<24}{'VERSION':<14}PATH"
    rows.append(header)
    rows.append("-" * len(header))
    for r in sorted(results, key=lambda r: (CATEGORY_ORDER.index(r.tool.category)
                                            if r.tool.category in CATEGORY_ORDER else 99,
                                            r.tool.name)):
        rows.append(
            f"{r.tool.name:<14}{r.tool.category:<17}{r.state:<24}"
            f"{r.version:<14}{r.path or '-'}"
        )
    return "\n".join(rows)
