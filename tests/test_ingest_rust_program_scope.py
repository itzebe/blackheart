"""Acceptance bar for scoping a Rust tree to the programs a program declares.

An engagement names program ids ("in scope: these two"), while the tree carries
every program the vendor ships. A filter that silently drops a crate reads as a
clean surface for code that was never opened, so the property under test is
two-sided: the named crates are kept, and every excluded crate is *named* with
its own ``declare_id!``.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from blackheart.ingest.report import render_rust_markdown, rust_as_dict
from blackheart.ingest.rust import ingest_rust
from blackheart.ingest.rust_flags import evaluate_rust


IN_SCOPE = "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf"
OUT_OF_SCOPE = "SMPL5bz5ERMdweouWrXtk3jmb6FnjZkWf7pHDsE6Zwz"

PROGRAM = """
use frame_support::pallet_prelude::*;

declare_id!("{program_id}");

#[frame_support::pallet]
pub mod pallet {{
    #[pallet::call]
    impl<T: Config> Pallet<T> {{
        #[pallet::call_index(0)]
        #[pallet::weight(10_000)]
        pub fn act(origin: OriginFor<T>, key: u32) -> DispatchResult {{
            ensure_signed(origin)?;
            let value = Self::lookup(key).unwrap();
            Ok(())
        }}
    }}
}}
"""


def _workspace(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "Cargo.toml").write_text('[workspace]\nmembers = ["programs/*"]\n', encoding="utf-8")
    return root


def _program_crate(root: Path, name: str, program_id: str) -> Path:
    crate = root / "programs" / name
    crate.mkdir(parents=True)
    (crate / "Cargo.toml").write_text(f'[package]\nname = "{name}"\n', encoding="utf-8")
    (crate / "src").mkdir()
    (crate / "src" / "lib.rs").write_text(
        PROGRAM.format(program_id=program_id),
        encoding="utf-8",
    )
    return crate


def test_declare_id_maps_each_program_to_its_own_crate(tmp_path):
    root = _workspace(tmp_path)
    _program_crate(root, "in-scope", IN_SCOPE)
    _program_crate(root, "other", OUT_OF_SCOPE)

    report = ingest_rust(root)

    assert report.programs == (
        (OUT_OF_SCOPE, "programs/other"),
        (IN_SCOPE, "programs/in-scope"),
    )


def test_scope_keeps_the_named_program_and_names_the_excluded(tmp_path):
    root = _workspace(tmp_path)
    _program_crate(root, "in-scope", IN_SCOPE)
    _program_crate(root, "other", OUT_OF_SCOPE)
    # A crate that declares no program id cannot be attributed to an
    # out-of-scope program, so it is kept rather than dropped silently.
    helper = root / "programs" / "helpers"
    helper.mkdir(parents=True)
    (helper / "Cargo.toml").write_text('[package]\nname = "helpers"\n', encoding="utf-8")
    (helper / "lib.rs").write_text("pub fn check() -> bool { true }\n", encoding="utf-8")

    scoped, excluded = ingest_rust(root).scope_to_programs({IN_SCOPE})

    assert [m.path for m in scoped.modules] == [
        "programs/helpers/lib.rs",
        "programs/in-scope/src/lib.rs",
    ]
    assert excluded == ((OUT_OF_SCOPE, "programs/other"),)
    # The kept surface still carries its leads; the excluded crate's are gone.
    assert scoped.dispatchables
    assert {f.path for f in evaluate_rust(scoped)} == {"programs/in-scope/src/lib.rs"}


def test_the_renderer_names_every_excluded_program(tmp_path):
    root = _workspace(tmp_path)
    _program_crate(root, "in-scope", IN_SCOPE)
    _program_crate(root, "other", OUT_OF_SCOPE)

    scoped, excluded = ingest_rust(root).scope_to_programs({IN_SCOPE})
    text = render_rust_markdown(scoped, evaluate_rust(scoped), excluded_programs=excluded)

    assert f"`{IN_SCOPE}` | `programs/in-scope` | in scope" in text
    assert f"`{OUT_OF_SCOPE}` | `programs/other` | excluded (--program-id)" in text
    assert "excluded by --program-id: 1 program crate(s)" in text

    payload = rust_as_dict(scoped, evaluate_rust(scoped))
    assert payload["programs"] == [{"program_id": IN_SCOPE, "crate": "programs/in-scope"}]


def test_a_commented_out_declare_id_does_not_name_a_program(tmp_path):
    root = _workspace(tmp_path)
    crate = _program_crate(root, "in-scope", IN_SCOPE)
    (crate / "src" / "lib.rs").write_text(
        f'// declare_id!("{OUT_OF_SCOPE}");\n' + (crate / "src" / "lib.rs").read_text(),
        encoding="utf-8",
    )

    report = ingest_rust(root)

    assert [pid for pid, _ in report.programs] == [IN_SCOPE]


def test_the_cli_scope_reports_what_it_left_out(tmp_path):
    root = _workspace(tmp_path)
    _program_crate(root, "in-scope", IN_SCOPE)
    _program_crate(root, "other", OUT_OF_SCOPE)

    out = subprocess.run(
        [sys.executable, "-m", "blackheart", "ingest", str(root), "--language", "rust",
         "--json", "--program-id", IN_SCOPE],
        cwd=Path(__file__).resolve().parent.parent, capture_output=True, text=True,
    )

    assert out.returncode == 0, out.stderr
    payload = json.loads(out.stdout)
    assert payload["scope"]["program_ids"] == [IN_SCOPE]
    assert payload["scope"]["excluded"] == [
        {"program_id": OUT_OF_SCOPE, "crate": "programs/other"}
    ]
    assert all("programs/other" not in row["path"] for row in payload["surface"])
