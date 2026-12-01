"""Acceptance bar for the narrow Rust/Substrate pallet synthesiser.

It models one shape -- a ``Total`` ``StorageValue`` and a ``Balances``
``StorageMap`` whose dispatchables move value with checked arithmetic -- and
proves it with a vulnerable/guarded pair. A construct outside the shape is named
``unmodelled``, never half-simulated.
"""

from __future__ import annotations

import json


from blackheart.assurance import CertifyConfig, certify
from blackheart.ingest.rust import ingest_rust
from blackheart.ingest.rust_synth import PalletTarget, synthesize_pallet

HEAD = """
#[frame_support::pallet]
pub mod pallet {
    #[pallet::storage]
    pub type Total<T> = StorageValue<_, u64, ValueQuery>;
    #[pallet::storage]
    pub type Balances<T> = StorageMap<_, Blake2_128Concat, T::AccountId, u64, ValueQuery>;
    #[pallet::call]
    impl<T: Config> Pallet<T> {
"""

VULNERABLE = HEAD + """
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, to: T::AccountId, amount: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(amount > 0u64, Error::<T>::BadInput);
            Self::set_balance(&to, Self::balance(&to).checked_add(amount).ok_or(Error::<T>::BadInput)?);
            Ok(())
        }
    }
}
"""

GUARDED = HEAD + """
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, to: T::AccountId, amount: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            ensure!(amount > 0u64, Error::<T>::BadInput);
            let left = Self::balance(&who).checked_sub(amount).ok_or(Error::<T>::BadInput)?;
            Self::set_balance(&who, left);
            Self::set_balance(&to, Self::balance(&to).checked_add(amount).ok_or(Error::<T>::BadInput)?);
            Ok(())
        }
    }
}
"""

UNSUPPORTED = HEAD + """
        #[pallet::call_index(0)]
        pub fn transfer(origin: OriginFor<T>, to: T::AccountId, amount: u64) -> DispatchResult {
            let who = ensure_signed(origin)?;
            Self::transfer(&who, &to, amount);
            Ok(())
        }
    }
}
"""

NOT_ACCOUNTING = """
#[frame_support::pallet]
pub mod pallet {
    #[pallet::storage]
    pub type Items<T> = StorageValue<_, u64, ValueQuery>;

    #[pallet::call]
    impl<T: Config> Pallet<T> {
        #[pallet::call_index(0)]
        pub fn bump(origin: OriginFor<T>) -> DispatchResult {
            ensure_signed(origin)?;
            Ok(())
        }
    }
}
"""


def _synth(tmp_path, source):
    path = tmp_path / "lib.rs"
    path.write_text(source, encoding="utf-8")
    return synthesize_pallet(ingest_rust(path))


def test_vulnerable_pallet_breaks_conservation(tmp_path):
    synth = _synth(tmp_path, VULNERABLE)
    assert synth.modelled == ("transfer",)
    assert isinstance(synth.target, PalletTarget)
    cert = certify(synth.target, CertifyConfig(max_depth=2, price_findings=False))
    assert cert.broke
    assert {v["invariant_id"] for v in cert.violations} == {"conservation"}


def test_guarded_pallet_is_clean_at_the_bound(tmp_path):
    synth = _synth(tmp_path, GUARDED)
    assert synth.modelled == ("transfer",)
    cert = certify(synth.target, CertifyConfig(max_depth=3, price_findings=False))
    assert cert.exhaustive
    assert cert.violations == []


def test_unsupported_construct_is_named(tmp_path):
    synth = _synth(tmp_path, UNSUPPORTED)
    assert synth.target is None
    assert synth.modelled == ()
    assert [name for name, _ in synth.unmodelled] == ["transfer"]
    assert "Self::transfer" in synth.unmodelled[0][1]


def test_non_accounting_pallet_is_not_modelled(tmp_path):
    synth = _synth(tmp_path, NOT_ACCOUNTING)
    assert synth.target is None
    assert [name for name, _ in synth.unmodelled] == ["bump"]
    assert "Total" in synth.unmodelled[0][1]


def test_cli_pallet_certifies_both(tmp_path, capsys):
    from blackheart.cli import main

    vuln = tmp_path / "vuln.rs"
    vuln.write_text(VULNERABLE, encoding="utf-8")
    main(["pallet", "certify", str(vuln), "--depth", "2", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "BROKEN"
    assert payload["certificate"]["violations"]

    guard = tmp_path / "guard.rs"
    guard.write_text(GUARDED, encoding="utf-8")
    main(["pallet", "certify", str(guard), "--depth", "2", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "NO_VIOLATION"
    assert payload["certificate"]["violations"] == []
