"""The ledger model extends executable coverage to Java, C#, PHP and Ruby.

A scan rule is a lead; this model is executable. The tests pin both sides: an
unguarded mint breaks supply authorization, a guarded one holds, and a tree
without the ledger shape is refused rather than guessed.
"""

from __future__ import annotations

import pytest

from blackheart.discovery.certify import certify_exhaustive
from blackheart.ingest.ledger_synth import synthesize_ledger
from blackheart.ingest.source_model import (ModelNotDerivable, derive_model_target,
                                            source_authority)


def _write(tmp_path, name, source):
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return path


def _violated(language, name, source, tmp_path):
    _write(tmp_path, name, source)
    synthesis = synthesize_ledger(tmp_path, language)
    assert synthesis.target is not None, synthesis.notes
    certificate = certify_exhaustive(synthesis.target, max_depth=2)
    return certificate.invariant_id


def test_an_unguarded_java_mint_breaks_supply_authorization(tmp_path):
    assert _violated("java", "Wallet.java", """
public class Wallet {
    Map<address, uint256> balances;
    uint256 total;
    public void mint(address to, uint256 amount) {
        balances.put(to, balances.get(to) + amount);
        total += amount;
    }
}
""", tmp_path) == "supply-authorization"


def test_a_guarded_java_mint_holds(tmp_path):
    _write(tmp_path, "Wallet.java", """
public class Wallet {
    Map<address, uint256> balances;
    uint256 total;
    public void mint(address to, uint256 amount, boolean isOwner) {
        if (!isOwner) throw new RuntimeException();
        balances.put(to, balances.get(to) + amount);
        total += amount;
    }
}
""")
    synthesis = synthesize_ledger(tmp_path, "java")
    assert synthesis.target is not None, synthesis.notes
    certificate = certify_exhaustive(synthesis.target, max_depth=2)
    assert certificate.invariant_id != "supply-authorization"


@pytest.mark.parametrize("language,name,source", [
    ("php", "Wallet.php", """
<?php
class Wallet {
    private array $balances;
    private int $total;
    public function mint($to, $amount) {
        $this->balances[$to] = $this->balances[$to] + $amount;
        $this->total += $amount;
    }
}
"""),
    ("ruby", "wallet.rb", """
class Wallet
  def mint(to, amount)
    @balances[to] = @balances[to] + amount
    @total += amount
  end
end
"""),
    ("csharp", "Wallet.cs", """
public class Wallet {
    Dictionary<address, uint> balances;
    uint total;
    public void Mint(address to, uint amount) {
        balances[to] = balances[to] + amount;
        total += amount;
    }
}
"""),
])
def test_each_ledger_language_models_an_unguarded_mint(language, name, source, tmp_path):
    assert _violated(language, name, source, tmp_path) == "supply-authorization"


def test_the_source_model_dispatches_a_java_tree(tmp_path):
    _write(tmp_path, "Wallet.java", """
public class Wallet {
    Map<address, uint256> balances;
    uint256 total;
    public void transfer(address from, address to, uint256 amount) {
        balances.put(to, balances.get(to) + amount);
        balances.put(from, balances.get(from) - amount);
    }
}
""")
    with source_authority():
        derived = derive_model_target(str(tmp_path))
    assert derived.language == "java"
    assert derived.kind == "java"
    assert derived.name == "java:Wallet"


def test_a_tree_without_the_ledger_shape_is_refused(tmp_path):
    _write(tmp_path, "Main.java", "public class Main { void run() {} }")
    with source_authority():
        with pytest.raises(ModelNotDerivable):
            derive_model_target(str(tmp_path))
