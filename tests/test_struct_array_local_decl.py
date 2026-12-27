"""A declared array-of-structs local (``Resp[] memory response;``) binds at
MAX_ARRAY, so ``response[i]`` is an element of that struct rather than a refused
shape. This is what lets a batch-dispatch helper model.
"""
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def test_a_declared_struct_array_local_binds_at_max_array():
    src = """contract E {
      struct Item { address p; bool allowError; }
      struct Resp { bool success; bytes result; }
      function f(Item[] calldata items, bool revertResponse) external {
        Resp[] memory response;
        if (revertResponse) response = new Resp[](items.length);
        for (uint i = 0; i < items.length; ++i) {
          Item calldata item = items[i];
          require(item.p != address(0), "x");
          if (revertResponse) {
            Resp memory r = response[i];
            r.success = true;
          }
        }
      }
    }"""
    target, report = synthesize(scan_source(src, "E.sol")[0])
    assert report.unmodelled_statements == ()
    assert "f" in report.modelled_ops
