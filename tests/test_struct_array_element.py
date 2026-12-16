"""A struct-array element local models: its fields are the caller's inputs.

``StakeOp memory op = ops[i]`` -- ``ops`` is a caller parameter, so every field
of the element is a declared input (the caller chose it), never a zero. This
keeps the surrounding loop and its arithmetic reachable.
"""
from blackheart.ingest.solidity import scan_source
from blackheart.ingest.synthesize import synthesize


def test_a_struct_array_element_binds_each_field_as_a_declared_input():
    src = """contract S {
      struct StakeOp { address underlying; int amount; }
      mapping(address => int) public userReward;
      function stake(StakeOp[] memory ops) public {
        int delta = 0;
        for (uint i = 0; i < ops.length; ++i) {
          StakeOp memory op = ops[i];
          if (op.amount == 0) continue;
          delta += op.amount;
        }
        userReward[msg.sender] += delta;
      }
    }"""
    target, report = synthesize(scan_source(src, "S.sol")[0])
    assert report.unmodelled_statements == ()
    assert "stake" in report.modelled_ops
