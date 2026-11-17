"""Independently reconstruct the executed leaf and verify it against the proxy's activeRoot().

leaf = keccak256(bytes.concat(keccak256(abi.encode(implementation, keccak256(params)))))
MerkleProof.verify(proof, activeRoot, leaf) with sorted-pair keccak (OpenZeppelin).

keccak256 provided by `cast keccak` (Foundry). Read-only.
"""
import json, subprocess, sys

def keccak(data_hex):
    if not data_hex.startswith("0x"):
        data_hex = "0x" + data_hex
    out = subprocess.run(["cast", "keccak", data_hex], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr)
    return out.stdout.strip()

def leaf_for(impl_hex, params_hex):
    impl_word = "0x" + impl_hex[2:].lower().rjust(64, "0")
    params_hash = keccak(params_hex)
    inner = keccak(impl_word + params_hash[2:])          # keccak(abi.encode(impl, keccak(params)))
    return keccak(inner)                                  # bytes.concat(inner) -> keccak256(inner)

def verify(proof, root, leaf):
    h = leaf
    for p in proof:
        a, b = sorted([h.lower(), p.lower()])
        h = keccak(a[2:] + b[2:])
    return h.lower() == root.lower()

if __name__ == "__main__":
    sys.path.insert(0, ".")
    from decode_exec import decode_multicall, read_bytes, u, h32, addr
    t = json.load(open(sys.argv[1]))
    _, items = decode_multicall(t["input"])
    cd = items[0]["calldata"]
    body = bytes.fromhex(cd[10:])
    exec_cd, _ = read_bytes(body, u(body[64:96]))
    impl, params, submitter, proof = __import__("decode_exec").decode_execute_calldata(exec_cd[4:])
    leaf = leaf_for(impl, "0x" + params.hex())
    print("implementation :", impl)
    print("params hash    :", keccak("0x" + params.hex()))
    print("reconstructed  :", leaf)
    print("proof elements :", proof)
    root = sys.argv[2] if len(sys.argv) > 2 else None
    if root:
        print("activeRoot()   :", root)
        print("VERIFIED       :", verify(proof, root, leaf))
