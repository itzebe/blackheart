"""Minimal ABI reader for the counterfactual execution calldata path.

Decodes: Multicall3.aggregate3((address,bool,bytes)[])
      -> CounterfactualDepositFactory.deployIfNeededAndExecute(bytes32,bytes32,bytes)
      -> CounterfactualDeposit.execute(address,bytes,bytes,bytes32[])
      -> VanillaCCTPSubmitterData / SpokePoolSubmitterData (fee + recipient)
Read-only, pure Python, no deps.
"""
import json, sys

def words(b):
    assert len(b) % 32 == 0
    return [b[i:i+32] for i in range(0, len(b), 32)]

def u(word): return int.from_bytes(word, 'big')
def addr(word): return '0x' + word[12:].hex()
def h32(word): return '0x' + word.hex()

def read_bytes(data, off):
    """Read a `bytes` value whose length word is at `off`; returns (payload, end)."""
    ln = u(data[off:off+32])
    start = off + 32
    return data[start:start+ln], start + ((ln + 31) // 32) * 32

def decode_execute_calldata(cd):
    """cd = abi.encode(implementation, params, submitterData, proof) (no selector)."""
    impl = addr(cd[0:32])
    params, _ = read_bytes(cd, u(cd[32:64]))
    submitter, _ = read_bytes(cd, u(cd[64:96]))
    # proof: bytes32[] at offset u(cd[96:128])
    poff = u(cd[96:128]); n = u(cd[poff:poff+32])
    proof = [h32(cd[poff+32+i*32: poff+64+i*32]) for i in range(n)]
    return impl, params, submitter, proof

def _strip_tuple_offset(sd):
    # abi.encode(struct with dynamic member) yields a leading 0x20 offset word
    if len(sd) >= 32 and int.from_bytes(sd[0:32], 'big') == 32:
        return sd[32:]
    return sd

def decode_vanilla_submitter(sd):
    sd = _strip_tuple_offset(sd)
    return {
        'amount': u(sd[0:32]),
        'executionFeeRecipient': addr(sd[32:64]),
        'nonce': h32(sd[64:96]),
        'executionFee': u(sd[96:128]),
        'maxFeeCctp': u(sd[128:160]),
        'minFinalityThreshold': u(sd[160:192]),
        'signatureDeadline': u(sd[192:224]),
    }

def decode_spoke_submitter(sd):
    sd = _strip_tuple_offset(sd)
    return {
        'inputAmount': u(sd[0:32]),
        'outputAmount': u(sd[32:64]),
        'exclusiveRelayer': h32(sd[64:96]),
        'exclusivityDeadline': u(sd[96:128]),
        'executionFeeRecipient': addr(sd[128:160]),
        'nonce': h32(sd[160:192]),
        'quoteTimestamp': u(sd[192:224]),
        'fillDeadline': u(sd[224:256]),
        'signatureDeadline': u(sd[256:288]),
        'executionFee': u(sd[288:320]),
    }

def decode_multicall(input_hex):
    b = bytes.fromhex(input_hex[2:] if input_hex.startswith('0x') else input_hex)
    sel = b[:4].hex()
    data = b[4:]
    arr_off = u(data[0:32])
    n = u(data[arr_off:arr_off+32])
    items = []
    for i in range(n):
        toff = arr_off + 32 + u(data[arr_off+32+i*32: arr_off+64+i*32])
        target = addr(data[toff:toff+32])
        ok = u(data[toff+32:toff+64]) != 0
        payload, _ = read_bytes(data, toff + u(data[toff+64:toff+96]))
        items.append({'target': target, 'allowFailure': ok, 'calldata': '0x'+payload.hex()})
    return '0x'+sel, items

if __name__ == '__main__':
    t = json.load(open(sys.argv[1]))
    sel, items = decode_multicall(t['input'])
    print('outer selector:', sel, '(aggregate3)' if sel == '0x82ad56cb' else '')
    for i, it in enumerate(items):
        cd = it['calldata']
        isel = cd[:10]
        name = {'0x3f994b98': 'deployIfNeededAndExecute', '0x98b93793': 'execute',
                '0x3a1b243d': 'updateRootAndExecute', '0x'.ljust(10): '?'}.get(isel, 'other('+isel+')')
        print(f'  item{i}: to={it["target"]} allowFailure={it["allowFailure"]} selector={isel} {name}')
        if isel == '0x3f994b98':
            body = bytes.fromhex(cd[10:])
            salt = h32(body[0:32]); initialRoot = h32(body[32:64])
            exec_cd, _ = read_bytes(body, u(body[64:96]))
            print('    salt:', salt)
            print('    initialRoot:', initialRoot)
            impl, params, submitter, proof = decode_execute_calldata(exec_cd[4:])
            print('    execute.implementation:', impl)
            print('    execute.params.len:', len(params), 'proof.len:', len(proof))
            print('    submitter(hex):', submitter.hex())
            try:
                print('    VanillaCCTPSubmitterData:', json.dumps(decode_vanilla_submitter(submitter)))
            except Exception as e:
                print('    (not vanilla):', e)
