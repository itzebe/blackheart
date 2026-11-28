import { mnemonicNew, mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import { Buffer } from 'buffer';
import crypto from 'crypto';

const DOMAIN = 'app.evaa.finance';

async function mkWallet(seedWord) {
  const words = Array(24).fill(seedWord);
  const kp = await mnemonicToPrivateKey(words);
  const wallet = WalletContractV4.create({ workchain: 0, publicKey: kp.publicKey });
  const addr = wallet.address;
  const stateInit = beginCell().store(storeStateInit(wallet.init)).endCell();
  return { kp, wallet, addr, stateInit };
}

function tonProofMessage({ workchain, hash, domain, timestamp, payload }) {
  const wc = Buffer.alloc(4); wc.writeInt32BE(workchain);
  const dl = Buffer.alloc(4); dl.writeUInt32LE(Buffer.from(domain, 'utf8').length);
  const ts = Buffer.alloc(8); ts.writeBigUInt64LE(BigInt(timestamp));
  const m = Buffer.concat([
    Buffer.from('ton-proof-item-v2/', 'utf8'),
    wc, Buffer.from(hash), dl, Buffer.from(domain, 'utf8'), ts, Buffer.from(payload, 'utf8'),
  ]);
  const mhash = crypto.createHash('sha256').update(m).digest();
  const full = Buffer.concat([Buffer.from([0xff,0xff]), Buffer.from('ton-connect','utf8'), mhash]);
  return crypto.createHash('sha256').update(full).digest();
}

async function proofFor(w, payload, ts = Math.floor(Date.now()/1000), domain = DOMAIN) {
  const msgHash = tonProofMessage({ workchain: w.addr.workChain, hash: w.addr.hash, domain, timestamp: ts, payload });
  const signature = sign(msgHash, w.kp.secretKey).toString('base64');
  return {
    timestamp: ts,
    domain: { lengthBytes: Buffer.from(domain,'utf8').length, value: domain },
    signature,
    payload,
    state_init: w.stateInit.toBoc().toString('base64'),
  };
}

const api = 'https://api.evaa.space';
async function checkProof(address, chain, publicKey, proof) {
  const body = { address, network: chain, public_key: publicKey, proof };
  const r = await fetch(`${api}/check-proof`, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text };
}

const A = await mkWallet('abandon');
const B = await mkWallet('ability');
console.log('A addr', A.addr.toString({bounceable:true, testOnly:false}), 'wc', A.addr.workChain);
console.log('B addr', B.addr.toString({bounceable:true, testOnly:false}));
console.log('A pub', Buffer.from(A.kp.publicKey).toString('hex'));

const pr = await (await fetch(`${api}/generate-payload`, {method:'POST'})).json();
console.log('payload', pr.payload);

const proofA = await proofFor(A, pr.payload);
console.log('--- legitimate: address A, proof A ---');
console.log(JSON.stringify(await checkProof(A.addr.toString({bounceable:true}), '-239', Buffer.from(A.kp.publicKey).toString('hex'), proofA)).slice(0,600));

const pr2 = await (await fetch(`${api}/generate-payload`, {method:'POST'})).json();
const proofA2 = await proofFor(A, pr2.payload);
console.log('--- mismatch: address B, proof A (own key), pubkey A ---');
console.log(JSON.stringify(await checkProof(B.addr.toString({bounceable:true}), '-239', Buffer.from(A.kp.publicKey).toString('hex'), proofA2)).slice(0,600));
