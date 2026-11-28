import { mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import crypto from 'crypto';
const DOMAIN='app.evaa.finance', api='https://api.evaa.space';
const kp=await mnemonicToPrivateKey(Array(24).fill('abandon'));
const w=WalletContractV4.create({workchain:0,publicKey:kp.publicKey});
const si=beginCell().store(storeStateInit(w.init)).endCell();
const addr=w.address;
function msg({workchain,hash,domain,timestamp,payload}){const wc=Buffer.alloc(4);wc.writeInt32BE(workchain);const dl=Buffer.alloc(4);dl.writeUInt32LE(Buffer.from(domain).length);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(timestamp));const m=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,Buffer.from(hash),dl,Buffer.from(domain),ts,Buffer.from(payload)]);return crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0xff,0xff]),Buffer.from('ton-connect'),crypto.createHash('sha256').update(m).digest()])).digest();}
function mkProof(payload,ts,domain=DOMAIN){const sig=sign(msg({workchain:addr.workChain,hash:addr.hash,domain,timestamp:ts,payload}),kp.secretKey).toString('base64');return {timestamp:ts,domain:{lengthBytes:Buffer.from(domain).length,value:domain},signature:sig,payload,state_init:si.toBoc().toString('base64')};}
async function send(proof){const r=await fetch(`${api}/check-proof`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:addr.toString({bounceable:true}),network:'-239',public_key:Buffer.from(kp.publicKey).toString('hex'),proof})});const t=await r.text();return r.status+' '+(t.slice(0,80));}
const {payload}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();
const p=await mkProof(payload,Math.floor(Date.now()/1000));
console.log('first use            ', await send(p));
console.log('SAME proof replay    ', await send(p));
console.log('timestamp=0          ', await send(mkProof(payload,0)));
const {payload:p2}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();
console.log('timestamp=now+10y    ', await send(mkProof(p2,Math.floor(Date.now()/1000)+315360000)));
const {payload:p3}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();
console.log('domain empty string  ', await send(mkProof(p3,Math.floor(Date.now()/1000),'')));
