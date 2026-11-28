import { mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import crypto from 'crypto';
const DOMAIN='app.evaa.finance', api='https://api.evaa.space';
const kp=await mnemonicToPrivateKey(Array(24).fill('abandon'));
const w=WalletContractV4.create({workchain:0,publicKey:kp.publicKey});
const si=beginCell().store(storeStateInit(w.init)).endCell(); const addr=w.address;
function msg({workchain,hash,domain,timestamp,payload}){const wc=Buffer.alloc(4);wc.writeInt32BE(workchain);const dl=Buffer.alloc(4);dl.writeUInt32LE(Buffer.from(domain).length);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(timestamp));const m=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,Buffer.from(hash),dl,Buffer.from(domain),ts,Buffer.from(payload)]);return crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0xff,0xff]),Buffer.from('ton-connect'),crypto.createHash('sha256').update(m).digest()])).digest();}
async function attempt(label,{payload,network='-239'}){
  const ts=Math.floor(Date.now()/1000);
  const sig=sign(msg({workchain:addr.workChain,hash:addr.hash,domain:DOMAIN,timestamp:ts,payload}),kp.secretKey).toString('base64');
  const r=await fetch(`${api}/check-proof`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:addr.toString({bounceable:true}),network,public_key:Buffer.from(kp.publicKey).toString('hex'),proof:{timestamp:ts,domain:{lengthBytes:16,value:DOMAIN},signature:sig,payload,state_init:si.toBoc().toString('base64')}})});
  const t=await r.text(); console.log(label.padEnd(40), r.status, t.includes('token')?'TOKEN':t.slice(0,60));
}
const issued=(await (await fetch(`${api}/generate-payload`,{method:'POST'})).json()).payload;
await attempt('issued payload, network -239',{payload:issued});
await attempt('ISSUED payload, network -3',{payload:issued,network:'-3'});
await attempt('ISSUED payload, network 0',{payload:issued,network:'0'});
const rand=crypto.randomBytes(32).toString('hex');
await attempt('RANDOM 64-hex payload (never issued)',{payload:rand});
const issued2=(await (await fetch(`${api}/generate-payload`,{method:'POST'})).json()).payload;
await attempt('issued A payload used for A again',{payload:issued2});
