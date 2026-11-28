import { mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import crypto from 'crypto';
const api='https://api.evaa.space';
const kp=await mnemonicToPrivateKey(Array(24).fill('abandon'));
const w=WalletContractV4.create({workchain:0,publicKey:kp.publicKey});
const si=beginCell().store(storeStateInit(w.init)).endCell(); const addr=w.address;
function msg({workchain,hash,domain,timestamp,payload}){const wc=Buffer.alloc(4);wc.writeInt32BE(workchain);const dl=Buffer.alloc(4);dl.writeUInt32LE(Buffer.from(domain).length);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(timestamp));const m=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,Buffer.from(hash),dl,Buffer.from(domain),ts,Buffer.from(payload)]);return crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0xff,0xff]),Buffer.from('ton-connect'),crypto.createHash('sha256').update(m).digest()])).digest();}
async function attempt(domain,signDomain,payloadOverride){const {payload}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();const p=payloadOverride??payload;const ts=Math.floor(Date.now()/1000);const sig=sign(msg({workchain:addr.workChain,hash:addr.hash,domain:signDomain,timestamp:ts,payload:p}),kp.secretKey).toString('base64');const r=await fetch(`${api}/check-proof`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:addr.toString({bounceable:true}),network:'-239',public_key:Buffer.from(kp.publicKey).toString('hex'),proof:{timestamp:ts,domain:{lengthBytes:Buffer.from(domain).length,value:domain},signature:sig,payload:p,state_init:si.toBoc().toString('base64')}})});const t=await r.text();console.log(`send domain=${domain} signed=${signDomain} payload=${payloadOverride?'TAMPERED':'issued'}`.padEnd(64), r.status, t.includes('token')?'TOKEN':'rejected');}
for(let i=0;i<2;i++){
  await attempt('app.evaa.finance','app.evaa.finance');
  await attempt('evil.example','evil.example');
  await attempt('app.evaa.finance','evil.example');
  await attempt('app.evaa.finance','app.evaa.finance','deadbeef');
}
