import { mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import crypto from 'crypto';
const DOMAIN='app.evaa.finance', api='https://api.evaa.space';
const kp=await mnemonicToPrivateKey(Array(24).fill('abandon'));
const w=WalletContractV4.create({workchain:0,publicKey:kp.publicKey});
const si=beginCell().store(storeStateInit(w.init)).endCell(); const a=w.address.toString({bounceable:true});
function msg({workchain,hash,domain,timestamp,payload}){const wc=Buffer.alloc(4);wc.writeInt32BE(workchain);const dl=Buffer.alloc(4);dl.writeUInt32LE(Buffer.from(domain).length);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(timestamp));const m=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,Buffer.from(hash),dl,Buffer.from(domain),ts,Buffer.from(payload)]);return crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0xff,0xff]),Buffer.from('ton-connect'),crypto.createHash('sha256').update(m).digest()])).digest();}
const {payload}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();
const ts=Math.floor(Date.now()/1000);
const sig=sign(msg({workchain:w.address.workChain,hash:w.address.hash,domain:DOMAIN,timestamp:ts,payload}),kp.secretKey).toString('base64');
const {token}=await (await fetch(`${api}/check-proof`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:a,network:'-239',public_key:Buffer.from(kp.publicKey).toString('hex'),proof:{timestamp:ts,domain:{lengthBytes:16,value:DOMAIN},signature:sig,payload,state_init:si.toBoc().toString('base64')}})})).json();
console.log('A=',a);
async function p(bod,label){const t0=Date.now();const r=await fetch(`${api}/query/referral/save`,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(bod)});const t=await r.text();console.log(label.padEnd(30),(Date.now()-t0)+'ms',r.status,t.slice(0,200));}
await p({referral_address:'abc123',user_address:a},'slug-shaped random');
await p({referral_address:'test',user_address:a},'slug "test"');
await p({referral_address:'',user_address:a},'empty referral');
await p({user_address:a},'missing referral');
await p({referral_address:'abc123'},'missing user_address');
await p({referral_address:'abc123',user_address:'EQCM7QQZpIT8fgxz5NZtsBXZuNamxIpjiJ5dDISZtEc27Lnj'},'slug + foreign user_address');
