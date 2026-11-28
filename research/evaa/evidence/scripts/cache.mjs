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
const show=async(path,hdr,label)=>{const r=await fetch(api+path,{headers:hdr});const h={};for(const k of ['cache-control','cf-cache-status','vary','age','etag','content-type','x-cache']) if(r.headers.get(k)) h[k]=r.headers.get(k);const t=await r.text();console.log(label.padEnd(34),r.status,JSON.stringify(h),t.slice(0,60).replace(/\n/g,' '));};
const P=`/query/vesting/${a}`;
for(const ext of ['', '.css', '.js', '/x.css']){
  await show(P+ext,{},'unauth'+ext);
  await show(P+ext,{Authorization:'Bearer '+token},'auth'+ext);
  await show(P+ext,{},'unauth again'+ext);
}
