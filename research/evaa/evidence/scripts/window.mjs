import { mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import crypto from 'crypto';
const DOMAIN='app.evaa.finance', api='https://api.evaa.space';
const kp=await mnemonicToPrivateKey(Array(24).fill('abandon'));
const w=WalletContractV4.create({workchain:0,publicKey:kp.publicKey});
const si=beginCell().store(storeStateInit(w.init)).endCell(); const addr=w.address;
function msg({workchain,hash,domain,timestamp,payload}){const wc=Buffer.alloc(4);wc.writeInt32BE(workchain);const dl=Buffer.alloc(4);dl.writeUInt32LE(Buffer.from(domain).length);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(timestamp));const m=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,Buffer.from(hash),dl,Buffer.from(domain),ts,Buffer.from(payload)]);return crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0xff,0xff]),Buffer.from('ton-connect'),crypto.createHash('sha256').update(m).digest()])).digest();}
async function tryAge(seconds,label){const {payload}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();const ts=Math.floor(Date.now()/1000)-seconds;const sig=sign(msg({workchain:addr.workChain,hash:addr.hash,domain:DOMAIN,timestamp:ts,payload}),kp.secretKey).toString('base64');const r=await fetch(`${api}/check-proof`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:addr.toString({bounceable:true}),network:'-239',public_key:Buffer.from(kp.publicKey).toString('hex'),proof:{timestamp:ts,domain:{lengthBytes:Buffer.from(DOMAIN).length,value:DOMAIN},signature:sig,payload,state_init:si.toBoc().toString('base64')}})});console.log(label.padEnd(20),r.status,(await r.text()).slice(0,60));}
for(const [s,l] of [[60,'-1min'],[300,'-5min'],[900,'-15min'],[3600,'-1h'],[86400,'-1d'],[604800,'-7d'],[2592000,'-30d']]) await tryAge(s,l);
