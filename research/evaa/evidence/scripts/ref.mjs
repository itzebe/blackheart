import { mnemonicToPrivateKey, sign } from '@ton/crypto';
import { WalletContractV4 } from '@ton/ton';
import { beginCell, storeStateInit } from '@ton/core';
import crypto from 'crypto';
const DOMAIN='app.evaa.finance', api='https://api.evaa.space';
async function mkWallet(seed){const kp=await mnemonicToPrivateKey(Array(24).fill(seed));const w=WalletContractV4.create({workchain:0,publicKey:kp.publicKey});return{kp,addr:w.address,si:beginCell().store(storeStateInit(w.init)).endCell()};}
function msg({workchain,hash,domain,timestamp,payload}){const wc=Buffer.alloc(4);wc.writeInt32BE(workchain);const dl=Buffer.alloc(4);dl.writeUInt32LE(Buffer.from(domain).length);const ts=Buffer.alloc(8);ts.writeBigUInt64LE(BigInt(timestamp));const m=Buffer.concat([Buffer.from('ton-proof-item-v2/'),wc,Buffer.from(hash),dl,Buffer.from(domain),ts,Buffer.from(payload)]);return crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0xff,0xff]),Buffer.from('ton-connect'),crypto.createHash('sha256').update(m).digest()])).digest();}
async function login(w){const {payload}=await (await fetch(`${api}/generate-payload`,{method:'POST'})).json();const ts=Math.floor(Date.now()/1000);const sig=sign(msg({workchain:w.addr.workChain,hash:w.addr.hash,domain:DOMAIN,timestamp:ts,payload}),w.kp.secretKey).toString('base64');const r=await fetch(`${api}/check-proof`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:w.addr.toString({bounceable:true}),network:'-239',public_key:Buffer.from(w.kp.publicKey).toString('hex'),proof:{timestamp:ts,domain:{lengthBytes:Buffer.from(DOMAIN).length,value:DOMAIN},signature:sig,payload,state_init:w.si.toBoc().toString('base64')}})});return await r.json();}
const A=await mkWallet('abandon'); const a=A.addr.toString({bounceable:true}); const {token}=await login(A);
const H={'Authorization':'Bearer '+token,'Content-Type':'application/json'};
async function post(p,b){const t=Date.now();const r=await fetch(api+p,{method:'POST',headers:H,body:JSON.stringify(b)});const x=await r.text();return `${r.status} (${Date.now()-t}ms) ${x.slice(0,200)}`;}
console.log('self-ref, no tg      ', await post('/query/referral/save',{referral_address:a,user_address:a}));
console.log('self-ref, tg         ', await post('/query/referral/save',{referral_address:a,user_address:a,telegram_id:777777}));
console.log('referral read        ', await (async()=>{const r=await fetch(`${api}/query/referral/${a}`,{headers:{Authorization:'Bearer '+token}});return r.status+' '+(await r.text()).slice(0,300);})());
console.log('percent              ', await (async()=>{const r=await fetch(`${api}/query/user/referral/percent/${a}`,{headers:{Authorization:'Bearer '+token}});return r.status+' '+(await r.text()).slice(0,300);})());
