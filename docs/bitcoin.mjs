export const MAX_MONEY = 2100000000000000;
export const DEMO_SCRIPT = '00141111111111111111111111111111111111111111';
export const CHANGE_SCRIPT = '00142222222222222222222222222222222222222222';
export const GENESIS = '01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000';
export const DEMO_COINS = [
  {txid:'a'.repeat(64), vout:0, value_sats:70000, script:DEMO_SCRIPT},
  {txid:'b'.repeat(64), vout:1, value_sats:40000, script:DEMO_SCRIPT},
  {txid:'c'.repeat(64), vout:0, value_sats:25000, script:DEMO_SCRIPT},
];
const check = (condition,message) => { if (!condition) throw new Error(message); };
export function fromHex(text) {
  text = text.trim();
  check(text.length%2===0 && /^[0-9a-f]*$/i.test(text) && text.length<=8000000,'Invalid hex data');
  return Uint8Array.from(text.match(/../g) || [], value=>parseInt(value,16));
}
export const hex = bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
const joinParts = parts => {
  const result = new Uint8Array(parts.reduce((n,part)=>n+part.length,0));
  let offset=0;for(const part of parts){result.set(part,offset);offset+=part.length;}return result;
};
const join = (...parts) => joinParts(parts);
const le = (value,width) => {
  let n=BigInt(value);
  return Uint8Array.from({length:width},()=>{const b=Number(n&255n);n>>=8n;return b;});
};
const compact = value=>value<253?le(value,1):value<=65535?join([253],le(value,2)):value<=4294967295?join([254],le(value,4)):join([255],le(value,8));
const variable = bytes=>join(compact(bytes.length),bytes);
class Reader {
  constructor(data){check(data.length<=4000000,'Input exceeds 4 MB');this.data=data;this.pos=0;}
  left(){return this.data.length-this.pos;}
  take(n){check(Number.isSafeInteger(n)&&n>=0&&n<=this.left(),'Truncated field');const v=this.data.slice(this.pos,this.pos+n);this.pos+=n;return v;}
  int(n){const bytes=this.take(n);let value=0n;for(let i=n-1;i>=0;i--)value=(value<<8n)+BigInt(bytes[i]);check(value<=BigInt(Number.MAX_SAFE_INTEGER),'Integer exceeds supported range');return Number(value);}
  compact(){const h=this.int(1);if(h<253)return h;const n=h===253?2:h===254?4:8;const v=this.int(n);check(v>=(n===2?253:n===4?65536:4294967296),'Non-canonical CompactSize');return v;}
  varbytes(){return this.take(this.compact());}
}
export function scriptType(s) {
  if(s.length===46&&s.startsWith('a914')&&s.endsWith('87'))return 'P2SH';
  if(s.length===50&&s.startsWith('76a914')&&s.endsWith('88ac'))return 'P2PKH';
  if(s.length===44&&s.startsWith('0014'))return 'P2WPKH';
  if(s.length===68&&s.startsWith('0020'))return 'P2WSH';
  if(s.length===68&&s.startsWith('5120'))return 'P2TR';
  if(s.startsWith('6a'))return 'OP_RETURN';
  return 'unknown';
}
function readOutput(r){
  const value_sats=r.int(8);check(value_sats<=MAX_MONEY,'Output exceeds Bitcoin money range');
  const script=hex(r.varbytes());return {value_sats,script,type:scriptType(script)};
}
function totalMoney(outputs){let n=0;for(const o of outputs){n+=o.value_sats;check(n<=MAX_MONEY,'Amount exceeds Bitcoin money range');}return n;}
function serializeOutput(o){return join(le(o.value_sats,8),variable(fromHex(o.script)));}
function serializeStripped(tx) {
  const parts=[le(tx.version,4),compact(tx.inputs.length)];
  for(const i of tx.inputs)parts.push(fromHex(i.txid).reverse(),le(i.vout,4),variable(fromHex(i.script)),le(i.sequence,4));
  parts.push(compact(tx.outputs.length));
  for(const o of tx.outputs)parts.push(serializeOutput(o));
  parts.push(le(tx.locktime,4));
  return joinParts(parts);
}
async function hash256(raw){
  const first=await crypto.subtle.digest('SHA-256',raw);
  const second=await crypto.subtle.digest('SHA-256',first);
  return hex(new Uint8Array(second).reverse());
}
export async function parseTransaction(raw) {
  if(typeof raw==='string')raw=fromHex(raw);
  const r=new Reader(raw),tx={version:r.int(4),segwit:false,inputs:[],outputs:[]};
  if(r.data[r.pos]===0){r.int(1);check(r.int(1)===1,'Unsupported witness flag');tx.segwit=true;}
  const ni=r.compact();check(ni>0&&ni<=Math.floor(r.left()/41),'Invalid input count');
  for(let n=0;n<ni;n++)tx.inputs.push({txid:hex(r.take(32).reverse()),vout:r.int(4),script:hex(r.varbytes()),sequence:r.int(4),witness:[]});
  const no=r.compact();check(no>0&&no<=Math.floor(r.left()/9),'Invalid output count');
  for(let n=0;n<no;n++)tx.outputs.push(readOutput(r));
  totalMoney(tx.outputs);
  if(tx.segwit){
    let witness=false;
    for(const input of tx.inputs){const count=r.compact();check(count<=r.left(),'Invalid witness count');witness ||= count>0;for(let j=0;j<count;j++)input.witness.push(hex(r.varbytes()));}
    check(witness,'Superfluous witness serialization');
  }
  tx.locktime=r.int(4);check(r.left()===0,'Trailing transaction data');
  const stripped=serializeStripped(tx);
  tx.size=raw.length;tx.stripped_size=stripped.length;tx.weight=3*stripped.length+raw.length;tx.vsize=Math.ceil(tx.weight/4);
  [tx.txid,tx.wtxid]=await Promise.all([hash256(stripped),hash256(raw)]);
  return tx;
}
function readMap(r) {
  const fields=new Map();
  while(true){const key=hex(r.varbytes());if(!key)return fields;check(!fields.has(key),'Duplicate PSBT key');fields.set(key,r.varbytes());}
}
export const toBase64=bytes=>btoa(Array.from(bytes,b=>String.fromCharCode(b)).join(''));
export function fromBase64(text){
  text=text.trim();check(text.length>0&&text.length<=6000000&&text.length%4===0,'Invalid Base64 length');
  const bytes=Uint8Array.from(atob(text),c=>c.charCodeAt(0));check(toBase64(bytes)===text,'Non-canonical Base64');return bytes;
}
export async function parsePsbt(text) {
  const r=new Reader(typeof text==='string'?fromBase64(text):text);
  check(hex(r.take(5))==='70736274ff','Invalid PSBT magic');
  const global=readMap(r);
  check(!global.has('fb')||hex(global.get('fb'))==='00000000','Only PSBT v0 is supported');
  check(global.has('00'),'Missing unsigned transaction');
  const transaction=await parseTransaction(global.get('00'));
  check(!transaction.segwit,'Unsigned transaction contains witness');
  const prevouts=[];
  for(const input of transaction.inputs){
    check(input.script==='','Unsigned transaction contains scriptSig');
    const fields=readMap(r);
    let prevout=null;
    if(fields.has('00')){
      const previous=await parseTransaction(fields.get('00'));
      check(previous.txid===input.txid&&input.vout<previous.outputs.length,'Previous transaction mismatch');
      prevout=previous.outputs[input.vout];
    }
    if(fields.has('01')){
      const reader=new Reader(fields.get('01')),output=readOutput(reader);
      check(reader.left()===0,'Trailing witness UTXO data');
      check(!prevout||prevout.value_sats===output.value_sats&&prevout.script===output.script,'Inconsistent PSBT UTXOs');
      prevout=output;
    }
    prevouts.push(prevout);
  }
  for(const _ of transaction.outputs)readMap(r);
  check(r.left()===0,'Trailing PSBT data');
  let fee_sats=null;
  if(prevouts.every(Boolean)){
    fee_sats=totalMoney(prevouts)-totalMoney(transaction.outputs);check(fee_sats>=0,'Outputs exceed input value');
  }
  return {transaction,prevouts,fee_sats};
}
const pair=(key,value)=>join(variable([key]),variable(value));
export function planPayment(coins, amount, rate, destination, changeScript, strategy='largest') {
  check(Array.isArray(coins)&&coins.length>0&&coins.length<=1000,'Expected 1–1000 UTXOs');
  check(Number.isSafeInteger(amount)&&amount>=294&&amount<=MAX_MONEY&&Number.isSafeInteger(rate)&&rate>0&&rate<=100000,'Invalid amount or fee rate');
  destination=hex(fromHex(destination));changeScript=hex(fromHex(changeScript));
  check(scriptType(destination)==='P2WPKH'&&scriptType(changeScript)==='P2WPKH','Planner supports P2WPKH outputs');
  check(strategy==='largest'||strategy==='smallest','Unknown strategy');
  const seen=new Set();
  const sorted=coins.map(coin=>{
    const normalized={...coin,txid:hex(fromHex(coin.txid)),script:hex(fromHex(coin.script))};
    check(normalized.txid.length===64&&Number.isInteger(coin.vout)&&coin.vout>=0&&coin.vout<=4294967295,'Invalid outpoint');
    check(Number.isSafeInteger(coin.value_sats)&&coin.value_sats>0&&coin.value_sats<=MAX_MONEY&&scriptType(normalized.script)==='P2WPKH','Invalid P2WPKH UTXO');
    const key=normalized.txid+':'+coin.vout;check(!seen.has(key),'Duplicate UTXO');seen.add(key);
    return normalized;
  }).sort((a,b)=>strategy==='largest'?b.value_sats-a.value_sats:a.value_sats-b.value_sats);
  const selected=[];let sum=0,fee,change,vsize;
  for(const coin of sorted){
    selected.push(coin);sum+=coin.value_sats;check(sum<=MAX_MONEY,'Sum exceeds Bitcoin money range');
    const one=11+69*selected.length+31,two=one+31;
    if(sum-amount<one*rate)continue;
    if(sum-amount>=two*rate+294){vsize=two;fee=two*rate;change=sum-amount-fee;}
    else{vsize=one;fee=sum-amount;change=0;}
    break;
  }
  check(fee!==undefined,'Insufficient funds');
  const tx={version:2,locktime:0,inputs:selected.map(c=>({...c,script:'',sequence:4294967293})),outputs:[{value_sats:amount,script:destination}]};
  if(change)tx.outputs.push({value_sats:change,script:changeScript});
  const unsigned=serializeStripped(tx);
  const data=[fromHex('70736274ff'),pair(0,unsigned),[0]];
  for(const coin of selected)data.push(pair(1,serializeOutput(coin)),[0]);
  for(const _ of tx.outputs)data.push([0]);
  return {selected_utxos:selected.length,fee_sats:fee,change_sats:change,estimated_vsize:vsize,unsigned_tx:hex(unsigned),psbt:toBase64(joinParts(data)),selected};
}
export function feeBump(fee,parent,rate,child,replacement) {
  check([fee,parent,rate,child,replacement].every(Number.isSafeInteger)&&fee>=0&&fee<=MAX_MONEY&&[parent,child,replacement].every(v=>v>0&&v<=1000000)&&rate>0&&rate<=100000,'Invalid fee planning inputs');
  return {cpfp_child_fee_sats:Math.max(child,(parent+child)*rate-fee),rbf_replacement_fee_sats:Math.max(fee+replacement,rate*replacement),assumed_min_relay_sat_vb:1};
}
