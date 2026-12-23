import {GENESIS,DEMO_COINS,DEMO_SCRIPT,CHANGE_SCRIPT,parseTransaction,parsePsbt,planPayment,feeBump} from './bitcoin.mjs';
import {readInspectionFile} from './inspection-file.mjs';
const byId=id=>document.getElementById(id);
const fmt=n=>Number(n).toLocaleString('en-US');
const escape=text=>String(text).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const metric=(label,value,accent=false)=>'<div class="metric"><span>'+escape(label)+'</span><strong class="'+(accent?'accent ':'')+(String(value).length>10?'long':'')+'">'+escape(value)+'</strong></div>';
const hash=(label,value)=>'<div class="hash"><small>'+escape(label)+'</small><code>'+escape(value)+'</code></div>';
const item=(label,title,content,details='')=>'<div class="item"><div class="row"><span class="label">'+escape(label)+'</span><strong>'+escape(title)+'</strong></div><code>'+escape(content)+'</code>'+details+'</div>';
let inspectionVersion=0, decodedInspection=null;
function resetInspection(){
  decodedInspection=null;
  byId('download-inspection').disabled=true;
  byId('inspect-error').textContent='';
  return ++inspectionVersion;
}
function inspectionError(error){
  byId('inspect-error').textContent=error.message;
  byId('tx-result').textContent='No valid transaction to display.';
}
function renderTransaction(tx,psbt){
  const outputTotal=tx.outputs.reduce((n,o)=>n+o.value_sats,0);
  const metrics=[metric('Type',tx.segwit?'SegWit':'Legacy'),metric('Virtual size',fmt(tx.vsize)+' vB'),metric('Weight',fmt(tx.weight)+' WU'),metric('Inputs',tx.inputs.length),metric('Outputs',tx.outputs.length),metric('Output sats',fmt(outputTotal),true)];
  if(psbt)metrics.push(metric('Fee sats',psbt.fee_sats===null?'Unknown':fmt(psbt.fee_sats),true));
  let content='<div class="metrics">'+metrics.join('')+'</div>'+hash('TXID',tx.txid);
  if(tx.segwit)content+=hash('WTXID',tx.wtxid);
  content+='<p class="small">Version '+tx.version+' · Locktime '+tx.locktime+' · '+tx.size+' serialized bytes</p><p class="group-title">Inputs</p>';
  for(const [index,input] of tx.inputs.entries()){
    const coinbase=/^0+$/.test(input.txid)&&input.vout===4294967295;
    const amount=psbt?.prevouts[index]?.value_sats;
    const witness=input.witness.map((w,i)=>hash('Witness '+i,w)).join('');
    const details='<details><summary>Script, sequence & witness</summary>'+hash('Sequence','0x'+input.sequence.toString(16))+hash('ScriptSig',input.script||'(empty)')+witness+'</details>';
    content+=item('IN '+index,coinbase?'Coinbase':amount===undefined?'Outpoint':fmt(amount)+' sats',input.txid+':'+input.vout,details);
  }
  content+='<p class="group-title">Outputs</p>';
  for(const [index,out] of tx.outputs.entries())content+=item('OUT '+index+' · '+out.type,fmt(out.value_sats)+' sats',out.script);
  content+='<div class="notice"><strong>Structural decoding complete</strong><p>Signature validity, ownership, confirmation and network acceptance require independent verification against a Bitcoin node.</p></div>';
  byId('tx-result').innerHTML=content;
}
async function decode(){
  const version=resetInspection();
  try{
    const raw=byId('raw').value;
    const psbt=byId('format').value==='psbt'?await parsePsbt(raw):null;
    const transaction=psbt?.transaction ?? await parseTransaction(raw);
    if(version!==inspectionVersion)return;
    renderTransaction(transaction,psbt);
    decodedInspection={transaction,document:psbt ?? transaction};
    byId('download-inspection').disabled=false;
  }catch(error){if(version===inspectionVersion)inspectionError(error);}
}
byId('inspect-file').onchange=async ({target})=>{
  const [file]=target.files;
  target.value='';
  if(!file)return;
  const version=resetInspection();
  try {
    const {format,serialized}=await readInspectionFile(file);
    if(version!==inspectionVersion)return;
    byId('format').value=format;
    byId('raw').value=serialized;
    byId('example-note').textContent='Opened locally: '+file.name;
    await decode();
  } catch(error){if(version===inspectionVersion)inspectionError(error);}
};
byId('download-inspection').onclick=()=>{
  if(!decodedInspection)return;
  const {transaction,document:result}=decodedInspection;
  const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)+'\n'],{type:'application/json'}));
  const link=document.createElement('a');
  link.href=url;
  link.download=transaction.txid+'.json';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
};
byId('raw').addEventListener('input',()=>{resetInspection();byId('tx-result').textContent='Analyze the updated input to see its decoded data.';});
function loadExample(){
  if(byId('format').value==='psbt'){
    byId('raw').value=planPayment(DEMO_COINS,50000,5,DEMO_SCRIPT,CHANGE_SCRIPT).psbt;
    byId('example-note').textContent='Example: unsigned PSBT using synthetic P2WPKH UTXOs.';
  }else{byId('raw').value=GENESIS;byId('example-note').textContent='Example: Bitcoin’s genesis coinbase transaction (block 0).';}
  decode();
}
function resetPlanner(){
  byId('coins').value=JSON.stringify(DEMO_COINS,null,2);byId('destination').value=DEMO_SCRIPT;byId('change-script').value=CHANGE_SCRIPT;byId('amount').value=50000;byId('rate').value=5;byId('strategy').value='largest';buildPlan();
}
function buildPlan(){
  byId('plan-error').textContent='';
  try{
    const p=planPayment(JSON.parse(byId('coins').value),Number(byId('amount').value),Number(byId('rate').value),byId('destination').value,byId('change-script').value,byId('strategy').value);
    byId('plan-result').innerHTML='<div class="metrics">'+[metric('Inputs selected',p.selected_utxos),metric('Estimated vsize',p.estimated_vsize+' vB'),metric('Fee sats',fmt(p.fee_sats),true),metric('Payment sats',fmt(Number(byId('amount').value))),metric('Change sats',fmt(p.change_sats)),metric('Effective sat/vB',(p.fee_sats/p.estimated_vsize).toFixed(2))].join('')+'</div><p class="group-title">Selected UTXOs</p>'+p.selected.map(c=>item('P2WPKH',fmt(c.value_sats)+' sats',c.txid+':'+c.vout)).join('')+'<p class="group-title">Unsigned PSBT v0</p>'+hash('BASE64',p.psbt)+'<div class="button-row"><button id="copy-psbt" class="secondary">Copy PSBT</button><button id="inspect-psbt" class="secondary">Inspect PSBT</button></div><div class="notice"><strong>Review before signing</strong><p>Input amounts are supplied by the caller. Check every UTXO and destination against the intended wallet and node.</p></div>';
    byId('copy-psbt').onclick=async()=>{try{await navigator.clipboard.writeText(p.psbt);byId('copy-psbt').textContent='Copied';}catch{byId('copy-psbt').textContent='Select the Base64 text to copy';}};
    byId('inspect-psbt').onclick=()=>{selectTab('inspect');byId('format').value='psbt';byId('raw').value=p.psbt;byId('example-note').textContent='Unsigned payment exported from planner.';decode();};
  }catch(e){byId('plan-error').textContent=e.message;byId('plan-result').textContent='No valid plan to display.';}
}
function compareFees(){
  byId('fee-error').textContent='';
  try{
    const fee=Number(byId('parentFee').value),parent=Number(byId('parentSize').value),rate=Number(byId('target').value),child=Number(byId('childSize').value),replacement=Number(byId('replaceSize').value);
    const f=feeBump(fee,parent,rate,child,replacement);
    byId('fee-result').innerHTML='<div class="metrics">'+[metric('Current sat/vB',(fee/parent).toFixed(2)),metric('Target sat/vB',rate),metric('Parent fee',fmt(fee)+' sats')].join('')+'</div>'+item('RBF','Replacement fee: '+fmt(f.rbf_replacement_fee_sats)+' sats','Additional fee: '+fmt(f.rbf_replacement_fee_sats-fee)+' sats')+item('CPFP','Child fee: '+fmt(f.cpfp_child_fee_sats)+' sats','Parent + child package fee: '+fmt(fee+f.cpfp_child_fee_sats)+' sats');
  }catch(e){byId('fee-error').textContent=e.message;byId('fee-result').textContent='No valid estimate to display.';}
}
function selectTab(name){document.querySelectorAll('.tab').forEach(t=>{const selected=t.dataset.tab===name;t.classList.toggle('active',selected);t.setAttribute('aria-pressed',String(selected));});document.querySelectorAll('.workspace').forEach(panel=>panel.classList.toggle('hidden',panel.id!==name));}
async function showRegtest(){
  const transactions = byId('regtest-transactions');
  if (transactions.dataset.loaded) return;
  transactions.dataset.loaded = 'true';
  try {
    const response = await fetch('./regtest.json');
    if (!response.ok) throw Error('Could not load the report');
    const report = await response.json();
    transactions.replaceChildren();
    for (const tx of report.transactions) {
      const card = document.createElement('div');
      card.className = 'item';
      const title = document.createElement('strong');
      title.textContent = tx.role;
      const summary = document.createElement('p');
      summary.textContent = fmt(tx.fee_sats) + ' sats · ' + fmt(tx.vsize) + ' vB';
      const inspect = document.createElement('button');
      inspect.className = 'secondary';
      inspect.textContent = 'Inspect transaction';
      inspect.onclick = () => {
        selectTab('inspect');
        byId('format').value = 'tx';
        byId('raw').value = tx.hex;
        byId('example-note').textContent = tx.role + ' · Bitcoin Core regtest';
        decode();
        byId('decode').focus();
      };
      card.append(title, summary, inspect);
      transactions.append(card);
    }
    const checks = byId('regtest-checks');
    const summary = document.createElement('p');
    summary.textContent = report.bitcoin_core + ' · Block ' + report.block.height + ' · ' + report.checks.length + ' passed checks';
    const list = document.createElement('ul');
    for (const check of report.checks) {
      const line = document.createElement('li');
      line.textContent = check;
      list.append(line);
    }
    checks.replaceChildren(summary, list);
  } catch (error) {
    delete transactions.dataset.loaded;
    transactions.textContent = error.message;
  }
}
document.querySelectorAll('.tab').forEach(tab => tab.addEventListener('click', () => {
  selectTab(tab.dataset.tab);
  if (tab.dataset.tab === 'regtest') showRegtest();
}));
byId('decode').onclick=decode;byId('example').onclick=loadExample;byId('format').onchange=()=>{resetInspection();byId('raw').value='';byId('tx-result').textContent='';byId('example-note').textContent='Paste data, open a file, or load an example.';};
byId('plan').onclick=buildPlan;byId('sample-coins').onclick=resetPlanner;byId('calculate').onclick=compareFees;selectTab('inspect');loadExample();resetPlanner();compareFees();
