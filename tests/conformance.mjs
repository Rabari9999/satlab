import assert from 'node:assert/strict';
import {execFileSync, spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {readInspectionFile} from '../docs/inspection-file.mjs';
import {GENESIS,DEMO_COINS,DEMO_SCRIPT,CHANGE_SCRIPT,parseTransaction,parsePsbt,planPayment,feeBump,scriptType} from '../docs/bitcoin.mjs';
const cli=process.argv[2]||'./build/satlab';
const native=(...args)=>JSON.parse(execFileSync(cli,args,{encoding:'utf8'}));
const genesis=await parseTransaction(GENESIS);
const hexFile=await readInspectionFile(new Blob([GENESIS.slice(0,20)+'\n'+GENESIS.slice(20)]));
assert.deepEqual(hexFile,{format:'tx',serialized:GENESIS});
assert.deepEqual(genesis,native('inspect',GENESIS));
assert.equal(genesis.txid,'4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b');
const segwit='02000000000101'+'1'.repeat(64)+'0000000000fdffffff010100000000000000015101015100000000';
assert.deepEqual(await parseTransaction(segwit),native('inspect',segwit));
assert.equal(scriptType('76a914'+'a'.repeat(40)+'88ac'),'P2PKH');
assert.equal(scriptType('a914'+'a'.repeat(40)+'87'),'P2SH');
for (const strategy of ['largest','smallest']) {
  const plan=planPayment(DEMO_COINS,50000,5,DEMO_SCRIPT,CHANGE_SCRIPT,strategy);
  const fromCli=native('plan',strategy,'50000','5',DEMO_SCRIPT,CHANGE_SCRIPT,...DEMO_COINS.map(c=>[c.txid,c.vout,c.value_sats,c.script].join(':')));
  const {selected,...portable}=plan;
  assert.deepEqual(portable,fromCli);
  assert.deepEqual(await parsePsbt(plan.psbt),native('psbt',fromCli.psbt));
  for (const contents of [Buffer.from(plan.psbt,'base64'), plan.psbt+'\n']) {
    assert.deepEqual(await readInspectionFile(new Blob([contents])),{format:'psbt',serialized:plan.psbt});
  }
}
await assert.rejects(readInspectionFile(new Blob(['not a transaction'])),/Use transaction hex/);
await assert.rejects(readInspectionFile(new Blob([new Uint8Array(6_000_001)])),/no larger/);
const batchPsbt = planPayment(DEMO_COINS,50000,5,DEMO_SCRIPT,CHANGE_SCRIPT).psbt;
const batch = spawnSync(cli, ['batch'], {
  input: ['tx '+GENESIS+'\r', '', 'psbt !!!!', 'invalid', 'x'.repeat(6_000_009), 'psbt '+batchPsbt].join('\n'),
  encoding:'utf8',
});
assert.equal(batch.status,1);
assert.deepEqual(batch.stdout.trim().split('\n').map(JSON.parse), [
  {line:1,format:'tx',result:genesis},
  {line:3,error:'invalid_psbt'},
  {line:4,error:'expected_tx_or_psbt_record'},
  {line:5,error:'record_too_long'},
  {line:6,format:'psbt',result:native('psbt',batchPsbt)},
]);
const validBatch = spawnSync(cli, ['batch'], {input:'tx '+GENESIS,encoding:'utf8'});
assert.equal(validBatch.status,0);
assert.deepEqual(JSON.parse(validBatch.stdout).result,genesis);
assert.deepEqual(feeBump(200,200,10,110,200),native('fee-bump','200','200','10','110','200'));
await assert.rejects(parseTransaction(GENESIS.slice(0,-2)),/Truncated/);
assert.throws(()=>planPayment(DEMO_COINS,200000,5,DEMO_SCRIPT,CHANGE_SCRIPT),/Insufficient/);
assert.throws(()=>planPayment([DEMO_COINS[0],DEMO_COINS[0]],50000,5,DEMO_SCRIPT,CHANGE_SCRIPT),/Duplicate/);
if (process.argv[3]) {
  const report = JSON.parse(readFileSync(process.argv[3], 'utf8'));
  assert.equal(report.network, 'regtest');
  assert.equal(report.transactions.length, 3);
  for (const fixture of report.transactions) {
    const transaction = await parseTransaction(fixture.hex);
    for (const key of ['txid', 'wtxid', 'weight', 'vsize']) assert.equal(transaction[key], fixture[key]);
    assert.deepEqual(transaction, native('inspect', fixture.hex));
    assert.equal((await parsePsbt(fixture.unsigned_psbt)).fee_sats, fixture.fee_sats);
  }
}
console.log('Native/browser conformance checks passed');
