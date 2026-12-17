// Rebuild the full-size deployment and check its public records without a signer.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const dep = require('node:module').createRequire(path.resolve(__dirname, '../site/package.json'));
const { Interface, id, getCreateAddress, hexlify, keccak256, toBeHex, AbiCoder } = dep('ethers');
const run = path.resolve(__dirname,'../../../docs/runs/2026-12-12-gpu-a100-fullsize');
const f = require(path.join(run,'summary.json'));
const key = require('../../../config/vkey.fullsize.json');
assert.equal(f.vkey, key.sp1.vkey_bytes32);
assert.equal(f.elf_sha256, key.program.elf_sha256);
const blob = name => hexlify(fs.readFileSync(path.join(run,name)));
const bundle = blob('bundle.bin');
const abi = AbiCoder.defaultAbiCoder();
assert.equal(abi.encode(['bytes','bytes'],[blob('public_values.bin'),blob('proof.bytes')]),bundle);
const source = 'examples/ExampleAgentVerifier.sol';
const sources = {};
for (const name of [source,'interfaces/IAgentVerifier.sol','interfaces/IERC165.sol',
                    'interfaces/IProofVerifier.sol','libraries/FlashProvePublicValues.sol']) {
  sources[name] = {content:fs.readFileSync(path.resolve(__dirname,'../../../contracts/src',name),'utf8')};
}
const settings = {optimizer:{enabled:true,runs:200},viaIR:true,evmVersion:'paris',
  outputSelection:{'*':{'*':['abi','evm.bytecode.object']}}};
const build = JSON.parse(dep('solc').compile(JSON.stringify({language:'Solidity',sources,settings})));
for (const issue of build.errors || []) if (issue.severity==='error') throw Error(issue.formattedMessage);
const app = build.contracts[source].ExampleAgentVerifier;
const iface = new Interface(app.abi);
const agent = id('FlashProve/HARBOR/fullsize/agent/v1');
const cases = ['original','changedOutput'].map((name,index) => {
  const task = id('FlashProve/HARBOR/fullsize/'+name+'/v1');
  const output = index ? toBeHex(BigInt(f.output_hash)^1n,32) : f.output_hash;
  const data = iface.encodeFunctionData('verify',[task,agent,f.input_digest,output,bundle]);
  return {name,task,output,data};
});

function network(chainId) {
  assert([400,2404].includes(chainId));
  const prior = require(chainId===2404 ? './mainnet-receipts.json' : './me-receipts.json');
  const {from,adapter,sp1,endpoint} = prior;
  const address = getCreateAddress({from,nonce:3});
  const init = iface.encodeDeploy([adapter,f.vkey,f.commitment_id,2,true,[agent]]);
  const creation = '0x'+app.evm.bytecode.object+init.slice(2);
  const plan = [{data:creation},...cases.map(c=>({to:address,data:c.data}))];
  async function rpc(method,...params) {
    const res = await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),signal:AbortSignal.timeout(30000)});
    if(!res.ok) throw Error(method+' HTTP '+res.status);
    const body = await res.json();
    if(body.error) throw Error(method+': '+body.error.message);
    return body.result;
  }
  async function view(method,args=[],block='latest') {
    const out=await rpc('eth_call',{to:address,data:iface.encodeFunctionData(method,args)},block);
    return iface.decodeFunctionResult(method,out)[0];
  }
  async function preflight() {
    assert.equal(Number(await rpc('eth_chainId')),chainId);
    for(const addr of [adapter,sp1]) {
      assert.equal(keccak256(await rpc('eth_getCode',addr,'latest')),prior.runtimeHashes[addr]);
    }
    const estimate=Number(await rpc('eth_estimateGas',{from,data:creation}));
    console.log(chainId,address,'creation estimate',estimate);
    return estimate;
  }
  async function inspect(index,hash) {
    const [receipt,tx]=await Promise.all([rpc('eth_getTransactionReceipt',hash),rpc('eth_getTransactionByHash',hash)]);
    assert(receipt && tx,'Missing transaction '+hash);
    assert.equal(receipt.transactionHash,hash);
    assert.equal(tx.hash,hash);
    assert.equal(tx.blockHash,receipt.blockHash);
    assert.equal(tx.from.toLowerCase(),from.toLowerCase());
    assert.equal(Number(tx.nonce),index+3);
    assert.equal(BigInt(tx.value),0n);
    assert.equal(tx.input,plan[index].data);
    assert.equal(tx.to?.toLowerCase(),plan[index].to?.toLowerCase());
    assert.equal(Number(receipt.status),1);
    const block = await rpc('eth_getBlockByNumber',receipt.blockNumber,false);
    assert.equal(block.hash,receipt.blockHash);
    const item={hash,block:Number(block.number),gasUsed:Number(receipt.gasUsed),receipt};
    if(index===0) {
      assert.equal(receipt.contractAddress.toLowerCase(),address.toLowerCase());
      const code=await rpc('eth_getCode',address,block.number);
      assert(code.length>4);
      item.runtimeHash=keccak256(code);
      for(const [method,want] of [['verifier',adapter],['metadata',f.vkey],['commitmentId',f.commitment_id],
          ['acceptedVerdicts',2n],['requireStatusZero',true],['authorizedAgents',true]]) {
        assert.equal(await view(method,method==='authorizedAgents'?[agent]:[],block.number),want);
      }
    } else {
      const c=cases[index-1];
      const logs=receipt.logs.filter(l=>l.address.toLowerCase()===address.toLowerCase());
      assert.equal(logs.length,1);
      const event=iface.parseLog(logs[0]);
      assert.equal(event.name,'VerificationCompleted');
      const e=event.args;
      assert.equal(e.valid,index===1);
      assert.equal(e.taskId,c.task);
      assert.equal(e.agentId,agent);
      assert.equal(e.inputHash,f.input_digest);
      assert.equal(e.outputHash,c.output);
      assert.equal(e.timestamp,BigInt(block.timestamp));
      assert.equal(e.instanceId,address.toLowerCase());
      assert.equal(e.chainId,abi.encode(['uint256'],[chainId]));
      assert.equal(e.agentProofProfile,await view('agentProofProfile',[],block.number));
      const used=await view('usedTasks',[c.task],block.number);
      assert.equal(used,e.valid);
      Object.assign(item,{name:c.name,task:c.task,output:c.output,valid:e.valid,used,digest:e.verificationDigest});
    }
    console.log(chainId,item.block,hash,item.valid??address,item.gasUsed);
    return item;
  }
  async function controls(block) {
    const corrected=iface.encodeFunctionData('verify',[cases[1].task,agent,f.input_digest,f.output_hash,bundle]);
    const results=[];
    for(const [data,want] of [[cases[0].data,false],[cases[1].data,false],[corrected,true]]) {
      const raw=await rpc('eth_call',{from,to:address,data,gas:'0xb71b0'},block);
      assert.equal(iface.decodeFunctionResult('verify',raw)[0],want);
      results.push(raw);
    }
    return results;
  }
  const record={chainId,endpoint,from,address,adapter,sp1,agent,programKey:f.vkey,commitment:f.commitment_id,
    input:f.input_digest,bundleHash:keccak256(bundle),transactions:[]};
  return {plan,record,preflight,rpc,inspect,controls,iface};
}
module.exports=network;
if(require.main===module) (async()=>{
  const chain=Number(process.argv[2]||2404);
  const {record,preflight,inspect,controls}=network(chain);
  await preflight();
  if(process.argv.includes('--estimate')) return;
  const saved=require('./fullsize-'+chain+'.json');
  for(let i=0;i<3;i++) record.transactions.push(await inspect(i,saved.transactions[i].hash));
  record.readOnlyControls=await controls(record.transactions[2].receipt.blockNumber);
  assert.deepEqual(record,saved);
  console.log('Receipts, application policy, replay and correction checks passed.');
})().catch(e=>{console.error(e.message.slice(0,450));process.exitCode=1});
