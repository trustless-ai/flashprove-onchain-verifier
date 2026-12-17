// Node 20+. Read-only verification.
const fs = require('node:fs'), path = require('node:path'), assert = require('node:assert/strict');
const dep = require('node:module').createRequire(path.resolve(__dirname,'../site/package.json'));
const {Interface,AbiCoder,id,keccak256,getCreateAddress,toQuantity} = dep('ethers');
const f = require('../evidence/fixture.json');
const read = file => fs.readFileSync(path.join(__dirname,file),'utf8');
const mode = process.argv[2] || '--replay';
assert(['--main-replay','--main-audit','--audit','--replay','--latest'].includes(mode));
const mainnet=mode.startsWith('--main-');
const audit=mode==='--audit'||mode==='--main-audit';
const endpoint = mainnet ? "https://hub-json-rpc.me-network.me" : audit ? (process.env.ME_EVM_RPC || 'https://beta-hub-8545.explorer-testnet.me') : 'https://beta-hub-8545.explorer-testnet.me';
const sender = mainnet ? '0x5d315b6949A7af2a242cEe8415504Ac53Be9C8A1' : '0x2DC8d7FF56644AD949b1774a641Ed3280960555c';
const abi = AbiCoder.defaultAbiCoder();
async function rpc(method,...params) {
  const response = await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),signal:AbortSignal.timeout(45000)});
  const body = await response.json();
  if (body.error) throw Error(method+' '+JSON.stringify(body.error).slice(0,450));
  return body.result;
}
function compile() {
  const src = require('../evidence/compiler-input.json');
  for (const [key,source] of Object.entries(src.sources)) {
    if (key.startsWith('flashprove/')) {
      const file = key.replace('flashprove/', '../../../contracts/src/');
      assert.equal(source.content,read(file),'Pinned source mismatch: '+key);
    }
  }
  for (const [key,file] of Object.entries({'Harbor.sol':'Harbor.sol',
      'flashprove/examples/ExampleAgentVerifier.sol':'../../../contracts/src/examples/ExampleAgentVerifier.sol',
      'flashprove/interfaces/IAgentVerifier.sol':'../../../contracts/src/interfaces/IAgentVerifier.sol'}))
    src.sources[key]={content:read(file)};
  src.settings.outputSelection={'*':{'*':['abi','evm.bytecode.object']}};
  const out = JSON.parse(dep('solc').compile(JSON.stringify(src)));
  for (const e of out.errors||[]) if(e.severity==='error') throw Error(e.formattedMessage);
  return out.contracts['Harbor.sol'];
}
const {HarborVerifier:app,Rehearsal:test}=compile();
const iface=new Interface(app.abi);
const init=(c,args)=>'0x'+c.evm.bytecode.object+new Interface(c.abi).encodeDeploy(args).slice(2);
const agent=id('FlashProve/HARBOR/demo-agent/v1');
const creation=init(app,[f.sp1Creation,f.programKey,f.commitment,agent]);
const cases=['original','changedOutput'].map((name,i)=>{
  const task=id('FlashProve/HARBOR/'+name+'/v1'), output=i?f.changedOutput:f.output;
  return {name,task,output,data:iface.encodeFunctionData('verify',[task,agent,f.input,output,f.bundle])};
});
assert.equal(BigInt(f.output)^BigInt(f.changedOutput),1n);
const request={data:init(test,[creation,...cases.map(c=>c.data)]),gas:toQuantity(12000000)};
const labels=['original','changedOutput','originalUsed','changedUsed','replayOriginal','correctedRetry'];
async function main(){
  const chainId=Number(await rpc('eth_chainId'));
  assert.equal(chainId,mainnet?2404:400);
  if(audit) return auditReceipts(chainId);
  const file=mainnet?'mainnet-call.json':'me-call.json';
  const old=mode.endsWith('replay')?JSON.parse(read(file)):null;
  if(old) assert.deepEqual(old.request,request);
  const block=await rpc('eth_getBlockByNumber',old?old.block:'latest',false);
  assert(block,'Use --latest if historical state is unavailable');
  if(old) assert.equal(block.hash,old.blockHash);
  const result=await rpc('eth_call',request,block.number);
  const values=Array.from(abi.decode(['bool[6]'],result)[0]);
  assert.deepEqual(values,[true,false,true,false,false,true]);
  if(old) assert.equal(result,old.result);
  const checks=Object.fromEntries(labels.map((k,i)=>[k,values[i]]));
  console.log(chainId,Number(block.number),block.hash,checks);
}
main().catch(e=>{console.error(e.message.slice(0,600));process.exitCode=1});

async function auditReceipts(chainId) {
  const from=sender;
  const address=getCreateAddress({from,nonce:0});
  const sp1=getCreateAddress({from:address,nonce:1});
  const adapter=getCreateAddress({from:address,nonce:2});
  const plan=[{data:creation},...cases.map(c=>({to:address,data:c.data}))];
  const report={chainId,endpoint,from,address,adapter,sp1,transactions:[]};
  const recorded=JSON.parse(read(mainnet?"mainnet-receipts.json":"me-receipts.json"));
  async function view(method,args=[],block='latest') {
    const result=await rpc('eth_call',{to:address,data:iface.encodeFunctionData(method,args)},block);
    return iface.decodeFunctionResult(method,result)[0];
  }
  for (const [nonce,step] of plan.entries()) {
    const hash=recorded.transactions[nonce].hash;
    const receipt=await rpc('eth_getTransactionReceipt',hash);
    assert(receipt,'Missing receipt: '+hash);
    assert.equal(receipt.transactionHash,hash);
    assert.equal(Number(receipt.status),1);
    const block=await rpc('eth_getBlockByNumber',receipt.blockNumber,false);
    assert.equal(block.hash,receipt.blockHash);
    const tx=await rpc('eth_getTransactionByHash',hash);
    assert.equal(tx.hash,hash);
    assert.equal(tx.blockHash,block.hash);
    assert.equal(tx.input,step.data);
    assert.equal(tx.from.toLowerCase(),from.toLowerCase());
    assert.equal(BigInt(tx.value),0n);
    assert.equal(Number(tx.nonce),nonce);
    assert.equal(tx.to?.toLowerCase(),step.to?.toLowerCase());
    const item={hash,block:Number(block.number),gasUsed:Number(receipt.gasUsed),receipt};
    if(nonce===0) {
      assert.equal(receipt.contractAddress.toLowerCase(),address.toLowerCase());
      report.runtimeHashes={};
      for(const addr of [address,adapter,sp1]){
        const code=await rpc('eth_getCode',addr,'latest');
        assert(code.length>4);
        report.runtimeHashes[addr]=keccak256(code);
      }
      assert.equal(await view('verifier'),adapter);
      const linked=await rpc('eth_call',{to:adapter,data:id('sp1Verifier()').slice(0,10)},'latest');
      assert.equal(abi.decode(['address'],linked)[0],sp1);
      assert.equal(await view('metadata'),f.programKey);
      assert.equal(await view('commitmentId'),f.commitment);
      assert.equal(await view('authorizedAgents',[agent]),true);
      assert.equal(await view('acceptedVerdicts'),2n);
      assert.equal(await view('requireStatusZero'),true);
    } else {
      const c=cases[nonce-1];
      const logs=receipt.logs.filter(l=>l.address.toLowerCase()===address.toLowerCase());
      assert.equal(logs.length,1);
      const event=iface.parseLog(logs[0]);
      assert.equal(event.name,'VerificationCompleted');
      const e=event.args;
      assert.equal(e.valid,nonce===1);
      assert.equal(e.taskId,c.task);
      assert.equal(e.agentId,agent);
      assert.equal(e.outputHash,c.output);
      assert.equal(e.inputHash,f.input);
      assert.equal(e.agentProofProfile,await view('agentProofProfile'));
      assert.equal(e.timestamp,BigInt(block.timestamp));
      assert.equal(e.instanceId,address.toLowerCase());
      assert.equal(e.chainId,abi.encode(['uint256'],[chainId]));
      const used=await view('usedTasks',[c.task],receipt.blockNumber);
      assert.equal(used,e.valid);
      Object.assign(item,{name:c.name,task:c.task,valid:e.valid,used,output:c.output,digest:e.verificationDigest});
    }
    report.transactions.push(item);
    console.log(hash,item.block,item.gasUsed,item.valid??address);
  }
  if(audit) {
    assert.deepEqual(report.runtimeHashes,recorded.runtimeHashes);
    for (const [i,t] of report.transactions.entries()) {
      const old=recorded.transactions[i];
      assert.equal(t.receipt.blockHash,old.receipt.blockHash);
      assert.equal(t.gasUsed,old.gasUsed);
      assert.equal(t.digest,old.digest);
      assert.equal(t.valid,old.valid);
      assert.equal(t.used,old.used);
    }
    console.log('Verified all three receipts and runtime hashes at',endpoint);
    return;
  }
}
