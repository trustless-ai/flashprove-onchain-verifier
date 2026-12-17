const {JsonRpcProvider,Interface,formatEther,parseEther}=require('../site/node_modules/ethers')
const r=require('./mainnet-receipts.json'),f=require('../evidence/fixture.json'),c=require('./mainnet-call.json')
const assert=require('node:assert/strict')
const p=new JsonRpcProvider(r.endpoint)
const iface=new Interface(['function verify(bytes32,bytes32,bytes32,bytes32,bytes) returns (bool,bytes32)'])
async function check(){
  assert.equal((await p.getNetwork()).chainId,2404n)
  const [deploy,,changed]=r.transactions
  const balance=await p.getBalance(r.from,changed.block)
  const start=await p.getBalance(r.from,deploy.block-1)
  const data=iface.encodeFunctionData('verify',[changed.task,c.agent,f.input,f.output,f.bundle])
  const checks=[]
  for(const [name,input,expected] of [['original replay',c.cases[0].data,false],['changed output',c.cases[1].data,false],['corrected same task',data,true]]){
    const request={to:r.address,from:r.from,data:input,gas:'0xb71b0'}
    const result=await p.send('eth_call',[request,changed.receipt.blockNumber])
    const valid=iface.decodeFunctionResult('verify',result)[0]
    assert.equal(valid,expected)
    checks.push({name,request,result,valid})
  }
  const block=await p.getBlock(changed.block)
  assert.equal(block.hash,changed.receipt.blockHash)
  const report={chainId:r.chainId,blockNumber:changed.block,blockHash:block.hash,method:'eth_call',persistent:false,checks}
  console.log(checks.map(t=>[t.name,t.valid]),formatEther(start),formatEther(balance),formatEther(start-balance))
  assert(start-balance<=parseEther('0.036'))
  assert.deepEqual(report,require('./mainnet-checks.json'))

}
check().catch(e=>{console.error(e.message.slice(0,360));process.exitCode=1})
