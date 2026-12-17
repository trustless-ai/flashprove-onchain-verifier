// Compare the latest full-size fixture locally and on ME Hub. No signing.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const dep = require('node:module').createRequire(path.resolve(__dirname, '../site/package.json'));
const { AbiCoder, Interface, hexlify, toBeHex, keccak256 } = dep('ethers');
const run = path.resolve(__dirname, '../../../docs/runs/2026-12-12-gpu-a100-fullsize');
const summary = require(path.join(run, 'summary.json'));
const fixture = require('../evidence/fixture.json');
const network = require('./mainnet-receipts.json');
const abi = AbiCoder.defaultAbiCoder();
const iface = new Interface(['function verify(bytes32,bytes32,bytes,bytes) view returns (bool)']);
const read = name => hexlify(fs.readFileSync(path.join(run, name)));
const proof = read('proof.bytes');
const pv = read('public_values.bin');
const bundle = read('bundle.bin');
const flip = hex => toBeHex(BigInt(hex) ^ 1n, (hex.length - 2) / 2);
assert.equal(abi.encode(['bytes','bytes'], [pv,proof]), bundle);
assert.notEqual(summary.commitment_id, fixture.commitment);
assert.notEqual(summary.vkey, fixture.programKey);

async function main() {
  const { createEVM } = await import(dep.resolve('@ethereumjs/evm'));
  const { Common, Mainnet, Hardfork } = await import(dep.resolve('@ethereumjs/common'));
  const { SimpleStateManager } = await import(dep.resolve('@ethereumjs/statemanager'));
  const cases = [
    ['original',summary.output_hash,bundle,true],
    ['changedOutput',flip(summary.output_hash),bundle,false],
    ['changedProof',summary.output_hash,abi.encode(['bytes','bytes'],[pv,flip(proof)]),false],
  ];
  const offline = process.argv.includes('--offline');
  async function rpc(method,...params) {
    const res = await fetch(network.endpoint,{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),signal:AbortSignal.timeout(30000)});
    const body = await res.json();
    if (body.error) throw Error(body.error.message);
    return body.result;
  }
  const block = network.transactions[2].receipt;
  if (!offline) {
    assert.equal(Number(await rpc('eth_chainId')),2404);
    assert.equal((await rpc('eth_getBlockByNumber',block.blockNumber,false)).hash,block.blockHash);
    assert.equal(keccak256(await rpc('eth_getCode',network.adapter,block.blockNumber)),network.runtimeHashes[network.adapter]);
  }
  for (const [name,output,data,expected] of cases) {
    const args = [summary.input_digest,output,summary.vkey,data];
    const init = fixture.creation + abi.encode(['bytes32','bytes32','bytes32','bytes','bytes'],
      [...args,fixture.sp1Creation]).slice(2);
    const evm = await createEVM({common:new Common({chain:Mainnet,hardfork:Hardfork.Shanghai}),
      stateManager:new SimpleStateManager()});
    const {execResult} = await evm.runCall({data:Buffer.from(init.slice(2),'hex'),gasLimit:10000000n});
    assert.ifError(execResult.exceptionError);
    const word = abi.encode(['bool'],[expected]);
    assert.equal(hexlify(execResult.returnValue),word);
    if (!offline) {
      const call = {to:network.adapter,data:iface.encodeFunctionData('verify',args)};
      assert.equal(await rpc('eth_call',call,block.blockNumber),word);
    }
    console.log(name,expected,offline?'local':'local + ME Hub adapter at '+Number(block.blockNumber));
  }
}
main().catch(err=>{console.error(err.message);process.exitCode=1});
