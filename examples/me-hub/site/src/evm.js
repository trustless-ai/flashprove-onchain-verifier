import { createEVM } from '@ethereumjs/evm';
import { Common, Mainnet, Hardfork } from '@ethereumjs/common';
import { SimpleStateManager } from '@ethereumjs/statemanager';
import { hexToBytes, bytesToHex } from '@ethereumjs/util';
import { AbiCoder } from 'ethers';
import fixture from '../dist/files/fixture.json';
const abi=AbiCoder.defaultAbiCoder();
const flip=hex=>hex.slice(0,-2)+(parseInt(hex.slice(-2),16)^1).toString(16).padStart(2,'0');
export async function verifyCase(mode) {
  const claimed=mode==='changedOutput'?flip(fixture.output):fixture.output;
  const bundle=mode==='changedProof'?abi.encode(['bytes','bytes'],[fixture.pv,flip(fixture.proof)]):fixture.bundle;
  const args=abi.encode(['bytes32','bytes32','bytes32','bytes','bytes'],[fixture.input,claimed,fixture.programKey,bundle,fixture.sp1Creation]);
  const evm=await createEVM({common:new Common({chain:Mainnet,hardfork:Hardfork.Shanghai}),stateManager:new SimpleStateManager()});
  const call=await evm.runCall({data:hexToBytes(fixture.creation+args.slice(2)),gasLimit:10000000n});
  if(call.execResult.exceptionError)throw Error(call.execResult.exceptionError.error);
  const raw=bytesToHex(call.execResult.returnValue);
  if(!/^0x0{63}[01]$/.test(raw))throw Error('Unexpected EVM response');
  return {valid:raw.endsWith('1'),raw,claimed};
}
export const specimen={input:fixture.input,output:fixture.output,changedOutput:fixture.changedOutput,proof:fixture.proof,commitment:fixture.commitment,programKey:fixture.programKey};
