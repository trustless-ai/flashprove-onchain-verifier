/* Does three read-only JSON-RPC queries at one block. Node 20+; no wallet. */
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
const local=file=>JSON.parse(fs.readFileSync(fileURLToPath(new URL(file,import.meta.url))));
const record=local('me-testnet.json'), requests=local('requests.json');
const rpcUrl=process.env.ME_EVM_RPC||record.endpoint;
if(!['http:','https:'].includes(new URL(rpcUrl).protocol))throw Error('Expected an HTTP(S) RPC.');
async function rpc(method,params){
  const res=await fetch(rpcUrl,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),signal:AbortSignal.timeout(25000)});
  if(!res.ok)throw Error('RPC HTTP '+res.status);
  const data=await res.json();if(data.error)throw Error(JSON.stringify(data.error));return data.result;
}
if(parseInt(await rpc('eth_chainId',[]),16)!==record.chainId)throw Error('Unexpected network.');
const latest=process.argv.includes('--latest');
const block=await rpc('eth_getBlockByNumber',[latest?'latest':'0x'+record.blockNumber.toString(16),false]);
if(!block||(!latest&&block.hash!==record.blockHash))throw Error('Recorded block unavailable or mismatched. An archive RPC may be required. Use --latest for a new observation.');
console.log('ME testnet', record.chainId,'block',parseInt(block.number,16),block.hash);
for(const row of record.cases){
  const data=requests[row.name];
  const digest=createHash('sha256').update(Buffer.from(data.slice(2),'hex')).digest('hex');
  if(digest!==row.requestSha256)throw Error('Request digest mismatch: '+row.name);
  const actual=await rpc('eth_call',[{gas:'0x989680',data},block.number]);
  if(actual!==row.raw.result)throw Error(row.name+' returned '+actual);
  console.log(row.name,actual.endsWith('1')?'true':'false',actual);
}
if((await rpc('eth_getBlockByNumber',[block.number,false])).hash!==block.hash)throw Error('Block changed during replay.');
