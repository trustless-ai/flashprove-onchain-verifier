/* From the full source tree: npm ci in site/, then node evidence/rebuild.cjs. */
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {createRequire}=require('node:module');
const dep=createRequire(path.resolve(__dirname,'../site/package.json'));
const {AbiCoder,keccak256}=dep('ethers');
const read=(name)=>JSON.parse(fs.readFileSync(path.join(__dirname,name)));
const data=read('fixture.json'), calls=read('requests.json');
function compile(compiler,inputFile,file,contract){
  const input=read(inputFile),out=JSON.parse(dep(compiler).compile(JSON.stringify(input)));
  const errors=(out.errors||[]).filter(e=>e.severity==='error');
  if(errors.length)throw Error(errors.map(e=>e.formattedMessage).join('\n'));
  return '0x'+out.contracts[file][contract].evm.bytecode.object;
}
const sp1=compile('solc820','sp1-compiler-input.json','v6.1.0/SP1VerifierGroth16.sol','SP1Verifier');
const probe=compile('solc','compiler-input.json','Probe.sol','Probe');
if(sp1!==data.sp1Creation||probe!==data.creation)throw Error('Pinned bytecode mismatch');
const wrapperInput=read('compiler-input.json').sources;
if(wrapperInput['Probe.sol'].content!==fs.readFileSync(path.join(__dirname,'Probe.sol'),'utf8'))throw Error('Probe source mismatch');
if(!wrapperInput['OfficialBuild.sol'].content.includes(keccak256(sp1)))throw Error('Official verifier pin mismatch');
const abi=AbiCoder.defaultAbiCoder(),flip=s=>s.slice(0,-2)+(parseInt(s.slice(-2),16)^1).toString(16).padStart(2,'0');
const record=read('me-testnet.json');
for(const k of ['recorded','changedOutput','changedProof']){
 const bundle=abi.encode(['bytes','bytes'],[data.pv,k==='changedProof'?flip(data.proof):data.proof]);
 const output=k==='changedOutput'?flip(data.output):data.output;
 const args=abi.encode(['bytes32','bytes32','bytes32','bytes','bytes'],[data.input,output,data.programKey,bundle,sp1]);
 if(probe+args.slice(2)!==calls[k])throw Error('Calldata mismatch: '+k);
 const hash=crypto.createHash('sha256').update(Buffer.from(calls[k].slice(2),'hex')).digest('hex');
 if(hash!==record.cases.find(c=>c.name===k).requestSha256)throw Error('Checksum mismatch');
}
console.log('Both verifier builds and all three requests are byte-identical to the recorded ME calls.');
