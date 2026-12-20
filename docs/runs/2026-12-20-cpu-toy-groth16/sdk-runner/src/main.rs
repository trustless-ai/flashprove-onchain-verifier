//! One CPU Groth16 proof over the unchanged upstream stored toy; no native proof creation.
use std::{env, fs, path::Path};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sp1_sdk::{HashableKey, ProvingKey, SP1Proof, SP1ProofWithPublicValues};
use sp1_sdk::blocking::{Elf, ProveRequest, Prover, ProverClient, SP1Stdin};

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes().chunks_exact(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()
}
fn words(value: &Value) -> Vec<u32> {
    value.as_array().unwrap().iter().map(|v| u32::try_from(v.as_u64().unwrap()).unwrap()).collect()
}
fn digest_words(domain: &[u8], words: &[u32]) -> [u8;32] {
    let mut h = Sha256::new(); h.update(domain); h.update(&(words.len() as u64).to_be_bytes());
    for n in words { h.update(n.to_be_bytes()); } h.finalize().into()
}
fn grade(class: usize, m: usize) -> [u64;3] {
    let a = [0,4,8,16,32,64,2816]; let b = [0,1 + m/1024,m];
    [(m*2816).min((m+128)*a[class%7]) as u64, m.min(b[class/7%3]) as u64, (class/21%2) as u64]
}
fn main() {
    let args: Vec<_> = env::args().collect();
    assert!(args.len()==5 && ["prove","verify"].contains(&args[1].as_str()), "usage: fp2-toy-outer-run prove|verify ELF UPSTREAM OUTDIR");
    let root = Path::new(&args[3]); let stored=root.join("examples/stored"); let given=stored.join("given");
    let request: Value=serde_json::from_slice(&fs::read(stored.join("requests")).unwrap()).unwrap();
    let receipt: Value=serde_json::from_slice(&fs::read(given.join("receipts")).unwrap()).unwrap();
    let ids: Value=serde_json::from_slice(&fs::read(stored.join("ids")).unwrap()).unwrap();
    assert_eq!(receipt["number"].as_u64(), Some(0));
    let output=words(&request["reply"]); let scores: Vec<u64>=receipt["score"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap()).collect();
    let class=(0..42).find(|&c| grade(c, output.len()).as_slice()==scores).expect("score grade");
    let seed=unhex(request["seed"].as_str().unwrap()); assert_eq!(seed.len(),32);
    let mut prompt=vec![class as u32];
    prompt.extend(seed.chunks_exact(4).map(|v| u32::from_le_bytes(v.try_into().unwrap())));
    prompt.push(u32::try_from(request["temperature"].as_u64().unwrap()).unwrap()); prompt.extend(words(&request["prompt"]));
    let weight_id: [u8;32]=unhex(ids["weights"].as_str().unwrap()).try_into().unwrap();
    let guard_id: [u8;32]=unhex(ids["safeguard"].as_str().unwrap()).try_into().unwrap();
    let batch=fs::read(given.join("proof")).unwrap();
    let bits=receipt["bits"].as_u64().unwrap();
    let mut stdin=SP1Stdin::new();
    stdin.write(&weight_id); stdin.write(&fs::read(given.join("keep/weights.proof")).unwrap()); stdin.write(&fs::read(given.join("keep/weights.names")).unwrap());
    stdin.write(&guard_id); stdin.write(&fs::read(given.join("keep/safeguard.proof")).unwrap()); stdin.write(&fs::read(given.join("keep/safeguard.names")).unwrap());
    stdin.write(&batch); stdin.write(&prompt); stdin.write(&output); stdin.write(&bits);
    stdin.write(&unhex(receipt["receipt"].as_str().unwrap())); stdin.write(&unhex(receipt["opening"].as_str().unwrap()));
    let elf=fs::read(&args[2]).expect("guest ELF");
    let elf_sha=format!("{:x}", Sha256::digest(&elf));
    assert_eq!(elf_sha,"c1c08fe49c36650041d79b616f2fc1219cb1efa9c9e08889d973a96305b6cba5","unexpected ELF");
    let out=Path::new(&args[4]); fs::create_dir_all(out).unwrap();
    sp1_sdk::utils::setup_logger();
    let started=std::time::Instant::now();
    if args[1]=="prove" {
        println!("STAGE setup pid={} mode=cpu-groth16 elf_sha256={elf_sha}",std::process::id());
        let client=ProverClient::builder().cpu().build();
        let pk=client.setup(Elf::from(elf)).expect("setup");
        let vk=pk.verifying_key().bytes32();
        assert_eq!(vk,"0x0029a635f4a5cbf742915a6b7f64efba300f2a7969019d7ca13ae6a14bd8577f");
        fs::write(out.join("vkey.txt"),format!("{vk}\n")).unwrap();
        println!("STAGE prove_start vkey={vk} setup_seconds={:.3}",started.elapsed().as_secs_f64());
        let proof=client.prove(&pk, stdin).groth16().run().expect("CPU Groth16 proof");
        proof.save(out.join("proof.bin")).expect("save proof before additional checks");
        let elapsed=started.elapsed().as_secs_f64();
        assert!(matches!(&proof.proof, SP1Proof::Groth16(_)), "proof mode");
        let pv=proof.public_values.as_slice();
        assert_eq!(pv.len(),288);
        assert_eq!(&pv[0..32], &unhex("f38ba1658ed6090d642df7f5b35fd7c8fbc6a12ef5d04b75173f64613c93870b"));
        assert_eq!(&pv[32..64], &digest_words(b"FlashProve2/input-v1\0", &prompt[1..]));
        assert_eq!(&pv[64..96], &digest_words(b"FlashProve2/output-v1\0", &output));
        assert_eq!(&pv[96..128], &weight_id); assert_eq!(&pv[128..160], &guard_id);
        for (i,value) in scores.iter().enumerate() {
            let mut word=[0u8;32]; word[24..].copy_from_slice(&value.to_be_bytes());
            assert_eq!(&pv[160+i*32..192+i*32], &word);
        }
        assert_eq!(&pv[256..288], &[0u8;32], "toy verified must be false");
        let bytes=proof.bytes(); assert!(!bytes.is_empty(),"mock proof prohibited");
        fs::write(out.join("proof.bytes"),&bytes).unwrap();
        fs::write(out.join("public-values.bin"),pv).unwrap();
        println!("STAGE proof_saved elapsed_seconds={elapsed:.3} proof_bytes={} public_values_bytes={}",bytes.len(),pv.len());
    } else {
        println!("STAGE independent_verify pid={}",std::process::id());
        let client=ProverClient::builder().light().build();
        let pk=client.setup(Elf::from(elf)).expect("verify setup");
        assert_eq!(pk.verifying_key().bytes32(),"0x0029a635f4a5cbf742915a6b7f64efba300f2a7969019d7ca13ae6a14bd8577f");
        let proof=SP1ProofWithPublicValues::load(out.join("proof.bin")).expect("read proof");
        assert!(matches!(&proof.proof, SP1Proof::Groth16(_)));
        assert!(!proof.bytes().is_empty());
        assert_eq!(proof.public_values.as_slice(),fs::read(out.join("public-values.bin")).unwrap());
        client.verify(&proof,pk.verifying_key(),None).expect("independent SP1 verification");
        println!("STAGE independent_verify_ok elapsed_seconds={:.3}",started.elapsed().as_secs_f64());
    }
}
