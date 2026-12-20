//! Execute only: no SP1 proving. Uses the upstream stored toy and its independent request.
use std::{env, fs, path::Path};
use serde_json::Value;
use sp1_core_machine::io::SP1Stdin;
use sp1_core_executor::{Program, OutputConsumers};
use sp1_core_executor_runner::MinimalExecutorRunner;
use std::sync::Arc;
use sha2::{Digest, Sha256};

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
    assert!(args.len()==4 && ["original","tampered","wrong-id","wrong-request","wrong-class"].contains(&args[3].as_str()), "usage: host-v2 ELF UPSTREAM original|tampered|wrong-id|wrong-request|wrong-class");
    let root = Path::new(&args[2]); let stored=root.join("examples/stored"); let given=stored.join("given");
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
    let mut weight_id: [u8;32]=unhex(ids["weights"].as_str().unwrap()).try_into().unwrap();
    let guard_id: [u8;32]=unhex(ids["safeguard"].as_str().unwrap()).try_into().unwrap();
    if args[3]=="wrong-id" { weight_id[0]^=1; }
    if args[3]=="wrong-request" { *prompt.last_mut().unwrap()^=1; }
    if args[3]=="wrong-class" { prompt[0]=1; }
    let mut batch=fs::read(given.join("proof")).unwrap();
    if args[3]=="tampered" { batch[1_000_000]^=1; }
    let bits=receipt["bits"].as_u64().unwrap();
    let mut stdin=SP1Stdin::new();
    stdin.write(&weight_id); stdin.write(&fs::read(given.join("keep/weights.proof")).unwrap()); stdin.write(&fs::read(given.join("keep/weights.names")).unwrap());
    stdin.write(&guard_id); stdin.write(&fs::read(given.join("keep/safeguard.proof")).unwrap()); stdin.write(&fs::read(given.join("keep/safeguard.names")).unwrap());
    stdin.write(&batch); stdin.write(&prompt); stdin.write(&output); stdin.write(&bits);
    stdin.write(&unhex(receipt["receipt"].as_str().unwrap())); stdin.write(&unhex(receipt["opening"].as_str().unwrap()));
    let elf=fs::read(&args[1]).unwrap(); let started=std::time::Instant::now();
    let program=Arc::new(Program::from(elf.as_slice()).expect("ELF"));
    let mut runner=MinimalExecutorRunner::new(program, false, None, 8 * 1024 * 1024 * 1024, 0);
    let (stderr_tx, stderr_rx)=tokio::sync::watch::channel(String::new());
    runner.set_output_consumers(OutputConsumers { stderr: Some(stderr_tx), ..OutputConsumers::default() });
    for input in &stdin.buffer { runner.with_input(input); }
    loop { match runner.try_execute_chunk() {
        Ok(Some(_)) => (),
        Ok(None) => break,
        Err(e) => { eprintln!("SP1 executor error (not a proof rejection): {e:#}"); std::process::exit(3); }
    }}
    let status=runner.exit_code(); let stderr=stderr_rx.borrow().clone();
    if args[3]!="original" {
        println!("{} guest exit={status}; stderr={stderr}", args[3]);
        assert_ne!(status,0,"tampered proof unexpectedly accepted");
        assert!(runner.public_values_stream().is_empty(),"failed guest committed public values");
        let expected=if args[3]=="wrong-id" { "proof is about other commitments" } else if args[3]=="wrong-class" { "a client's claim fails" } else { "path does not lead to its root" };
        assert!(stderr.contains(expected),"wrong failure reason");
        return;
    }
    assert_eq!(status,0,"guest failed: {stderr}");
    let pv=runner.public_values_stream(); assert_eq!(pv.len(),288);
    assert_eq!(&pv[0..32], &unhex("f38ba1658ed6090d642df7f5b35fd7c8fbc6a12ef5d04b75173f64613c93870b"));
    assert_eq!(&pv[32..64], &digest_words(b"FlashProve2/input-v1\0", &prompt[1..]));
    assert_eq!(&pv[64..96], &digest_words(b"FlashProve2/output-v1\0", &output));
    assert_eq!(&pv[96..128], &weight_id); assert_eq!(&pv[128..160], &guard_id);
    for (i,value) in scores.iter().enumerate() { let mut word=[0u8;32]; word[24..].copy_from_slice(&value.to_be_bytes()); assert_eq!(&pv[160+i*32..192+i*32], &word); }
    assert_eq!(&pv[256..288], &[0u8;32], "toy must not mark production verified");
    println!("toy guest accepted stored proof; G={} K={} E={}; verified=false; cycles={}; elapsed={:.2}s", scores[0],scores[1],scores[2],runner.global_clk(),started.elapsed().as_secs_f64());

}
