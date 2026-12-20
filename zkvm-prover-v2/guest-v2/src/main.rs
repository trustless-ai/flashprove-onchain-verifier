//! Experimental single-request FlashProve 2 verifier inside SP1.
//! The program files and their plan are compiled into the ELF, and therefore fixed by its vkey.
//! A plan is trusted deployment input, not a claim made by the proof submitter.
#![no_main]

use fp2_core::files::{Batch, Client, Committed, Programs};
use fp_pv::Sha256;
use sp1_zkvm::io;

sp1_zkvm::entrypoint!(main);

const PLAN: &[u8] = include_bytes!(concat!(env!("FP2_PROGRAM_DIR"), "/plan"));
const WEIGHTS: &[u8] = include_bytes!(concat!(env!("FP2_PROGRAM_DIR"), "/weights.program"));
const SAFEGUARD: &[u8] = include_bytes!(concat!(env!("FP2_PROGRAM_DIR"), "/safeguard.program"));
const BATCH: &[u8] = include_bytes!(concat!(env!("FP2_PROGRAM_DIR"), "/batch.program"));
const SOURCE_SUM: &str = "e53536e0349fe977feb68fba141edd2a6151630332629f05fcb509689ed36efb";
const DOMAIN: [u8; 32] = [0xf3,0x8b,0xa1,0x65,0x8e,0xd6,0x09,0x0d,0x64,0x2d,0xf7,0xf5,0xb3,0x5f,0xd7,0xc8,0xfb,0xc6,0xa1,0x2e,0xf5,0xd0,0x4b,0x75,0x17,0x3f,0x64,0x61,0x3c,0x93,0x87,0x0b];

fn hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes { out.push(ALPHABET[(byte >> 4) as usize] as char); out.push(ALPHABET[(byte & 15) as usize] as char); }
    out
}

fn check_programs() -> bool {
    let text = core::str::from_utf8(PLAN).expect("plan utf8");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(format!("{SOURCE_SUM}  sources").as_str()), "plan sources");
    for (bytes, name) in [(WEIGHTS,"weights.program"), (SAFEGUARD,"safeguard.program"), (BATCH,"batch.program")] {
        assert_eq!(lines.next(), Some(format!("{}  {name}", hex(&fp2_core::hash::plain(bytes))).as_str()), "plan program digest");
    }
    text.contains("\nbuild TOY ")
}

fn digest_words(domain: &[u8], words: &[u32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(&(words.len() as u64).to_be_bytes());
    for word in words { hash.update(&word.to_be_bytes()); }
    hash.finalize()
}

fn word(dst: &mut Vec<u8>, n: u64) { dst.extend_from_slice(&[0u8;24]); dst.extend_from_slice(&n.to_be_bytes()); }

pub fn main() {
    let toy = check_programs();
    let weights_id: [u8;32] = io::read();
    let weights_proof: Vec<u8> = io::read();
    let weights_names: Vec<u8> = io::read();
    let safeguard_id: [u8;32] = io::read();
    let safeguard_proof: Vec<u8> = io::read();
    let safeguard_names: Vec<u8> = io::read();
    let batch: Vec<u8> = io::read();
    let prompt: Vec<u32> = io::read();
    let output: Vec<u32> = io::read();
    let bits: u64 = io::read();
    let receipt: Vec<u8> = io::read();
    let opening: Vec<u8> = io::read();
    assert!(batch.len() >= 66 && batch[..2] == [0,0] && batch[34..66] == [0;32], "batch header");
    assert!(receipt.len() >= 185 && receipt[165..185] == [0;20], "receipt free bytes");
    assert!(prompt.len() > 10 && !output.is_empty() && prompt[0] < 42, "request shape");
    let class = prompt[0] as usize;
    let gap = fp2_core::request::gaps(class, output.len()) as u64;
    let clipped = fp2_core::request::clipped(class, output.len()) as u64;
    let ending = (class / 21 % 2) as u64;
    let input_digest = digest_words(b"FlashProve2/input-v1\0", &prompt[1..]);
    let output_digest = digest_words(b"FlashProve2/output-v1\0", &output);
    let client = Client { prompt, output, bits: usize::try_from(bits).expect("bits"), receipt, opening };
    let w = Committed { id: weights_id, proof: weights_proof, link: None, names: weights_names };
    let g = Committed { id: safeguard_id, proof: safeguard_proof, link: None, names: safeguard_names };
    let programs = Programs { weights: WEIGHTS.to_vec(), safeguard: SAFEGUARD.to_vec(), batch: BATCH.to_vec() };
    fp2_core::verifier::verify(programs, w, g, Batch { proof: batch, layout: None, clients: vec![client], veiled: vec![] });
    let mut pv = Vec::with_capacity(288);
    pv.extend_from_slice(&DOMAIN); pv.extend_from_slice(&input_digest); pv.extend_from_slice(&output_digest);
    pv.extend_from_slice(&weights_id); pv.extend_from_slice(&safeguard_id);
    word(&mut pv, gap); word(&mut pv, clipped); word(&mut pv, ending); word(&mut pv, (!toy) as u64);
    assert_eq!(pv.len(), 288);
    io::commit_slice(&pv);
}
