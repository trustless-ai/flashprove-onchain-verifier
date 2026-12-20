//! Validate and embed exactly the same bytes; inputs are trusted build configuration.
use std::{env, fs, path::PathBuf};

const SOURCE_SUM: &str = "e53536e0349fe977feb68fba141edd2a6151630332629f05fcb509689ed36efb";
const PROGRAMS: [&str; 3] = ["weights.program", "safeguard.program", "batch.program"];

fn hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(ALPHABET[(byte >> 4) as usize] as char);
        out.push(ALPHABET[(byte & 15) as usize] as char);
    }
    out
}

fn main() {
    println!("cargo:rerun-if-env-changed=FP2_PROGRAM_DIR");
    let dir = PathBuf::from(env::var_os("FP2_PROGRAM_DIR").expect("FP2_PROGRAM_DIR"));
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let plan_path = dir.join("plan");
    println!("cargo:rerun-if-changed={}", plan_path.display());
    let plan = fs::read(&plan_path).expect("read plan");
    let text = std::str::from_utf8(&plan).expect("plan utf8");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some(format!("{SOURCE_SUM}  sources").as_str()), "plan sources");
    let mut checked = Vec::new();
    for name in PROGRAMS {
        let path = dir.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = fs::read(path).expect("read program");
        assert_eq!(lines.next(), Some(format!("{}  {name}", hex(&fp2_core::hash::plain(&bytes))).as_str()), "plan program digest");
        checked.push((name, bytes));
    }
    let toy = text.contains("\nbuild TOY ");
    for (name, bytes) in checked { fs::write(out.join(name), bytes).expect("write checked program"); }
    fs::write(out.join("toy.rs"), format!("const TOY: bool = {toy};\n")).expect("write toy flag");
}
