// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A receipt or the opening of a request's bits, held to its leaf of the tree of slots (KL/Desk.lean, up to the tests).
use crate::byte_io::word_bytes;
use crate::hash::{Digest, Hasher};
use crate::tree_paths::paths;

fn cut(file: &[u8], pos: usize, n: usize) -> &[u8] {
    &file[pos..pos + n]
}

fn number(x: &[u8]) -> usize {
    assert!(x.len() == 4);
    x[0] as usize + 256 * (x[1] as usize + 256 * (x[2] as usize + 256 * x[3] as usize))
}

fn seal(a: &[u8], b: &[u8], tag: u8) -> Digest {
    let mut h = Hasher::new();
    h.update(a);
    h.update(b);
    h.tag(tag);
    h.finish()
}

fn put_word(h: &mut Hasher, word: u64) {
    h.update(cut(&word_bytes(word), 0, 4))
}

/// wordBytes
fn put_words(h: &mut Hasher, words: &[u32]) {
    put_word(h, words.len() as u64);
    for i in 0..words.len() {
        put_word(h, words[i] as u64)
    }
}

fn client_seal(salt: &[u8], masks: &[u8], reply: &[u8], prompt: &[u32], output: &[u32]) -> Digest {
    let mut h = Hasher::new();
    h.update(salt);
    h.update(masks);
    h.update(reply);
    put_words(&mut h, &prompt[1..prompt.len()]);
    put_words(&mut h, output);
    h.tag(6);
    h.finish()
}

/// The rest of the file is the path from this leaf to the root.
fn path(file: &[u8], pos: usize, slots: usize, root: &Digest, slot: usize, leaf: Digest) {
    let mut places = Vec::new();
    places.push(slot);
    let mut nodes = Vec::new();
    nodes.push(leaf);
    assert!(paths(file, pos, slots, root, places, nodes) == file.len(), "bytes behind a slot's path");
}

/// Gives the slot and its n bytes of masks.
pub fn receipt<'a>(slots: usize, n: usize, root: &Digest, prompt: &[u32], output: &[u32], file: &'a [u8]) -> (usize, &'a [u8]) {
    assert!(cut(file, 0, 1)[0] == 0, "a receipt of another form");
    let slot = number(cut(file, 1, 4));
    let others = cut(file, 5, 64);
    let salt = cut(file, 69, 40);
    let masks = cut(file, 109, n);
    let reply = seal(cut(file, 109 + n, 40), cut(file, 149 + n, 20), 23);
    let leaf = seal(&client_seal(salt, masks, &reply, prompt, output), others, 22);
    path(file, 169 + n, slots, root, slot, leaf);
    (slot, masks)
}

/// Likewise.
pub fn opening<'a>(slots: usize, n: usize, root: &Digest, file: &'a [u8]) -> (usize, &'a [u8]) {
    let slot = number(cut(file, 0, 4));
    let others = cut(file, 4, 64);
    let salt = cut(file, 68, 32);
    let masks = cut(file, 100, n);
    let leaf = seal(others, &seal(salt, masks, 24), 22);
    path(file, 100 + n, slots, root, slot, leaf);
    (slot, masks)
}

#[cfg(test)] #[path = "../tests/seals.rs"] mod tests;
