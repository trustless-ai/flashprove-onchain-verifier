// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The hash of one message: KL.Hash.blake, which is the first half of BLAKE2b-512 but for two kinds of input.
use crate::blake_ref::{State, init, last, update};
use crate::byte_io::{take_word, word_bytes};

pub type Digest = [u8; 32];

/// Takes a message in pieces.
#[derive(Clone, Copy)]
pub struct Hasher {
    s: State,
}

impl Hasher {
    #[inline(always)]
    pub fn new() -> Hasher {
        Hasher { s: init() }
    }

    #[inline(always)]
    pub fn update(&mut self, x: &[u8]) {
        update(&mut self.s, x)
    }

    /// Appends the number of the message's use: FlashProve.Compiler.tagged.
    #[inline]
    pub fn tag(&mut self, tag: u8) {
        if self.s.buflen % 2 == 0 { self.update(&[tag]) } else { self.update(&[0, tag.wrapping_add(128)]) }
    }

    /// HashCore.spreadBytes moves these inputs out of the way of the noise's.
    #[cold]
    fn moved(&self) -> Digest {
        let mut longer = *self;
        longer.update(&[0; 41]);
        longer.update(&[64]);
        last(&longer.s)
    }

    /// KL.Hash.blake false.
    pub fn finish_plain(&self) -> Digest {
        if self.s.buflen % 2 == 1 && self.s.buf[self.s.buflen - 1] == 64 { self.moved() } else { last(&self.s) }
    }

    /// KL.Hash.blake true.
    pub fn finish(&self) -> Digest {
        if self.s.t0 == 0 && self.s.buflen == 41 && self.s.buf[40] == 44 && ends_search(&self.s.buf[0..32], take_word(&self.s.buf, 32)) {
            [0; 32]
        } else {
            self.finish_plain()
        }
    }
}

/// Whether the number passes the test of work whose chance is 1 in `odds`.
fn passes(state: &[u8], number: u64, odds: u64) -> bool {
    let mut s = Hasher::new();
    s.update(state);
    s.update(&word_bytes(number));
    s.update(&[44]);
    take_word(&s.finish_plain(), 0) % odds == 0
}

#[cold]
fn none_passes(state: &[u8], last: u64, odds: u64) -> bool {
    let mut number = 0;
    while number < last {
        if passes(state, number, odds) {
            return false;
        }
        number += 1;
    }
    true
}

/// FlashProve.Compiler.endRule: whether this is the last number of a proof of work, and no smaller one passes.
fn ends_search(state: &[u8], number: u64) -> bool {
    let mut bits = 1u32;
    while bits <= 32 {
        if number == (1u64 << (bits + 9)) - 1 {
            return none_passes(state, number, 1u64 << bits);
        }
        bits += 1;
    }
    false
}

/// KL.Hash.blake true.
pub fn blake(x: &[u8]) -> Digest {
    let mut s = Hasher::new();
    s.update(x);
    s.finish()
}

/// KL.Hash.blake false.
pub fn plain(x: &[u8]) -> Digest {
    let mut s = Hasher::new();
    s.update(x);
    s.finish_plain()
}

pub fn tagged(x: &[u8], tag: u8) -> Digest {
    let mut s = Hasher::new();
    s.update(x);
    s.tag(tag);
    s.finish()
}

#[cfg(test)] #[path = "../tests/hash.rs"] mod tests;
