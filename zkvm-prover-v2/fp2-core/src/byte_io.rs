// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Reads and writes at an offset in a slice of bytes. Each panics outside the slice.

#[inline(always)]
pub fn take<const N: usize>(x: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&x[at..at + N]);
    out
}

#[inline(always)]
pub fn put(out: &mut [u8], at: usize, x: &[u8]) {
    out[at..at + x.len()].copy_from_slice(x);
}

/// Little-endian.
#[inline(always)]
pub fn take_word(x: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(take::<8>(x, at))
}

#[inline(always)]
pub fn word_bytes(word: u64) -> [u8; 8] {
    word.to_le_bytes()
}
