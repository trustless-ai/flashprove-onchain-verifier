// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Coins of 128 rows of bits, as elements of E. A block of 512 bytes has 32 columns, row after row.
use crate::byte_io::take_word;
use crate::ext::E;
use crate::ext_loop::update;

/// The highest bit of a word's number becomes the bit of weight S in a bit's number, and that becomes the lowest of the word's.
/// The mask has the bits whose number lacks S.
#[inline(always)]
fn exchange<const S: u32>(x: &[u64; 32], mask: u64) -> [u64; 32] {
    let mut out = [0; 32];
    for i in 0..16 {
        let (a, b) = (x[i], x[i + 16]);
        out[2 * i] = a & mask | b << S & !mask;
        out[2 * i + 1] = a >> S & mask | b & !mask;
    }
    out
}

#[inline(always)]
fn words(bytes: &[u8], at: usize) -> [u64; 32] {
    let (own, mut x) = (&bytes[at..at + 256], [0; 32]);
    for i in 0..32 {
        x[i] = take_word(own, 8 * i);
    }
    x
}

/// The 32 columns of the 64 rows from byte 'at' on.
fn half(bytes: &[u8], at: usize) -> [u64; 32] {
    let x = exchange::<32>(&words(bytes, at), 0x0000_0000_ffff_ffff);
    let x = exchange::<16>(&x, 0x0000_ffff_0000_ffff);
    let x = exchange::<8>(&x, 0x00ff_00ff_00ff_00ff);
    let x = exchange::<4>(&x, 0x0f0f_0f0f_0f0f_0f0f);
    let x = exchange::<2>(&x, 0x3333_3333_3333_3333);
    exchange::<1>(&x, 0x5555_5555_5555_5555)
}

fn block(out: &mut [E], to: usize, n: usize, bytes: &[u8], b: usize) {
    let (low, high) = (&half(bytes, 512 * b), &half(bytes, 512 * b + 256));
    update(out, to, n, move |j, _| E::of_words(low[j], high[j]))
}

/// out[to + j] = column j, for j < n. The last block's bytes must be there in full.
pub fn columns(out: &mut [E], to: usize, n: usize, bytes: &[u8]) {
    assert!(to <= out.len());
    for b in 0..n / 32 {
        block(out, to + 32 * b, 32, bytes, b);
    }
    if n % 32 > 0 {
        block(out, to + 32 * (n / 32), n % 32, bytes, n / 32);
    }
}
