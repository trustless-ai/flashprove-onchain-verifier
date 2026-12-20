// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Digits of six bits, of which three strings give four runs of 32 (KL.digitAt).
use crate::byte_io::take;

#[inline(always)]
fn append<const N: usize>(out: &mut Vec<u8>, f: impl Fn(usize) -> u8) {
    let mut run = [0; N];
    for i in 0..N {
        run[i] = f(i);
    }
    out.extend_from_slice(&run);
}

#[inline(always)]
fn lows(out: &mut Vec<u8>, a: &[u8; 96]) {
    append::<96>(out, move |i| a[i] % 64)
}

#[inline(always)]
fn highs(out: &mut Vec<u8>, a: &[u8; 96]) {
    append::<32>(out, move |i| a[i] / 64 + 4 * (a[i + 32] / 64) + 16 * (a[i + 64] / 64))
}

/// 128 digits for each block of three strings.
pub fn sixes(strings: &[u8], blocks: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 * blocks);
    for k in 0..blocks {
        let a = take::<96>(strings, 96 * k);
        lows(&mut out, &a);
        highs(&mut out, &a);
    }
    out
}
