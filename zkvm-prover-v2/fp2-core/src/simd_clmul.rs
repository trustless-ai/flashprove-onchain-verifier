// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Vectors of two words, and the carry-less product. fast/simd_clmul.rs has the same functions on vectors.

#[derive(Clone, Copy)]
#[repr(align(16))]
pub struct X { lo: u64, hi: u64 }

#[inline(always)]
pub fn load(x: u128) -> X { X { lo: x as u64, hi: (x >> 64u32) as u64 } }

#[inline(always)]
pub fn store(a: X) -> u128 { a.lo as u128 + ((a.hi as u128) << 64u32) }

#[inline(always)]
pub fn xor(a: X, b: X) -> X { X { lo: a.lo ^ b.lo, hi: a.hi ^ b.hi } }

#[inline(always)]
pub fn left<const N: i32>(a: X) -> X { X { lo: a.lo << N, hi: a.hi << N } }

#[inline(always)]
pub fn right<const N: i32>(a: X) -> X { X { lo: a.lo >> N, hi: a.hi >> N } }

/// The low words of a and b.
#[inline(always)]
pub fn lows(a: X, b: X) -> X { X { lo: a.lo, hi: b.lo } }

#[inline(always)]
pub fn highs(a: X, b: X) -> X { X { lo: a.hi, hi: b.hi } }

#[inline(always)]
fn word(a: X, which: u32) -> u64 { if which % 2 == 1 { a.hi } else { a.lo } }

/// The carry-less product of a word of a, which bit 0 of WHICH picks, and a word of b, which bit 4 picks.
#[inline(always)]
pub fn clmul<const WHICH: i32>(a: X, b: X) -> X {
    let (lo, hi) = crate::clmul_soft::product(word(a, WHICH as u32), word(b, WHICH as u32 >> 4u32));
    X { lo, hi }
}
