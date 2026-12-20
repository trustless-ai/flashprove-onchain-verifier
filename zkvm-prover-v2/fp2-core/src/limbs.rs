// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Products by a prepared factor, for targets that multiply only half words. Short digits leave room, so that carries wait till the end.
use crate::field::{high, join, low};

const HALF: u64 = 4294967296;

/// a + 2^S (b + 2^32 c + 2^64 d)
#[derive(Clone, Copy)]
pub struct Limbs {
    pub a: u64,
    b: u64,
    c: u64,
    d: u64,
}

pub const ZERO: Limbs = Limbs { a: 0, b: 0, c: 0, d: 0 };

/// In half words.
#[inline(always)]
pub fn cut<const S: u32>(x: u128) -> Limbs {
    let y = x >> S;
    assert!(high(y) < HALF, "not a residue");
    Limbs { a: low(x) % (1u64 << S), b: low(y) % HALF, c: low(y) / HALF, d: high(y) }
}

/// t + k x
#[inline(always)]
pub fn more(t: Limbs, k: u64, x: &Limbs) -> Limbs {
    Limbs { a: t.a.wrapping_add(k.wrapping_mul(x.a)), b: t.b.wrapping_add(k.wrapping_mul(x.b)), c: t.c.wrapping_add(k.wrapping_mul(x.c)), d: t.d.wrapping_add(k.wrapping_mul(x.d)) }
}

/// t / 2^S
#[inline(always)]
pub fn upper<const S: u32>(t: Limbs) -> u128 {
    let x = t.b.wrapping_add(t.a >> S);
    let y = t.c.wrapping_add(x / HALF);
    join(x % HALF + y % HALF * HALF, t.d.wrapping_add(y / HALF))
}

/// What the bits from 0, 24, 48, 73 and 98 on weigh.
#[derive(Clone, Copy)]
pub struct Weights {
    pub w0: Limbs,
    pub w24: Limbs,
    pub w48: Limbs,
    pub w73: Limbs,
    pub w98: Limbs,
}

pub const NONE: Weights = Weights { w0: ZERO, w24: ZERO, w48: ZERO, w73: ZERO, w98: ZERO };

#[inline(always)]
pub fn weigh(t: Limbs, x: u128, w: &Weights) -> Limbs {
    let (l, h) = (low(x), high(x));
    let t = more(more(t, l % 0x100_0000, &w.w0), l / 0x100_0000 % 0x100_0000, &w.w24);
    let t = more(t, l / 0x1_0000_0000_0000 + h % 0x200 * 0x1_0000, &w.w48);
    more(more(t, h / 0x200 % 0x200_0000, &w.w73), h / 0x4_0000_0000, &w.w98)
}
