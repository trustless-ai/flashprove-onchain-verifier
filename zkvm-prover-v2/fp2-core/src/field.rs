// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Numbers modulo p = 2^128 - 9 x 2^32 + 1.
use std::ops::{Add, Mul, Neg, Sub};

/// 2^128 - p.
pub const GAP: u64 = 38654705663;
pub const P: u128 = 340282366920938463463374607393113505793;

/// Every word stands for its residue, so there is no range to keep. The few residues under GAP have two words:
/// compare by 'equals' or 'value', never by the word.
#[derive(Clone, Copy)]
pub struct F(pub u128);

#[inline(always)]
pub fn low(x: u128) -> u64 {
    x as u64
}

#[inline(always)]
pub fn high(x: u128) -> u64 {
    (x >> 64u32) as u64
}

#[inline(always)]
pub fn join(a: u64, b: u64) -> u128 {
    (b as u128) << 64u32 | a as u128
}

const HALF: u64 = 4294967296;

/// a b + c + d, for half words.
#[inline(always)]
fn half_mac(a: u64, b: u64, c: u64, d: u64) -> u64 {
    a.wrapping_mul(b).wrapping_add(c).wrapping_add(d)
}

/// The words of a b + c + d.
#[inline(always)]
pub fn mac(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    if crate::kind::narrow() {
        let r = half_mac(a % HALF, b % HALF, c % HALF, d % HALF);
        let s = half_mac(a / HALF, b % HALF, c / HALF, r / HALF);
        let t = half_mac(a % HALF, b / HALF, d / HALF, s % HALF);
        (r % HALF + t % HALF * HALF, half_mac(a / HALF, b / HALF, s / HALF, t / HALF))
    } else {
        let x = (a as u128 * b as u128).wrapping_add(c as u128).wrapping_add(d as u128);
        (low(x), high(x))
    }
}

#[inline(always)]
fn gap_if(yes: bool) -> u128 {
    (yes as u64 * GAP) as u128
}

/// The low and the high half of a b + c.
#[inline(always)]
pub fn widening(a: u128, b: u128, c: u128) -> (u128, u128) {
    let (w0, k) = mac(low(a), low(b), low(c), 0);
    let (m, n) = mac(high(a), low(b), high(c), k);
    let (w1, l) = mac(low(a), high(b), m, 0);
    let (w2, w3) = mac(high(a), high(b), n, l);
    (join(w0, w1), join(w2, w3))
}

#[cold]
#[inline(never)]
fn carried(x: u128, gap: u64) -> u128 {
    x + gap as u128
}

#[cold]
#[inline(never)]
fn borrowed(x: u128) -> u128 {
    x - GAP as u128
}

/// a + 2^128 b modulo 2^128 - gap. A carry is rare.
#[inline(always)]
fn fold(a: u128, b: u64, gap: u64) -> u128 {
    let (l, h) = mac(b, gap, low(a), 0);
    let (u, carry) = high(a).overflowing_add(h);
    if carry { carried(join(l, u), gap) } else { join(l, u) }
}

/// Likewise.
#[inline(always)]
pub fn reduce(a: u128, b: u128, gap: u64) -> u128 {
    let x = fold(join(high(a), low(b)), high(b), gap);
    fold(join(low(a), low(x)), high(x), gap)
}

impl F {
    #[inline(always)]
    pub fn of_u64(n: u64) -> F {
        F(n as u128)
    }

    #[inline(always)]
    pub fn of_usize(n: usize) -> F {
        F(n as u128)
    }

    #[inline(always)]
    pub fn of_i64(n: i64) -> F {
        F::of_i128(n as i128)
    }

    #[inline(always)]
    pub fn of_i128(n: i128) -> F {
        F(n as u128 - gap_if(n < 0))
    }

    /// a + 2^128 b.
    #[inline(always)]
    pub fn of_192(a: u128, b: u64) -> F {
        F(fold(a, b, GAP))
    }

    /// a + 2^128 b.
    #[inline(always)]
    pub fn of_256(a: u128, b: u128) -> F {
        F(reduce(a, b, GAP))
    }

    /// The number under p.
    #[inline(always)]
    pub fn value(self) -> u128 {
        if self.0 < P { self.0 } else { self.0 - P }
    }

    #[inline(always)]
    pub fn equals(self, other: F) -> bool {
        self.value() == other.value()
    }

    #[inline(always)]
    pub fn is_zero(self) -> bool {
        self.value() == 0
    }

    /// self b + c, at the price of the product.
    #[inline(always)]
    pub fn mul_add(self, b: F, c: F) -> F {
        let (x, y) = widening(self.0, b.0, c.0);
        F::of_256(x, y)
    }

    pub fn pow(self, mut e: u128) -> F {
        let (mut x, mut y) = (self, F(1));
        while e != 0 {
            if e % 2 == 1 {
                y = y * x;
            }
            x = x * x;
            e /= 2;
        }
        y
    }

    /// That of 0 is 0, as in Lean.
    pub fn inverse(self) -> F {
        self.pow(P - 2)
    }
}

impl Add for F {
    type Output = F;
    #[inline(always)]
    fn add(self, other: F) -> F {
        let (x, carry) = self.0.overflowing_add(other.0);
        let (y, again) = x.overflowing_add(gap_if(carry));
        F(if again { carried(y, GAP) } else { y })
    }
}

impl Sub for F {
    type Output = F;
    #[inline(always)]
    fn sub(self, other: F) -> F {
        let (x, owed) = (self.0.wrapping_sub(other.0), gap_if(self.0 < other.0));
        let y = x.wrapping_sub(owed);
        F(if x < owed { borrowed(y) } else { y })
    }
}

impl Neg for F {
    type Output = F;
    #[inline(always)]
    fn neg(self) -> F {
        F(0) - self
    }
}

impl Mul for F {
    type Output = F;
    #[inline(always)]
    fn mul(self, other: F) -> F {
        self.mul_add(other, F(0))
    }
}
