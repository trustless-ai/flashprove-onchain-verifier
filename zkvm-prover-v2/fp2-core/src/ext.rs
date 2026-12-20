// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The fields K = GF(2)[x] / (x^64 + x^4 + x^3 + x + 1), whose elements are u64, and E = K[y] / (y^2 + y + x^61).
use crate::simd_clmul::{X, clmul, highs, left, load, lows, right, store, xor};
use crate::windows::{Factor, Fold, long, prepare, product, short};
use std::ops::{Add, Mul, Sub};

/// The low word is the coefficient of 1, and the high word that of y. Every bit pattern is an element.
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct E {
    pub x: X,
}

/// Reduces two sums of products of words. Their bit 127 is clear.
#[inline(always)]
fn reduce(a: X, b: X) -> X {
    let high = highs(a, b);
    E::fold(lows(a, b), xor(high, xor(right::<60>(high), right::<61>(high))))
}

impl Fold for E {
    #[inline(always)]
    fn fold(low: X, high: X) -> X {
        let high = xor(high, left::<1>(high));
        xor(low, xor(high, left::<3>(high)))
    }
}

/// A sum of products that is reduced only at its end: the coefficients of 1, y and y^2.
#[derive(Clone, Copy)]
pub struct Total {
    low: X,
    middle: X,
    high: X,
}

impl Total {
    #[inline(always)]
    pub fn zero() -> Total {
        let x = load(0);
        Total { low: x, middle: x, high: x }
    }

    /// Adds a b.
    #[inline(always)]
    pub fn plus(self, a: E, b: E) -> Total {
        if crate::kind::carryless() {
            let (x, zero) = (product::<E>(a.x, a.times_y(), b.x), load(0));
            return Total { low: xor(self.low, lows(x, zero)), middle: xor(self.middle, highs(x, zero)), high: self.high };
        }
        Total {
            low: xor(self.low, clmul::<0>(a.x, b.x)),
            middle: xor(self.middle, xor(clmul::<1>(a.x, b.x), clmul::<16>(a.x, b.x))),
            high: xor(self.high, clmul::<17>(a.x, b.x)),
        }
    }

    #[inline(always)]
    pub fn value(self) -> E {
        let wrapped = clmul::<0>(reduce(self.high, self.high), load(1 << 61u32));
        E { x: reduce(xor(self.low, wrapped), xor(self.middle, self.high)) }
    }
}

impl Add for E {
    type Output = E;
    #[inline(always)]
    fn add(self, other: E) -> E {
        E { x: xor(self.x, other.x) }
    }
}

impl Sub for E {
    type Output = E;
    #[inline(always)]
    fn sub(self, other: E) -> E {
        self + other
    }
}

impl Mul for E {
    type Output = E;
    #[inline(always)]
    fn mul(self, other: E) -> E {
        Total::zero().plus(self, other).value()
    }
}

impl E {
    /// The element with these bits.
    #[inline(always)]
    pub fn of(n: u128) -> E {
        E { x: load(n) }
    }

    #[inline(always)]
    pub fn bits(self) -> u128 {
        store(self.x)
    }

    #[inline(always)]
    pub fn of_word(w: u64) -> E {
        E::of(w as u128)
    }

    /// a + b y.
    #[inline(always)]
    pub fn of_words(a: u64, b: u64) -> E {
        E { x: lows(load(a as u128), load(b as u128)) }
    }

    #[inline(always)]
    pub fn low(self) -> u64 {
        self.bits() as u64
    }

    #[inline(always)]
    pub fn high(self) -> u64 {
        (self.bits() >> 64u32) as u64
    }

    #[inline(always)]
    pub fn zero() -> E {
        E::of(0)
    }

    #[inline(always)]
    pub fn one() -> E {
        E::of(1)
    }

    #[inline(always)]
    pub fn y() -> E {
        E::of_words(0, 1)
    }

    /// The sum of so many ones.
    #[inline(always)]
    pub fn count(n: u64) -> E {
        E::of_word(n % 2)
    }

    #[inline(always)]
    pub fn equals(self, other: E) -> bool {
        self.bits() == other.bits()
    }

    /// The coin whose string begins with the 16 bytes of n.
    #[inline(always)]
    pub fn coin_of(n: u128) -> E {
        E::of(n | 1 << 127u32)
    }

    #[inline(always)]
    fn times_y(self) -> X {
        let zero = load(0);
        Total { low: zero, middle: lows(self.x, zero), high: highs(self.x, zero) }.value().x
    }

    #[inline(always)]
    pub fn factor(self, n: usize) -> Factor {
        prepare::<E>(self.x, self.times_y(), n)
    }

    /// With y s beside s, one reduction does.
    #[inline(always)]
    pub fn scaled(self, f: &Factor) -> E {
        let a = self.x;
        match f {
            Factor::One => self,
            Factor::Bare(s, ys) => E { x: reduce(xor(clmul::<0>(*s, a), clmul::<16>(*ys, a)), xor(clmul::<1>(*s, a), clmul::<17>(*ys, a))) },
            Factor::Short(s, ys) => E { x: short::<E>(s, ys, a) },
            Factor::Long(s, ys) => E { x: long::<E>(s, ys, a) },
        }
    }

    #[inline(always)]
    pub fn square(self) -> E {
        Total { low: clmul::<0>(self.x, self.x), middle: load(0), high: clmul::<17>(self.x, self.x) }.value()
    }

    pub fn pow(self, e: u128) -> E {
        let (mut result, mut base, mut rest) = (E::one(), self, e);
        while rest > 0 {
            if rest % 2 == 1 {
                result = result * base;
            }
            base = base.square();
            rest /= 2;
        }
        result
    }
}
