// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The field G = GF(2)[T] / (T^127 + T^63 + 1) of long requests in bf16, and the ring L of its logarithms, modulo 2^127 - 1.
use crate::field::{reduce, widening};
use crate::simd_clmul::{X, clmul, highs, left, load, lows, right, store, xor};
use crate::windows::{Factor, Fold, long, prepare, product, short};

/// Every pattern of 128 bits stands for its polynomial's residue.
#[derive(Clone, Copy)]
pub struct G {
    pub x: X,
}

/// A sum of products that is reduced only at its end: the coefficients of 1, T^64 and T^128.
#[derive(Clone, Copy)]
pub struct Sum {
    low: X,
    middle: X,
    high: X,
}

impl Sum {
    #[inline(always)]
    pub fn of(c: G) -> Sum {
        let x = load(0);
        Sum { low: c.x, middle: x, high: x }
    }

    /// Adds a b.
    #[inline(always)]
    pub fn plus(self, a: G, b: G) -> Sum {
        if crate::kind::carryless() {
            return Sum { low: xor(self.low, product::<G>(a.x, G::fold(load(0), a.x), b.x)), ..self };
        }
        Sum {
            low: xor(self.low, clmul::<0>(a.x, b.x)),
            middle: xor(self.middle, xor(clmul::<1>(a.x, b.x), clmul::<16>(a.x, b.x))),
            high: xor(self.high, clmul::<17>(a.x, b.x)),
        }
    }

    /// By T^128 = T^64 + T. The low word of 'over' is all that stands at T^128 once the highest word has been moved down.
    #[inline(always)]
    pub fn value(self) -> G {
        let zero = load(0);
        let top = xor(self.middle, xor(self.high, right::<63>(self.high)));
        let over = xor(self.high, highs(top, zero));
        let second = xor(self.middle, xor(over, right::<63>(over)));
        G { x: xor(xor(self.low, left::<1>(over)), lows(zero, second)) }
    }
}

impl Fold for G {
    #[inline(always)]
    fn fold(low: X, middle: X) -> X {
        Sum { low, middle, high: load(0) }.value().x
    }
}

impl G {
    #[inline(always)]
    pub fn factor(self, n: usize) -> Factor {
        prepare::<G>(self.x, G::fold(load(0), self.x), n)
    }

    #[inline(always)]
    pub fn scaled(self, f: &Factor) -> G {
        match f {
            Factor::One => self,
            Factor::Bare(s, _) => self.times_plus(G { x: *s }, G { x: load(0) }),
            Factor::Short(s, ys) => G { x: short::<G>(s, ys, self.x) },
            Factor::Long(s, ys) => G { x: long::<G>(s, ys, self.x) },
        }
    }

    /// The element with the low 127 bits of n.
    #[inline(always)]
    pub fn of(n: u128) -> G {
        G { x: load(n % 0x8000_0000_0000_0000_0000_0000_0000_0000) }
    }

    #[inline(always)]
    pub fn plus(self, c: G) -> G {
        G { x: xor(self.x, c.x) }
    }

    #[inline(always)]
    pub fn times_plus(self, b: G, c: G) -> G {
        Sum::of(c).plus(self, b).value()
    }

    /// Its 127 bits.
    #[inline(always)]
    pub fn number(self) -> u128 {
        let n = store(self.x);
        (n % 0x8000_0000_0000_0000_0000_0000_0000_0000) ^ (n / 0x8000_0000_0000_0000_0000_0000_0000_0000 * 0x8000_0000_0000_0001)
    }
}

/// Every word stands for its residue.
#[derive(Clone, Copy)]
pub struct L {
    pub word: u128,
}

impl L {
    #[inline(always)]
    pub fn times_plus(self, b: L, c: L) -> L {
        let (low, high) = widening(self.word, b.word, c.word);
        L { word: reduce(low, high, 2) }
    }

    #[inline(always)]
    pub fn minus(self, b: L) -> L {
        b.times_plus(L { word: 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_fffe }, self)
    }

    #[inline(always)]
    pub fn number(self) -> u128 {
        let x = self.word % 0x8000_0000_0000_0000_0000_0000_0000_0000 + self.word / 0x8000_0000_0000_0000_0000_0000_0000_0000;
        if x < 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff { x } else { x - 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff }
    }
}
