// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Numbers modulo an odd q under 2^126 that is known only at run time, by Montgomery's method.
use crate::field::{high, join, low, mac, widening};
use crate::kind::narrow;
use crate::limbs::{Limbs, NONE, Weights, ZERO, cut, more, upper, weigh};

/// The word w stands for w / 2^128. Results are under q if the arguments are. On other words they are right too, or there is a panic.
#[derive(Clone, Copy)]
pub struct Q(pub u128);

/// inverse is -1 / q modulo 2^64, and square is 2^256 modulo q.
#[derive(Clone, Copy)]
pub struct Modulus {
    pub q: u128,
    inverse: u64,
    square: u128,
}

/// A sum of products that is lowered only at its end. It stands for (low + 2^128 high) / 2^256.
#[derive(Clone, Copy)]
pub struct Total {
    low: u128,
    high: u128,
}

/// The words c / 2^64 and c / 2, for many products by c, or else weights of which the last is c.
#[derive(Clone, Copy)]
pub struct Factor {
    low: u128,
    high: u128,
    weighs: bool,
    weights: Weights,
    q: Limbs,
}

/// Newton's method. Nothing is proved of this or of find_square, as the results are tested.
fn find_inverse(q: u64) -> u64 {
    let mut x = u64::MAX;
    for _ in 0..6usize {
        x = x.wrapping_mul(2u64.wrapping_add(x.wrapping_mul(q)));
    }
    x
}

fn find_square(q: u128) -> u128 {
    let mut x = (u128::MAX % q + 1) % q;
    for _ in 0..128usize {
        x = less(2 * x, q, q);
    }
    x
}

/// a - b, or a - b + q if that is negative. It needs b <= q. A test of a < b would be compiled to a branch.
#[inline(always)]
pub fn less(a: u128, b: u128, q: u128) -> u128 {
    assert!(a < 0x8000_0000_0000_0000_0000_0000_0000_0000, "not a residue");
    let d = a.wrapping_sub(b);
    let sign = 0u64.wrapping_sub(high(d) >> 63u32);
    d.wrapping_add(join(low(q) & sign, high(q) & sign))
}

impl Modulus {
    pub fn new(q: u128) -> Modulus {
        let m = Modulus { q, inverse: find_inverse(low(q)), square: find_square(q) };
        m.check();
        m
    }

    /// What the other functions rely on.
    #[inline(always)]
    pub fn check(&self) {
        assert!(self.q < 0x4000_0000_0000_0000_0000_0000_0000_0000, "the modulus is too long");
        assert!(low(self.q).wrapping_mul(self.inverse) == u64::MAX, "not the modulus's inverse");
    }

    /// 2^128
    pub fn radix(&self) -> Q {
        assert!(self.lower(self.lower(self.square, 0), 0) == 1, "not the modulus's square");
        Q(self.square)
    }

    /// (x + k q) / 2^64, for the word k that makes it whole.
    #[inline(always)]
    fn step(&self, x: u128) -> u128 {
        let k = low(x).wrapping_mul(self.inverse);
        let (a, b) = mac(k, high(self.q), high(x), mac(k, low(self.q), low(x), 0).1);
        join(a, b)
    }

    /// (low + 2^128 high) / 2^128
    #[inline(always)]
    fn lower(&self, low: u128, high: u128) -> u128 {
        less(high + self.step(self.step(low)), self.q, self.q)
    }

    #[inline(always)]
    pub fn of(&self, n: u128) -> Q {
        if n == 0 { Q(0) } else { self.times(Q(n), self.radix()) }
    }

    /// The number under q.
    #[inline(always)]
    pub fn value(&self, a: Q) -> u128 {
        self.lower(a.0, 0)
    }

    #[inline(always)]
    pub fn plus(&self, a: Q, b: Q) -> Q {
        Q(less(a.0 + b.0, self.q, self.q))
    }

    /// The same. Most sums have one term.
    #[inline(always)]
    fn onto(&self, a: Q, c: Q) -> Q {
        if c.0 == 0 { a } else { self.plus(a, c) }
    }

    #[inline(always)]
    pub fn minus(&self, a: Q, b: Q) -> Q {
        assert!(b.0 <= self.q, "not a residue");
        Q(less(a.0, b.0, self.q))
    }

    #[inline(always)]
    pub fn times(&self, a: Q, b: Q) -> Q {
        let (low, high) = widening(a.0, b.0, 0);
        Q(self.lower(low, high))
    }

    /// a b + c
    #[inline(always)]
    pub fn times_plus(&self, a: Q, b: Q, c: Q) -> Q {
        self.onto(self.times(a, b), c)
    }

    /// x + 2^128 top, less a multiple of q. It is under q if q has over 125 bits.
    #[inline(always)]
    fn rest(&self, x: u128, top: u64) -> u128 {
        if (top == 0) & (high(x) < high(self.q)) {
            return x;
        }
        let k = (top * 0x1_0000_0000 + high(x) / 0x1_0000_0000) / (high(self.q) / 0x1_0000_0000 + 1) % 0x1_0000_0000;
        let (a, c) = mac(k, low(self.q), 0, 0);
        let (b, d) = mac(k, high(self.q), c, 0);
        let y = join(a, b);
        assert!(top == d + (x < y) as u64);
        less(x.wrapping_sub(y), self.q, self.q)
    }

    /// t / 2^30
    #[inline(always)]
    fn closed(&self, q: &Limbs, t: Limbs) -> u128 {
        less(upper::<30>(more(t, t.a.wrapping_mul(self.inverse) % 0x4000_0000, q)), self.q, self.q)
    }

    #[inline(always)]
    fn shifted(&self, q: &Limbs, x: &Limbs, k: u64) -> Limbs {
        cut::<30>(self.closed(q, more(ZERO, k, x)))
    }

    #[inline(always)]
    pub fn prepare(&self, c: Q, n: usize) -> Factor {
        if narrow() & (n > 4) {
            let (q, w98) = (cut::<30>(self.q), cut::<30>(c.0));
            let w73 = self.shifted(&q, &w98, 32);
            let w48 = self.shifted(&q, &w73, 32);
            let w24 = self.shifted(&q, &w48, 64);
            return Factor { low: 0, high: 0, weighs: true, weights: Weights { w0: self.shifted(&q, &w24, 64), w24, w48, w73, w98 }, q };
        }
        Factor { weighs: false, weights: NONE, q: ZERO, low: self.step(c.0), high: (c.0 + if c.0 % 2 == 0 { 0 } else { self.q }) / 2 }
    }

    /// f b, from the lowest 63 bits of b and the others. It is under q if b is under 2^126.
    #[inline(always)]
    pub fn product(&self, f: &Factor, b: Q) -> Q {
        if f.weighs {
            return Q(self.closed(&f.q, weigh(ZERO, b.0, &f.weights)));
        }
        let (b0, b1) = (low(b.0) % 0x8000_0000_0000_0000, 2 * high(b.0) + low(b.0) / 0x8000_0000_0000_0000);
        let (u, k) = mac(b0, low(f.low), 0, 0);
        let (w0, l) = mac(b1, low(f.high), u, 0);
        let (v, m) = mac(b0, high(f.low), k, l);
        let (w1, n) = mac(b1, high(f.high), v, 0);
        Q(less(self.step(join(w0, w1)) + join(0, m + n), self.q, self.q))
    }

    /// f b + c. Some tables have mostly zeros.
    #[inline(always)]
    pub fn scaled(&self, f: &Factor, b: Q, c: Q) -> Q {
        if b.0 == 0 { c } else { self.onto(self.product(f, b), c) }
    }

    pub fn pow(&self, a: Q, mut e: u128) -> Q {
        let (mut x, mut y) = (a, self.of(1));
        while e != 0 {
            if e % 2 == 1 {
                y = self.times(y, x);
            }
            x = self.times(x, x);
            e /= 2;
        }
        y
    }

    /// t + a b
    #[inline(always)]
    pub fn more(&self, t: Total, a: Q, b: Q) -> Total {
        if (a.0 == 0) | (b.0 == 0) {
            return t;
        }
        let (low, high) = widening(a.0, b.0, t.low);
        Total { low, high: less(t.high + high, self.q, self.q) }
    }

    #[inline(always)]
    pub fn finish(&self, t: Total) -> Q {
        Q(if t.low == 0 { t.high } else { self.lower(t.low, t.high) })
    }

    /// c and a sum of products of words, which has these digits to the base 2^128.
    #[inline(always)]
    pub fn settle(&self, low: u128, above: u128, top: u64, c: Q) -> Q {
        self.onto(self.finish(Total { low, high: self.rest(above, top) }), c)
    }
}

#[inline(always)]
pub fn begin(c: Q) -> Total {
    Total { low: 0, high: c.0 }
}

#[cfg(test)] #[path = "../tests/residue.rs"] mod tests;
