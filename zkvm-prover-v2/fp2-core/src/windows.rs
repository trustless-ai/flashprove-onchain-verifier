// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Products in E and G from tables of multiples, for targets without the carry-less product. Follows an earlier verifier of this tree.
//! An element is b0 + b1 y with polynomials in x of 64 bits, so s b = b0 s + b1 (y s).
use crate::simd_clmul::{X, left, load, right, store, xor};

pub trait Fold {
    /// low + x^64 high, if the words of high have 60 bits.
    fn fold(low: X, high: X) -> X;
}

/// x^K a, where K + R = 64.
#[inline(always)]
fn shifted<T: Fold, const K: i32, const R: i32>(a: X) -> X {
    T::fold(left::<K>(a), right::<R>(a))
}

/// Entry d is a times the polynomial with the bits of d.
#[inline(always)]
fn sixteen<T: Fold>(a: X) -> [X; 16] {
    let (b, c, d) = (shifted::<T, 1, 63>(a), shifted::<T, 2, 62>(a), shifted::<T, 3, 61>(a));
    let (e, f) = (xor(a, b), xor(c, d));
    [load(0), a, b, e, c, xor(c, a), xor(c, b), xor(c, e), d, xor(d, a), xor(d, b), xor(d, e), f, xor(f, a), xor(f, b), xor(f, e)]
}

#[inline(always)]
fn row(table: &mut [X; 256], i: usize, low: &[X; 16], high: X) {
    for j in 0..16 {
        table[16 * i + j] = xor(low[j], high);
    }
}

/// The same for d < 256.
#[inline(never)]
fn bytes<T: Fold>(a: X) -> [X; 256] {
    let (low, high, mut table) = (sixteen::<T>(a), sixteen::<T>(shifted::<T, 4, 60>(a)), [load(0); 256]);
    for i in 0..16 {
        row(&mut table, i, &low, high[i]);
    }
    table
}

/// Horner's rule on so many digits below bit k. They have K bits and N values.
#[inline(always)]
fn digits<const N: usize, const K: i32, const R: i32>(s: &[X; N], ys: &[X; N], b0: u64, b1: u64, n: usize, mut k: u32, mut low: X, mut high: X) -> (u32, X, X) {
    for _ in 0..n {
        k -= K as u32;
        let t = xor(s[(b0 >> k) as usize % N], ys[(b1 >> k) as usize % N]);
        high = xor(left::<K>(high), right::<R>(low));
        low = xor(left::<K>(low), t);
    }
    (k, low, high)
}

/// In two loops of n turns, which are short enough to be unrolled.
#[inline(always)]
fn times<T: Fold, const N: usize, const K: i32, const R: i32>(s: &[X; N], ys: &[X; N], n: usize, b: X) -> X {
    let both = store(b);
    let (b0, b1) = (both as u64, (both >> 64u32) as u64);
    let (k, low, high) = digits::<N, K, R>(s, ys, b0, b1, n, 64, load(0), load(0));
    let (k, low, high) = digits::<N, K, R>(s, ys, b0, b1, n, k, low, high);
    assert!(k == 0);
    T::fold(low, high)
}

#[inline(always)]
pub fn short<T: Fold>(s: &[X; 16], ys: &[X; 16], b: X) -> X {
    times::<T, 16, 4, 60>(s, ys, 8, b)
}

#[inline(always)]
pub fn long<T: Fold>(s: &[X; 256], ys: &[X; 256], b: X) -> X {
    times::<T, 256, 8, 56>(s, ys, 4, b)
}

#[inline(never)]
pub fn product<T: Fold>(s: X, ys: X, b: X) -> X {
    short::<T>(&sixteen::<T>(s), &sixteen::<T>(ys), b)
}

/// An element s beside y s, prepared for n products.
pub enum Factor {
    One,
    Bare(X, X),
    Short([X; 16], [X; 16]),
    Long([X; 256], [X; 256]),
}

#[inline(always)]
pub fn prepare<T: Fold>(s: X, ys: X, n: usize) -> Factor {
    if store(s) == 1 {
        Factor::One
    } else if !crate::kind::carryless() {
        Factor::Bare(s, ys)
    } else if n < 24 {
        Factor::Short(sixteen::<T>(s), sixteen::<T>(ys))
    } else {
        Factor::Long(bytes::<T>(s), bytes::<T>(ys))
    }
}
