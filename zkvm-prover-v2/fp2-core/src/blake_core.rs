// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What blake_ref.rs computes on: words, or vectors of them.
use crate::simd::{self, P, V};

pub trait Word: Copy {
    fn of(x: u64) -> Self;
    fn plus(self, other: Self) -> Self;
    fn xor(self, other: Self) -> Self;
    fn ror32(self) -> Self;
    fn ror24(self) -> Self;
    fn ror16(self) -> Self;
    fn ror63(self) -> Self;
}

impl Word for u64 {
    #[inline(always)] fn of(x: u64) -> u64 { x }
    #[inline(always)] fn plus(self, other: u64) -> u64 { self.wrapping_add(other) }
    #[inline(always)] fn xor(self, other: u64) -> u64 { self ^ other }
    #[inline(always)] fn ror32(self) -> u64 { self.rotate_right(32) }
    #[inline(always)] fn ror24(self) -> u64 { self.rotate_right(24) }
    #[inline(always)] fn ror16(self) -> u64 { self.rotate_right(16) }
    #[inline(always)] fn ror63(self) -> u64 { self.rotate_right(63) }
}

impl Word for V {
    #[inline(always)] fn of(x: u64) -> V { simd::splat(x) }
    #[inline(always)] fn plus(self, other: V) -> V { simd::add(self, other) }
    #[inline(always)] fn xor(self, other: V) -> V { simd::xor(self, other) }
    #[inline(always)] fn ror32(self) -> V { simd::rotate::<32>(self) }
    #[inline(always)] fn ror24(self) -> V { simd::rotate::<24>(self) }
    #[inline(always)] fn ror16(self) -> V { simd::rotate::<16>(self) }
    #[inline(always)] fn ror63(self) -> V { simd::rotate::<63>(self) }
}

impl Word for P {
    #[inline(always)] fn of(x: u64) -> P { simd::pair(x, x) }
    #[inline(always)] fn plus(self, other: P) -> P { simd::add2(self, other) }
    #[inline(always)] fn xor(self, other: P) -> P { simd::xor2(self, other) }
    #[inline(always)] fn ror32(self) -> P { simd::rotate2::<32>(self) }
    #[inline(always)] fn ror24(self) -> P { simd::rotate2::<24>(self) }
    #[inline(always)] fn ror16(self) -> P { simd::rotate2::<16>(self) }
    #[inline(always)] fn ror63(self) -> P { simd::rotate2::<63>(self) }
}

/// A chaining value, or half a block.
#[derive(Clone, Copy)]
pub struct Eight<W> { pub w0: W, pub w1: W, pub w2: W, pub w3: W, pub w4: W, pub w5: W, pub w6: W, pub w7: W }

/// Messages that go on with zeros.
pub trait Halves<W> {
    /// The 64 bytes from this place on.
    fn half(&self, at: usize) -> Eight<W>;
}

#[inline(always)]
pub fn zeros<W: Word>() -> Eight<W> {
    let z = W::of(0);
    Eight { w0: z, w1: z, w2: z, w3: z, w4: z, w5: z, w6: z, w7: z }
}
