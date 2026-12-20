// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! KL.Hash.blake true of many messages of one length, one, two or eight at a time.
use crate::blake_core::{Eight, Halves, Word, zeros};
use crate::blake_ref::{compress, digest, first, whole, words};
use crate::byte_io::{put, take};
use crate::hash::{Digest, Hasher};
use crate::hash_lanes::{digests, paired, transpose, two_digests};
use crate::kind::{lanes, pairs};
use crate::simd::{P, V, load_bytes};

/// Message i is `size` bytes of `heads` from i * stride on, and then `extra` bytes of `tails` from i * extra on.
#[derive(Clone, Copy)]
struct Messages<'a> { heads: &'a [u8], stride: usize, size: usize, tails: &'a [u8], extra: usize }

#[inline(always)]
fn head<'a>(m: Messages<'a>, i: usize) -> &'a [u8] {
    let at = i * m.stride;
    &m.heads[at..at + m.size]
}

#[inline(always)]
fn tail<'a>(m: Messages<'a>, i: usize) -> &'a [u8] {
    let at = i * m.extra;
    &m.tails[at..at + m.extra]
}

/// 64 bytes of a | b | zeros.
#[inline(never)]
fn edge(a: &[u8], b: &[u8], at: usize) -> [u8; 64] {
    let (from, to) = (at.min(a.len()), (at + 64).min(a.len()));
    let mut out = [0; 64];
    put(&mut out, 0, &a[from..to]);
    put(&mut out, to - from, &b[(at - from).min(b.len())..(at + 64 - to).min(b.len())]);
    out
}

/// The numbers of the eight messages from i on. The last one stands in for those past it.
#[inline(always)]
fn group(i: usize, last: usize) -> Eight<usize> {
    Eight {
        w0: i.min(last), w1: (i + 1).min(last), w2: (i + 2).min(last), w3: (i + 3).min(last),
        w4: (i + 4).min(last), w5: (i + 5).min(last), w6: (i + 6).min(last), w7: (i + 7).min(last),
    }
}

#[inline(always)]
fn inner_row(m: Messages, i: usize, at: usize) -> V {
    load_bytes(take::<64>(head(m, i), at))
}

#[inline(always)]
fn outer_row(m: Messages, i: usize, at: usize) -> V {
    load_bytes(edge(head(m, i), tail(m, i), at))
}

#[inline(always)]
fn inner_rows(m: Messages, g: &Eight<usize>, at: usize) -> Eight<V> {
    Eight {
        w0: inner_row(m, g.w0, at), w1: inner_row(m, g.w1, at), w2: inner_row(m, g.w2, at), w3: inner_row(m, g.w3, at),
        w4: inner_row(m, g.w4, at), w5: inner_row(m, g.w5, at), w6: inner_row(m, g.w6, at), w7: inner_row(m, g.w7, at),
    }
}

#[inline(never)]
fn outer_rows(m: Messages, g: &Eight<usize>, at: usize) -> Eight<V> {
    Eight {
        w0: outer_row(m, g.w0, at), w1: outer_row(m, g.w1, at), w2: outer_row(m, g.w2, at), w3: outer_row(m, g.w3, at),
        w4: outer_row(m, g.w4, at), w5: outer_row(m, g.w5, at), w6: outer_row(m, g.w6, at), w7: outer_row(m, g.w7, at),
    }
}

/// Half a block of each message of the group.
#[inline(always)]
fn half(m: Messages, g: &Eight<usize>, at: usize) -> Eight<V> {
    if at + 64 <= m.size { transpose(inner_rows(m, g, at)) } else { transpose(outer_rows(m, g, at)) }
}

#[inline(always)]
fn row(m: Messages, i: usize, at: usize) -> [u8; 64] {
    if at + 64 <= m.size { take::<64>(head(m, i), at) } else { edge(head(m, i), tail(m, i), at) }
}

struct One<'a> { m: Messages<'a>, i: usize }

impl<'a> Halves<u64> for One<'a> {
    #[inline(always)]
    fn half(&self, at: usize) -> Eight<u64> {
        words(&row(self.m, self.i, at), 0)
    }
}

struct Two<'a> { m: Messages<'a>, i: usize, j: usize }

impl<'a> Halves<P> for Two<'a> {
    #[inline(always)]
    fn half(&self, at: usize) -> Eight<P> {
        paired(&row(self.m, self.i, at), &row(self.m, self.j, at))
    }
}

struct Group<'a> { m: Messages<'a>, g: &'a Eight<usize> }

impl<'a> Halves<V> for Group<'a> {
    #[inline(always)]
    fn half(&self, at: usize) -> Eight<V> {
        half(self.m, self.g, at)
    }
}

/// BLAKE2b-512 in each lane. Half a block has code of its own, for speed.
#[inline(always)]
fn standard<W: Word, M: Halves<W>>(m: &M, length: usize) -> Eight<W> {
    if length > 64 {
        return whole(m, length);
    }
    let mut h = first();
    compress(&mut h, &m.half(0), &zeros(), length as u64, 0xffff_ffff_ffff_ffff);
    h
}

#[inline(always)]
fn byte(a: &[u8], b: &[u8], at: usize) -> u8 {
    if at < a.len() { a[at] } else { b[at - a.len()] }
}

#[cold]
fn alone(a: &[u8], b: &[u8]) -> Digest {
    let mut s = Hasher::new();
    s.update(a);
    s.update(b);
    s.finish()
}

/// Hashes message i again if it may be one of those where KL.Hash.blake is not the standard function.
#[inline(always)]
fn mended(m: Messages, i: usize, digest: Digest) -> Digest {
    let length = m.size + m.extra;
    if length % 2 == 0 {
        return digest;
    }
    let (a, b) = (head(m, i), tail(m, i));
    if byte(a, b, length - 1) == 64 || length == 41 && byte(a, b, 32) == 255 { alone(a, b) } else { digest }
}

#[inline(always)]
fn push_some(out: &mut Vec<Digest>, m: Messages, i: usize, count: usize, all: &[u8]) {
    for l in 0..count {
        out.push(mended(m, i + l, take::<32>(all, 32 * l)));
    }
}

#[inline(always)]
fn by_eights(out: &mut Vec<Digest>, m: Messages, n: usize) {
    for k in 0..(n + 7) / 8 {
        let i = 8 * k;
        push_some(out, m, i, (n - i).min(8), &digests(&standard(&Group { m, g: &group(i, n - 1) }, m.size + m.extra)));
    }
}

#[inline(always)]
fn by_twos(out: &mut Vec<Digest>, m: Messages, n: usize) {
    for k in 0..(n + 1) / 2 {
        let i = 2 * k;
        push_some(out, m, i, (n - i).min(2), &two_digests(&standard(&Two { m, i, j: (i + 1).min(n - 1) }, m.size + m.extra)));
    }
}

#[inline(always)]
fn by_ones(out: &mut Vec<Digest>, m: Messages, n: usize) {
    for i in 0..n {
        push_some(out, m, i, 1, &digest(&standard(&One { m, i }, m.size + m.extra)));
    }
}

/// The hashes of n messages. Message i is heads[i * stride..][..size], which is read in place, and then tails[i * extra..][..extra].
#[inline(never)]
pub fn many(heads: &[u8], stride: usize, size: usize, tails: &[u8], extra: usize, n: usize) -> Vec<Digest> {
    assert!((n == 0) | (n * stride + size <= heads.len() + stride));
    assert!(n * extra <= tails.len());
    let (m, mut out) = (Messages { heads, stride, size, tails, extra }, Vec::with_capacity(n));
    if pairs() { by_twos(&mut out, m, n) } else if lanes() { by_ones(&mut out, m, n) } else { by_eights(&mut out, m, n) }
    out
}

/// The hash of each whole run of so many bytes.
pub fn runs(x: &[u8], size: usize) -> Vec<Digest> {
    many(x, size, size, x, 0, x.len() / size)
}

#[cfg(test)] #[path = "../tests/hash_many.rs"] mod tests;
