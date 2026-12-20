// BLAKE2 reference source code package. Copyright 2012, Samuel Neves.
// NOTICE has the package's heads in full.
//! BLAKE2b-512 without a key.
//! Adapted from blake2.h, blake2b-ref.c, blake2b.c and blake2b-round.h of the BLAKE2 reference source code package.
//! Licence: CC0 1.0, see LICENSE and LICENSE.libb2.
//! Modified by Anthropic, December 2026 (in Rust, unrolled, on any Word, with t[1] and f[1] at 0, and padded ahead). Changes are under this file's licence.
use crate::blake_core::{Eight, Halves, Word};
use crate::byte_io::{put, take_word, word_bytes};

struct Work<W> { v0: W, v1: W, v2: W, v3: W, v4: W, v5: W, v6: W, v7: W, v8: W, v9: W, v10: W, v11: W, v12: W, v13: W, v14: W, v15: W }

#[inline(always)]
fn g1<W: Word>(m: W, a: W, b: W, c: W, d: W) -> (W, W, W, W) {
    let a = a.plus(m).plus(b);
    let d = d.xor(a).ror32();
    let c = c.plus(d);
    let b = b.xor(c).ror24();
    (a, b, c, d)
}

#[inline(always)]
fn g2<W: Word>(m: W, a: W, b: W, c: W, d: W) -> (W, W, W, W) {
    let a = a.plus(m).plus(b);
    let d = d.xor(a).ror16();
    let c = c.plus(d);
    let b = b.xor(c).ror63();
    (a, b, c, d)
}

/// ROUND, on the words that a row of blake2b_sigma picks.
#[inline(always)]
fn round<W: Word>(
    m0: W, m1: W, m2: W, m3: W, m4: W, m5: W, m6: W, m7: W, m8: W, m9: W, m10: W, m11: W, m12: W, m13: W, m14: W, m15: W,
    v: Work<W>,
) -> Work<W> {
    let (v0, v4, v8, v12) = g1(m0, v.v0, v.v4, v.v8, v.v12);
    let (v1, v5, v9, v13) = g1(m2, v.v1, v.v5, v.v9, v.v13);
    let (v2, v6, v10, v14) = g1(m4, v.v2, v.v6, v.v10, v.v14);
    let (v3, v7, v11, v15) = g1(m6, v.v3, v.v7, v.v11, v.v15);
    let (v0, v4, v8, v12) = g2(m1, v0, v4, v8, v12);
    let (v1, v5, v9, v13) = g2(m3, v1, v5, v9, v13);
    let (v2, v6, v10, v14) = g2(m5, v2, v6, v10, v14);
    let (v3, v7, v11, v15) = g2(m7, v3, v7, v11, v15);
    let (v0, v5, v10, v15) = g1(m8, v0, v5, v10, v15);
    let (v1, v6, v11, v12) = g1(m10, v1, v6, v11, v12);
    let (v2, v7, v8, v13) = g1(m12, v2, v7, v8, v13);
    let (v3, v4, v9, v14) = g1(m14, v3, v4, v9, v14);
    let (v0, v5, v10, v15) = g2(m9, v0, v5, v10, v15);
    let (v1, v6, v11, v12) = g2(m11, v1, v6, v11, v12);
    let (v2, v7, v8, v13) = g2(m13, v2, v7, v8, v13);
    let (v3, v4, v9, v14) = g2(m15, v3, v4, v9, v14);
    Work { v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15 }
}

/// IV xor ParamBlock, which begins with digest_length, key_length, fanout and depth. The rest is 0.
#[inline(always)]
pub fn first<W: Word>() -> Eight<W> {
    let p = take_word(&[64, 0, 1, 1, 0, 0, 0, 0], 0);
    Eight {
        w0: W::of(0x6a09e667f3bcc908 ^ p), w1: W::of(0xbb67ae8584caa73b), w2: W::of(0x3c6ef372fe94f82b), w3: W::of(0xa54ff53a5f1d36f1),
        w4: W::of(0x510e527fade682d1), w5: W::of(0x9b05688c2b3e6c1f), w6: W::of(0x1f83d9abfb41bd6b), w7: W::of(0x5be0cd19137e2179),
    }
}

/// Takes the block a | b, which ends the first t0 bytes. f0 is u64::MAX for the last block and 0 before.
#[inline(always)]
pub fn compress<W: Word>(h: &mut Eight<W>, a: &Eight<W>, b: &Eight<W>, t0: u64, f0: u64) {
    let v = Work {
        v0: h.w0, v1: h.w1, v2: h.w2, v3: h.w3, v4: h.w4, v5: h.w5, v6: h.w6, v7: h.w7,
        v8: W::of(0x6a09e667f3bcc908), v9: W::of(0xbb67ae8584caa73b), v10: W::of(0x3c6ef372fe94f82b), v11: W::of(0xa54ff53a5f1d36f1),
        v12: W::of(0x510e527fade682d1 ^ t0), v13: W::of(0x9b05688c2b3e6c1f), v14: W::of(0x1f83d9abfb41bd6b ^ f0), v15: W::of(0x5be0cd19137e2179),
    };
    let v = round(a.w0, a.w1, a.w2, a.w3, a.w4, a.w5, a.w6, a.w7, b.w0, b.w1, b.w2, b.w3, b.w4, b.w5, b.w6, b.w7, v);
    let v = round(b.w6, b.w2, a.w4, b.w0, b.w1, b.w7, b.w5, a.w6, a.w1, b.w4, a.w0, a.w2, b.w3, a.w7, a.w5, a.w3, v);
    let v = round(b.w3, b.w0, b.w4, a.w0, a.w5, a.w2, b.w7, b.w5, b.w2, b.w6, a.w3, a.w6, a.w7, a.w1, b.w1, a.w4, v);
    let v = round(a.w7, b.w1, a.w3, a.w1, b.w5, b.w4, b.w3, b.w6, a.w2, a.w6, a.w5, b.w2, a.w4, a.w0, b.w7, b.w0, v);
    let v = round(b.w1, a.w0, a.w5, a.w7, a.w2, a.w4, b.w2, b.w7, b.w6, a.w1, b.w3, b.w4, a.w6, b.w0, a.w3, b.w5, v);
    let v = round(a.w2, b.w4, a.w6, b.w2, a.w0, b.w3, b.w0, a.w3, a.w4, b.w5, a.w7, a.w5, b.w7, b.w6, a.w1, b.w1, v);
    let v = round(b.w4, a.w5, a.w1, b.w7, b.w6, b.w5, a.w4, b.w2, a.w0, a.w7, a.w6, a.w3, b.w1, a.w2, b.w0, b.w3, v);
    let v = round(b.w5, b.w3, a.w7, b.w6, b.w4, a.w1, a.w3, b.w1, a.w5, a.w0, b.w7, a.w4, b.w0, a.w6, a.w2, b.w2, v);
    let v = round(a.w6, b.w7, b.w6, b.w1, b.w3, a.w3, a.w0, b.w0, b.w4, a.w2, b.w5, a.w7, a.w1, a.w4, b.w2, a.w5, v);
    let v = round(b.w2, a.w2, b.w0, a.w4, a.w7, a.w6, a.w1, a.w5, b.w7, b.w3, b.w1, b.w6, a.w3, b.w4, b.w5, a.w0, v);
    let v = round(a.w0, a.w1, a.w2, a.w3, a.w4, a.w5, a.w6, a.w7, b.w0, b.w1, b.w2, b.w3, b.w4, b.w5, b.w6, b.w7, v);
    let v = round(b.w6, b.w2, a.w4, b.w0, b.w1, b.w7, b.w5, a.w6, a.w1, b.w4, a.w0, a.w2, b.w3, a.w7, a.w5, a.w3, v);
    h.w0 = h.w0.xor(v.v0).xor(v.v8);
    h.w1 = h.w1.xor(v.v1).xor(v.v9);
    h.w2 = h.w2.xor(v.v2).xor(v.v10);
    h.w3 = h.w3.xor(v.v3).xor(v.v11);
    h.w4 = h.w4.xor(v.v4).xor(v.v12);
    h.w5 = h.w5.xor(v.v5).xor(v.v13);
    h.w6 = h.w6.xor(v.v6).xor(v.v14);
    h.w7 = h.w7.xor(v.v7).xor(v.v15);
}

/// h is the chaining value of the first t0 bytes. The buflen bytes after them wait in buf, followed by zeros.
#[derive(Clone, Copy)]
pub struct State {
    h: Eight<u64>,
    pub t0: u64,
    pub buf: [u8; 128],
    pub buflen: usize,
}

#[inline(always)]
pub fn words(x: &[u8], at: usize) -> Eight<u64> {
    Eight {
        w0: take_word(x, at), w1: take_word(x, at + 8), w2: take_word(x, at + 16), w3: take_word(x, at + 24),
        w4: take_word(x, at + 32), w5: take_word(x, at + 40), w6: take_word(x, at + 48), w7: take_word(x, at + 56),
    }
}

#[inline(never)]
fn block(h: &mut Eight<u64>, x: &[u8], t0: u64, f0: u64) {
    assert!(x.len() == 128);
    compress(h, &words(x, 0), &words(x, 64), t0, f0)
}

#[inline(always)]
pub fn init() -> State {
    State { h: first(), t0: 0, buf: [0; 128], buflen: 0 }
}

#[inline(always)]
fn keep(s: &mut State, x: &[u8]) {
    put(&mut s.buf, s.buflen, x);
    s.buflen += x.len();
}

/// Compresses the full buffer.
#[inline(always)]
fn flush(s: &mut State) {
    s.buflen = 0;
    s.t0 += 128;
    block(&mut s.h, &s.buf, s.t0, 0);
    s.buf = [0; 128];
}

#[inline(always)]
fn in_place(s: &mut State, x: &[u8]) {
    s.t0 += 128;
    block(&mut s.h, x, s.t0, 0);
}

/// All but the last block, behind the bytes that fill the buffer. Gives the number of bytes taken.
fn blocks(s: &mut State, x: &[u8], fill: usize) -> usize {
    keep(s, &x[0..fill]);
    flush(s);
    let mut at = fill;
    while x.len() - at > 128 {
        in_place(s, &x[at..at + 128]);
        at += 128;
    }
    at
}

#[inline(always)]
pub fn update(s: &mut State, x: &[u8]) {
    let fill = 128 - s.buflen;
    if x.len() > fill {
        let at = blocks(s, x, fill);
        keep(s, &x[at..x.len()])
    } else {
        keep(s, x)
    }
}

/// blake2b_final, of which it gives the first half.
pub fn last(s: &State) -> [u8; 32] {
    let mut h = s.h;
    block(&mut h, &s.buf, s.t0 + s.buflen as u64, 0xffff_ffff_ffff_ffff);
    digest(&h)
}

#[inline(always)]
pub fn digest(h: &Eight<u64>) -> [u8; 32] {
    let mut out = [0; 32];
    put(&mut out, 0, &word_bytes(h.w0));
    put(&mut out, 8, &word_bytes(h.w1));
    put(&mut out, 16, &word_bytes(h.w2));
    put(&mut out, 24, &word_bytes(h.w3));
    out
}

#[inline(never)]
fn block_of<W: Word, M: Halves<W>>(h: &mut Eight<W>, m: &M, at: usize, t0: usize, f0: u64) {
    compress(h, &m.half(at), &m.half(at + 64), t0 as u64, f0)
}

/// update and final in one, for a message of inlen bytes in each lane.
#[inline(always)]
pub fn whole<W: Word, M: Halves<W>>(m: &M, mut inlen: usize) -> Eight<W> {
    let (mut h, mut t0) = (first(), 0);
    while inlen > 128 {
        let at = t0;
        t0 += 128;
        block_of(&mut h, m, at, t0, 0);
        inlen -= 128;
    }
    block_of(&mut h, m, t0, t0 + inlen, 0xffff_ffff_ffff_ffff);
    h
}
