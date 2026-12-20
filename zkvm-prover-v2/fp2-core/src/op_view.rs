// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Conversions between bytes and the two fields. FV/Op/View.lean says what each instruction means.
use crate::byte_io::{put, word_bytes};
use crate::ext::E;
use crate::field::F;
use crate::value::{Args, Val};

fn entries(bytes: &[u8], n: usize, width: usize) -> Vec<F> {
    assert!((width == 8) | (width == 16));
    let mut out = vec![F(0); n];
    crate::field_bytes::entries(&mut out, 0, n, width == 16, bytes);
    out
}

fn words(bytes: &[u8], n: usize) -> Vec<E> {
    let mut out = vec![E::zero(); n];
    crate::ext_bytes::words(&mut out, 0, n, bytes);
    out
}

fn elements(bytes: &[u8], n: usize) -> Vec<E> {
    let mut out = vec![E::zero(); n];
    crate::ext_bytes::elements(&mut out, 0, n, bytes);
    out
}

fn columns(bytes: &[u8], n: usize) -> Vec<E> {
    let mut out = vec![E::zero(); n];
    crate::ext_columns::columns(&mut out, 0, n, bytes);
    out
}

fn written(table: &[E], n: usize) -> Vec<u8> {
    let mut out = vec![0u8; 16 * n];
    for j in 0..n {
        let x = table[j];
        put(&mut out, 16 * j, &word_bytes(x.low()));
        put(&mut out, 16 * j + 8, &word_bytes(x.high()));
    }
    out
}

fn part(bytes: &[u8], first: usize, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(&bytes[first..first + n]);
    out
}

fn literal(w: &[usize]) -> Vec<u8> {
    let mut out = Vec::new();
    for j in 0..w.len() {
        out.push(w[j] as u8);
    }
    out
}

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 6 { Val::Bytes(literal(w)) } else { converted(code, x, w) }
}

fn converted(code: usize, x: Args, w: &[usize]) -> Val {
    let source = x.get(0);
    let n = w[0];
    if code == 0 {
        Val::Prime(entries(source.bytes(), n, w[1]))
    } else if code == 1 {
        Val::Binary(words(source.bytes(), n))
    } else if code == 2 {
        Val::Binary(elements(source.bytes(), n))
    } else if code == 3 {
        Val::Binary(columns(source.bytes(), n))
    } else if code == 7 {
        Val::Bytes(part(source.bytes(), w[1], n))
    } else if code == 5 {
        Val::Prime(crate::exact_digits::digits(source.fs(), n, w[1], w[2], w[3] != 0, w[4] != 0))
    } else {
        assert!(code == 4, "no such instruction");
        Val::Bytes(written(source.es(), n))
    }
}

#[cfg(test)] #[path = "../tests/op_view.rs"] mod tests;
