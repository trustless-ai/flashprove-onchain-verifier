// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The digests of a Merkle tree's leaves (KL.File.leaf), which stand side by side in the proof from pos on.
use crate::byte_io::take;
use crate::hash::Digest;
use crate::hash_many::{many, runs};

/// FlashProve.Compiler.LeafRule.
#[derive(Clone, Copy)]
pub enum Rule {
    /// The tree's number, and whether the content is padded to a multiple of 64 bytes.
    Salted(u8, bool),
    Whole,
    Parts(usize),
}

pub fn salt_length(rule: Rule) -> usize {
    match rule {
        Rule::Salted(_, _) => 32,
        _ => 0,
    }
}

/// What a tag adds to a message of so many bytes.
fn ending(tagged: bool, length: usize, tag: u8) -> Vec<u8> {
    let mut out = Vec::new();
    if tagged {
        if length % 2 == 0 {
            out.push(tag);
        } else {
            out.push(0);
            out.push(tag + 128);
        }
    }
    out
}

#[inline(always)]
fn mark(place: u64, tree: u8) -> [u8; 6] {
    [place as u8, (place >> 8u32) as u8, (place >> 16u32) as u8, (place >> 24u32) as u8, tree, (place >> 32u32) as u8]
}

fn padding_length(padded: bool, length: usize) -> usize {
    if padded { (64 - length % 64) % 64 } else { 0 }
}

/// Each leaf is a salt and a content. The contents are hashed where they lie.
fn salted(columns: &[u8], length: usize, tree: u8, padded: bool, places: &[usize]) -> Vec<Digest> {
    let padding = vec![0u8; padding_length(padded, length)];
    let bare = padding.len() + 38;
    let tail = ending(true, length + bare, 1);
    let (stride, extra) = (32 + length, bare + tail.len());
    let mut tails = Vec::with_capacity(extra * places.len());
    for q in 0..places.len() {
        tails.extend_from_slice(&padding);
        tails.extend_from_slice(&take::<32>(columns, stride * q));
        tails.extend_from_slice(&mark(places[q] as u64, tree));
        tails.extend_from_slice(&tail);
    }
    many(&columns[32..columns.len()], stride, length, &tails, extra, places.len())
}

/// The digests of all parts of n leaves.
fn part_digests(columns: &[u8], length: usize, count: usize, n: usize) -> Vec<Digest> {
    let part = length / count;
    let tail = ending(part != 128, part, 16);
    let (size, all) = (part + tail.len(), count * n);
    let mut text = Vec::with_capacity(size * all);
    for i in 0..all {
        let start = length * (i / count) + part * (i % count);
        text.extend_from_slice(&columns[start..start + part]);
        text.extend_from_slice(&tail);
    }
    runs(&text, size)
}

fn append_digests(text: &mut Vec<u8>, digests: &[Digest], first: usize, count: usize) {
    for i in 0..count {
        text.extend_from_slice(&digests[first + i]);
    }
}

fn parts(columns: &[u8], length: usize, count: usize, n: usize) -> Vec<Digest> {
    let digests = part_digests(columns, length, count, n);
    let bare = 32 * count;
    let tail = ending(count != 8, bare, 18);
    let size = bare + tail.len();
    let mut text = Vec::with_capacity(size * n);
    for q in 0..n {
        append_digests(&mut text, &digests, count * q, count);
        text.extend_from_slice(&tail);
    }
    runs(&text, size)
}

/// The digest of each place's leaf, whose content has the given length, and the position behind the leaves.
pub fn leaves(proof: &[u8], pos: usize, length: usize, rule: Rule, places: &[usize]) -> (Vec<Digest>, usize) {
    let end = pos + (salt_length(rule) + length) * places.len();
    let columns = &proof[pos..end];
    match rule {
        Rule::Salted(tree, padded) => (salted(columns, length, tree, padded, places), end),
        Rule::Whole => (many(columns, length, length, columns, 0, places.len()), end),
        Rule::Parts(count) => (parts(columns, length, count, places.len()), end),
    }
}
