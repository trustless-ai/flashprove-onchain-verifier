// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! From known nodes of a Merkle tree up to its root, a level at a time (KL.File.paths and fours).
//! Each function reads the proof from pos on, and gives the position behind what it read.
use crate::byte_io::take;
use crate::distinct::firsts;
use crate::hash::Digest;
use crate::hash_many::runs;

/// For each of the K children of each parent: 1 + the index of its place, or 0 if it isn't known.
#[inline(always)]
fn seat<const K: usize>(places: &[usize], ranks: &[usize], parents: usize) -> Vec<usize> {
    let mut seats = vec![0usize; K * parents];
    for i in 0..places.len() {
        let slot = K * ranks[i] + places[i] % K;
        assert!(seats[slot] == 0, "a node is listed twice");
        let entry = i + 1;
        seats[slot] = entry;
    }
    seats
}

/// The parents of the known nodes, and the digests of all their children. A child beyond the width is zeros.
#[inline(always)]
fn children<const K: usize>(
    proof: &[u8],
    mut pos: usize,
    width: usize,
    places: &[usize],
    nodes: &[Digest],
) -> (Vec<usize>, Vec<u8>, usize) {
    assert!(pos <= proof.len(), "the proof is too short");
    let (above, ranks) = firsts::<K>(places);
    let seats = seat::<K>(places, &ranks, above.len());
    let mut text = Vec::with_capacity(32 * seats.len());
    for slot in 0..seats.len() {
        let entry = seats[slot];
        if entry != 0 {
            text.extend_from_slice(&nodes[entry - 1]);
        } else if K * above[slot / K] + slot % K < width {
            let end = pos + 32;
            text.extend_from_slice(&proof[pos..end]);
            pos = end;
        } else {
            text.extend_from_slice(&[0u8; 32]);
        }
    }
    (above, text, pos)
}

/// The level above. A last node without a neighbour moves up unchanged.
fn twos(proof: &[u8], pos: usize, width: usize, places: &[usize], nodes: &[Digest]) -> (Vec<usize>, Vec<Digest>, usize) {
    let (above, text, end) = children::<2>(proof, pos, width, places, nodes);
    let mut hashed = runs(&text, 64);
    for j in 0..above.len() {
        if above[j] >= width / 2 {
            let alone = take::<32>(&text, 64 * j);
            hashed[j] = alone;
        }
    }
    (above, hashed, end)
}

fn all_below(places: &[usize], width: usize) {
    for i in 0..places.len() {
        assert!(places[i] < width, "a place lies outside its tree");
    }
}

/// The level above, in a tree whose lowest nodes stand over four leaves.
pub fn fours(proof: &[u8], pos: usize, width: usize, places: &[usize], nodes: &[Digest]) -> (Vec<usize>, Vec<Digest>, usize) {
    assert!(width % 4 == 0, "the leaves do not come in fours");
    all_below(places, width);
    let (above, text, end) = children::<4>(proof, pos, width, places, nodes);
    (above, runs(&text, 128), end)
}

fn all_root(nodes: &[Digest], root: &Digest) {
    for i in 0..nodes.len() {
        assert!(nodes[i] == *root, "a path does not lead to its root");
    }
}

/// Holds these nodes, at different places of a level of the given width, to the root.
pub fn paths(proof: &[u8], mut pos: usize, mut width: usize, root: &Digest, mut places: Vec<usize>, mut nodes: Vec<Digest>) -> usize {
    assert!(places.len() == nodes.len(), "each place has one node");
    all_below(&places, width);
    while width > 1 {
        (places, nodes, pos) = twos(proof, pos, width, &places, &nodes);
        width -= width / 2;
    }
    all_root(&nodes, root);
    pos
}
