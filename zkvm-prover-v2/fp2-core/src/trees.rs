// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Openings of Merkle trees (KL.File.opening), and queries, whose places may repeat (KL.Act.rounds).
//! Each function reads the proof from pos on, and gives the position behind what it read.
use crate::distinct::lasts;
use crate::hash::Digest;
use crate::tree_leaves::{Rule, leaves, salt_length};
use crate::tree_paths::{fours, paths};

/// FlashProve.Compiler.TreeShape.
#[derive(Clone, Copy)]
pub struct Shape {
    pub leaves: usize,
    pub leaf_length: usize,
    pub rule: Rule,
    pub fours: bool,
}

fn in_fours(shape: &Shape) -> bool {
    shape.fours && shape.leaves % 4 == 0 && shape.leaves > 0
}

/// Reads the leaves at these different places, and holds them to the root.
pub fn opening(proof: &[u8], pos: usize, shape: &Shape, root: &Digest, places: Vec<usize>) -> usize {
    let (nodes, pos) = leaves(proof, pos, shape.leaf_length, shape.rule, &places);
    if in_fours(shape) {
        let (above, hashed, pos) = fours(proof, pos, shape.leaves, &places, &nodes);
        paths(proof, pos, shape.leaves / 4, root, above, hashed)
    } else {
        paths(proof, pos, shape.leaves, root, places, nodes)
    }
}

/// Opens each place once. Gives where each place's content begins in the proof, and the new position.
pub fn query(proof: &[u8], pos: usize, shape: &Shape, root: &Digest, all: &[usize]) -> (Vec<usize>, usize) {
    let (places, ranks) = lasts(all);
    let end = opening(proof, pos, shape, root, places);
    let salt = salt_length(shape.rule);
    let size = salt + shape.leaf_length;
    let mut starts = Vec::with_capacity(ranks.len());
    for q in 0..ranks.len() {
        starts.push(pos + size * ranks[q] + salt);
    }
    (starts, end)
}

#[cfg(test)] #[path = "../tests/trees.rs"] mod tests;
