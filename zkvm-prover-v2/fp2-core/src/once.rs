// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A commitment's one-time proof, link and names (KL.File.linked). FV/Lower/Once.lean writes the program.
use crate::byte_io::take;
use crate::files::Committed;
use crate::hash::{Digest, tagged};
use crate::once_proof::{first, joined, part, single};

/// Gives the head that batches go on from: 96 bytes of statement, which begin with the id, then the copy's root and the index.
pub fn check(program: &[u8], given: Committed) -> Vec<u8> {
    let front = first(program, 0, &given.id, given.proof);
    match given.link {
        None => head(&given.id, &front, &given.names),
        Some(link) => head(&given.id, &first(program, 1, &given.id, link), &given.names),
    }
}

/// The rest of KL.File.link. A proof has one copy, which the names must name.
fn head(id: &Digest, front: &[u8], names: &[u8]) -> Vec<u8> {
    let copy: [u8; 4] = take(names, 0);
    assert!(copy == [1, 0, 0, 0], "the names aren't those of the first copy");
    let root: Digest = take(names, 4);
    let end = crate::tree_paths::paths(names, 36, 1, &take(front, 34), single(0), single(tagged(&root, 21)));
    assert!(end == names.len(), "the names' file is too long");
    let statement = joined(&joined(id, &tagged(front, 9)), &tagged(&joined(&copy, &root), 9));
    joined(&joined(&statement, &root), &part(front, 66, front.len() - 66))
}
