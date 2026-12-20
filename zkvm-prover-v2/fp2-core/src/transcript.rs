// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The hash chain of the transcript.
use crate::hash::{Digest, Hasher};

/// KL.File.chain. The label is given by its letters.
#[inline(always)]
pub fn chain(state: &Digest, label: &[u8], data: &[u8]) -> Digest {
    assert!(label.len() < 256);
    let mut s = Hasher::new();
    s.update(state);
    s.update(&[label.len() as u8, 0, 0, 0]);
    s.update(label);
    s.update(data);
    s.tag(2);
    s.finish()
}

/// The state with which KL.File.Q.start begins.
pub fn start(label: &[u8], statement: &[u8]) -> Digest {
    chain(&[0; 32], label, statement)
}
