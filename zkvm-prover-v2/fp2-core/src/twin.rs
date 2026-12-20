// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A twin, which shows that a plan's weights have the rows of a root (KL.Bond.onKept). FV/TopTwin.lean says what it means that it passes.
use crate::files::{Batch, Committed, Programs};

/// The twin is a batch with one request, in which the root stands in the safeguard's place. It has no decoding rule. Its bits are tested too, which klo leaves out.
/// The programs are FV.lowerTwin's.
pub fn verify(programs: Programs, weights: Committed, root: Committed, given: Batch) {
    assert!(given.clients.len() == 1, "a twin has one receipt");
    let first = crate::once::check(&programs.weights, weights);
    let second = crate::once::check(&programs.safeguard, root);
    crate::batch::unlisted(&programs.batch, &first, &second, given);
}
