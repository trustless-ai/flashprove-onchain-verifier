// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The verifier. It accepts by returning and refuses by a panic. FV/Top.lean says what it means that it accepts.
use crate::files::{Batch, Committed, Programs};

/// The first two steps don't depend on the batch, so their results may be kept for a provider's later batches.
pub fn verify(programs: Programs, weights: Committed, safeguard: Committed, given: Batch) {
    let first = crate::once::check(&programs.weights, weights);
    let second = crate::once::check(&programs.safeguard, safeguard);
    crate::batch::check(&programs.batch, &first, &second, given);
}
