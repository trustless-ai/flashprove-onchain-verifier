// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Vectors in the prime field.
use crate::field::F;

pub fn zeros(n: usize) -> Vec<F> {
    vec![F(0); n]
}
