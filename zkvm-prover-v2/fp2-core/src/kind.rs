// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What the target lacks. Each answer only picks the faster of two forms. Lean holds these functions opaque, so the proofs cover both.

/// No instruction gives the whole product of two words.
#[inline(always)]
pub fn narrow() -> bool { cfg!(target_family = "wasm") }

/// None gives their carry-less product.
#[inline(always)]
pub fn carryless() -> bool { !cfg!(any(target_feature = "pclmulqdq", target_feature = "aes")) }

/// There are no vectors of four words or more.
#[inline(always)]
pub fn lanes() -> bool { !cfg!(target_feature = "avx2") }

/// Vectors of two words beat single words.
#[inline(always)]
pub fn pairs() -> bool { cfg!(target_family = "wasm") }
