// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Bits of bytes.

/// Bit k of the bytes, the lowest first.
#[inline(always)]
pub fn bit(bytes: &[u8], k: usize) -> u64 {
    (bytes[k / 8] as u64 >> (k % 8)) % 2
}
