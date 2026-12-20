// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A file of several sections (FV.Low.pack). Each stands behind its length.
use crate::numbers::number;

pub fn section(file: &[u8], k: usize) -> &[u8] {
    let (n, pos) = number(file, skip(file, k));
    &file[pos..pos + n]
}

fn skip(file: &[u8], k: usize) -> usize {
    let mut pos = 0;
    for _ in 0..k {
        let (n, next) = number(file, pos);
        pos = next + n;
    }
    pos
}

#[cfg(test)] #[path = "../tests/sections.rs"] mod tests;
