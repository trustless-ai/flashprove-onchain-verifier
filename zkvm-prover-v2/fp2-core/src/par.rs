// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Work whose parts don't depend on each other. fast/par.rs shares it among threads.

/// f(0), .., f(n - 1).
pub fn map<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(f(i));
    }
    out
}
