// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A client's own leaves. FV/Op/Client.lean says what each instruction means.
use crate::value::{Args, Val};

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 0 { crate::noise::times(x, w) } else { crate::own_leaves::run(code, x, w) }
}
