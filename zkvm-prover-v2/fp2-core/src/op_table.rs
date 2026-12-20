// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Tables of products over bits, of powers and of points. FV/Op/Table.lean says what each instruction means.
use crate::halves::{halve, raise};
use crate::value::{Args, Val};

pub fn run(code: usize, x: Args, w: &[usize]) -> Val {
    if code == 0 {
        crate::points::run(x, w)
    } else if code == 1 {
        Val::Prime(halve(&(), x.get(0).fs(), x.get(1).fs(), w))
    } else if code == 2 {
        Val::Binary(halve(&(), x.get(0).es(), x.get(1).es(), w))
    } else if code == 3 {
        Val::Prime(raise(&(), x.get(0).fs(), w))
    } else if code == 4 {
        Val::Binary(raise(&(), x.get(0).es(), w))
    } else {
        panic!("no such instruction")
    }
}
