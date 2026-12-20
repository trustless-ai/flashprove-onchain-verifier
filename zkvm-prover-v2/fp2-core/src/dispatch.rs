// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! One instruction, by its group (FV.OpGroup.number).
use crate::value::{Args, Val};

#[inline(always)]
pub fn run(group: usize, code: usize, x: Args, w: &[usize]) -> Val {
    assert!(group < 9, "no such group");
    if group == 0 {
        crate::op_sum::run(code, x, w)
    } else if group == 1 {
        crate::op_table::run(code, x, w)
    } else if group == 2 {
        crate::op_bits::run(code, x, w)
    } else if group == 3 {
        crate::op_view::run(code, x, w)
    } else if group == 4 {
        crate::op_coin::run(code, x, w)
    } else if group == 5 {
        crate::op_step::run(code, x, w)
    } else if group == 6 {
        crate::op_client::run(code, x, w)
    } else if group == 7 {
        crate::op_late::run(code, x, w)
    } else {
        crate::op_far::run(code, x, w)
    }
}
