// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Copies of registers.
use crate::value::{Transcript, Val};

pub fn copy(v: &Val) -> Val {
    match v {
        Val::Freed => Val::Freed,
        Val::Prime(x) => Val::Prime(x.clone()),
        Val::Binary(x) => Val::Binary(x.clone()),
        Val::Bytes(x) => Val::Bytes(x.clone()),
        Val::Numbers(x) => Val::Numbers(x.clone()),
        Val::Transcript(t) => Val::Transcript(Box::new(Transcript { state: t.state, from: t.from, pos: t.pos, got: t.got.clone() })),
        Val::Late(m, x) => Val::Late(*m, x.clone()),
        Val::Third(x) => Val::Third(x.clone()),
        Val::Logs(x) => Val::Logs(x.clone()),
    }
}
