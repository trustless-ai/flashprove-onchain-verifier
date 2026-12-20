// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The machine's slots. Each holds one register after another.
use crate::value::Val;
use crate::value_copy::copy;

/// The inputs, and so many empty slots.
pub fn widened(inputs: Vec<Val>, more: usize) -> Vec<Val> {
    let mut all = inputs;
    for _ in 0..more {
        all.push(Val::Freed);
    }
    all
}

/// Every write to a slot goes through here.
#[inline(always)]
pub fn store(registers: &mut [Val], k: usize, v: Val) {
    registers[k] = v;
}

#[inline(always)]
pub fn release(registers: &mut [Val], which: &[usize]) {
    for i in 0..which.len() {
        store(registers, which[i], Val::Freed);
    }
}

pub fn copies(registers: &[Val], which: &[usize]) -> Vec<Val> {
    let mut all = Vec::with_capacity(which.len());
    for i in 0..which.len() {
        all.push(copy(&registers[which[i]]));
    }
    all
}

/// A task's slots. Those from 'first' on go to these shared ones.
pub struct Done {
    pub registers: Vec<Val>,
    pub first: usize,
    pub onto: Vec<usize>,
}

fn empty() -> Val {
    Val::Freed
}

fn hand(shared: &mut [Val], registers: &mut [Val], first: usize, onto: &[usize]) {
    for j in 0..onto.len() {
        let v = std::mem::replace(&mut registers[first + j], empty());
        store(shared, onto[j], v);
    }
}

fn hand_all(shared: &mut [Val], d: &mut Done) {
    hand(shared, &mut d.registers, d.first, &d.onto)
}

pub fn give(shared: &mut [Val], ended: &mut [Done]) {
    for t in 0..ended.len() {
        hand_all(shared, &mut ended[t]);
    }
}
