// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Runs a program from its bytes. FV.Low.Encode.Listing.numbers says how they are laid out.
//! It comes in stages. The tasks of a stage read the shared slots and write slots of their own, so they may run side by side.
//! Steps name slots by their places in a table, so that tasks can share texts.
use crate::numbers::{fill, list, look_up, number, spread};
use crate::slots::{Done, copies, give, release, store, widened};
use crate::value::{Args, Val};

/// What all tasks of a stage read.
#[derive(Clone, Copy)]
struct Stage<'a> { shared: &'a [Val], forms: &'a [usize], code: &'a [u8], texts: usize }

/// The form has the group, the code, the number of arguments, the number of slots that follow at 'start', and the words.
/// Those slots are the arguments', the result's, and the ones to be emptied.
#[inline(never)]
fn perform(registers: &mut [Val], which: &mut [usize], form: &[usize], table: &[usize], s: Stage, start: usize) -> usize {
    let args = form[2];
    let all = form[3];
    let pos = look_up(which, all, s.code, start, table);
    let result = crate::dispatch::run(form[0], form[1], Args { registers, shared: s.shared, which: &which[0..args] }, &form[4..form.len()]);
    store(registers, which[args], result);
    release(registers, &which[args + 1..all]);
    pos
}

/// A step begins with the place of its form among the shared ones, or with 0 and a form of its own.
#[inline(always)]
fn step(registers: &mut [Val], which: &mut [usize], own: &mut [usize], table: &[usize], s: Stage, start: usize) -> usize {
    let (place, pos) = number(s.code, start);
    if place == 0 {
        let (n, first) = number(s.code, pos);
        let next = fill(own, n, s.code, first);
        perform(registers, which, &own[0..n], table, s, next)
    } else {
        perform(registers, which, &s.forms[place..place + s.forms[place - 1]], table, s, pos)
    }
}

fn steps(registers: &mut [Val], which: &mut [usize], own: &mut [usize], table: &[usize], count: usize, s: Stage, start: usize) {
    let mut pos = start;
    for _ in 0..count {
        pos = step(registers, which, own, table, s, pos);
    }
}

/// Each part has a text, which begins with the number of its steps.
fn parts(registers: &mut [Val], which: &mut [usize], own: &mut [usize], table: &[usize], places: &[usize], s: Stage) {
    for i in 0..places.len() {
        let (count, first) = number(s.code, s.texts + places[i]);
        steps(registers, which, own, table, count, s, first);
    }
}

/// A call has the place of its text, and the bases of the text's runs.
fn task(s: Stage, start: usize) -> Done {
    let call = list(s.code, start).0;
    let (sizes, first) = list(s.code, s.texts + call[0]);
    let (onto, second) = list(s.code, first);
    let (named, third) = list(s.code, second);
    let mut registers = widened(Vec::new(), sizes[0]);
    let mut which = vec![0; sizes[1]];
    let mut own = vec![0; sizes[2]];
    parts(&mut registers, &mut which, &mut own, &spread(&call, &named), &list(s.code, third).0, s);
    Done { registers, first: sizes[3], onto: spread(&call, &onto) }
}

fn tasks(s: Stage, first: usize, places: &[usize], n: usize) -> Vec<Done> {
    crate::par::map(n, move |t| task(s, first + places[t]))
}

/// It begins with the places of its calls and of its end.
fn stage(shared: &mut [Val], forms: &[usize], code: &[u8], texts: usize, start: usize) -> usize {
    let (places, first) = list(code, start);
    let n = places.len() - 1;
    let mut ended = tasks(Stage { shared, forms, code, texts }, first, &places, n);
    give(shared, &mut ended);
    first + places[n]
}

fn stages(shared: &mut [Val], forms: &[usize], count: usize, code: &[u8], texts: usize, start: usize) {
    let mut pos = start;
    for _ in 0..count {
        pos = stage(shared, forms, code, texts, pos);
    }
}

pub fn run(code: &[u8], inputs: Vec<Val>) -> Vec<Val> {
    let (sizes, first) = list(code, 0);
    let (outputs, second) = list(code, first);
    let (forms, texts) = list(code, second);
    assert!(inputs.len() == sizes[0], "the number of inputs");
    let mut shared = widened(inputs, sizes[1]);
    stages(&mut shared, &forms, sizes[2], code, texts, texts + sizes[3]);
    copies(&shared, &outputs)
}
