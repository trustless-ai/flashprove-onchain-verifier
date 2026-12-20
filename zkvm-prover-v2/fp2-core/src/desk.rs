// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A client's part of the proof. 'root' is that of the tree of slots, and 'masks' counts bytes.
use crate::files::{Client, Veiled};
use crate::hash::Digest;
use crate::par::map;
use crate::value::Val;

fn opens(slots: usize, masks: usize, root: &Digest, opener: &[u8], kept: &[Val], slot: usize, bits: usize, opening: &[u8]) {
    let (opened, sealed) = crate::seals::opening(slots, masks, root, opening);
    assert!(opened == slot, "an opening is of another slot");
    assert!(crate::own::bits(opener, kept, slot, sealed) == bits, "a request has other bits");
}

fn client(slots: usize, masks: usize, root: &Digest, code: &[u8], opener: &[u8], kept: &[Val], c: &Client) {
    let (slot, sealed) = crate::seals::receipt(slots, masks, root, &c.prompt, &c.output, &c.receipt);
    crate::own::holds(code, kept, slot, sealed, &c.prompt, &c.output);
    opens(slots, masks, root, opener, kept, slot, c.bits, &c.opening)
}

pub fn clients(slots: usize, masks: usize, root: &Digest, code: &[u8], opener: &[u8], kept: &[Val], all: &[Client]) {
    map(all.len(), move |i| {
        client(slots, masks, root, code, opener, kept, &all[i]);
        i
    });
}

pub fn veiled(slots: usize, masks: usize, root: &Digest, opener: &[u8], kept: &[Val], all: &[Veiled]) {
    map(all.len(), move |i| {
        let x = &all[i];
        opens(slots, masks, root, opener, kept, x.slot, x.bits, &x.opening);
        i
    });
}
