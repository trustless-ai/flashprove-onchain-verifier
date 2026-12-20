// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! Elements of E from a proof's bytes and from coin strings.
use crate::byte_io::take_word;
use crate::ext::E;
use crate::ext_loop::update;

/// The element in the 16 bytes from byte 'at' on.
#[inline(always)]
pub fn read(bytes: &[u8], at: usize) -> E {
    let own = &bytes[at..at + 16];
    E::of_words(take_word(own, 0), take_word(own, 8))
}

/// The coin of string j, of 32 bytes.
#[inline(always)]
pub fn coin(strings: &[u8], j: usize) -> E {
    E::coin_of(read(strings, 32 * j).bits())
}

/// out[to + j] = element j, of 16 bytes, for j < n.
pub fn elements(out: &mut [E], to: usize, n: usize, bytes: &[u8]) {
    update(out, to, n, move |j, _| read(bytes, 16 * j))
}

/// out[to + j] = word j, of 8 bytes, for j < n.
pub fn words(out: &mut [E], to: usize, n: usize, bytes: &[u8]) {
    update(out, to, n, move |j, _| E::of_word(take_word(bytes, 8 * j)))
}
