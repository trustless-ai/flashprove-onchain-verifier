// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! The client's rule on an accepted reply (KL.Reading.reply). The prover picks the score's class, and at the highest classes every
//! reply is valid, so the verifier's yes says nothing about a reply that doesn't pass here.
use crate::files::Client;

/// How a reply ends: with a token that stops a reply, with one that closes a channel, with neither, or as no honest reply does.
#[derive(Clone, Copy)]
pub enum Ending {
    Finished,
    Closed,
    Open,
    Wrong,
}

/// What the client knows of its request, beside the tokens (KL.Entry.Own).
#[derive(Clone, Copy)]
pub struct Own {
    pub ending: Ending,
    /// The most tokens that were asked for.
    pub limit: Option<u64>,
    pub cut: bool,
    /// The request or its plan is longer than the rule has bars for.
    pub beyond: bool,
}

fn least(a: u64, b: u64) -> u64 {
    if a <= b { a } else { b }
}

fn rate(level: u64) -> u64 {
    match level {
        0 => 0,
        1 => 4,
        2 => 8,
        3 => 16,
        4 => 32,
        5 => 64,
        _ => 2816,
    }
}

fn factor(g: u64, n: u64) -> u64 {
    if g <= 4 * least(704 * n, n + 128) {
        return 1;
    }
    if g <= 4 * least(704 * n, (n + 128) * 2) {
        return 2;
    }
    if g <= 4 * least(704 * n, (n + 128) * 4) {
        return 4;
    }
    if g <= 4 * least(704 * n, (n + 128) * 8) {
        return 8;
    }
    if g <= 4 * least(704 * n, (n + 128) * 16) { 16 } else { 32 }
}

fn under(n: u64, limit: Option<u64>) -> bool {
    match limit {
        Some(most) => n < most,
        None => true,
    }
}

/// Whether the reply is whole, and whether it has no last token to confirm or has confirmed it.
fn ends(n: u64, e: u64, own: Own) -> (bool, bool) {
    match own.ending {
        Ending::Finished => (true, (n != 1) & (e == 1)),
        Ending::Open => (!under(n, own.limit), true),
        _ => (false, true),
    }
}

/// A reply of n tokens with the scores G = g and E = e, behind a prompt of so many tokens.
fn judged(n: u64, g: u64, e: u64, temperature: u32, tokens: usize, own: Own) -> bool {
    let (whole, confirmed) = ends(n, e, own);
    let listed = !own.beyond & ((temperature == 0) | (temperature == 256)) & (g != 2816 * n);
    let telling = (n >= 64) | (tokens <= 1024) & ((n + 128) * factor(g, n) <= 24 * n);
    whole & (n > 0) & !own.cut & ((g == 0) | listed & confirmed & telling)
}

pub fn passes(client: &Client, own: Own) -> bool {
    let class = client.prompt[0] as u64;
    let n = client.output.len() as u64;
    let g = least(n * 2816, (n + 128) * rate(class % 7));
    judged(n, g, class / 21 % 2, client.prompt[9], client.prompt.len() - 10, own)
}

#[cfg(test)] #[path = "../tests/reading.rs"] mod tests;
