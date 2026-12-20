// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! A client's request (KL.Ends.request). A prompt's words are the score's class, eight of the seed, the temperature, and the tokens.

/// Of prompt and reply together.
pub fn length(prompt: &[usize], output: &[usize]) -> usize {
    prompt.len() - 10 + output.len()
}

pub fn token(prompt: &[usize], output: &[usize], t: usize) -> usize {
    let first = prompt.len() - 10;
    if t < first {
        prompt[10 + t]
    } else if t - first < output.len() {
        output[t - first]
    } else {
        0
    }
}

fn least(a: usize, b: usize) -> usize {
    if a <= b { a } else { b }
}

/// Request.G
pub fn gaps(class: usize, reply: usize) -> usize {
    let each: [usize; 7] = [0, 4, 8, 16, 32, 64, 2816];
    least(reply * 2816, (reply + 128) * each[class % 7])
}

/// Request.K
pub fn clipped(class: usize, reply: usize) -> usize {
    let most: [usize; 3] = [0, 1 + reply / 1024, reply];
    least(reply, most[class / 7 % 3])
}

fn full(prompt: &[usize], i: usize) -> bool {
    let word = prompt[i];
    assert!(word <= 4294967295, "a word is too large");
    word == 4294967295
}

/// A piece of a longer text has the largest seed.
fn piece(p: &[usize]) -> bool {
    full(p, 1) & full(p, 2) & full(p, 3) & full(p, 4) & full(p, 5) & full(p, 6) & full(p, 7) & full(p, 8)
}

fn when(yes: bool, x: usize) -> usize {
    if yes { x } else { 0 }
}

/// Entry t of the leaf token, next, judged, end or closing.
pub fn entry(prompt: &[usize], output: &[usize], question: usize, marked: usize, key: usize, t: usize) -> usize {
    let n = length(prompt, output);
    if key == 0 {
        token(prompt, output, t)
    } else if key == 1 {
        token(prompt, output, t + 1)
    } else if key == 2 {
        when((prompt.len() - 11 <= t) & (t < n - 1), 1)
    } else if key == 3 {
        when(t == n - 2, prompt[0] / 21 % 2)
    } else if t == n + question - 1 {
        1 + when((marked == 1) & piece(prompt), 2)
    } else {
        0
    }
}

pub fn at_most(words: &[usize], first: usize, top: usize) {
    for i in first..words.len() {
        assert!(words[i] <= top, "a word is too large");
    }
}

/// The class is one of the plan's, the words have 32 bits, and neither text is empty.
pub fn check_words(prompt: &[usize], output: &[usize], classes: usize) {
    assert!(prompt[0] < classes, "no such class of score");
    assert!(10 < prompt.len(), "the prompt is empty");
    assert!(0 < output.len(), "the reply is empty");
    assert!(prompt.len() + output.len() <= 4294967295, "the text is too long");
    at_most(prompt, 0, 4294967295);
    at_most(output, 0, 4294967295);
}

/// 'start' is 0, or one more than the token with which texts begin.
pub fn check_text(prompt: &[usize], output: &[usize], vocabulary: usize, start: usize) {
    assert!(prompt[9] <= 320, "the temperature is too high");
    assert!((start == 0) | (prompt[10] + 1 == start), "the prompt doesn't begin with the first token");
    at_most(prompt, 10, vocabulary - 1);
    at_most(output, 0, vocabulary - 1);
}

#[cfg(test)] #[path = "../tests/request.rs"] mod tests;
