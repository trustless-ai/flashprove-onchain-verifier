// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What a judge is asked of a served text (KL.Entry.Judge). FV/TopJudge.lean says what it means.
use crate::layout::entries;

fn renamed(mut text: Vec<u32>, rename: bool, start: u32) -> Vec<u32> {
    if rename {
        text[0] = start;
    }
    text
}

fn unknown(text: &[u32], vocabulary: usize) -> bool {
    for i in 0..text.len() {
        if text[i] as usize >= vocabulary {
            return true;
        }
    }
    false
}

/// Prompt and reply for the judge's batch, or None if it has no room. 'terms' is by FV.lowerJudge.
pub fn asked(terms: &[u8], text: Vec<u32>) -> Option<(Vec<u32>, Vec<u32>)> {
    assert!(text.len() >= 2, "a text is too short");
    let t = entries(terms);
    let start = t[2] as u32;
    let text = renamed(text, t[1] == 1, start);
    let (zeros, last) = (t[0] - 1, text.len() - 1);
    if unknown(&text, t[3]) | (t[0] + text.len() > t[4]) {
        return None;
    }
    let mut prompt = Vec::new();
    prompt.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, start]);
    prompt.extend_from_slice(&vec![0; zeros]);
    prompt.extend_from_slice(&text[0..last]);
    Some((prompt, crate::once_proof::single(text[last])))
}
