// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What the verifier is given.

/// A provider's commitment to its weights or to its safeguard, with the files that go with it.
pub struct Committed {
    pub id: [u8; 32],
    pub proof: Vec<u8>,
    pub link: Option<Vec<u8>>,
    pub names: Vec<u8>,
}

/// A request with the bits that the safeguard reveals, and the client's part of the proof.
/// As in KL.Klv.Client, a prompt's words are the score's class, eight of the seed, the temperature, and the tokens.
pub struct Client {
    pub prompt: Vec<u32>,
    pub output: Vec<u32>,
    pub bits: usize,
    pub receipt: Vec<u8>,
    pub opening: Vec<u8>,
}

/// A request that is given without its texts, by the commitment in a slot of the batch.
pub struct Veiled {
    pub slot: usize,
    pub bits: usize,
    pub opening: Vec<u8>,
}

/// A batch's proof, its layout if requests share slots, and the requests that are to be checked.
pub struct Batch {
    pub proof: Vec<u8>,
    pub layout: Option<Vec<u8>>,
    pub clients: Vec<Client>,
    pub veiled: Vec<Veiled>,
}

/// A plan's three programs, as FV.lower writes them.
pub struct Programs {
    pub weights: Vec<u8>,
    pub safeguard: Vec<u8>,
    pub batch: Vec<u8>,
}
