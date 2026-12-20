// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0
//! What a register of the machine holds (FV.Val), and how an instruction reads its arguments.
use crate::ext::E;
use crate::field::F;
use crate::residue::{Modulus, Q};
use crate::third::{G, L};

/// The transcript between two steps. The proof's bytes from..pos are read but not yet hashed, and the last step gave 'got'.
pub struct Transcript {
    pub state: [u8; 32],
    pub from: usize,
    pub pos: usize,
    pub got: Vec<u8>,
}

pub enum Val {
    Freed,
    Prime(Vec<F>),
    Binary(Vec<E>),
    Bytes(Vec<u8>),
    Numbers(Vec<usize>),
    Transcript(Box<Transcript>),
    Late(Modulus, Vec<Q>),
    Third(Vec<G>),
    Logs(Vec<L>),
}

impl Val {
    #[inline(always)]
    pub fn fs(&self) -> &[F] {
        match self {
            Val::Prime(v) => v,
            _ => panic!("not a table modulo p"),
        }
    }

    #[inline(always)]
    pub fn es(&self) -> &[E] {
        match self {
            Val::Binary(v) => v,
            _ => panic!("not a table in E"),
        }
    }

    #[inline(always)]
    pub fn gs(&self) -> &[G] {
        match self {
            Val::Third(v) => v,
            _ => panic!("not a table in G"),
        }
    }

    #[inline(always)]
    pub fn ls(&self) -> &[L] {
        match self {
            Val::Logs(v) => v,
            _ => panic!("not a table of logarithms"),
        }
    }

    #[inline(always)]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Val::Bytes(v) => v,
            Val::Transcript(t) => &t.got,
            _ => panic!("not bytes"),
        }
    }

    #[inline(always)]
    pub fn nats(&self) -> &[usize] {
        match self {
            Val::Numbers(v) => v,
            _ => panic!("not numbers"),
        }
    }

    #[inline(always)]
    pub fn transcript(&self) -> &Transcript {
        match self {
            Val::Transcript(t) => t,
            _ => panic!("not a transcript"),
        }
    }

    #[inline(always)]
    pub fn modulus(&self) -> &Modulus {
        match self {
            Val::Late(m, _) => {
                m.check();
                m
            }
            _ => panic!("not a modulus"),
        }
    }

    #[inline(always)]
    pub fn rs(&self, q: u128) -> &[Q] {
        match self {
            Val::Late(m, v) => {
                assert!(m.q == q, "a table modulo another prime");
                v
            }
            _ => panic!("not a table modulo a late prime"),
        }
    }
}

/// Argument k is entry which[k] of the registers followed by the shared ones.
#[derive(Clone, Copy)]
pub struct Args<'a> {
    pub registers: &'a [Val],
    pub shared: &'a [Val],
    pub which: &'a [usize],
}

impl<'a> Args<'a> {
    #[inline(always)]
    pub fn get(self, k: usize) -> &'a Val {
        let (r, n) = (self.which[k], self.registers.len());
        if r < n { &self.registers[r] } else { &self.shared[r - n] }
    }
}
