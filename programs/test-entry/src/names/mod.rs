// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The clients of the name service, for the tables `names` and `names-slow`
//! (C23; ADR 0078). Each reaches it through the namespace that the root server
//! gave it, as any program does.

pub mod a;

use aspis_rt::time;

use crate::Process;

/// The most calls that [`Times`] has room for.
const MOST: usize = 400;

/// What calls took, as their caller sees it: the server's turn, and the wait
/// for its budget and for the caller's own.
struct Times {
    us: [u32; MOST],
    len: usize,
}

impl Times {
    fn new() -> Times {
        Times {
            us: [0; MOST],
            len: 0,
        }
    }

    /// Makes a call, and keeps how long it took.
    fn of<R>(&mut self, call: impl FnOnce() -> R) -> R {
        let now = || match time::now().and_then(time::to_nanos) {
            Ok(ns) => ns / 1_000,
            Err(e) => panic!("no clock: {e:?}"),
        };
        let began = now();
        let r = call();
        if let Some(to) = self.us.get_mut(self.len) {
            *to = (now() - began) as u32;
            self.len += 1;
        }
        r
    }

    fn say(&mut self, p: &Process<'_, '_>, what: &str) {
        let us = self.us.get_mut(..self.len).unwrap_or(&mut []);
        us.sort_unstable();
        let all: u64 = us.iter().copied().map(u64::from).sum();
        let median = us.get(us.len() / 2).copied().unwrap_or(0);
        let longest = us.last().copied().unwrap_or(0);
        say!(
            p,
            "{} times {what}: {} ms in all, the median {median} us, the longest {longest} us",
            us.len(),
            all / 1_000
        );
    }
}
