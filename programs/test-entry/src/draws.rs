// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Draws from the entropy service (C21).
//!
//! **In a run with the seed hook** it computes the octets that it should get,
//! with the hook's own logic, from the seed and the number of its grant. It
//! compares 1,000 of them, of every method, while a second entry draws too.
//! It logs their digest, which two boots with the same seed share.
//!
//! **In any other run** it waits for the gate, and logs the digest of its
//! first draw, which no two boots share.

use aspis_boot::badge::grant_number;
use aspis_entropy::{Entropy, Outside, Signal};

use crate::randomness::{Client, Digest};
use crate::{Process, sleep_ms, stay};

/// How many octets each request asks for, in the order of the requests: some
/// of `generate`, then of `generate_pr`, a child's seed, and `generate` again.
const FIRST: [usize; 6] = [64; 6];
const PHYSICAL: usize = 200;
const CHILD: usize = 48;
const LAST: usize = 368;
const ALL: usize = 64 * FIRST.len() + PHYSICAL + CHILD + LAST;
const _: () = assert!(ALL == 1_000);

/// What the logic here signals goes nowhere.
struct Nowhere;

impl Outside for Nowhere {
    fn restores(&mut self) -> u64 {
        0
    }

    fn signal(&mut self, _: Signal) {}
}

/// The seed in `text`: hexadecimal, which the service takes too.
fn seed_of(text: &str, seed: &mut [u8; 64]) -> usize {
    let digit = |c: u8| match char::from(c).to_digit(16) {
        Some(d) => d as u8,
        None => panic!("the seed isn't hexadecimal"),
    };
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (to, [a, b]) in seed.iter_mut().zip(pairs) {
        *to = digit(*a) << 4 | digit(*b);
    }
    pairs.len()
}

/// Cuts `n` octets off the front of `rest`.
fn cut<'o>(rest: &mut &'o mut [u8], n: usize) -> &'o mut [u8] {
    match core::mem::take(rest).split_at_mut_checked(n) {
        Some((part, more)) => {
            *rest = more;
            part
        }
        None => panic!("more than {ALL} octets"),
    }
}

/// The octets that the hook gives this entry, by the logic itself.
fn expected(seed: &[u8], client: u32, out: &mut [u8; ALL]) {
    let mut rest = &mut out[..];
    let Some(mut e) = Entropy::with_hook(seed, &mut Nowhere) else {
        panic!("a bad seed");
    };
    let mut done = true;
    for n in FIRST {
        done &= e
            .generate(client, cut(&mut rest, n), 0, &mut Nowhere)
            .is_ok();
    }
    done &= e
        .generate_pr(client, cut(&mut rest, PHYSICAL), 0, &mut Nowhere)
        .is_ok();
    let Ok((child, _)) = e.child(client, 0, &mut Nowhere) else {
        panic!("the hook gives no child");
    };
    cut(&mut rest, CHILD).copy_from_slice(&child[..]);
    done &= e
        .generate(client, cut(&mut rest, LAST), 0, &mut Nowhere)
        .is_ok();
    assert!(done, "the hook gives nothing");
}

/// The same requests, of the service.
fn drawn(c: &mut Client<'_>, out: &mut [u8; ALL]) {
    let mut rest = &mut out[..];
    let mut done = Ok(());
    for n in FIRST {
        done = done.and(c.generate(n as u32, cut(&mut rest, n)));
        // The other entry's requests come between.
        sleep_ms(2);
    }
    done = done.and(c.generate_pr(PHYSICAL as u32, cut(&mut rest, PHYSICAL)));
    let child = c.child(cut(&mut rest, CHILD));
    done = done.and(child.map(drop));
    done = done.and(c.generate(LAST as u32, cut(&mut rest, LAST)));
    assert_eq!(
        done,
        Ok(()),
        "with the hook, everything is answered at once"
    );
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let mut c = Client::new(p);
    let text = p.text("seed");
    if text.is_empty() {
        let mut first = [0; 32];
        c.until_answered(|c| c.generate(32, &mut first));
        assert!(first != [0; 32], "no octets");
        say!(p, "its first draw is {}", Digest::of(&first));
    } else {
        let mut seed = [0; 64];
        let n = seed_of(text, &mut seed);
        let seed = seed.get(..n).unwrap_or(&[]);
        // Its first grant.
        let place = usize::try_from(p.number("ENTRY"));
        let Some(number) = place.ok().and_then(|e| grant_number(e, 0)) else {
            panic!("no such entry");
        };
        let (mut should, mut are) = ([0; ALL], [0; ALL]);
        expected(seed, number, &mut should);
        drawn(&mut c, &mut are);
        let first = should.iter().zip(&are).position(|(a, b)| a != b);
        assert_eq!(first, None, "the hook's octets are others from there");
        say!(p, "{ALL} octets of the hook's, {}", Digest::of(&are));
    }
    p.ready();
    stay()
}
