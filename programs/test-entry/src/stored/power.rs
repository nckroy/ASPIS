// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A set of objects that is committed again and again, for a loss of power in
//! the middle (the boot test's run `store-power`). The number of the commit is
//! in every page and in an attribute. So whoever looks at the disk later sees
//! whether every object is from one commit, and from which.
//!
//! **Which commit has what** is known to `xtask/src/power.rs` too, which looks
//! at the disk: two small objects and an attribute each time, and a large
//! object from commit [`LARGE`] on, for four commits. The one after them
//! deletes it, and is small again.

use core::ops::RangeInclusive;

use super::{Opened, Said, Stored, must};
use crate::{PAGE, Process, stay};

/// The objects' numbers, and how many pages they have.
const SMALL: [u32; 2] = [10, 11];
const PAGES: u64 = 4;
const THIRD: u32 = 12;
const THIRD_PAGES: u64 = 256;
/// The commits after which the third is there.
const LARGE: RangeInclusive<u32> = 41..=44;
/// The first one's attribute with the commit's number.
const ROUND: u32 = 0x100;

/// `commits`: how many it makes before it is ready, or 0 for no end.
pub fn run(p: &mut Process<'_, '_>) -> ! {
    let commits = p.number("commits") as u32;
    let mut s = Stored::new(p, THIRD_PAGES);
    let small = SMALL.map(|n| s.id(n));
    let third = s.id(THIRD);
    let was = match s.number(small[0], ROUND) {
        Ok(n) => n,
        Err(e) if e.said == Said::NoSuchObject => 0,
        Err(e) => panic!("the attribute: {e:?}"),
    };
    let objects = small.map(|id| match was {
        0 => must(s.create(id, PAGES * PAGE, 0), "create"),
        _ => must(s.open(id, 0), "open"),
    });
    let mut large = LARGE
        .contains(&was)
        .then(|| must(s.open(third, 0), "open the large one"));
    if was > 0 {
        for o in objects.iter().chain(&large) {
            find(&mut s, o, was);
        }
    }
    say!(p, "found commit {was}");
    let mut n = was;
    while commits == 0 || n < was + commits {
        n += 1;
        if n == *LARGE.start() {
            let o = s.create(third, THIRD_PAGES * PAGE, 0);
            large = Some(must(o, "create the large one"));
        }
        if n == *LARGE.end() + 1
            && let Some(o) = large.take()
        {
            s.close(o);
            must(s.delete(third), "delete the large one");
        }
        for o in objects.iter().chain(&large) {
            s.fill(o, 0..o.size / PAGE, n);
        }
        s.set_attribute(small[0], ROUND, &n.to_be_bytes());
        let set = [small[0], small[1], third];
        let with_third = n >= *LARGE.start() && n <= *LARGE.end() + 1;
        s.commit(if with_third { &set } else { &small });
        say!(p, "commit {n}");
    }
    p.ready();
    stay()
}

/// Requires that every page of an object is from commit `n`.
fn find(s: &mut Stored<'_>, o: &Opened<'_>, n: u32) {
    let pages = if o.id == s.id(THIRD) {
        THIRD_PAGES
    } else {
        PAGES
    };
    assert_eq!(o.size, pages * PAGE, "the size");
    s.check(o, 0..pages, n);
}
