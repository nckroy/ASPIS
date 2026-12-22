// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Random trees, tables and paths, resolved by the path resolver and by the
//! slow one that goes a name at a time ([`World::check`]). Every end and
//! every refusal is reached, but for the answer that doesn't fit.
//!
//! `KSCHED_RUNS_SCALE` multiplies the runs, as for the other seeded tests.
//! Each run is bounded by the resolver's own bounds, on links and on calls,
//! which the check holds it to.

use std::collections::BTreeMap;

use aspis_names::resolve::{Error, On};
use aspis_names::testing::{NAMES, What, World, long_name, run};
use aspis_startup_block::Systype;

const WORLDS: u64 = 4_000;
const PATHS: u64 = 25;

fn runs(n: u64) -> u64 {
    let scale = std::env::var("KSCHED_RUNS_SCALE").ok();
    n * scale.and_then(|s| s.parse().ok()).unwrap_or(1)
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn name(&mut self) -> Vec<u8> {
        match self.below(150) {
            0 => long_name(self.below(16) as u8),
            // Few names, so that paths meet entries and prefixes.
            n => NAMES[(n % 5) as usize].to_vec(),
        }
    }

    /// A path of up to `most` parts, with `..`, `.` and doubled slashes.
    fn path(&mut self, most: u64) -> Vec<u8> {
        let mut out = match self.below(8) {
            0..=3 => b"/".to_vec(),
            4 => b"//".to_vec(),
            5 => b"///".to_vec(),
            _ => Vec::new(),
        };
        for i in 0..self.below(most) + 1 {
            if i > 0 {
                out.push(b'/');
            }
            match self.below(12) {
                0..=2 => out.extend(b".."),
                3 => out.extend(b"."),
                4 if i > 0 => {}
                _ => out.extend(self.name()),
            }
        }
        if self.one_in(6) {
            out.push(b'/');
        }
        if self.one_in(400) {
            out.push(0);
        }
        out
    }

    /// A path that mostly goes by what is in the tree, so that it leads
    /// somewhere more often than octets by chance do.
    fn path_in(&mut self, w: &World) -> Vec<u8> {
        let mut out = b"/".to_vec();
        let (mut at, mut above) = (0, Vec::new());
        for i in 0..self.below(8) + 1 {
            if i > 0 {
                out.push(b'/');
            }
            if self.one_in(5) {
                out.extend(b"..");
                at = above.pop().unwrap_or(0);
                continue;
            }
            let there: Vec<_> = w.entries.iter().filter(|e| e.parent == at).collect();
            if there.is_empty() {
                break;
            }
            let e = there[self.below(there.len() as u64) as usize];
            out.extend(&e.name);
            match e.what {
                What::Directory(n) => above.push(std::mem::replace(&mut at, n)),
                _ if self.one_in(2) => break,
                _ => {}
            }
        }
        out
    }

    /// A clean path of up to three names.
    fn clean(&mut self) -> Vec<u8> {
        let mut out = if self.one_in(6) {
            b"//".to_vec()
        } else {
            b"/".to_vec()
        };
        for i in 0..self.below(4) {
            if i > 0 {
                out.push(b'/');
            }
            out.extend(NAMES[self.below(5) as usize]);
        }
        out
    }

    fn world(&mut self) -> World {
        let mut w = World::new();
        let mut directories = 1;
        if self.one_in(8) {
            // To and fro, a call each time.
            w.directory(0, "a");
            let pairs = 30 + self.below(70) as usize;
            w.symbolic(0, "b", &"/a/..".repeat(pairs)[1..]);
            directories = 2;
        }
        for _ in 0..self.below(24) {
            let (parent, name) = (self.below(directories) as usize, self.name());
            let what = match self.below(12) {
                0..=4 => What::Directory(0),
                5 => What::Object,
                6 if self.one_in(4) => What::Elsewhere,
                7 => What::Link {
                    variant: true,
                    target: match self.below(4) {
                        0 => b"$(SYSTYPE)".to_vec(),
                        1 => b"../$(NODE)$(REALM)".to_vec(),
                        _ => b"/tmp/../$(SYSTYPE)/..".to_vec(),
                    },
                },
                _ => What::Link {
                    variant: false,
                    target: {
                        let most = if self.one_in(8) { 60 } else { 4 };
                        self.path(most)
                    },
                },
            };
            if w.add(parent, &name, what).is_some() {
                directories += 1;
            }
        }
        if !self.one_in(4) {
            w.prefix("/", 0);
        }
        if self.one_in(2) {
            w.prefix("/tmp", self.below(directories) as usize);
        }
        for _ in 0..self.below(5) {
            let (path, directory) = (self.clean(), self.below(directories) as usize);
            if w.table.iter().all(|(p, _)| *p != path) {
                w.table.push((path, directory));
            }
        }
        if self.one_in(3) {
            w.start = Some((self.clean(), self.below(directories) as usize));
            w.beneath = self.one_in(3);
        }
        w.follow = !self.one_in(4);
        w.systype = [None, Some(Systype::Native), Some(Systype::Posix)][self.below(3) as usize];
        w.node = self.one_in(2);
        w.realm = self.one_in(2);
        w
    }
}

#[test]
fn as_the_slow_resolver_does() {
    let mut rng = Rng(23);
    let mut seen: BTreeMap<String, u64> = BTreeMap::new();
    let mut turned = 0;
    for _ in 0..runs(WORLDS) {
        let w = rng.world();
        for _ in 0..PATHS {
            let most = if rng.one_in(10) { 120 } else { 8 };
            let path = match rng.below(2) {
                0 => rng.path(most),
                _ => rng.path_in(&w),
            };
            let (r, calls) = w.check(&path);
            let kind = match &r {
                Ok((end, _, _)) => format!("{end:?}"),
                Err(e) => e.name().into(),
            };
            *seen.entry(kind).or_default() += 1;
            let asked: Vec<On> = calls.iter().map(|c| c.0).collect();
            turned += u64::from(asked.windows(2).any(|w| w[0] != w[1]));
        }
    }
    println!("{seen:?}, {turned} with more than one session");
    for end in ["Directory", "Object", "Link"] {
        assert!(seen.get(end).is_some_and(|n| *n > 50), "{end}: {seen:?}");
    }
    for e in Error::ALL {
        // No manager here gives an answer that doesn't fit.
        if e != Error::BadAnswer {
            assert!(seen.contains_key(e.name()), "{e:?}: {seen:?}");
        }
    }
    assert!(turned > 1_000, "{turned}");
}

/// Any octets are a script.
#[test]
fn random_scripts() {
    let mut rng = Rng(24);
    for _ in 0..runs(20_000) {
        let script: Vec<u8> = (0..rng.below(200)).map(|_| rng.below(256) as u8).collect();
        let _ = run(&script);
    }
}
