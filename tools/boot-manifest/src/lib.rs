// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot manifest's writer (ADR 0073, rules 1, 2 and 8; C19).
//!
//! The manifest is a table in Rust, [`entries`], made with [`table`]'s
//! constructors. [`record`] checks it with the root server's own checks
//! (`aspis_boot::check`), encodes it, and decodes what it wrote. The same
//! table and programs give the same octets on every run (ADR 0038).
//!
//! The boot test's tables are in [`test_entries`], [`test_devices`],
//! [`test_store`], [`test_names`], [`test_net`], [`test_node`], [`test_people`],
//! [`test_rpc`], [`test_time`], [`test_authz`], [`test_ceremony`],
//! [`test_chain`] and [`test_login`].
//!
//! `cargo xtask build` runs the tool as a process, after it builds the
//! programs, since the checks read them.

pub mod entries;
pub mod table;
pub mod test_authz;
pub mod test_ceremony;
pub mod test_chain;
pub mod test_devices;
pub mod test_display;
pub mod test_dm;
pub mod test_entries;
pub mod test_gpu;
pub mod test_input;
pub mod test_keys;
pub mod test_login;
pub mod test_login_window;
pub mod test_names;
pub mod test_net;
pub mod test_node;
pub mod test_nts;
pub mod test_pdp;
pub mod test_people;
pub mod test_programs;
pub mod test_rpc;
pub mod test_screen;
pub mod test_shell;
pub mod test_store;
pub mod test_time;

use std::collections::{BTreeMap, BTreeSet};

use aspis_boot::check::{
    BANK_BITS, Cores, DISK_KEY_PROGRAM, Flavor, Inputs, MAX_PAGES, Refusal, SLOT_KEY_PROGRAM,
    Spawn, Sums, TABLE_BITS, check,
};
use aspis_boot::env;
use aspis_boot::manifest::types::{Entry, Manifest, Wait};
use aspis_spawn::{pages, skeleton};

use crate::entries::entropy::GATE;
use crate::table::role;

/// In every program with ASPIS's build of Rust's `std`
/// (`third_party/rust-std/aspis/pal.rs`), and in nothing else, which `cargo
/// xtask` checks.
pub const STD_MARKER: &[u8] = b"ASPIS-STD-1";
/// In a test build whose hash maps have a key that everybody knows
/// (`std-programs/pdp/src/fixed.rs`), and in no production image.
pub const FIXED_KEY_MARKER: &[u8] = b"ASPIS-PDP-FIXED-KEY";

/// An executable of the image.
#[derive(Clone, Copy, Debug)]
struct Program {
    /// What a spawn of it takes.
    spawn: Spawn,
    /// Whether it has Rust's `std`, whose hash maps need a secret key.
    std: bool,
    fixed_key: bool,
}

/// The image's executables, by their names, and the names of its data.
#[derive(Clone, Debug, Default)]
pub struct Programs(BTreeMap<String, Program>, BTreeSet<String>);

impl Programs {
    /// Adds the data entry `name`.
    pub fn add_data(&mut self, name: &str) -> Result<(), String> {
        match self.1.insert(name.to_owned()) {
            true => Ok(()),
            false => Err(format!("{name}: given twice")),
        }
    }

    /// Adds the executable `name`, from its ELF file.
    pub fn add(&mut self, name: &str, file: &[u8]) -> Result<(), String> {
        let spawn = spawn_of(file).map_err(|e| format!("{name}: {e}"))?;
        let has = |marker: &[u8]| file.windows(marker.len()).any(|w| w == marker);
        let program = Program {
            spawn,
            std: has(STD_MARKER),
            fixed_key: has(FIXED_KEY_MARKER),
        };
        if self.0.insert(name.to_owned(), program).is_some() {
            return Err(format!("{name}: given twice"));
        }
        Ok(())
    }
}

// What the checks let an entry have, the spawn engine makes.
const _: () = {
    let (ours, theirs) = (TABLE_BITS, skeleton::TABLE_BITS);
    assert!(*ours.start() == *theirs.start() && *ours.end() == *theirs.end());
};

/// What a spawn of `file` takes. Every entry's environment holds at least
/// its run's number, and kernel arguments may fill its page.
fn spawn_of(file: &[u8]) -> Result<Spawn, String> {
    let plan = aspis_elf::plan(file).map_err(|e| e.to_string())?;
    let pages = pages::count(&plan, file)
        .map_err(|e| format!("{e:?}"))?
        .needed(env::MAX as u64);
    let records = skeleton::Records::of(&plan, true);
    // With the smallest table: the check adds what an entry's own takes more.
    let skeleton = skeleton::watermark(records, *TABLE_BITS.start(), skeleton::MAX_BITS)
        .ok_or("its spawn makes more than a piece can hold")?;
    Ok(Spawn { pages, skeleton })
}

/// A refusal, with the entry's name.
fn refused(m: &Manifest<'_>, r: Refusal) -> String {
    match r.entry.and_then(|i| m.entries.iter().nth(i)) {
        Some(e) => format!("the entry {} {}", &*e.name, r.reason),
        None => format!("the manifest {}", r.reason),
    }
}

/// Checks `m` for a root server of `flavor` and for every number of cores,
/// and returns its record and what it takes. `programs` are the image's.
pub fn record(
    m: &Manifest<'_>,
    flavor: Flavor,
    programs: &Programs,
) -> Result<(Vec<u8>, Sums), String> {
    record_but(m, flavor, programs, &|_| false)
}

/// [`record`], which doesn't check rule 8 for the entries that `short` names:
/// what they reserve may be too little for their spawn.
pub fn record_but(
    m: &Manifest<'_>,
    flavor: Flavor,
    programs: &Programs,
    short: &dyn Fn(&str) -> bool,
) -> Result<(Vec<u8>, Sums), String> {
    let spawn = |e: &Entry<'_>| {
        let spawn = programs.0.get(&*e.executable).map(|p| p.spawn);
        spawn.filter(|_| !short(&e.name))
    };
    let sums = check(
        m,
        &Inputs {
            executable: &|name| programs.0.contains_key(name),
            data: &|name| programs.1.contains(name),
            cores: Cores::Any,
            flavor,
            spawn: Some(&spawn),
        },
    )
    .map_err(|r| refused(m, r))?;
    asked_for_somebody(m, programs)?;
    data_for_somebody(m, programs)?;
    std_waits_for_the_gate(m, flavor, programs)?;
    Ok((encoded(m)?, sums))
}

/// Refuses an image with the storage server's program or the key service's and
/// no entry of it. The boot stub makes a page with a key for each of the two
/// whenever the image has it, for the first it asks for the disk's passphrase
/// too, and nobody would read the page. The other way round is the manifest's
/// own check: an entry with such a route is of its program (rules 37 and 40),
/// which the image has (rule 2).
fn asked_for_somebody(m: &Manifest<'_>, programs: &Programs) -> Result<(), String> {
    for (program, key) in [(DISK_KEY_PROGRAM, "disk's"), (SLOT_KEY_PROGRAM, "slot's")] {
        let used = m.entries.iter().any(|e| *e.executable == *program);
        if programs.0.contains_key(program) && !used {
            return Err(format!(
                "the image has {program}, and no entry that gets the page with the {key} key"
            ));
        }
    }
    Ok(())
}

/// Refuses an image with data that no route names. It would only make the image
/// larger.
fn data_for_somebody(m: &Manifest<'_>, programs: &Programs) -> Result<(), String> {
    let mut read = BTreeSet::new();
    for e in m.entries.iter() {
        for names in e.routes.iter().filter_map(|r| r.data) {
            read.extend(names.iter().map(|n| (*n).to_owned()));
        }
    }
    match programs.1.difference(&read).next() {
        None => Ok(()),
        Some(name) => Err(format!("the image has {name}, and no entry that reads it")),
    }
}

/// Whether each entry whose program has Rust's `std` waits for the entropy
/// service's gate (ADR 0090, rule 3). Its hash maps have a secret key, which
/// it draws at its start, and before the gate there is nothing to draw. The
/// root server can't check this: it sees names and digests, not what is in a
/// program.
///
/// One may start without it: a test build whose key everybody knows, in a
/// manifest without the entropy service. That is the trial of the policy
/// decision point.
fn std_waits_for_the_gate(
    m: &Manifest<'_>,
    flavor: Flavor,
    programs: &Programs,
) -> Result<(), String> {
    let service = m.entries.iter().find(|e| e.role == Some(role::ENTROPY));
    // The gate is the service's condition of this name, not another entry's.
    let gate = service.as_ref().is_some_and(|s| {
        let mut all = m.conditions.iter();
        all.any(|c| *c.name == *GATE && *c.entry == *s.name)
    });
    for e in m.entries.iter() {
        let Some(p) = programs.0.get(&*e.executable).filter(|p| p.std) else {
            continue;
        };
        let mut waits = e.waits.iter();
        let waits = waits.any(|w| matches!(w, Wait::Condition(c) if *c == *GATE));
        let trial = flavor == Flavor::Test && p.fixed_key && service.is_none();
        if !(gate && waits || trial) {
            return Err(format!(
                "the entry {} has Rust's std, and doesn't wait for the condition {GATE} of the \
                 entropy service",
                &*e.name
            ));
        }
    }
    Ok(())
}

/// The record of a manifest that decodes and that every root server
/// refuses, for the boot test: its one entry's executable is in no image.
/// Nothing checks it here.
pub fn broken() -> Result<Vec<u8>, String> {
    let entry = table::Entry::server("broken", "no-such-executable");
    encoded(&table::manifest(vec![entry]))
}

/// The record of `m`, unchecked but for what it decodes to.
fn encoded(m: &Manifest<'_>) -> Result<Vec<u8>, String> {
    let len = aspis_boot::encoded_len(m).map_err(|e| format!("encoding: {e:?}"))?;
    let mut octets = vec![0; len];
    aspis_boot::encode(m, &mut octets).map_err(|e| format!("encoding: {e:?}"))?;
    let back = aspis_boot::decode(&octets).map_err(|e| format!("its own record: {e:?}"))?;
    if back != *m {
        return Err("its own record decodes to another manifest".to_owned());
    }
    Ok(octets)
}

/// The line the build prints for a record.
pub fn summary(m: &Manifest<'_>, sums: &Sums) -> String {
    format!(
        "{} entries; service pieces {} KiB of {}; pages {} of {MAX_PAGES}",
        m.entries.len(),
        sums.bank >> 10,
        (1u64 << BANK_BITS) >> 10,
        sums.pages,
    )
}
