// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the boot test's row `login-memory` looks for (C38; ADR 0099):
//! what a person typed to log in, what the provider stores of it, and the
//! private half of the realm's key for tokens, in the machine's memory, on the
//! disk and in the log.
//!
//! - **The passphrase, a wrong one and the code** may be nowhere, also while
//!   the login is open: everybody has cleared them by then. The test's program
//!   has them hidden in its image (`programs/test-entry/src/login/secret.rs`).
//! - **The stored hashes** are in the provider's memory while it runs, since it
//!   keeps its rows there, and **the key for tokens** in the key service's. That
//!   both are found shows that the search is good. They are gone once the node
//!   is off.
//! - **On the disk** none of them can be read. The hashes are read from there
//!   with the disk's key first, by which the search knows them, and the
//!   passphrase's is what the tests' passphrase gives.

use std::{fs, path::Path};

use aspis_crypto::argon2::{Cost, Memory, derive};
use aspis_interfaces::aspis::people::v1::types::{Credential, StoredPerson};
use aspis_object_id::well_known;
use idl_rt::wire::{DecodeCx, Mode, decode_all};

use crate::boot_test::shows;
use crate::phrase::Secrets;
use crate::root_key::{Stock, find};
use crate::store_disk::{self, Unlocked};
use crate::{power, slot::Inside};

/// The machine's memory while a login is open, and after the shutdown.
pub const UP: &str = "open.mem";
pub const OFF: &str = "cleared.mem";
/// The boot disk.
const DISK: &str = "store.img";

/// What people type in the test (`secret.rs` there).
const CODE: &str = "c0de-0f7e-57c0-de0f-7e57-c0de-0f7e-0001";
const TYPED: [&str; 2] = [
    "seven quiet otters read by candlelight",
    "seven quiet otters read by moonlight",
];

/// What the founder says before the digest of the public half.
const SAYS: &str = "founder: the token key is ";

const HASH: &str = "the passphrase's stored hash";
const CODES_HASH: &str = "the code's stored hash";
const TOKEN_KEY: &str = "the key for tokens";
const CODES_OCTETS: &str = "the code's octets";
const PASSPHRASE: &str = "a passphrase of the login";
const CODES_TEXT: &str = "the code's text";

/// Where the first person's row is in the provider's object: behind the pad's
/// and those of 32 names that nobody has. In front of the record is its length
/// (`aspis_provider::rows`).
const SLOT: usize = 512;
const ROW: usize = (1 + 32) * SLOT;

/// How many places of one file are named at the most.
const MOST: usize = 12;

/// Parts of so many characters are looked for, which overlap by half.
const PART: usize = 8;

/// What was found, and where.
type Finds = Vec<(&'static str, u64)>;

/// What the run had.
struct Wanted {
    stock: Stock,
    /// Which key of the stock is the one for tokens.
    token_key: usize,
    hash: Vec<u8>,
    codes_hash: Vec<u8>,
}

/// The octets of the test's code.
fn code() -> Vec<u8> {
    octets_of(CODE)
}

fn octets_of(code: &str) -> Vec<u8> {
    let digits: String = code.chars().filter(|c| *c != '-').collect();
    let octet = |at| u8::from_str_radix(&digits[at..at + 2], 16).expect("digits");
    (0..digits.len()).step_by(2).map(octet).collect()
}

/// A text in octets, and in the reverse order.
fn text(secrets: &mut Secrets, what: &'static str, text: &str) {
    for part in text.as_bytes().windows(PART).step_by(PART / 2) {
        secrets.whole(what, part.to_vec());
    }
}

/// The stored hashes of the first person's passphrase and code. The first must
/// be what the passphrase gives, or the search would be for something else.
fn hashes(object: &[u8], passphrase: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let row = object.get(ROW..ROW + SLOT).ok_or("no such row")?;
    let (len, rest) = row.split_first_chunk::<4>().ok_or("no length")?;
    let record = rest.get(..u32::from_be_bytes(*len) as usize);
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let person = decode_all(record.ok_or("too long")?, &mut cx, StoredPerson::decode);
    let person = person.map_err(|e| format!("{e:?}"))?;
    let Some(Credential::Passphrase(stored)) = &person.credential else {
        return Err("no passphrase".into());
    };
    let code = person.code.as_ref().ok_or("no code")?;
    let octets = |of: &mut dyn Iterator<Item = u8>| -> Vec<u8> { of.collect() };
    let hash = octets(&mut stored.hash.iter());
    let salt = octets(&mut stored.salt.iter());
    let salt: [u8; 16] = salt.try_into().map_err(|_| "no salt")?;
    let cost = Cost::new(stored.memory_kib, stored.passes).ok_or("no cost")?;
    let mut memory = Memory::new(cost).map_err(|e| format!("{e:?}"))?;
    let is = derive(passphrase.as_bytes(), &salt, cost, &mut memory);
    if is.map_err(|e| format!("{e:?}"))?.as_bytes()[..] != hash {
        return Err("the stored hash isn't the passphrase's".into());
    }
    Ok((hash, octets(&mut code.hash.iter())))
}

impl Wanted {
    /// `disk` is the store's partition, with its keys and what its slot has.
    fn new(seen: &str, disk: Vec<u8>, keys: &Unlocked, node: &Inside) -> Result<Wanted, String> {
        let stock = Stock::new();
        let digest = seen.split(SAYS).nth(1).and_then(|r| r.get(..64));
        let digest = digest.ok_or(format!("no \"{SAYS}\" with a digest"))?;
        let token_key = stock.by_digest(digest)?;
        let id = well_known::provider_state(node.node).ok_or("no ID for the provider's object")?;
        let object = power::object(disk, &keys.key, id)?.ok_or("the provider has no object")?;
        let (hash, codes_hash) =
            hashes(&object, TYPED[0]).map_err(|e| format!("the first person: {e}"))?;
        Ok(Wanted {
            stock,
            token_key,
            hash,
            codes_hash,
        })
    }

    fn secrets(&self) -> Secrets {
        let mut all = Secrets::new();
        TYPED.iter().for_each(|t| text(&mut all, PASSPHRASE, t));
        text(&mut all, CODES_TEXT, CODE);
        all.octets(CODES_OCTETS, &code());
        all.octets(HASH, &self.hash);
        all.octets(CODES_HASH, &self.codes_hash);
        self.stock.look_for(self.token_key, TOKEN_KEY, &mut all);
        all
    }

    /// What of them is in `file`, and where, and how many finds are the
    /// stock's.
    fn found(&self, file: &Path) -> Result<(Finds, usize), String> {
        let (mut found, mut stock) = (Vec::new(), 0);
        for (what, at) in find(&self.secrets(), file)? {
            if what == TOKEN_KEY && self.stock.has_there(self.token_key, file, at)? {
                stock += 1;
            } else {
                found.push((what, at));
            }
        }
        Ok((found, stock))
    }
}

/// What is stored of the first person of a realm that was founded, for the row
/// `login-window-memory`: the hashes of their passphrase and of their code.
pub struct Stored {
    hash: Vec<u8>,
    codes_hash: Vec<u8>,
}

impl Stored {
    /// Reads them on the node's disk. The passphrase must be this one.
    pub fn of(
        image: &Path,
        keys: &Unlocked,
        node: &Inside,
        passphrase: &str,
    ) -> Result<Stored, String> {
        let disk = store_disk::partition(image)?;
        let id = well_known::provider_state(node.node).ok_or("no ID for the provider's object")?;
        let object = power::object(disk, &keys.key, id)?.ok_or("the provider has no object")?;
        let of = |e| format!("the first person: {e}");
        let (hash, codes_hash) = hashes(&object, passphrase).map_err(of)?;
        Ok(Stored { hash, codes_hash })
    }

    /// Looks for the passphrase and the code in a file, whole and in parts. None may
    /// be there. A machine's memory must have both hashes, or the search is no good,
    /// and a disk may not.
    pub fn judge(
        &self,
        file: &Path,
        code: &str,
        passphrase: &str,
        is_memory: bool,
    ) -> Result<(), String> {
        let mut all = Secrets::new();
        text(&mut all, PASSPHRASE, passphrase);
        text(&mut all, CODES_TEXT, code);
        all.octets(CODES_OCTETS, &octets_of(code));
        all.octets(HASH, &self.hash);
        all.octets(CODES_HASH, &self.codes_hash);
        let found = find(&all, file)?;
        let count = |of: &str| found.iter().filter(|(what, _)| *what == of).count();
        let held = [HASH, CODES_HASH];
        eprintln!(
            "xtask: {}: {} halves of stored hashes, and {} of what was typed",
            file.display(),
            held.map(count).iter().sum::<usize>(),
            [PASSPHRASE, CODES_TEXT, CODES_OCTETS]
                .map(count)
                .iter()
                .sum::<usize>(),
        );
        let bad = found
            .iter()
            .filter(|(what, _)| !(is_memory && held.contains(what)));
        let mut bad: Vec<_> = bad.map(|(what, at)| format!("{what} at {at:#x}")).collect();
        bad.truncate(MOST);
        for must in held {
            if is_memory && count(must) == 0 {
                bad.push(format!("not {must}, so the search is no good"));
            }
        }
        match bad.is_empty() {
            true => Ok(()),
            false => Err(format!("{}: {}", file.display(), bad.join(", "))),
        }
    }
}

/// What is wrong with what was `found` in a memory, outside the stock. While
/// the node is `up` the stored hashes and the key for tokens must be there, or
/// the search is no good.
fn wrong(found: &[(&str, u64)], up: bool) -> Vec<String> {
    const HELD: [&str; 3] = [HASH, CODES_HASH, TOKEN_KEY];
    let bad = found
        .iter()
        .filter(|(what, _)| !(up && HELD.contains(what)));
    let mut bad: Vec<String> = bad.map(|(w, at)| format!("{w} at {at:#x}")).collect();
    let more = bad.len().saturating_sub(MOST);
    if more > 0 {
        bad.truncate(MOST);
        bad.push(format!("and {more} more"));
    }
    for must in HELD {
        if up && !found.iter().any(|(what, _)| *what == must) {
            bad.push(format!("not {must}, so the search is no good"));
        }
    }
    bad
}

/// Whether the run that showed `seen`, and left its files in `dir`, left
/// nothing of what this module is about. `also` looks through both memories, by
/// their names, for something else. Then they are removed.
pub fn nowhere(
    seen: &str,
    dir: &Path,
    keys: &Unlocked,
    node: &Inside,
    also: impl FnOnce([&str; 2]) -> Result<(), String>,
) -> Result<(), String> {
    let judged = judge(seen, dir, keys, node);
    let judged = judged.and(also([UP, OFF]));
    for memory in [UP, OFF] {
        let _ = fs::remove_file(dir.join(memory));
    }
    judged
}

fn judge(seen: &str, dir: &Path, keys: &Unlocked, node: &Inside) -> Result<(), String> {
    let partition = store_disk::partition(&dir.join(DISK))?;
    let wanted = Wanted::new(seen, partition, keys, node)?;
    let mut bad = Vec::new();
    for file in [UP, OFF, DISK] {
        let (found, stock) = wanted.found(&dir.join(file))?;
        let count = |of: &str| found.iter().filter(|(what, _)| *what == of).count();
        eprintln!(
            "xtask: {file}: {} halves of stored hashes, {} pieces of the key for tokens, {} of \
             what was typed, and {stock} of the test build's stock",
            count(HASH) + count(CODES_HASH),
            count(TOKEN_KEY),
            count(PASSPHRASE) + count(CODES_TEXT) + count(CODES_OCTETS),
        );
        // Every place has the image, with the stock in it.
        if stock == 0 {
            bad.push(format!("{file}: no stock, so the search is no good"));
        }
        let is = wrong(&found, file == UP);
        bad.extend(is.into_iter().map(|b| format!("{file}: {b}")));
    }
    let code = code();
    for (what, octets) in [
        (PASSPHRASE, TYPED[0].as_bytes()),
        (PASSPHRASE, TYPED[1].as_bytes()),
        (CODES_TEXT, CODE.as_bytes()),
        (CODES_OCTETS, &code),
        (HASH, &wanted.hash),
        (CODES_HASH, &wanted.codes_hash),
        (TOKEN_KEY, wanted.stock.private(wanted.token_key)),
    ] {
        if let Some(line) = shows(seen, octets) {
            bad.push(format!("the log has {what}: \"{line}\""));
        }
    }
    for typed in TYPED.into_iter().chain([CODE]) {
        if seen.contains(typed) {
            bad.push("the log has something that was typed".into());
        }
    }
    match bad.is_empty() {
        true => Ok(()),
        false => Err(bad.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_memory_is_judged() {
        let held = [(HASH, 1), (CODES_HASH, 2), (TOKEN_KEY, 3)];
        assert!(wrong(&held, true).is_empty());
        assert!(wrong(&[], false).is_empty());
        // After the shutdown nothing may be there, and before it all of these.
        assert_eq!(wrong(&held, false).len(), 3);
        for n in 0..held.len() {
            let mut less = held.to_vec();
            less.remove(n);
            assert_eq!(wrong(&less, true).len(), 1);
        }
        for what in [PASSPHRASE, CODES_TEXT, CODES_OCTETS] {
            let more = [&held[..], &[(what, 9)]].concat();
            assert_eq!(wrong(&more, true), [format!("{what} at 0x9")]);
            assert_eq!(wrong(&[(what, 9)], false).len(), 1);
        }
        let many = [(PASSPHRASE, 1); 40];
        assert_eq!(wrong(&many, false).len(), MOST + 1);
    }

    /// Any twelve characters in a row of what was typed are found, and each half
    /// of the code's octets.
    #[test]
    fn a_part_of_what_was_typed_is_found() {
        let wanted = Wanted {
            stock: Stock::new(),
            token_key: 3,
            hash: vec![0x31; 32],
            codes_hash: vec![0x32; 32],
        };
        let secrets = wanted.secrets();
        let is_found = |octets: &[u8], what: &str| {
            let memory = [&[0; 5000][..], octets, &[0; 9]].concat();
            let found = secrets.find(&memory[..]).unwrap();
            assert!(found.iter().any(|(w, _)| *w == what), "{what}");
        };
        for typed in TYPED {
            typed
                .as_bytes()
                .windows(12)
                .for_each(|w| is_found(w, PASSPHRASE));
        }
        CODE.as_bytes()
            .windows(12)
            .for_each(|w| is_found(w, CODES_TEXT));
        code()
            .chunks(8)
            .for_each(|half| is_found(half, CODES_OCTETS));
        is_found(&wanted.stock.private(3)[..16], TOKEN_KEY);
    }

    /// A memory with a piece of what was typed is refused, and so is one without the
    /// hashes. A disk has neither.
    #[test]
    fn what_a_login_window_leaves_is_judged() {
        let stored = Stored {
            hash: vec![0x31; 32],
            codes_hash: vec![0x32; 32],
        };
        let phrase = "aspen4*aspen4*aspen4*";
        let file = std::env::temp_dir().join(format!("aspis-left-{}", std::process::id()));
        let judge = |parts: &[&[u8]], is_memory: bool| {
            fs::write(&file, parts.join(&[0u8; 99][..])).unwrap();
            stored.judge(&file, CODE, phrase, is_memory)
        };
        let (hash, codes_hash) = (&stored.hash[..], &stored.codes_hash[..]);
        assert_eq!(judge(&[hash, codes_hash], true), Ok(()));
        assert_eq!(judge(&[b"nothing"], false), Ok(()));
        for (parts, is_memory) in [
            (&[hash][..], true),
            (&[hash, codes_hash, &phrase.as_bytes()[3..15]], true),
            (&[hash, codes_hash, &CODE.as_bytes()[3..15]], true),
            (&[hash, codes_hash, &code()], true),
            (&[hash], false),
            (&[phrase.as_bytes()], false),
        ] {
            assert!(judge(parts, is_memory).is_err(), "{parts:x?}");
        }
        fs::remove_file(&file).unwrap();
    }

    #[test]
    fn the_texts_are_the_programs() {
        let source = include_str!("../../programs/test-entry/src/login/secret.rs");
        for text in TYPED.into_iter().chain([CODE]) {
            assert!(source.contains(&format!(": \"{text}\"")), "{text}");
        }
        let source = include_str!("../../programs/test-entry/src/login/founding.rs");
        let (_, says) = SAYS.split_once(": ").unwrap();
        assert!(source.contains(&format!("\"{says}{{}}\"")));
        assert_eq!(code().len(), 16);
    }
}
