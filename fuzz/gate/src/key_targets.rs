// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's target (C25; ADR 0086, rules 2 to 4; ADR 0068, rules 4
//! and 5), `key-record`, over `aspis-keys`: the genesis slot, a page of the
//! key table, and the file of a saved root key (C35).
//!
//! They come from a disk that anybody may have written to. So every input
//! ends with an answer or a refusal, never a panic, and it is the right
//! one:
//!
//! - what each octet string is, is [`crate::key_model`]'s to say, which is
//!   written from the format's text;
//! - what was read is written again as the same octets;
//! - no row opens but one that was sealed, unchanged, under the row's own
//!   wrapping key, and only if its public key is its private key's. The same
//!   goes for a root key's file and its recovery key.
//!
//! Each check takes what the library gave, so `tests/oracles.rs` can hand it
//! a wrong result and show that it fails.
//!
//! The keys are aspis-x509's test keys, which are public.

use std::sync::LazyLock;

use abnf::{Context, Grammar, Kind, LoadOptions};
use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_keys::{
    Composite, FileError, Page, PrivateKey, RecoveryKey, RootFile, RowError, Scheme, Slot,
    SlotError, Unknown, WrappingKey,
};

use crate::{
    ORACLE_LIMITS, idl_repo,
    key_model::{self as model, PAGE, SLOT_MAX, SealedFields, Verdict},
    repo, seeds,
};

type Seeds = Vec<(String, Vec<u8>)>;

/// The longest input: the mode, the wrapping key's row, and a few octets
/// more than the longest slot.
pub const RECORD_MAX: usize = 2 + SLOT_MAX + 64;

/// The golden records of `crates/keys/tests/slot.rs`.
const GOLDEN: &str = include_str!("../../../crates/keys/tests/data/golden.txt");
/// X-Wing's published vectors, whose first pair is the golden emergency key.
const EMERGENCY: &str = include_str!("../../../crates/crypto/tests/data/xwing-11.json");
/// The keys that they are made of.
const KEYS: &str = include_str!("../../../crates/x509/tests/data/keys.json");

fn unhex(text: &str) -> Vec<u8> {
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(octet).collect()
}

/// A golden record's octets.
pub fn golden(name: &str) -> Vec<u8> {
    GOLDEN
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .map(unhex)
        .expect(name)
}

/// A test key's octets: `half` is "private" or "public".
fn test_key(name: &str, half: &str) -> Vec<u8> {
    let entry = KEYS
        .split_once(&format!("\"name\": \"{name}\""))
        .expect(name)
        .1;
    let value = entry.split_once(&format!("\"{half}\": \"")).expect(half).1;
    unhex(value.split_once('"').expect("a value").0)
}

/// The golden emergency secret.
pub static EMERGENCY_SECRET: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let secret = EMERGENCY.split_once("\"sk\": \"").expect("a secret key").1;
    unhex(secret.split_once('"').expect("a value").0)
});

/// The pairs of private and public octets that a record of the seeds may
/// hold.
struct Pair {
    private: Vec<u8>,
    public: Vec<u8>,
}

static PAIRS: LazyLock<[Pair; 4]> = LazyLock::new(|| {
    ["genesis", "node", "tree", "root"].map(|name| Pair {
        private: test_key(name, "private"),
        public: test_key(name, "public"),
    })
});

/// Each golden row, and the row whose wrapping key it is sealed under.
static SEALED: LazyLock<[(Vec<u8>, u8); 2]> =
    LazyLock::new(|| [(golden("row-operational"), 0), (golden("row-tree"), 3)]);

/// Row `row`'s wrapping key in the golden slot.
fn wrapping_octets(row: u8) -> [u8; 32] {
    std::array::from_fn(|i| 0x40 + 0x10 * row + i as u8)
}

/// A recovery key: the golden file's is number 0.
fn recovery_octets(under: u8) -> [u8; 32] {
    std::array::from_fn(|i| (0xc0 + i as u8) ^ under)
}

/// Encrypts secrets into a record, over whatever the record says.
fn seal_over(record: &[u8], fields: SealedFields<'_>, key: &[u8; 32], secrets: &[u8]) -> Vec<u8> {
    let nonce = fields.nonce.try_into().expect("12 octets");
    let mut out = record.to_vec();
    let sealed = ChaCha20Poly1305Key::from_bytes(key).seal(
        nonce,
        &fields.covered,
        secrets,
        &mut out[fields.wrapped],
    );
    sealed.expect("the secrets' octets and a tag");
    out
}

/// Encrypts the tree's key into a row.
fn reseal(row: &[u8], under: u8) -> Vec<u8> {
    let fields = model::row_fields(row);
    seal_over(row, fields, &wrapping_octets(under), &PAIRS[2].private)
}

/// Encrypts the root's key and this emergency secret into a file.
fn reseal_file(file: &[u8], under: u8, emergency: &[u8]) -> Vec<u8> {
    let fields = model::file_fields(file);
    let secrets = [&PAIRS[3].private, emergency].concat();
    seal_over(file, fields, &recovery_octets(under), &secrets)
}

/// The records' interface, as the gate embeds it.
fn interface() -> &'static idl_repo::RepoInterface {
    idl_repo::INTERFACES
        .iter()
        .find(|i| i.name == "aspis.keys.record")
        .expect("the records' interface")
}

/// Its generated wire grammar.
pub static RECORD_GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    let w = &interface().wire[0];
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    Grammar::load(w.abnf_path, w.abnf, &mut repo::resolve, &opts)
        .unwrap_or_else(|e| panic!("{}: {e}", w.abnf_path))
});

/// Whether the generated grammar takes `octets` as `rule`: the strict one,
/// since a later field comes with a later format.
fn accepts(rule: &str, octets: &[u8]) -> bool {
    let g = &*RECORD_GRAMMAR;
    g.matches_constrained(g.rule(rule).expect(rule), octets, &Context::default())
        .unwrap_or_else(|e| panic!("{rule}: the matcher ran out ({e:?}) on {}", octets.len()))
}

const SLOT: &str = "r-genesis-record";
const ROW: &str = "r-row";
const FILE: &str = "r-root-file";

kinds! {
    /// What `key-record` reaches: a slot, each thing that a page can be, a
    /// root key's file, a row or a file that opens and one that doesn't, and
    /// each refusal.
    pub const RECORD_KINDS = ["slot", "file", "opens", "stays-shut"];
    fn page_kind(p: &Page) {
        Page::Empty => "empty",
        Page::Destroyed => "destroyed",
        Page::Key(_) => "key",
    }
    fn unknown_kind(u: Unknown) {
        Unknown::Format(_) => "unknown-format",
        Unknown::Sealing(_) => "unknown-sealing",
        Unknown::Algorithm(_) => "unknown-algorithm",
        Unknown::State(_) => "unknown-state",
        Unknown::Purpose(_) => "unknown-purpose",
        Unknown::Protection(_) => "unknown-protection",
    }
    fn fault(e: Fault) {
        Fault::Length => "length",
        Fault::Malformed => "malformed",
        Fault::Authority => "authority",
        Fault::Key => "pair",
        Fault::Damaged => "damaged",
    }
}

/// The refusals that name nothing unknown, of a slot, a row and a file.
#[derive(Clone, Copy)]
enum Fault {
    Length,
    Malformed,
    Authority,
    Key,
    Damaged,
}

/// A slot's refusal, by name.
pub fn slot_error(e: SlotError) -> Verdict {
    match e {
        SlotError::Unknown(what) => unknown_kind(what),
        SlotError::Length => fault(Fault::Length),
        SlotError::Malformed => fault(Fault::Malformed),
        SlotError::Authority => fault(Fault::Authority),
        SlotError::Key => fault(Fault::Key),
    }
}

/// A row's refusal, by name.
pub fn row_error(e: RowError) -> Verdict {
    match e {
        RowError::Unknown(what) => unknown_kind(what),
        RowError::Damaged => fault(Fault::Damaged),
    }
}

/// A file's refusal, by name.
pub fn file_error(e: FileError) -> Verdict {
    match e {
        FileError::Unknown(what) => unknown_kind(what),
        FileError::Damaged => fault(Fault::Damaged),
    }
}

/// A slot is read exactly when it is one, a refusal is the first that
/// applies, and what was read writes back. `got` is the slot, written again.
pub fn check_slot(octets: &[u8], got: Result<Vec<u8>, SlotError>) {
    let want = model::slot(octets, |o| accepts(SLOT, o));
    match got {
        Ok(again) => {
            assert_eq!(want, "slot", "a slot that was read");
            assert!(again == octets, "a slot writes back");
        }
        Err(e) => assert_eq!(slot_error(e), want, "a slot that was refused"),
    }
}

/// A genesis key opens if it is one of the known pairs. Another that opens
/// has the private octets that the slot has, at `private`.
pub fn check_pair(private: &[u8], public: &[u8], got: Option<&[u8]>) {
    let known = PAIRS
        .iter()
        .any(|p| p.private == private && p.public == public);
    assert!(got.is_some() || !known, "a pair that was refused");
    if let Some(open) = got {
        assert!(open == private, "a key that isn't the slot's");
    }
    // No other private key goes with a known public key.
    let half = PAIRS
        .iter()
        .any(|p| (p.private == private) != (p.public == public));
    assert!(got.is_none() || !half, "two halves of two keys");
}

/// A page is what the model says. `again` is the page, written again.
pub fn check_page(
    page: &[u8],
    has_key: bool,
    got: Result<Verdict, RowError>,
    again: Option<&[u8]>,
) {
    let want = model::page(page, has_key, |o| accepts(ROW, o));
    assert_eq!(got.unwrap_or_else(row_error), want, "a page");
    if let Some(again) = again {
        assert!(again == page, "a page writes back");
    }
}

/// A row opens exactly when it was sealed as it is, under this row's
/// wrapping key, with a public key that is its private key's. `resealed` is
/// whether [`reseal`] made it.
pub fn check_open(row: &[u8], under: u8, resealed: bool, opens: bool) {
    let want = if resealed {
        model::row_fields(row).public_key == PAIRS[2].public
    } else {
        SEALED.iter().any(|(r, own)| r == row && *own == under)
    };
    assert_eq!(opens, want, "whether a row opens");
}

/// A root key's file is read exactly when it is one, a refusal is the first
/// that applies, and what was read writes back.
pub fn check_file(octets: &[u8], got: Result<Vec<u8>, FileError>) {
    let want = model::root_file(octets, |o| accepts(FILE, o));
    match got {
        Ok(again) => {
            assert_eq!(want, "file", "a file that was read");
            assert!(again == octets, "a file writes back");
        }
        Err(e) => assert_eq!(file_error(e), want, "a file that was refused"),
    }
}

/// A file opens exactly when it was sealed as it is, under this recovery key,
/// with a public key that is its private key's, and with an emergency secret
/// that isn't zeros. It gives that private key, and that emergency secret.
/// `resealed` is the emergency secret with which [`reseal_file`] made it.
pub fn check_file_open(
    file: &[u8],
    under: u8,
    resealed: Option<&[u8]>,
    got: Option<(&[u8], &[u8])>,
) {
    let root = &PAIRS[3];
    let want = if let Some(emergency) = resealed {
        model::file_fields(file).public_key == root.public && emergency.iter().any(|o| *o != 0)
    } else {
        under == 0 && file == golden("root-file")
    };
    assert_eq!(got.is_some(), want, "whether a file opens");
    if let Some((private, emergency)) = got {
        assert!(private == root.private, "another key");
        let own = resealed.unwrap_or(&EMERGENCY_SECRET);
        assert!(emergency == own, "another emergency secret");
    }
}

/// `key-record`'s entry: the mode, a row whose wrapping key is tried, and a
/// record. The mode, below 6:
///
/// - 0 reads a slot;
/// - 1 reads a row, in a page, that has a wrapping key;
/// - 2 reads one that has none;
/// - 3 reads a whole page, with zeros up to its length;
/// - 4 is 1, for a row that is sealed again after its change, so that a
///   change gets past the tag;
/// - 5 reads a root key's file. The second octet's low three bits say which
///   recovery key is tried, and the next one whether the file is sealed again
///   first, under that key. The one after it takes zeros as the emergency
///   secret then.
pub fn record(data: &[u8]) {
    record_run(data);
}

pub fn record_kinds(data: &[u8]) -> Vec<&'static str> {
    record_run(data)
}

fn record_run(data: &[u8]) -> Vec<&'static str> {
    let (mode, under, octets) = match data {
        [mode, under, octets @ ..] => (mode % 6, *under, octets),
        _ => (0, 0, &[][..]),
    };
    if mode == 0 {
        return slot_run(octets);
    }
    if mode == 5 {
        return file_run(octets, under % 8, under & 8 != 0, under & 16 != 0);
    }
    let under = under % 8;
    let resealed = mode == 4
        && octets.len() <= PAGE
        && accepts(ROW, octets)
        && model::row_fields(octets).wrapped.len() == 432;
    let row = if resealed {
        reseal(octets, under)
    } else {
        octets.to_vec()
    };
    let mut page = match mode {
        3 => row,
        _ => [&(row.len() as u32).to_be_bytes()[..], &row].concat(),
    };
    if page.len() < PAGE {
        page.resize(PAGE, 0);
    }
    page_run(&page, mode != 2, under, resealed)
}

fn slot_run(octets: &[u8]) -> Vec<&'static str> {
    let slot = Slot::decode(octets);
    let again = |s: &Slot| {
        let record = s.encode().expect("a slot that was read");
        record.octets().to_vec()
    };
    check_slot(octets, slot.as_ref().map(again).map_err(|e| *e));
    let slot = match slot {
        Ok(slot) => slot,
        Err(e) => return vec![slot_error(e)],
    };
    let open = slot.open();
    let private = open.as_ref().ok().map(|k| PrivateKey::of(k));
    check_pair(
        &octets[25..441],
        slot.public_key(),
        private.as_ref().map(|p| &p.octets()[..]),
    );
    match open {
        Ok(_) => vec!["slot"],
        Err(e) => vec!["slot", slot_error(e)],
    }
}

fn page_run(page: &[u8], has_key: bool, under: u8, resealed: bool) -> Vec<&'static str> {
    let read = Page::read(page, has_key);
    let again = match &read {
        Ok(Page::Key(row)) => Some(row.page().expect("a row that was read")),
        _ => None,
    };
    check_page(
        page,
        has_key,
        read.as_ref().map(page_kind).map_err(|e| *e),
        again.as_ref().map(|p| &p[..]),
    );
    let row = match read {
        Ok(Page::Key(row)) => row,
        Ok(other) => return vec![page_kind(&other)],
        Err(e) => return vec![row_error(e)],
    };
    let wrapping = WrappingKey::new(&wrapping_octets(under)).expect("not zeros");
    let open = row.open(&wrapping);
    let octets = model::page_row(page).expect("a row that was read");
    check_open(octets, under, resealed, open.is_ok());
    vec!["key", if open.is_ok() { "opens" } else { "stays-shut" }]
}

fn file_run(octets: &[u8], under: u8, reseal: bool, zeros: bool) -> Vec<&'static str> {
    let fits = || accepts(FILE, octets) && model::file_fields(octets).wrapped.len() == 464;
    let emergency = if zeros {
        &[0; 32]
    } else {
        &EMERGENCY_SECRET[..]
    };
    let resealed = (reseal && fits()).then_some(emergency);
    let file = match resealed {
        Some(emergency) => reseal_file(octets, under, emergency),
        None => octets.to_vec(),
    };
    let read = RootFile::read(&file);
    let again = |f: &RootFile| {
        let record = f.octets().expect("a file that was read");
        record.octets().to_vec()
    };
    check_file(&file, read.as_ref().map(again).map_err(|e| *e));
    let read = match read {
        Ok(read) => read,
        Err(e) => return vec![file_error(e)],
    };
    let recovery = RecoveryKey::new(&recovery_octets(under)).expect("not zeros");
    let secrets = read.open(&recovery).ok();
    // What the service does next: it opens the pair.
    let secrets = secrets.filter(|s| Composite::open(&s.private_key, read.public_key()).is_some());
    let got = secrets
        .as_ref()
        .map(|s| (&s.private_key.octets()[..], &s.emergency.octets()[..]));
    check_file_open(&file, under, resealed, got);
    let opens = secrets.is_some();
    vec!["file", if opens { "opens" } else { "stays-shut" }]
}

/// One seed's octets: the mode, the wrapping key's row, and the record.
fn input(mode: u8, under: u8, octets: &[u8]) -> Vec<u8> {
    [&[mode, under], octets].concat()
}

/// `octets` with those from `at` replaced.
fn put(octets: &[u8], at: usize, with: &[u8]) -> Vec<u8> {
    let mut out = octets.to_vec();
    out[at..at + with.len()].copy_from_slice(with);
    out
}

/// `key-record`'s seeds: the golden records in each mode, one change to each
/// part of them, and the generated vectors for both.
pub fn record_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    let mut push = |name: &str, octets| out.push((name.into(), octets));
    let (first, full) = (golden("slot-first"), golden("slot-full"));
    let slot = |octets: &[u8]| input(0, 0, octets);
    push("slot-first", slot(&first));
    push("slot-full", slot(&full));
    push("slot-cut", slot(&full[..full.len() - 1]));
    let mut long = full.clone();
    long.resize(SLOT_MAX, 0);
    push("slot-longest", slot(&long));
    long.push(0);
    push("slot-over", slot(&long));
    push("slot-format", slot(&put(&full, 1, &[2])));
    push("slot-sealing", slot(&put(&full, 2, &[1])));
    push("slot-algorithm", slot(&put(&full, 4, &[2])));
    push("slot-authority", slot(&put(&full, 5, &[1])));
    push("slot-private", slot(&put(&full, 25, &[0; 32])));
    push("slot-pair", slot(&put(&full, 25, &PAIRS[1].private)));
    // Another node's whole identity.
    let public = &PAIRS[1].public;
    let other = put(&full, 5, &model::authority(public));
    let other = put(&put(&other, 25, &PAIRS[1].private), 445, public);
    push("slot-other", slot(&other));
    // The wrapping keys start at 2,799, and what follows them at 3,063.
    push("slot-rows-twice", slot(&put(&full, 2_799 + 33, &[0])));
    push("slot-row-8", slot(&put(&full, 2_799 + 7 * 33, &[8])));
    push("slot-wrapping-zeros", slot(&put(&full, 2_800, &[0; 32])));
    push("slot-incarnation", slot(&put(&full, 3_063, &[0, 0, 0, 16])));
    push("slot-former", slot(&put(&full, 3_080, &[0; 16])));
    push("slot-domain", slot(&put(&full, full.len() - 5, b"-")));
    // The emergency key is the slot's last 1,216 octets, and the last of its
    // numbers of 12 bits ends 64 octets before them. Its realm is before it.
    let emergency = golden("slot-emergency");
    let key = emergency.len() - 1_216;
    push("slot-emergency", slot(&emergency));
    push(
        "slot-emergency-cut",
        slot(&emergency[..emergency.len() - 1]),
    );
    let changes: [(&str, usize, &[u8]); 7] = [
        ("realm", key - 5, b"-"),
        // 3,328 and 3,329, first and last.
        ("first", key, &[0x00, 0x0d]),
        ("first-over", key, &[0x01, 0x0d]),
        ("last", key + 1_150, &[0x00, 0xd0]),
        ("last-over", key + 1_150, &[0x10, 0xd0]),
        ("seed", key + 1_152, &[0xff; 32]),
        ("x25519", key + 1_184, &[0; 32]),
    ];
    for (name, at, with) in changes {
        let name = format!("slot-emergency-{name}");
        push(&name, slot(&put(&emergency, at, with)));
    }
    // One octet less, and all the lengths say so.
    let short = put(&emergency, key - 22, &1_233u32.to_be_bytes());
    let short = put(&short, key - 4, &1_215u32.to_be_bytes());
    push("slot-emergency-short", slot(&short[..short.len() - 1]));
    // The next key's row is the slot's last octet.
    let next = golden("slot-next");
    let last = next.len() - 1;
    push("slot-next", slot(&next));
    push("slot-next-cut", slot(&next[..last]));
    for row in [0, 7, 8, 255] {
        push(&format!("slot-next-{row}"), slot(&put(&next, last, &[row])));
    }

    let rows = [("operational", 0), ("tree", 3)];
    for (name, own) in rows {
        let row = golden(&format!("row-{name}"));
        push(&format!("row-{name}"), input(1, own, &row));
        push(&format!("row-{name}-elsewhere"), input(1, own + 1, &row));
        push(&format!("row-{name}-destroyed"), input(2, own, &row));
        push(&format!("row-{name}-resealed"), input(4, own, &row));
        push(
            &format!("row-{name}-cut"),
            input(1, own, &row[..row.len() - 1]),
        );
        for (part, at, with) in [
            ("format", 1, 2),
            ("state", 2, 2),
            ("algorithm", 4, 2),
            ("purpose", 5, 7),
            ("purpose-other", 5, 2),
            // The two last ones, which came with tokens.
            ("purpose-token", 5, 5),
            ("purpose-session", 5, 6),
            ("incarnation", 9, 1),
            ("class", 36, 5),
            ("sequence", 33, 9),
            // A number below 2^16, which no node mints.
            ("not-minted", 31, 0),
            ("public", 60, 0),
            ("nonce", 2_396, 0),
            ("wrapped", 2_500, 0),
            ("last", row.len() - 1, 1),
        ] {
            let changed = put(&row, at, &[with]);
            push(&format!("row-{name}-{part}"), input(1, own, &changed));
            push(
                &format!("row-{name}-{part}-resealed"),
                input(4, own, &changed),
            );
        }
        let page = [&(row.len() as u32).to_be_bytes()[..], &row].concat();
        push(&format!("page-{name}"), input(3, own, &page));
        push(
            &format!("page-{name}-length"),
            input(3, own, &put(&page, 3, &[0])),
        );
    }
    push("page-empty", input(3, 0, &[]));
    push("page-long", input(3, 0, &[0; PAGE + 1]));

    let file = golden("root-file");
    push("file", input(5, 0, &file));
    push("file-other-key", input(5, 1, &file));
    push("file-resealed", input(5, 8 + 2, &file));
    push("file-no-emergency", input(5, 8 + 16, &file));
    push("file-cut", input(5, 0, &file[..file.len() - 1]));
    push("file-longer", input(5, 0, &[&file[..], &[0]].concat()));
    push("file-head", input(5, 0, &file[..5]));
    push("file-short", input(5, 0, &file[..4]));
    let public = put(&file, 45, &PAIRS[1].public);
    push("file-pair", input(5, 8, &public));
    for (part, at, with) in [
        ("format", 1, 2),
        ("algorithm", 3, 2),
        ("protection", 4, 2),
        ("generation", 8, 0),
        ("generation-other", 8, 2),
        ("authority", 15, 0),
        ("version", 33, 0),
        ("class", 35, 0x0f),
        ("sequence", 32, 9),
        ("not-minted", 30, 0),
        ("public", 60, 0),
        ("nonce", 2_395, 0),
        ("wrapped", 2_500, 0),
        // The emergency secret, before the tag of 16 octets and the tail's
        // count.
        ("emergency", file.len() - 4 - 16 - 1, 0),
        ("last", file.len() - 1, 1),
    ] {
        let changed = put(&file, at, &[with]);
        push(&format!("file-{part}"), input(5, 0, &changed));
        push(&format!("file-{part}-resealed"), input(5, 8, &changed));
    }
    push(
        "file-nonce-zeros",
        input(5, 8, &put(&file, 2_395, &[0; 12])),
    );
    // The encrypted secrets with one octet less and one more, whose length is
    // at 2,407.
    for (name, len) in [("shorter", 463u32), ("wider", 465)] {
        let mut wrapped = file[2_411..2_411 + 464].to_vec();
        wrapped.resize(len as usize, 0);
        let changed = [&file[..2_407], &len.to_be_bytes(), &wrapped, &[0; 4]].concat();
        push(&format!("file-{name}"), input(5, 0, &changed));
        push(&format!("file-{name}-resealed"), input(5, 8, &changed));
    }

    for v in seeds::wire_vectors(&interface().wire[0]) {
        let (mode, under) = match v.rule.as_str() {
            "r-genesis-record" | "t-genesis-record" => (0, 3),
            "r-row" | "t-row" => (1, 3),
            "r-root-file" | "t-root-file" => (5, 0),
            _ => continue,
        };
        let name = format!("vectors-{}", v.line);
        out.push((name, input(mode, under, &v.octets)));
    }
    out
}
