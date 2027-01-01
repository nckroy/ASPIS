// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The target of the encrypted copies of a crashed server's memory (the
//! ADR 0098; ADR 0068, rules 4 and 5), `crash-copy`, over
//! `aspis-crash-copy`: a head's page, eschatology, which is the partition of a
//! disk for the copies, with its own head and the heads in 16 or 64 places, and
//! a whole copy that is opened.
//!
//! They come from a disk that anybody may have written to. So every input
//! ends with an answer or a refusal, never a panic, and it is the right one:
//!
//! - what a page is, what a head says, and whether a copy opens, is
//!   [`crate::crash_model`]'s to say, with the generated grammar of
//!   `aspis.crash.record/1` for a head's form;
//! - a head that was read is written again as the same page;
//! - the next copy takes the place that the model's own rule gives, with the
//!   next number in the disk's order;
//! - the partition's head is the model's too, and a number of days that it is
//!   told is in it afterwards, if it can be one;
//! - those copies are erased, wholly and alone, that are as old as that number
//!   says, or 30 days if they are of the storage server, or that have a damaged
//!   head;
//! - **nothing comes out of the opener but the core file that was put in,**
//!   whatever the input did to the copy, and with every hash and tag of the
//!   head made right again as only the copier could.
//!
//! Each check takes what the library gave, so `tests/oracles.rs` can hand it
//! a wrong result and show that it fails.
//!
//! The keys and the random octets are fixed and public.

use std::{collections::BTreeMap, sync::LazyLock};

use abnf::{Context, Grammar, Kind, LoadOptions};
use aspis_core_dump::{
    Absent, FaultKind, FpRegisters, Mapping, Process, Registers, Snapshot, Thread,
};
use aspis_crash_copy::{
    About, Eschatology, Failed, Medium, Name, OpenError, PLACE_LEN, Place, Recipients, Room, Spare,
    copy,
    eschatology::{self, partition_len},
    open,
    page::{self, PageError},
    places::{self, Places, Stored},
    types::{CrashHead, Date, EndKind, KeyKind},
};
use aspis_crypto::{fuzz::Oracle, xwing::XWingSecretKey};

use crate::{
    ORACLE_LIMITS,
    crash_model::{self as model, Front, Head, Key, PAGE, PIECE, PIECES, SEALED, Verdict},
    crypto_oracle::Libcrux,
    idl_repo, repo, seeds,
};

type Seeds = Vec<(String, Vec<u8>)>;

/// The longest input: the mode, and a page.
pub const CRASH_MAX: usize = 1 + PAGE;

/// The head's interface, as the gate embeds it.
fn interface() -> &'static idl_repo::RepoInterface {
    idl_repo::INTERFACES
        .iter()
        .find(|i| i.name == "aspis.crash.record")
        .expect("the head's interface")
}

/// Its generated wire grammar.
pub static HEAD_GRAMMAR: LazyLock<Grammar> = LazyLock::new(|| {
    let w = &interface().wire[0];
    let opts = LoadOptions {
        limits: ORACLE_LIMITS,
        kind: Kind::Strict,
    };
    Grammar::load(w.abnf_path, w.abnf, &mut repo::resolve, &opts)
        .unwrap_or_else(|e| panic!("{}: {e}", w.abnf_path))
});

/// Whether the generated grammar takes `octets` as a head.
pub fn formed(octets: &[u8]) -> bool {
    let g = &*HEAD_GRAMMAR;
    let rule = g.rule("t-crash-head").expect("the head's rule");
    g.matches_constrained(rule, octets, &Context::default())
        .unwrap_or_else(|e| panic!("the matcher ran out ({e:?}) on {}", octets.len()))
}

kinds! {
    /// What `crash-copy` reaches: a page's kinds, the rule by which a place
    /// is taken, what is erased and what a region's copy comes to, and how the
    /// opener ends. Of the partition's head: whether a page is one, whether its
    /// two pages differ in the number of days, whether it took a number, and
    /// whether it noted a date.
    pub const CRASH_KINDS = [
        "head", "empty", "own", "free", "doubled", "oldest", "all-later",
        "expired", "kept", "stored", "already", "opened", "body",
        "no-such-key", "refused", "piece", "medium", "front", "no-front",
        "told", "told-again", "not-told", "noted", "apart",
    ];
    pub fn page_error(e: PageError) {
        PageError::Format(_) => "later-format",
        PageError::Method(_) => "later-method",
        PageError::Damaged => "damaged",
    }
}

/// How the opener ends, by its kind, and at which piece.
pub fn open_error(e: OpenError) -> (Verdict, usize) {
    let kind = match e {
        OpenError::Empty => "empty",
        OpenError::Head(e) => page_error(e),
        OpenError::Body => "body",
        OpenError::NoSuchKey => "no-such-key",
        OpenError::Refused => "refused",
        OpenError::Piece(n) => return ("piece", usize::from(n)),
        OpenError::Medium => "medium",
    };
    (kind, 0)
}

/// What the library read from a page: the head, the page that it makes of it
/// again, and what the tags cover.
#[derive(Clone)]
pub struct Read {
    pub head: Head,
    pub again: [u8; PAGE],
    pub covered: Vec<u8>,
}

/// A head's fields, as the library gives them.
fn fields(head: &CrashHead<'_>) -> Head {
    Head {
        format: head.format,
        method: head.method.value(),
        sequence: head.sequence,
        server: head.server.as_bytes().to_vec(),
        run: head.run,
        ended: head.ended.value(),
        time: head.time.as_ref().map(|time| (time.seconds, time.nanos)),
        core_length: head.core_length,
        body_length: head.body_length,
        pieces: head.pieces,
        pages_left_out: head.pages_left_out,
        holes: head.holes,
        threads_left_out: head.threads_left_out,
        image: head.image.iter().collect(),
        program: head.program.iter().collect(),
        salt: head.salt.iter().collect(),
        memory_kib: head.memory_kib,
        passes: head.passes,
        keys: head
            .keys
            .iter()
            .map(|key| Key {
                kind: key.kind.value(),
                ciphertext: key.ciphertext.iter().collect(),
                wrapped: key.wrapped.to_vec(),
            })
            .collect(),
        body_hash: head.body_hash.iter().collect(),
    }
}

/// Reads a page with the library.
pub fn read(octets: &[u8; PAGE]) -> Result<Option<Read>, PageError> {
    Ok(page::read(octets)?.map(|head| {
        let mut again = [0xee; PAGE];
        page::write(&head, &mut again).expect("a head that was read can be written");
        page::set_order(&mut again, page::order(octets));
        let mut room = [0xee; PAGE];
        let covered = page::associated_data(&head, &mut room).expect("a page has room");
        Read {
            head: fields(&head),
            again,
            covered: covered.to_vec(),
        }
    }))
}

/// A page is what the model says, and a head has the model's fields.
pub fn check_head(octets: &[u8; PAGE], got: Result<Option<Read>, PageError>) -> Verdict {
    let want = model::head(octets, formed);
    match (got, want) {
        (Ok(Some(got)), Ok(want)) => {
            assert_eq!(got.head, want, "a head's fields");
            assert!(got.again == *octets, "a head writes back");
            assert!(got.covered == want.covered(), "what the tags cover");
            let page = model::page(&want.octets());
            assert!(page::digest(octets) == page[PAGE - 32..], "the copy's hash");
            let page = model::numbered(&page, model::order(octets));
            assert!(page == *octets, "the model's page");
            "head"
        }
        (Ok(None), Err("empty")) => "empty",
        (Err(e), Err(want)) => {
            assert_eq!(page_error(e), want, "a page that was refused");
            match e {
                PageError::Format(n) => assert_eq!(n.to_be_bytes(), octets[4..6]),
                PageError::Method(n) => assert_eq!(n, octets[6]),
                PageError::Damaged => {}
            }
            want
        }
        (got, want) => panic!(
            "{:?}, and the model says {:?}",
            got.map(|got| got.map(|got| got.head)),
            want
        ),
    }
}

/// What the library says of a page in the partition's front, by the model's
/// fields, and the page that it makes of it again.
pub fn read_front(octets: &[u8; PAGE]) -> Option<(Front, [u8; PAGE])> {
    let head = eschatology::Head::decode(octets)?;
    let mut again = [0xee; PAGE];
    head.encode(&mut again);
    let note = |seen: &Option<eschatology::Seen>| match seen {
        Some(seen) => (seen.copy, seen.first),
        None => ([0; 16], 0),
    };
    let front = Front {
        number: head.number,
        days: head.days.unwrap_or(0),
        notes: head.seen.iter().map(note).collect(),
    };
    Some((front, again))
}

/// A page of the partition's front is what the model says.
pub fn check_front(octets: &[u8; PAGE], got: Option<(Front, [u8; PAGE])>) -> Verdict {
    let want = model::front(octets);
    let (front, again) = match got {
        None => {
            assert_eq!(None, want, "a page that was refused");
            return "no-front";
        }
        Some(got) => got,
    };
    assert_eq!(Some(front), want, "the front's fields");
    assert!(again == *octets, "the front writes back");
    "front"
}

/// `crash-copy`'s entry: the mode, and octets. The mode, modulo 8:
///
/// - 0 reads a page;
/// - 1 reads a page whose head the octets are, with the right length and
///   hash, so that a change gets past them;
/// - 2 is a disk with 16 places, and 6 one with 64 ([`disk_run`]);
/// - 3 and 7 are a copy that the octets change ([`copy_run`]);
/// - 4 reads a page of the partition's front, and 5 one whose hash is made
///   right.
///
/// What is missing is zeros.
pub fn crash_copy(data: &[u8]) {
    crash_kinds(data);
}

/// The kinds an input reaches.
pub fn crash_kinds(data: &[u8]) -> Vec<Verdict> {
    let (mode, octets) = data.split_first().unwrap_or((&0, &[]));
    match mode % 8 {
        0 => vec![head_run(&fixed(octets))],
        1 => vec![head_run(&model::page(
            &octets[..octets.len().min(page::MAX_HEAD)],
        ))],
        2 => disk_run(octets, model::FEW),
        6 => disk_run(octets, model::PLACES),
        4 => vec![front_run(&fixed(octets))],
        5 => {
            let mut page = fixed(octets);
            model::seal_page(&mut page);
            vec![front_run(&page)]
        }
        _ => vec![copy_run(octets)],
    }
}

fn head_run(octets: &[u8; PAGE]) -> Verdict {
    check_head(octets, read(octets))
}

fn front_run(octets: &[u8; PAGE]) -> Verdict {
    check_front(octets, read_front(octets))
}

/// The first `N` octets, with zeros for those that are missing.
fn fixed<const N: usize>(octets: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let len = octets.len().min(N);
    out[..len].copy_from_slice(&octets[..len]);
    out
}

/// A disk, or the region, of which only the pages are held that aren't
/// zeros.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Disk(BTreeMap<u64, Vec<u8>>);

static ZEROS: [u8; SEALED] = [0; SEALED];
const PLACES: usize = model::PLACES;
const _: () = assert!(PLACES == aspis_crash_copy::PLACES);

/// Where a place begins in the partition.
pub fn place_at(place: usize) -> u64 {
    model::FRONT + place as u64 * PLACE_LEN
}

impl Disk {
    /// Puts octets, as many pages, at a page.
    fn put(&mut self, at: u64, octets: &[u8]) {
        assert!(at.is_multiple_of(PAGE as u64) && octets.len().is_multiple_of(PAGE));
        assert!(at + octets.len() as u64 <= place_at(PLACES));
        for (page, at) in octets.chunks(PAGE).zip((at..).step_by(PAGE)) {
            if *page != ZEROS[..PAGE] {
                self.0.insert(at, page.to_vec());
            } else {
                self.0.remove(&at);
            }
        }
    }

    /// The page that begins at this octet.
    fn page(&self, at: u64) -> [u8; PAGE] {
        let page = self.0.get(&at);
        page.map_or([0; PAGE], |page| fixed(page))
    }

    /// The page at the front of a place.
    fn head(&self, place: usize) -> [u8; PAGE] {
        self.page(place_at(place))
    }

    /// Which page of the partition's own front counts, and what it says.
    fn front(&self) -> (usize, Front) {
        model::newest(&model::FRONT_AT.map(|at| self.page(at)))
    }

    /// Writes the front over the page that doesn't count, and with the next
    /// number over the one that does.
    fn put_front(&mut self, counts: usize, front: &Front) {
        self.put(model::FRONT_AT[1 - counts], &front.page());
        let number = front.number.wrapping_add(1);
        let notes = front.notes.clone();
        let again = Front {
            number,
            notes,
            ..*front
        };
        self.put(model::FRONT_AT[counts], &again.page());
    }

    /// Whether its two pages have different numbers of days, or one of them
    /// has any and the other is no front.
    fn is_apart(&self) -> bool {
        let pages = model::FRONT_AT.map(|at| model::front(&self.page(at)));
        let [one, two] = pages.map(|front| front.map_or(0, |front| front.days));
        one != two
    }

    /// Forgets a whole place.
    fn wipe(&mut self, place: usize) {
        let at = place_at(place);
        self.0
            .retain(|page, _| !(at..at + PLACE_LEN).contains(page));
    }
}

impl Medium for Disk {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        assert!(at.is_multiple_of(PAGE as u64) && to.len().is_multiple_of(PAGE));
        for (to, at) in to.chunks_mut(PAGE).zip((at..).step_by(PAGE)) {
            match self.0.get(&at) {
                Some(page) => to.copy_from_slice(page),
                None => to.fill(0),
            }
        }
        Ok(())
    }

    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        // Erasing a disk writes 512 MiB of zeros, so they are quick here.
        if from.len() <= ZEROS.len() && *from == ZEROS[..from.len()] {
            assert!(at.is_multiple_of(PAGE as u64) && from.len().is_multiple_of(PAGE));
            let written = at..at + from.len() as u64;
            while let Some((&page, _)) = self.0.range(written.clone()).next() {
                self.0.remove(&page);
            }
        } else {
            self.put(at, from);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Failed> {
        Ok(())
    }
}

/// The names of servers: the one that the small copies are of, two more, the
/// storage server from 200 on, and one for every other number.
fn server(n: u8) -> String {
    match n {
        0 => SERVER.into(),
        1 => "key-service".into(),
        2 => "a".into(),
        200.. => aspis_crash_copy::OPENS_A_DISK.into(),
        n => format!("server-{n}-of-many-that-crashed"),
    }
}

/// A place's record: what it has, a server, a sequence number, a time, and a
/// number in the disk's order.
const RECORD: usize = 26;

/// What a record puts in a place.
fn head_of(record: &[u8]) -> [u8; PAGE] {
    let record: [u8; RECORD] = fixed(record);
    let number = |at: usize| u64::from_be_bytes(fixed(&record[at..at + 8]));
    let mut head = Head {
        sequence: number(2),
        server: server(record[1]).into_bytes(),
        time: Some((number(10) as i64, 1)),
        ..FIXED[0].head.clone()
    };
    let broken = record[0] % 7 == 3;
    match record[0] % 7 {
        0 => return [0; PAGE],
        2 => head.time = None,
        4 => head.format = 2,
        5 => head.method = 2,
        6 => return model::numbered(&fixed(&FIXED[0].place), number(18)),
        _ => {}
    }
    let mut page = model::numbered(&model::page(&head.octets()), number(18));
    if broken {
        page[PAGE - 1] ^= 1;
    }
    page
}

/// A page of the partition's front: what it is, its number, the days, and
/// notes of 10 octets each.
const FRONT_PAGE: usize = 1 + 8 + 2 + NOTES * 10;
/// How many of its places a front may have a note of.
const NOTES: usize = 4;
/// What comes before the places' records: the time, two pages of the front, and
/// the days that the partition is told.
const BEFORE: usize = 8 + 2 * FRONT_PAGE + 2;

/// What such a record makes of a page, on a disk that has its copies already.
/// A note is of a place, holds the mark of the copy there or another one, and
/// has a date.
fn front_of(record: &[u8; FRONT_PAGE], disk: &Disk) -> [u8; PAGE] {
    let mut front = Front {
        number: u64::from_be_bytes(fixed(&record[1..9])),
        days: u32::from(u16::from_be_bytes(fixed(&record[9..11]))),
        ..Front::none()
    };
    for note in record[11..].chunks(10) {
        let at = usize::from(note[0]) % PLACES;
        let since = i64::from_be_bytes(fixed(&note[2..]));
        front.notes[at] = match note[1] % 4 {
            0 => continue,
            1 => (model::mark(&disk.head(at)), since),
            2 => ([note[1]; 16], since),
            // No page that the library writes has this one.
            _ => ([0; 16], since),
        };
    }
    let mut page = front.page();
    match record[0] % 4 {
        0 => return [0; PAGE],
        1 => {}
        2 => page[PAGE - 1] ^= 1,
        _ => {
            page[11] = 2;
            model::seal_page(&mut page);
        }
    }
    page
}

/// A disk with so many places: the number of the server that crashes next, the
/// time in 8 octets, the two pages of the partition's front ([`front_of`]), the
/// days that it is told in 2 octets, and a record of 26 for each place. See
/// [`head_of`].
///
/// The next copy's place and number are the model's. Then, each on the disk as
/// it was: the small copy goes from a region to the disk; the partition is told
/// the days, and what is old enough then is erased; and the same without the
/// days.
pub fn disk_run(octets: &[u8], count: usize) -> Vec<Verdict> {
    let (&next, octets) = octets.split_first().unwrap_or((&0, &[]));
    let before: [u8; BEFORE] = fixed(octets);
    let now = i64::from_be_bytes(fixed(&before));
    let told = u32::from(u16::from_be_bytes(fixed(&before[BEFORE - 2..])));
    let records = octets.get(BEFORE..).unwrap_or_default();
    let mut disk = Disk::default();
    for (at, record) in records.chunks(RECORD).take(count).enumerate() {
        let page = head_of(record);
        let place = place_at(at);
        disk.put(place, &page);
        // Something of a body at each end of the place.
        disk.put(place + PAGE as u64, &[0xb0; PAGE]);
        disk.put(place + PLACE_LEN - PAGE as u64, &[0xb1; PAGE]);
    }
    for (record, at) in before[8..].chunks(FRONT_PAGE).zip(model::FRONT_AT) {
        let page = front_of(&fixed(record), &disk);
        disk.put(at, &page);
    }
    let want = places_of(&disk, count);
    let apart = disk.is_apart().then_some("apart");

    let mut room = Box::new(Room::new());
    let found = Places::read(&mut partition(&mut disk, count), &mut room);
    let found = found.expect("the disk can be read");
    let name = server(next);
    let place = found.choose(&Name::new(&name).expect("a name"));
    let mut kinds = check_choice(&want, &found, name.as_bytes(), place);
    kinds.extend(apart);

    // The region's copy goes to the disk.
    let mut region = Disk::default();
    region.put(0, &FIXED[0].place);
    let mut after = disk.clone();
    let stored = places::store(
        &mut Place::first(&mut region),
        &mut partition(&mut after, count),
        &mut room,
    );
    let stored = stored.expect("both can be written");
    kinds.push(check_stored(&want, &disk, &after, stored));
    assert!(region.page(0) == [0; PAGE], "the region is free");

    // The days, and what is erased by them.
    let mut after = disk.clone();
    let took = partition(&mut after, count).keep_for(told, &mut room);
    let took = took.expect("the disk can be written");
    kinds.push(check_told(told, &disk, &after, took));
    // To erase a large partition takes long, so not twice for one answer.
    let told = (after != disk).then_some(after);
    for before in [Some(disk), told].into_iter().flatten() {
        let mut after = before.clone();
        let erased = places::expire(&mut partition(&mut after, count), now, &mut room);
        let erased = erased.expect("the disk can be written");
        kinds.extend(check_expired(count, now, &before, &after, erased));
    }
    kinds
}

/// The library's view of a disk with so many places.
pub fn partition(disk: &mut Disk, count: usize) -> Eschatology<'_, Disk> {
    Eschatology::new(disk, partition_len(count as u64)).expect("a place")
}

/// What the model finds in each place.
pub fn places_of(disk: &Disk, count: usize) -> Vec<model::Place> {
    let place = |at| model::place(&disk.head(at), formed);
    (0..count).map(place).collect()
}

/// What was found on a disk, where the next copy goes, and its number.
pub fn check_choice(
    want: &[model::Place],
    found: &Places,
    server: &[u8],
    place: usize,
) -> Vec<Verdict> {
    let got: Vec<model::Place> = found
        .found()
        .iter()
        .map(|found| match found {
            places::Found::Empty => model::Place::Empty,
            places::Found::Damaged => model::Place::Damaged,
            places::Found::Unknown => model::Place::Later,
            places::Found::Copy(entry) => model::Place::Copy {
                order: entry.order,
                sequence: entry.sequence,
                server: entry.server.as_str().into(),
                seconds: entry.made,
                mark: fixed(&entry.head),
            },
        })
        .collect();
    assert_eq!(got, want, "what the places have");
    let (at, rule) = model::choose(want, server);
    assert_eq!(place, at, "the next copy's place, by the rule {rule}");
    let number = model::next_sequence(want);
    assert_eq!(found.next_sequence(), number, "the next number");
    let order = model::next_order(want);
    assert_eq!(found.next_order(), order, "the next number on the disk");
    vec![rule]
}

/// The small copy is on the disk once: where it was already, whatever its
/// number there, or in the place that the model gives and with the model's
/// number. Nothing else has changed.
pub fn check_stored(want: &[model::Place], before: &Disk, after: &Disk, got: Stored) -> Verdict {
    let copy = &FIXED[0].place;
    let there = (0..want.len()).find(|at| {
        let is_copy = matches!(want.get(*at), Some(model::Place::Copy { .. }));
        is_copy && model::numbered(&before.head(*at), 0) == copy[..PAGE]
    });
    let mut disk = before.clone();
    let (stored, kind) = match there {
        Some(at) => (Stored::Already(at), "already"),
        None => {
            let (at, _) = model::choose(want, SERVER.as_bytes());
            disk.put(place_at(at), copy);
            let page = model::numbered(&fixed(copy), model::next_order(want));
            disk.put(place_at(at), &page);
            (Stored::At(at), "stored")
        }
    };
    assert_eq!(got, stored, "what became of the region's copy");
    assert!(disk == *after, "the disk once the copy is on it");
    kind
}

/// The partition takes a number of days that can be one, and nothing else has
/// changed on the disk. The same number again changes nothing.
pub fn check_told(told: u32, before: &Disk, after: &Disk, took: bool) -> Verdict {
    let can_be = (7..=3_650).contains(&told);
    assert_eq!(took, can_be, "whether it takes {told} days");
    let (counts, mut front) = before.front();
    let mut disk = before.clone();
    let kind = if !can_be {
        "not-told"
    } else if front.days == told {
        "told-again"
    } else {
        front.days = told;
        front.number = front.number.wrapping_add(1);
        disk.put_front(counts, &front);
        "told"
    };
    assert!(disk == *after, "the disk once it is told {told} days");
    kind
}

/// The places that are erased are the model's, and wholly so, and the
/// partition's front notes the dates that the model does.
pub fn check_expired(
    count: usize,
    now: i64,
    before: &Disk,
    after: &Disk,
    erased: usize,
) -> Vec<Verdict> {
    let (counts, front) = before.front();
    let (old, noted) = model::expired(&places_of(before, count), &front, now);
    assert_eq!(erased, old.len(), "how many are erased");
    let mut kinds = vec![if old.is_empty() { "kept" } else { "expired" }];
    let mut disk = before.clone();
    if let Some(front) = noted {
        disk.put_front(counts, &front);
        kinds.push("noted");
    }
    old.iter().for_each(|at| disk.wipe(*at));
    assert!(disk == *after, "the disk once the old ones are erased");
    kinds
}

/// A server with one thread, and as many pages of memory.
struct Server(u64);

const MEMORY: u64 = 0x40_0000;
/// The small copies' server.
const SERVER: &str = "storage-server";

impl Snapshot for Server {
    fn process(&self) -> Process<'_> {
        Process {
            name: SERVER.as_bytes(),
            arguments: b"",
            id: None,
            executable: Some([0x22; 32]),
            load_base: MEMORY,
            kernel_build_id: None,
            program: None,
        }
    }

    fn thread_count(&self) -> usize {
        1
    }

    fn thread(&self, index: usize) -> Option<Thread<'_>> {
        (index == 0).then(|| Thread {
            join: 1,
            state: 0,
            registers: Registers {
                x: std::array::from_fn(|i| i as u64),
                sp: MEMORY + 0x100,
                pc: MEMORY,
                pstate: 0,
            },
            fp: FpRegisters::default(),
            tpidr: 0,
            fault: Some(aspis_core_dump::Fault {
                kind: FaultKind::Unmapped,
                address: Some(8),
                message: b"",
            }),
        })
    }

    fn mapping_count(&self) -> usize {
        1
    }

    fn mapping(&self, index: usize) -> Option<Mapping> {
        (index == 0).then_some(Mapping {
            address: MEMORY,
            pages: self.0,
            offset: 0,
            flags: 3 | 1 << 4,
            fetch_timeout: 0,
        })
    }

    fn resident(&mut self, _: u64) -> bool {
        true
    }

    fn read_page(&mut self, address: u64, page: &mut [u8; PAGE]) -> Result<(), Absent> {
        page.fill((address / PAGE as u64) as u8);
        Ok(())
    }
}

/// Memory for one copy: whole pages, behind which nothing can be read. One
/// read may be told to fail.
struct Flat {
    octets: Vec<u8>,
    /// How many reads there are before the one that fails.
    fails_in: Option<u32>,
    /// Whether one has failed.
    failed: bool,
}

impl Medium for Flat {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        let from = self.octets.get(at as usize..).unwrap_or_default();
        let from = from.get(..to.len()).filter(|_| self.fails_in != Some(0));
        self.fails_in = self.fails_in.map(|n| n.saturating_sub(1));
        self.failed |= from.is_none();
        to.copy_from_slice(from.ok_or(Failed)?);
        Ok(())
    }

    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        let to = self.octets.get_mut(at as usize..).ok_or(Failed)?;
        let to = to.get_mut(..from.len()).ok_or(Failed)?;
        to.copy_from_slice(from);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Failed> {
        Ok(())
    }
}

/// A copy that was made once with the library's own writer.
pub struct Fixed {
    /// Its place: whole pages, and one piece more, of zeros.
    pub place: Vec<u8>,
    /// What went into it.
    pub core: Vec<u8>,
    pub head: Head,
    /// The key of the body, worked out by the model.
    key: [u8; 32],
}

/// The secret key of the pair of `kind`.
fn secret(kind: KeyKind) -> [u8; 32] {
    std::array::from_fn(|i| (kind.value() << 6) + i as u8)
}

const RANDOM: [u8; 32] = [0x5a; 32];
/// The copies' run, sequence number and clock count.
const NUMBERS: (u32, u64, u64) = (3, 7, 0x1234_5678);

fn make(pages: u64, kinds: &[KeyKind]) -> Fixed {
    let public = |kind| {
        let key = || XWingSecretKey::from_bytes(&secret(kind)).expect("a key");
        kinds.contains(&kind).then(|| key().public_key())
    };
    let recipients = Recipients {
        salt: [0x33; 16],
        memory_kib: 262_144,
        passes: 3,
        administrator: public(KeyKind::Administrator),
        emergency: public(KeyKind::Emergency),
    };
    let (run, sequence, clock) = NUMBERS;
    let about = About {
        server: Name::new(SERVER).expect("a name"),
        run,
        ended: EndKind::Fault,
        time: Some(Date {
            seconds: 1_800_000_000,
            nanos: 5,
        }),
        threads_left_out: 0,
        image: [0x11; 32],
        program: [0x22; 32],
    };
    let mut spare = Spare::empty();
    spare.fill(&mut RANDOM.clone(), 1).expect("not zeros");
    let mut medium = Flat {
        octets: vec![0; PLACE_LEN as usize],
        fails_in: None,
        failed: false,
    };
    copy(
        &mut Server(pages),
        &mut Place::first(&mut medium),
        &about,
        &recipients,
        (sequence, clock),
        &mut spare,
        &mut Box::new(Room::new()),
    )
    .expect("a copy");

    let mut core = vec![0; PLACE_LEN as usize];
    let mut runs = vec![aspis_core_dump::Run::EMPTY; aspis_crash_copy::RUNS];
    let written = aspis_core_dump::write(
        &mut Server(pages),
        &mut aspis_core_dump::SliceSink(&mut core),
        aspis_crash_copy::CORE_LIMIT,
        &mut runs,
    )
    .expect("a core file");
    core.truncate(written.size as usize);

    let mut place = medium.octets;
    let head = model::head(&fixed(&place), formed).expect("a head");
    let end = PAGE + (head.body_length as usize).next_multiple_of(PAGE);
    place.truncate(end + SEALED.next_multiple_of(PAGE));
    Fixed {
        place,
        core,
        head,
        key: model::copy_key(&RANDOM, SERVER.as_bytes(), run, sequence, clock),
    }
}

/// A small copy for each key pair alone, and one of three pieces for both.
pub static FIXED: LazyLock<[Fixed; 3]> = LazyLock::new(|| {
    [
        make(1, &[KeyKind::Administrator]),
        make(1, &[KeyKind::Emergency]),
        make(36, &[KeyKind::Administrator, KeyKind::Emergency]),
    ]
});

/// X-Wing's shared secret, over libcrux's parts. A ciphertext whose X25519
/// secret is zeros is refused (ADR 0069, rule 5).
fn shared(secret: &[u8; 32], ciphertext: &[u8]) -> Option<[u8; 32]> {
    let ciphertext: &[u8; 1_120] = ciphertext.try_into().ok()?;
    let expanded: [u8; 96] = libcrux_sha3::shake256(secret);
    let point = Libcrux.x25519(expanded.last_chunk()?, ciphertext.last_chunk()?)?;
    if point == [0; 32] {
        return None;
    }
    Libcrux.xwing_decapsulate(secret, ciphertext)
}

/// A change's length: what, where in 3 octets, and a value of 4.
const CHANGE: usize = 8;
/// The most changes that count.
const CHANGES: usize = 64;

/// Changes a place.
fn change(place: &mut Flat, change: &[u8]) {
    let [what, a, b, c, value @ ..]: [u8; CHANGE] = fixed(change);
    let at = u32::from_be_bytes([0, a, b, c]) as usize;
    let octets = &mut place.octets;
    let body = octets.len() - PAGE;
    let piece = |n: u8| {
        let from = PAGE + usize::from(n) * SEALED % (body - SEALED + 1);
        from..from + SEALED
    };
    match what % 7 {
        // The head, one octet or four.
        0 => octets[at % PAGE] = value[0],
        1 => octets[at % (PAGE - 3)..][..4].copy_from_slice(&value),
        // The body.
        2 => octets[PAGE + at % body] ^= value[0],
        // One piece over another, or both changed over.
        3 if body >= SEALED => octets.copy_within(piece(a), piece(b).start),
        4 if body >= SEALED => {
            let (one, two) = (octets[piece(a)].to_vec(), octets[piece(b)].to_vec());
            octets[piece(b)].copy_from_slice(&one);
            octets[piece(a)].copy_from_slice(&two);
        }
        // A read that fails.
        5 => place.fails_in = Some(at as u32),
        // Zeros to the page's end, or to the body's.
        _ => match octets.get_mut(at % (PAGE + body)..) {
            Some(rest) if at % (PAGE + body) >= PAGE => rest.fill(0),
            _ => octets[at % PAGE..PAGE].fill(0),
        },
    }
}

/// Makes a changed head right again: the hash of the body, each `wrapped` as
/// somebody would who knows the copy's key, and the page's own hash.
fn put_right(copy: &Fixed, place: &mut [u8], body_hash: bool, wraps: bool, page_hash: bool) {
    let mut page: [u8; PAGE] = fixed(place);
    let head = model::head_at(&page).map(|at| &page[at]);
    if let Some(mut head) = head.and_then(|octets| model::fields(octets, formed)) {
        let body = place[PAGE..].get(..head.body_length as usize);
        if let Some(body) = body.filter(|_| body_hash) {
            head.body_hash = libcrux_sha3::sha256(body).to_vec();
        }
        if wraps {
            let covered = head.covered();
            for key in &mut head.keys {
                let secret = [KeyKind::Administrator, KeyKind::Emergency]
                    .into_iter()
                    .find(|kind| kind.value() == key.kind)
                    .map(secret);
                let shared = secret.and_then(|secret| shared(&secret, &key.ciphertext));
                if let Some(shared) = shared {
                    key.wrapped = model::wrap(&copy.key, &shared, key.kind, &covered);
                }
            }
        }
        let octets = head.octets();
        if octets.len() <= page::MAX_HEAD {
            page[..4].copy_from_slice(&(octets.len() as u32).to_be_bytes());
            page[4..4 + octets.len()].copy_from_slice(&octets);
        }
    }
    if page_hash {
        model::seal_page(&mut page);
    }
    place[..PAGE].copy_from_slice(&page);
}

/// A copy that is opened. The first octet:
///
/// - bits 0 and 1 pick one of the three copies;
/// - bit 2 opens with the emergency pair, and bit 3 with another secret key;
/// - bits 4, 5 and 6 leave the body's hash, each `wrapped` and the page's hash
///   as the changes made them. Otherwise they are made right.
///
/// Then come changes of 8 octets, 64 at most ([`change`]).
pub fn copy_run(octets: &[u8]) -> Verdict {
    let (&flags, changes) = octets.split_first().unwrap_or((&0, &[]));
    let has = |bit: u8| flags & 1 << bit != 0;
    let copy = &FIXED[usize::from(flags & 3) % 3];
    let mut place = Flat {
        octets: copy.place.clone(),
        fails_in: None,
        failed: false,
    };
    for record in changes.chunks(CHANGE).take(CHANGES) {
        change(&mut place, record);
    }
    put_right(copy, &mut place.octets, !has(4), !has(5), !has(6));

    let kind = match has(2) {
        true => KeyKind::Emergency,
        false => KeyKind::Administrator,
    };
    let mut octets = secret(kind);
    octets[0] ^= u8::from(has(3));
    let key = XWingSecretKey::from_bytes(&octets).expect("a key");
    let mut out = Vec::new();
    let mut buffer = Box::new([0; SEALED]);
    let got = open(
        &mut Place::first(&mut place),
        kind,
        &key,
        &mut buffer,
        &mut |octets| {
            out.extend_from_slice(octets);
            Ok(())
        },
    );
    assert!(*buffer == ZEROS, "the buffer is cleared");
    if place.failed {
        assert_eq!(got, Err(OpenError::Medium), "a read that failed");
        assert!(copy.core.starts_with(&out), "what came before it");
        return "medium";
    }
    let want = model::open(&place.octets, kind.value(), formed, |ciphertext| {
        shared(&octets, ciphertext)
    });
    check_open(&copy.core, want, got, &out)
}

/// The opener ends as the model's does, and gives out nothing but the core
/// file that went in: the whole of it, or, if it fails, as many pieces as are
/// right.
pub fn check_open(
    core: &[u8],
    want: Result<Vec<u8>, (Verdict, usize)>,
    got: Result<u32, OpenError>,
    out: &[u8],
) -> Verdict {
    match (got, want) {
        (Ok(length), Ok(want)) => {
            assert!(want == core, "the model's opener gives another file");
            assert!(out == core, "the opener gives another file");
            assert_eq!(length as usize, core.len(), "the file's length");
            "opened"
        }
        (Err(e), Err((want, piece))) => {
            assert_eq!(open_error(e), (want, piece), "why it isn't opened");
            let whole = &core[..piece * PIECE];
            assert!(out == whole, "what came before the piece that was changed");
            want
        }
        (got, want) => panic!("{got:?}, and the model says {:?}", want.map(|w| w.len())),
    }
}

/// The golden pages of `crates/crash-copy/tests/golden.rs`, which a second
/// encoder in Python made.
const GOLDEN: &str = include_str!("../../../crates/crash-copy/tests/data/golden.txt");

/// A golden case's octets.
pub fn golden(case: &str, name: &str) -> Vec<u8> {
    let start = format!("{case} {name} ");
    let line = GOLDEN.lines().find_map(|l| l.strip_prefix(&start));
    let text = line.expect("a golden line");
    let octet = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(octet).collect()
}

fn input(mode: u8, octets: &[u8]) -> Vec<u8> {
    [&[mode], octets].concat()
}

/// A disk's input: who crashes next, when, and for each place what it has, of
/// which server, with which number in the disk's order, made when. The
/// sequence numbers fall as those rise, as no choice may go by them. Copies are
/// kept for 30 days there, and it is told the same.
fn disk(next: u8, now: i64, places: &[(u8, u8, u64, i64)]) -> Vec<u8> {
    let sequence = |order: u64| 1 + (u64::MAX - order) % (1 << 62);
    let places: Vec<_> = places
        .iter()
        .map(|(what, server, order, seconds)| (*what, *server, sequence(*order), *seconds, *order))
        .collect();
    disk_of(next, now, &places)
}

/// The same with the sequence number before the time, and the number in the
/// disk's order behind it.
fn disk_of(next: u8, now: i64, places: &[(u8, u8, u64, i64, u64)]) -> Vec<u8> {
    let fronts = [front(1, 1, 30, &[]), front(0, 0, 0, &[])];
    with_fronts(next, now, &fronts, 30, places)
}

/// A page of the front for [`front_of`]: what it is, its number, its days, and
/// notes, each of a place, of which kind, and since when.
fn front(what: u8, number: u64, days: u16, notes: &[(u8, u8, i64)]) -> Vec<u8> {
    let mut out = vec![what];
    out.extend(number.to_be_bytes());
    out.extend(days.to_be_bytes());
    for (place, kind, since) in notes {
        out.extend([*place, *kind]);
        out.extend(since.to_be_bytes());
    }
    assert!(out.len() <= FRONT_PAGE);
    out.resize(FRONT_PAGE, 0);
    out
}

/// Both pages of a front that was written whole.
fn both(days: u16, notes: &[(u8, u8, i64)]) -> [Vec<u8>; 2] {
    [1, 2].map(|number| front(1, number, days, notes))
}

/// A disk with both pages of its front, which is then told `told` days. One
/// with more than 16 places is a large one.
fn with_fronts(
    next: u8,
    now: i64,
    fronts: &[Vec<u8>; 2],
    told: u16,
    places: &[(u8, u8, u64, i64, u64)],
) -> Vec<u8> {
    let mode = if places.len() > model::FEW { 6 } else { 2 };
    let mut out = vec![mode, next];
    out.extend(now.to_be_bytes());
    out.extend(fronts.concat());
    out.extend(told.to_be_bytes());
    for (what, server, sequence, seconds, order) in places {
        out.extend([*what, *server]);
        out.extend(sequence.to_be_bytes());
        out.extend(seconds.to_be_bytes());
        out.extend(order.to_be_bytes());
    }
    out
}

/// Where the two golden heads with one key have their fields, for the seeds
/// that change one: the server's name has 14 octets.
mod at {
    pub const METHOD: usize = 2;
    pub const SEQUENCE: usize = 3;
    pub const NAME: usize = 11;
    pub const ENDED: usize = NAME + 4 + 14 + 4;
}

/// `crash-copy`'s seeds.
pub fn crash_seeds() -> Seeds {
    let mut out: Seeds = vec![("empty".into(), Vec::new())];
    let mut push = |name: &str, octets| out.push((name.into(), octets));

    // Pages.
    for case in ["administrator", "emergency", "both"] {
        push(&format!("page-{case}"), input(0, &golden(case, "page")));
    }
    let page = golden("administrator", "page");
    let put = |octets: &[u8], at: usize, with: &[u8]| {
        let mut out = octets.to_vec();
        out[at..at + with.len()].copy_from_slice(with);
        out
    };
    push("page-hash", input(0, &put(&page, PAGE - 1, &[0])));
    let mut behind: [u8; PAGE] = fixed(&put(&page, 4_055, &[1]));
    model::seal_page(&mut behind);
    push("page-behind", input(0, &behind));
    for (name, order) in [("1", 1), ("most", u64::MAX)] {
        let page = model::numbered(&fixed(&page), order);
        push(&format!("page-numbered-{name}"), input(0, &page));
    }
    for (name, length) in [("long", 4_053u32), ("longest", 4_052), ("vast", u32::MAX)] {
        let mut page: [u8; PAGE] = fixed(&put(&page, 0, &length.to_be_bytes()));
        model::seal_page(&mut page);
        push(&format!("page-{name}"), input(0, &page));
    }

    // Heads, each with one field changed.
    let good = FIXED[0].head.clone();
    push("head", input(1, &good.octets()));
    push("head-both", input(1, &FIXED[2].head.octets()));
    push("head-short", input(1, &[0, 1]));
    push("head-cut", input(1, &good.octets()[..500]));
    push("head-later", input(1, &[0, 2, 9]));
    push(
        "head-method",
        input(1, &put(&good.octets(), at::METHOD, &[2])),
    );
    push(
        "head-ended",
        input(1, &put(&good.octets(), at::ENDED, &[5])),
    );
    let zeros = put(&good.octets(), at::SEQUENCE, &[0; 8]);
    push("head-sequence-0", input(1, &zeros));
    push("head-name-long", {
        input(1, &put(&good.octets(), at::NAME, &33u32.to_be_bytes()))
    });
    let mut change = |name: &str, with: &dyn Fn(&mut Head)| {
        let mut head = good.clone();
        with(&mut head);
        push(&format!("head-{name}"), input(1, &head.octets()));
    };
    change("no-time", &|h| h.time = None);
    change("nanos", &|h| h.time = Some((-1, 999_999_999)));
    change("nanos-over", &|h| h.time = Some((-1, 1_000_000_000)));
    change("sequence-most", &|h| h.sequence = (1 << 63) - 1);
    change("sequence-over", &|h| h.sequence = 1 << 63);
    change("no-name", &|h| h.server.clear());
    change("name-longest", &|h| h.server = vec![b'x'; 32]);
    change("no-keys", &|h| h.keys.clear());
    change("key-twice", &|h| h.keys.push(h.keys[0].clone()));
    change("keys-turned", &|h| {
        h.keys = FIXED[2].head.keys.iter().rev().cloned().collect()
    });
    change("wrapped-short", &|h| h.keys[0].wrapped.truncate(47));
    change("wrapped-none", &|h| h.keys[0].wrapped.clear());
    for (name, core, pieces) in [
        ("longest", PIECES * PIECE, PIECES),
        ("over", PIECES * PIECE + 1, PIECES + 1),
        ("nothing", 0, 0),
        ("no-pieces", 5, 0),
        ("one-piece", PIECE, 1),
        ("a-piece-short", PIECE + 1, 1),
        ("a-piece-more", PIECE, 2),
    ] {
        change(&format!("lengths-{name}"), &|h| {
            h.core_length = core as u32;
            h.pieces = pieces as u16;
            h.body_length = (core + 16 * pieces) as u32;
        });
    }
    change("body-length", &|h| h.body_length += 1);

    // Disks. The rules of the choice, in their order, then ages.
    let now = 1_800_000_000 + 30 * 86_400;
    let single: Vec<_> = (0..model::FEW as u8)
        .map(|n| (1, n + 3, 100 - u64::from(n), now - 5))
        .collect();
    push("disk-empty", disk(0, now, &[]));
    push("disk-own", disk(1, now, &[(1, 1, 9, 0), (1, 1, 8, now)]));
    let three = [(1, 1, 9, 0), (2, 1, 7, 0), (1, 1, 8, 0)];
    push("disk-own-three", disk(1, now, &three));
    let same = [(1, 2, 1, 0), (1, 1, 8, 0), (1, 1, 8, 0)];
    push("disk-own-same-number", disk(1, now, &same));
    push("disk-full", disk(1, now, &single));
    push("disk-full-one-own", disk(5, now, &single));
    let mut doubled = single.clone();
    doubled[4] = (1, 9, 1_000, now);
    push("disk-full-doubled", disk(1, now, &doubled));
    push("disk-full-own", disk(9, now, &doubled));
    push("disk-later", disk(1, now, &[(4, 1, 1, 0); model::FEW]));
    push(
        "disk-later-method",
        disk(1, now, &[(5, 1, 1, 0); model::FEW]),
    );
    let mut later = [(4, 1, 1, 0); model::FEW];
    later[9] = (1, 1, 7, 0);
    push("disk-later-but-one", disk(1, now, &later));
    push("disk-damaged", disk(1, now, &[(1, 1, 9, 0), (3, 1, 8, 0)]));
    // Both undated, so only the damaged head goes.
    let undated = [(2, 1, 9, 0), (3, 1, 8, 0)];
    push("disk-damaged-undated", disk(1, now, &undated));
    // Around the end of the numbers, all the same, and two gaps of one width.
    let ends = [
        (1, 1, 2, 0),
        (1, 1, u64::MAX, 0),
        (1, 2, 1, 0),
        (1, 3, 0, 0),
    ];
    push("disk-around", disk(1, now, &ends));
    push(
        "disk-forged",
        disk(1, now, &[(1, 4, u64::MAX, 0); model::FEW]),
    );
    let half = 1 << 63;
    let gaps = [(1, 1, 5, 0), (1, 1, 5 + half, 0), (1, 2, 5 + half, 0)];
    push("disk-two-gaps", disk(1, now, &gaps));
    push("disk-already", disk(1, now, &[(1, 1, 9, 0), (6, 0, 0, 0)]));
    let most = (1 << 63) - 1;
    let numbers = [(1, 1, most, 0, 1), (1, 2, most + 1, 0, 2), (1, 3, 0, 0, 3)];
    push("disk-numbers", disk_of(1, now, &numbers));
    for (name, now, made) in [
        ("day-30", 2_592_000, 0),
        ("day-29", 2_591_999, 0),
        ("future", 5, i64::MAX),
        ("both-ends", i64::MAX, i64::MIN),
        ("both-ends-turned", i64::MIN, i64::MAX),
        ("before-1970", 1_800_000_000, i64::MIN),
        ("long-ago", i64::MAX, 0),
    ] {
        let places = [(1, 1, 1, made), (2, 2, 1, made), (6, 0, 0, 0)];
        push(&format!("disk-{name}"), disk(1, now, &places));
    }
    push("disk-all-old", disk(1, now, &[(1, 1, 5, 0); model::FEW]));

    // A large disk: full, and with its two last places in use.
    let many: Vec<_> = (0..PLACES as u8)
        .map(|n| (1, n + 3, 100 - u64::from(n), now - 5))
        .collect();
    push("disk-large-full", disk(1, now, &many));
    let mut last = vec![(0, 0, 0, 0); PLACES];
    last[62..].fill((1, 1, 3, now));
    push("disk-large-last", disk(1, now, &last));
    push("disk-large-later", disk(1, now, &[(4, 1, 1, 0); PLACES]));
    push(
        "disk-large-storage",
        disk(1, now, &[(2, 255, 1, 0); PLACES]),
    );

    // The partition's front: pages of it.
    let good = Front {
        number: 7,
        days: 365,
        ..Front::none()
    };
    push("front", input(4, &good.page()));
    for case in ["partition", "partition-least"] {
        push(&format!("front-{case}"), input(4, &golden(case, "page")));
    }
    push("front-hash", input(4, &put(&good.page(), PAGE - 1, &[0])));
    push("front-name", input(5, &put(&good.page(), 0, b"E")));
    push("front-format", input(5, &put(&good.page(), 11, &[2])));
    push("front-behind", input(5, &put(&good.page(), 4_063, &[1])));
    for days in [0, 1, 6, 7, 3_650, 3_651, u32::MAX] {
        let front = Front {
            days,
            ..good.clone()
        };
        push(&format!("front-days-{days}"), input(5, &front.page()));
    }
    for (name, note) in [
        ("note", ([7; 16], i64::MIN)),
        ("note-of-nothing", ([0; 16], 1)),
    ] {
        let mut front = good.clone();
        front.notes[63] = note;
        push(&format!("front-{name}"), input(5, &front.page()));
    }

    // And what the two pages do together: which one counts, the days, and since
    // when a copy of the storage server is known.
    let day = 86_400;
    let since = now - 30 * day;
    let none = || front(0, 0, 0, &[]);
    let old = |server| (1, server, 1, since, 1);
    let undated = (2, 255, 1, 0, 1);
    let future = (1, 255, 1, now + 1, 1);
    for (name, fronts, told, place) in [
        ("none", [none(), none()], 7, old(1)),
        ("none-storage", [none(), none()], 365, old(255)),
        (
            "second",
            [front(1, 1, 365, &[]), front(1, 2, 30, &[])],
            7,
            old(1),
        ),
        (
            "first",
            [front(1, 2, 365, &[]), front(1, 1, 30, &[])],
            0,
            old(1),
        ),
        (
            "around",
            [front(1, 0, 365, &[]), front(1, u64::MAX, 30, &[])],
            31,
            old(1),
        ),
        (
            "far-apart",
            [front(1, 1 << 63, 365, &[]), front(1, 0, 30, &[])],
            366,
            old(1),
        ),
        (
            "cut",
            [front(1, 1, 365, &[]), front(2, 2, 30, &[])],
            30,
            old(1),
        ),
        (
            "later",
            [front(1, 1, 365, &[]), front(3, 2, 30, &[])],
            30,
            old(1),
        ),
        (
            "both-damaged",
            [front(2, 1, 30, &[]), front(2, 2, 30, &[])],
            7,
            old(1),
        ),
        ("days-out", [front(1, 1, 6, &[]), none()], 3_651, old(1)),
        ("days-again", both(30, &[]), 30, old(1)),
        ("undated", both(365, &[]), 7, undated),
        ("future", both(365, &[]), 7, future),
        ("noted-29", both(365, &[(0, 1, since + 1)]), 0, undated),
        ("noted-30", both(365, &[(0, 1, since)]), 0, undated),
        ("noted-another", both(365, &[(0, 2, since)]), 0, undated),
        ("noted-later", both(365, &[(0, 1, now + 1)]), 0, undated),
        (
            "noted-dated",
            both(365, &[(0, 1, since)]),
            0,
            (1, 255, 1, now - 1, 1),
        ),
    ] {
        let octets = with_fronts(1, now, &fronts, told, &[place]);
        push(&format!("fronts-{name}"), octets);
    }

    // Copies: which one and how it is opened, then changes.
    let head = &FIXED[2].head;
    let octets = head.octets();
    let field = |at: usize| (4 + at) as u32;
    let lengths = field(at::ENDED + 1 + 13);
    let change = |what: u8, at: u32, value: [u8; 4]| {
        let [_, a, b, c] = at.to_be_bytes();
        [&[what, a, b, c][..], &value].concat()
    };
    let three = octets.len() as u32;
    let two = (2 * PIECE) as u32;
    let mut two_pieces = change(1, lengths, two.to_be_bytes());
    two_pieces.extend(change(1, lengths + 4, (two + 32).to_be_bytes()));
    two_pieces.extend(change(0, lengths + 9, [2, 0, 0, 0]));
    for (name, flags, changes) in [
        ("administrator", 0, vec![]),
        ("emergency", 1 | 1 << 2, vec![]),
        ("both", 2, vec![]),
        ("both-emergency", 2 | 1 << 2, vec![]),
        ("other-key", 1 << 3, vec![]),
        ("no-emergency-key", 1 << 2, vec![]),
        ("no-administrators-key", 1, vec![]),
        ("body", 1 << 4, change(2, 9, [1, 0, 0, 0])),
        ("first-piece", 2, change(2, 9, [1, 0, 0, 0])),
        ("last-piece", 2, change(2, 2 * SEALED as u32, [1, 0, 0, 0])),
        ("pieces-changed-over", 2, change(4, 0x00_01_00, [0; 4])),
        ("piece-doubled", 2, change(3, 0x00_01_00, [0; 4])),
        ("piece-dropped", 2, two_pieces),
        ("run", 0, change(0, field(at::ENDED - 1), [9, 0, 0, 0])),
        (
            "run-tag",
            1 << 5,
            change(0, field(at::ENDED - 1), [9, 0, 0, 0]),
        ),
        (
            "page-hash",
            1 << 6,
            change(0, field(at::ENDED - 1), [9, 0, 0, 0]),
        ),
        // The other pair's `wrapped`, which no tag covers.
        (
            "other-wrapped",
            2 | 1 << 5,
            change(0, 4 + three - 40, [9, 0, 0, 0]),
        ),
        (
            "own-wrapped",
            2 | 1 << 5 | 1 << 2,
            change(0, 4 + three - 40, [9, 0, 0, 0]),
        ),
        (
            "longer-than-it-is",
            0,
            change(1, lengths + 2, [0x7f, 0, 0, 0]),
        ),
        ("read-fails", 0, change(5, 0, [0; 4])),
        ("body-read-fails", 2, change(5, 3, [0; 4])),
        ("last-read-fails", 2, change(5, 6, [0; 4])),
        ("no-head", 1 << 6, change(6, 0, [0; 4])),
        ("no-body", 1 << 4, change(6, PAGE as u32, [0; 4])),
    ] {
        push(&format!("copy-{name}"), input(3, &input(flags, &changes)));
    }
    // An X25519 point whose secret is zeros, at the ciphertext's end.
    let point = 4 + three - 32 - 2 * (1 + 1_120 + 52) + 1 + 1_088;
    let zeros: Vec<u8> = (0..8)
        .flat_map(|i| change(1, point + 4 * i, [0; 4]))
        .collect();
    push("copy-zero-point", input(3, &input(2, &zeros)));

    for v in seeds::wire_vectors(&interface().wire[0]) {
        if v.rule == "t-crash-head" && v.octets.len() < PAGE {
            push(&format!("vectors-{}", v.line), input(1, &v.octets));
        }
    }
    out
}
