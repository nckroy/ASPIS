// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Nothing plain gets out: a marker in the server's memory and registers, the
//! copy's secrets and the random octets are looked for in everything that a
//! copy wrote, and in the buffers after it. And two copies never share a key.
//!
//! What a copy leaves on the stack is `crates/rt/tests/crash_stack.rs`'
//! business.

mod common;

use std::collections::HashSet;

use aspis_core_dump::{Absent, Mapping, PAGE, Process, Snapshot, Thread};
use aspis_crash_copy::derive::{Moment, SECRETS_LEN, Secrets};
use aspis_crash_copy::eschatology::{Eschatology, HEAD_LEN, partition_len};
use aspis_crash_copy::places::{Places, store};
use aspis_crash_copy::{CopyError, Name, Place, Spare, copy};
use common::cores::{Fixture, page_contents};
use common::{BOTH, Memory, RANDOM, about, large, opened, recipients, room, spare};

/// 16 octets that nothing else in these tests has.
const MARKER: [u8; 16] = *b"plain memory! <>";
/// The same as two registers' values.
const REGISTERS: [u64; 2] = [
    u64::from_le_bytes(*b"plain me"),
    u64::from_le_bytes(*b"mory! <>"),
];

/// A server whose every page is full of the marker, and one of whose threads
/// has it in its registers.
struct Marked(Fixture);

impl Marked {
    fn new() -> Self {
        let mut server = large();
        server.threads[1].registers.x[4..6].copy_from_slice(&REGISTERS);
        Self(server)
    }
}

impl Snapshot for Marked {
    fn process(&self) -> Process<'_> {
        self.0.process()
    }
    fn thread_count(&self) -> usize {
        self.0.thread_count()
    }
    fn thread(&self, index: usize) -> Option<Thread<'_>> {
        self.0.thread(index)
    }
    fn mapping_count(&self) -> usize {
        self.0.mapping_count()
    }
    fn mapping(&self, index: usize) -> Option<Mapping> {
        self.0.mapping(index)
    }
    fn resident(&mut self, address: u64) -> bool {
        self.0.resident(address)
    }
    fn read_page(&mut self, address: u64, page: &mut [u8; PAGE]) -> Result<(), Absent> {
        self.0.read_page(address, page)?;
        assert_eq!(*page, page_contents(address));
        for to in page.as_chunks_mut::<16>().0 {
            *to = MARKER;
        }
        Ok(())
    }
}

const MOMENT: (u64, u64) = (7, 99);

/// Everything of 16 octets that must not get out.
fn secret_octets() -> HashSet<[u8; 16]> {
    let server = Name::new("one").unwrap();
    let secrets = Secrets::draw(
        &RANDOM,
        &Moment {
            server: &server,
            run: about("one").run,
            sequence: MOMENT.0,
            clock: MOMENT.1,
        },
    );
    let pieces = secrets.octets().as_chunks::<16>().0.iter();
    let mut out: HashSet<_> = pieces.copied().collect();
    out.extend(RANDOM.as_chunks::<16>().0);
    // At each of its places in a run of markers.
    for from in 0..16 {
        out.insert(core::array::from_fn(|i| MARKER[(from + i) % 16]));
    }
    assert_eq!(out.len(), SECRETS_LEN / 16 + 2 + 16);
    out
}

fn has(octets: &[u8], secret: &HashSet<[u8; 16]>) -> bool {
    octets.array_windows::<16>().any(|w| secret.contains(w))
}

#[test]
fn nothing_plain_gets_out() {
    let secret = secret_octets();
    let (mut region, mut disk) = (Memory::default(), Memory::default());
    let (mut spare, mut room) = (spare(), room());
    let done = copy(
        &mut Marked::new(),
        &mut Place::first(&mut region),
        &about("one"),
        &recipients(&BOTH),
        MOMENT,
        &mut spare,
        &mut room,
    )
    .unwrap();
    assert!(room.is_clear() && spare.is_clear());
    let mut partition = Eschatology::new(&mut disk, partition_len(16)).unwrap();
    store(&mut Place::first(&mut region), &mut partition, &mut room).unwrap();

    // Everything that the region and the disk ever got.
    let mut octets = 0;
    for (at, written) in region.log.iter().chain(&disk.log) {
        assert!(!has(written, &secret), "at {at}");
        octets += written.len();
    }
    assert!(octets > 2 * 180_000);
    // What a log line could have of it.
    let said = format!("{done:?} {spare:?} {:?}", recipients(&BOTH));
    assert!(!has(said.as_bytes(), &secret) && !said.contains("64, 65, 66"));

    // The controls: the search finds the marker in the opened copy, in memory
    // and in the registers, and the octets in what they were made of.
    let mut place = Memory::default();
    place.set(0, &disk.octets(HEAD_LEN, 200_000));
    let core = opened(&mut place, BOTH[0]);
    assert!(has(&core, &secret));
    let notes = &core[..4000];
    assert!(has(notes, &secret));
    assert!(has(&RANDOM, &secret));
}

/// A copy that is given up clears as much, wherever it stops.
#[test]
fn a_copy_that_is_given_up_leaves_nothing() {
    let secret = secret_octets();
    for works in 0..11 {
        let mut region = Memory {
            left: Some(works),
            ..Memory::default()
        };
        let (mut spare, mut room) = (spare(), room());
        let done = copy(
            &mut Marked::new(),
            &mut Place::first(&mut region),
            &about("one"),
            &recipients(&BOTH),
            MOMENT,
            &mut spare,
            &mut room,
        );
        assert_eq!(done, Err(CopyError::Medium), "{works}");
        assert!(room.is_clear() && spare.is_clear(), "{works}");
        for (_, written) in &region.log {
            assert!(!has(written, &secret), "{works}");
        }
        // The octets are spent: a second try has none.
        let done = copy(
            &mut Marked::new(),
            &mut Place::first(&mut Memory::default()),
            &about("one"),
            &recipients(&BOTH),
            MOMENT,
            &mut spare,
            &mut room,
        );
        assert_eq!(done, Err(CopyError::NoRandom));
    }
}

/// Two machines that were started from one saved state have the same random
/// octets. One difference in name, run, number or clock, and no octets of key
/// material are the same.
#[test]
fn the_same_random_octets_twice() {
    let [one, other, longer] = ["server", "serves", "server-"].map(|n| Name::new(n).unwrap());
    let moment = |server, run, sequence, clock| Moment {
        server,
        run,
        sequence,
        clock,
    };
    let first = moment(&one, 1, 2, 3);
    let moments = [
        first,
        moment(&other, 1, 2, 3),
        moment(&longer, 1, 2, 3),
        moment(&one, 2, 2, 3),
        moment(&one, 1, 3, 3),
        moment(&one, 1, 2, 4),
        // The same numbers in other fields.
        moment(&one, 3, 2, 1),
        moment(&one, 1, 3, 2),
    ];
    let made = moments.map(|moment| *Secrets::draw(&RANDOM, &moment).octets());
    assert_eq!(made[0], *Secrets::draw(&RANDOM, &first).octets());
    let mut seen = HashSet::new();
    for secrets in &made {
        // Four octets are the same by chance once in some millions of tries.
        for part in secrets.as_chunks::<4>().0 {
            assert!(seen.insert(*part), "{part:?}");
        }
    }
    // Nor do other random octets give the same.
    let mut random = RANDOM;
    random[31] ^= 1;
    assert_ne!(made[0], *Secrets::draw(&random, &first).octets());
}

/// The set of random octets, as the copier keeps it: replaced when the entropy
/// service's generation has changed, kept if the service is silent, spent by a
/// copy.
#[test]
fn a_set_of_an_older_generation_is_drawn_anew() {
    let key_of = |spare: &mut Spare, sequence| {
        let mut region = Memory::default();
        let copied = copy(
            &mut Marked::new(),
            &mut Place::first(&mut region),
            &about("one"),
            &recipients(&BOTH),
            (sequence, 1),
            spare,
            &mut room(),
        );
        copied.map(|copied| copied.head)
    };
    let entropy = |answers: bool, spare: &mut Spare, generation: u64| {
        if spare.is_wanted(generation) && answers {
            let _ = spare.fill(&mut [generation as u8; 32], generation);
        }
    };
    // Two machines from one saved state, with the set of generation 1.
    let same = |generations: [u64; 2], answers| {
        let [a, b] = generations.map(|generation| {
            let mut spare = Spare::empty();
            entropy(true, &mut spare, 1);
            entropy(answers, &mut spare, generation);
            let head = key_of(&mut spare, 5).unwrap();
            // Spent.
            assert_eq!(key_of(&mut spare, 6), Err(CopyError::NoRandom));
            assert!(spare.is_wanted(generation));
            head
        });
        a == b
    };
    assert!(same([1, 1], true));
    assert!(!same([2, 3], true));
    // Silent: both use what they have.
    assert!(same([2, 3], false));
    assert_eq!(Places::NONE.next_sequence(), 1);
}
