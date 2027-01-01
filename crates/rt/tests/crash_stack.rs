// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the copies of crashed servers' memory leave on the stack, and how
//! deep they go (ADR 0069, rule 5).
//!
//! The administrator's key pair is made by the boot stub, which has no
//! process isolation. Its secret key opens every copy of a passphrase's time.
//! A copy is made by the copier, which holds a server's memory in plain form
//! meanwhile.

#[path = "../../crash-copy/tests/common/mod.rs"]
mod copies;
mod used_stack;

use std::collections::HashMap;
use std::hint::black_box;

use aspis_core_dump::{Absent, Mapping, PAGE, Process, Snapshot, Thread};
use aspis_crash_copy::derive::{Moment, Secrets};
use aspis_crash_copy::eschatology::{Eschatology, partition_len};
use aspis_crash_copy::places::{Places, Stored, expire, store};
use aspis_crash_copy::types::KeyKind;
use aspis_crash_copy::{Copied, CopyError, Medium, OPENS_A_DISK, PLACES, Place, Room, STACK};
use aspis_crash_copy::{copy, copy_wiping};
use aspis_crypto::argon2::{Cost, Memory, derive};
use aspis_crypto::hash::{Sha3_256, shake256};
use aspis_crypto::xwing::XWingSecretKey;
use aspis_seal::{Salt, SealCost, UnlockKey, crash};
use used_stack::{depth, found, on_own_stack, want};

const NOTHING: Vec<String> = Vec::new();

/// How far below a wipe its caller's frames may reach.
const FRAMES: usize = 2 << 10;

/// [`on_own_stack`], without what a thread's first use of the heap leaves
/// (`seal_secrets.rs`).
fn stack_of(mut run: impl FnMut()) -> Vec<u8> {
    on_own_stack(|| {
        drop(black_box(Box::new(0u8)));
        run();
    })
}

// The administrator's pair.

const PASSPHRASE: &[u8] = b"a phrase that this test looks for";
const SALT: [u8; 16] = *b"0123456789abcdef";
const KIB: u32 = 64 << 10;

fn unlock_key() -> UnlockKey {
    let cost = SealCost::check(KIB, 1).unwrap();
    let mut memory = cost.reserve().unwrap();
    UnlockKey::derive(PASSPHRASE, &Salt::new(SALT).unwrap(), cost, &mut memory).unwrap()
}

/// The unlock key's octets and the pair's secret key, worked out apart from
/// `aspis-seal`, and everything of them to look for.
fn pair() -> ([u8; 32], [u8; 32], HashMap<[u8; 16], String>) {
    let cost = Cost::new(KIB, 1).unwrap();
    let mut memory = Memory::new(cost).unwrap();
    let unlock = *derive(PASSPHRASE, &SALT, cost, &mut memory)
        .unwrap()
        .as_bytes();
    let secret = secret_of(&unlock);
    let mut wanted = HashMap::new();
    want(&mut wanted, "the unlock key", &unlock);
    want(&mut wanted, "the secret key", &secret);
    // ML-KEM's seed and X25519's secret key.
    let mut expanded = [0; 96];
    shake256(&secret, &mut expanded);
    want(&mut wanted, "the expanded secret key", &expanded);
    (unlock, secret, wanted)
}

fn secret_of(unlock: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    hash.update(b"aspis-crash1-adm");
    hash.update(unlock);
    hash.finalize()
}

#[test]
fn making_the_pair_leaves_nothing_on_the_stack() {
    let (_, secret, wanted) = pair();
    let unlock = unlock_key();
    let known = XWingSecretKey::from_bytes(&secret).unwrap();
    assert_eq!(crash::secret_key(&unlock).unwrap(), known);

    let works: [(&str, &dyn Fn()); 2] = [
        ("secret_key", &|| {
            drop(black_box(crash::secret_key(&unlock).unwrap()))
        }),
        ("public_key", &|| {
            drop(black_box(crash::public_key(&unlock).unwrap()))
        }),
    ];
    for (name, run) in works {
        run();
        let stack = stack_of(run);
        assert_eq!(found(&stack, &wanted), NOTHING, "{name}");
        let depth = depth(&stack);
        println!("{name}: {depth} octets down");
        // A public key is returned by way of a few frames of its own size.
        let most = crash::STACK + FRAMES + 8 * 1216;
        assert!((crash::STACK..most).contains(&depth), "{name}: {depth}");
    }
}

/// The control: the same work without the wipe leaves the secret key behind,
/// and goes less than a third as deep as the wipe.
#[test]
fn the_pair_without_the_wipe_stays_on_the_stack() {
    let (unlock, secret, wanted) = pair();
    let mut own = Box::new([0; 32]);
    let mut work = || {
        *own = secret_of(&unlock);
        let key = XWingSecretKey::from_bytes(&own).unwrap();
        drop(black_box(key.public_key()));
    };
    work();
    let stack = stack_of(&mut work);
    assert_eq!(*own, secret);
    let found = found(&stack, &wanted);
    let depth = depth(&stack);
    println!("the pair: {depth} octets down, and left {found:?}");
    assert!(!found.is_empty());
    assert!(depth <= crash::STACK / 3, "{depth}");
}

// A copy.

/// 16 octets that every page of the server is full of.
const MARKER: [u8; 16] = *b"plain memory! <>";

/// A server whose memory is the marker, and whose third page and all after it
/// can't be read if `fails`.
struct Marked(copies::cores::Fixture);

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
        if self.0.evicted.contains(&address) {
            return Err(Absent);
        }
        for to in page.as_chunks_mut::<16>().0 {
            *to = MARKER;
        }
        Ok(())
    }
}

/// A place in memory that is there from the start, so that writing it needs
/// neither heap nor stack, and that fails after `left` accesses.
struct Region {
    octets: Vec<u8>,
    left: usize,
}

impl Region {
    fn spend(&mut self) -> Result<(), aspis_crash_copy::Failed> {
        self.left = self.left.checked_sub(1).ok_or(aspis_crash_copy::Failed)?;
        Ok(())
    }
}

impl Medium for Region {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), aspis_crash_copy::Failed> {
        self.spend()?;
        to.copy_from_slice(&self.octets[at as usize..][..to.len()]);
        Ok(())
    }
    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), aspis_crash_copy::Failed> {
        self.spend()?;
        self.octets[at as usize..][..from.len()].copy_from_slice(from);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), aspis_crash_copy::Failed> {
        self.spend()
    }
}

const NUMBERS: (u64, u64) = (7, 99);

/// Everything of a copy to look for: the server's memory, the random octets,
/// what follows from them, and both keys that the copy's key is encrypted
/// under, all worked out here.
fn of_a_copy() -> HashMap<[u8; 16], String> {
    let mut wanted = HashMap::new();
    let markers = [MARKER; 3].concat();
    for from in 0..16 {
        want(&mut wanted, "memory", &markers[from..from + 32]);
    }
    want(&mut wanted, "the random octets", &copies::RANDOM);
    let about = copies::about("one");
    let secrets = Secrets::draw(
        &copies::RANDOM,
        &Moment {
            server: &about.server,
            run: about.run,
            sequence: NUMBERS.0,
            clock: NUMBERS.1,
        },
    );
    let (key, draws) = secrets.octets().split_at(32);
    want(&mut wanted, "the copy's key", key);
    want(&mut wanted, "X-Wing's random octets", draws);
    for (kind, draw) in copies::BOTH.into_iter().zip(draws.as_chunks::<64>().0) {
        let public = copies::secret(kind).public_key();
        let (_, shared) = public.encapsulate(draw).unwrap();
        want(&mut wanted, "X-Wing's shared secret", shared.as_bytes());
        let mut hash = Sha3_256::new();
        hash.update(b"aspis-crash1-wrp");
        hash.update(&[kind.value()]);
        hash.update(shared.as_bytes());
        want(&mut wanted, "a wrap key", &hash.finalize());
    }
    wanted
}

/// The stack that a copy used, and how it ended. The control is the same work
/// without the wipe.
fn copied(kinds: &[KeyKind], works: usize, control: bool) -> (Vec<u8>, Result<Copied, CopyError>) {
    let mut server = Marked(copies::large());
    let mut region = Region {
        octets: vec![0; 1 << 20],
        left: works,
    };
    let about = copies::about("one");
    let recipients = copies::recipients(kinds);
    let mut spare = Box::new(copies::spare());
    let mut room = copies::room();
    let mut done = None;
    let stack = stack_of(|| {
        let run = if control {
            copy_wiping::<0, _, _>
        } else {
            copy::<_, _>
        };
        done = Some(run(
            &mut server,
            &mut Place::first(&mut region),
            &about,
            &recipients,
            NUMBERS,
            &mut spare,
            &mut room,
        ));
    });
    assert!(spare.is_clear() && room.is_clear());
    (stack, done.unwrap())
}

/// The media's accesses for a copy of [`copies::large`].
const ACCESSES: usize = 11;

#[test]
fn a_copy_leaves_nothing_on_the_stack() {
    let wanted = of_a_copy();
    for works in 0..=ACCESSES {
        let (stack, done) = copied(&copies::BOTH, works, false);
        assert_eq!(done.is_ok(), works == ACCESSES, "{works}: {done:?}");
        assert_eq!(found(&stack, &wanted), NOTHING, "after {works} accesses");
        let depth = depth(&stack);
        assert!((STACK..STACK + FRAMES).contains(&depth), "{works}: {depth}");
    }
}

/// The control: without the wipe the same copy leaves a page and a wrap key,
/// which is as good as the copy's key, on the stack,
/// and goes less than a third as deep as the wipe.
#[test]
fn a_copy_without_the_wipe_stays_on_the_stack() {
    let wanted = of_a_copy();
    let mut deepest = 0;
    for kinds in [&copies::BOTH[..], &copies::BOTH[..1], &copies::BOTH[1..]] {
        let (stack, done) = copied(kinds, ACCESSES, true);
        done.unwrap();
        let found = found(&stack, &wanted);
        let depth = depth(&stack);
        println!("a copy for {kinds:?}: {depth} octets down, and left {found:?}");
        deepest = deepest.max(depth);
        for what in ["memory", "a wrap key"] {
            assert!(found.iter().any(|f| f.contains(what)), "{what}: {found:?}");
        }
    }
    // Given up early, the page is there all the same.
    let (stack, done) = copied(&copies::BOTH, 3, true);
    assert_eq!(done, Err(CopyError::Medium));
    let left = found(&stack, &wanted);
    assert!(left.iter().any(|f| f.contains("memory")), "{left:?}");
    assert!(deepest <= STACK / 3, "{deepest}");
}

/// What a copier does on the disk, with the most places that a partition has:
/// all of them have a copy. None of it goes deeper than a third of what a copy
/// needs for its wipe, so a copier's stack has room for it. It clears nothing:
/// the region's copy is encrypted.
#[test]
fn the_work_on_the_largest_partition_has_room_on_the_stack() {
    let region = std::cell::RefCell::new(copies::Memory::default());
    let mut server = copies::cores::two_threads();
    let mut disk = copies::Memory::default();
    let length = partition_len(PLACES as u64);
    let mut room = copies::room();
    for n in 0..=PLACES {
        let mut region = region.borrow_mut();
        // Two of each server, or the third would take the first one's place.
        let mut about = copies::about(&format!("server-{}", n / 2));
        about.run = n as u32;
        if n < 2 {
            about.server = aspis_crash_copy::Name::new(OPENS_A_DISK).unwrap();
            about.time = None;
        }
        copy(
            &mut server,
            &mut Place::first(&mut *region),
            &about,
            &copies::recipients(&copies::BOTH),
            NUMBERS,
            &mut copies::spare(),
            &mut room,
        )
        .unwrap();
        // The last one waits in the region.
        if n < PLACES {
            let mut disk = Eschatology::new(&mut disk, length).unwrap();
            store(&mut Place::first(&mut *region), &mut disk, &mut room).unwrap();
        }
    }
    // All but the last two copies are old by then, and two of the storage
    // server's have no time of their own.
    let now = 1_800_000_000 + 40 * 86_400;
    type Work<'a> = &'a dyn Fn(&mut Eschatology<'_, copies::Memory>, &mut Room) -> usize;
    let works: [(&str, Work<'_>, usize); 5] = [
        (
            "read",
            &|disk, room| Places::read(disk, room).unwrap().copies().count(),
            PLACES,
        ),
        (
            "keep_for",
            &|disk, room| usize::from(disk.keep_for(40, room).unwrap()),
            1,
        ),
        // It puts the dates down, and erases the others.
        (
            "expire",
            &|disk, room| expire(disk, now, room).unwrap(),
            PLACES - 2,
        ),
        (
            "expire again",
            &|disk, room| expire(disk, now + 30 * 86_400, room).unwrap(),
            2,
        ),
        (
            "store",
            &|disk, room| {
                let mut region = region.borrow_mut();
                let stored = store(&mut Place::first(&mut *region), disk, room);
                usize::from(stored == Ok(Stored::At(0)))
            },
            1,
        ),
    ];
    for (name, run, want) in works {
        let mut got = 0;
        let mut disk = Eschatology::new(&mut disk, length).unwrap();
        let depth = depth(&stack_of(|| got = run(&mut disk, &mut room)));
        println!("{name}, with {PLACES} places: {depth} octets down");
        assert_eq!(got, want, "{name}");
        assert!(depth <= STACK / 3, "{name}: {depth}");
    }
}
