// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The realm's root key in the key service, against the model: whose it is,
//! how it is saved, and that every way to end it leaves nothing.

mod common;

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::time::Instant;

use aspis_crypto::hash::sha3_256;
use aspis_keys::emergency::EMERGENCY_KEY_LEN;
use aspis_keys::service::{
    Client, ManageError, Phase, ROOT_LIFE, ROOT_PIECE, ROOT_SIGNATURES, RootError, RootPublic,
    STAGED, WaitsFor, Which,
};
use aspis_keys::world::SECOND;
use aspis_keys::{AboutRoot, EmergencyDigest, Purpose, RecoveryKey, RootFile, RootSecrets};
use common::model::*;
use common::{REALM, about_root, emergency_key, id, root_secrets};

const NOW: i64 = 1_800_000_000;
const HOUR: u64 = 3_600 * SECOND;
const US: Client = Client(1);
const THEM: Client = Client(2);
const RESEED: RootError = RootError::NotNow(WaitsFor::Reseed);

fn about(generation: u32) -> AboutRoot {
    AboutRoot {
        generation: NonZeroU32::new(generation).unwrap(),
        ..about_root()
    }
}

/// A service with a key for each purpose but the tree's, a spare, and a
/// realm that its identity is certified for.
fn ready(seed: u64) -> (World, Service) {
    let world = World::new(seed);
    let mut keys = world.start(true);
    settle(&mut keys);
    for purpose in [Purpose::RpcCa, Purpose::HttpsCa] {
        keys.create(purpose).unwrap();
        settle(&mut keys);
    }
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    most_open_keys();
    (world, keys)
}

// ---- A client -------------------------------------------------------------

/// A file, with the recovery key that somebody has for it.
#[derive(Clone)]
struct Kept {
    file: Vec<u8>,
    recovery: [u8; 32],
}

/// What `make` and `open` say of a root key.
#[derive(Clone, PartialEq, Debug)]
struct Public {
    root: Vec<u8>,
    emergency: EmergencyDigest,
}

impl Public {
    fn of(said: RootPublic<'_>) -> Self {
        Public {
            root: said.public_key.to_vec(),
            emergency: *said.emergency,
        }
    }
}

/// The two secrets of the root key that was saved long ago.
fn old_secrets() -> RootSecrets {
    RootSecrets {
        private_key: cheap_key(b"an old root key").private,
        ..root_secrets("root")
    }
}

fn old_public() -> Public {
    Public {
        root: cheap_key(b"an old root key").public.to_vec(),
        emergency: *emergency_key().digest(),
    }
}

/// Another root key's file, which was saved long ago. **A test key's.**
fn old_file() -> Kept {
    seal_by_hand(about(7), &old_secrets(), &old_public().root)
}

fn seal_by_hand(about: AboutRoot, secrets: &RootSecrets, public: &[u8]) -> Kept {
    let recovery = [0x3c; 32];
    let key = RecoveryKey::new(&recovery).unwrap();
    let file = RootFile::seal(about, secrets, public, &key, &[5; 12]).unwrap();
    Kept {
        file: file.octets().unwrap().octets().to_vec(),
        recovery,
    }
}

fn fill(keys: &mut Service, client: Client, file: &[u8]) -> Result<(), RootError> {
    for (n, piece) in file.chunks(ROOT_PIECE).enumerate() {
        keys.fill_root(client, (n * ROOT_PIECE) as u16, piece)?;
    }
    Ok(())
}

fn open(keys: &mut Service, client: Client, kept: &Kept) -> Result<Public, RootError> {
    let opened = keys.open_root(client, kept.file.len() as u16, &kept.recovery);
    opened.map(Public::of)
}

/// The emergency public key is the one that `make` or `open` gave the digest
/// of.
fn assert_emergency(keys: &mut Service, client: Client, public: &Public) {
    let key = keys.root_emergency(client).unwrap();
    assert_eq!(key.len(), EMERGENCY_KEY_LEN);
    assert_eq!(sha3_256(key), public.emergency);
}

fn check(keys: &mut Service, client: Client, kept: &Kept) -> Result<(), RootError> {
    keys.check_root(client, kept.file.len() as u16, &kept.recovery)
}

fn make(keys: &mut Service, client: Client, generation: u32) -> Result<Public, RootError> {
    let made = keys.make_root(client, about(generation));
    made.map(Public::of)
}

/// Seals, and reads both.
fn save(keys: &mut Service) -> Kept {
    keys.seal_root(US).unwrap();
    Kept {
        file: keys.sealed_root(US).unwrap().to_vec(),
        recovery: *keys.root_recovery(US).unwrap(),
    }
}

/// A key that was made here, sealed, and staged again, but not checked.
fn with_root(seed: u64) -> (World, Service, Public, Kept) {
    let (world, mut keys) = ready(seed);
    let public = make(&mut keys, US, 1).unwrap();
    let kept = save(&mut keys);
    fill(&mut keys, US, &kept.file).unwrap();
    (world, keys, public, kept)
}

/// Nothing is left of a session, and another client can begin one.
fn assert_gone(world: &World, keys: &mut Service, how: &str) {
    assert_eq!(keys.root_client(), None, "{how}");
    assert!(!keys.status().root_key, "{how}");
    let live = keys.list().len();
    if keys.phase() != Phase::Serving {
        assert_eq!(open_keys(), 0, "{how}");
        assert_eq!(keys.sign_with_root(US, &DIGEST), Err(RootError::Stopped));
        assert_eq!(keys.end_root(US), Ok(()), "{how}");
        return;
    }
    assert_eq!(open_keys(), live, "{how}");
    for client in [US, THEM] {
        let gone = Err(RootError::NoRoot);
        assert_eq!(keys.sign_with_root(client, &DIGEST), gone, "{how}");
        assert_eq!(keys.seal_root(client), Err(RootError::NoRoot), "{how}");
        assert_eq!(keys.sealed_root(client), Err(RootError::NoRoot), "{how}");
        assert_eq!(keys.root_recovery(client), Err(RootError::NoRoot), "{how}");
        assert_eq!(keys.root_emergency(client), Err(RootError::NoRoot), "{how}");
        // The staging area is empty too.
        let empty = Err(RootError::OutOfOrder { filled: 0 });
        assert_eq!(open(keys, client, &old_file()), empty, "{how}");
        assert_eq!(keys.end_root(client), Ok(()), "{how}");
    }
    world.sim().now += 2 * SECOND;
    until(keys, "a spare", |k| k.status().spare);
    make(keys, THEM, 1).unwrap();
    assert_eq!(keys.root_client(), Some(THEM));
}

// ---- One session, start to end ---------------------------------------------

/// A root key is made, saved, checked, used and ended, then opened, used and
/// ended again.
#[test]
fn a_root_key_is_saved_and_comes_back() {
    let (world, mut keys) = ready(1);
    let public = make(&mut keys, US, 1).unwrap();
    assert_emergency(&mut keys, US, &public);
    assert!(keys.status().root_key);
    assert_eq!(keys.root_client(), Some(US));
    // It is in no row, and nothing on the disk changed.
    assert_eq!(keys.list().len(), 3);

    let signature = keys.sign_with_root(US, &DIGEST).unwrap();
    assert!(cheap_verify(&public.root, b"", &DIGEST, &signature).is_some());
    let kept = save(&mut keys);
    assert_eq!(keys.end_root(US), Err(RootError::Unchecked));
    fill(&mut keys, US, &kept.file).unwrap();
    check(&mut keys, US, &kept).unwrap();
    // What was sealed is gone, and the key isn't.
    assert_eq!(keys.sealed_root(US), Err(RootError::NotSealed));
    assert_eq!(keys.root_recovery(US), Err(RootError::NotSealed));
    assert!(keys.sign_with_root(US, &DIGEST).is_ok());
    keys.end_root(US).unwrap();
    assert!(!keys.status().root_key);

    // The staging area went too.
    let empty = Err(RootError::OutOfOrder { filled: 0 });
    assert_eq!(open(&mut keys, US, &kept), empty);
    fill(&mut keys, US, &kept.file).unwrap();
    assert_eq!(open(&mut keys, US, &kept).unwrap(), public);
    assert_emergency(&mut keys, US, &public);
    let signature = keys.sign_with_root(US, &DIGEST).unwrap();
    assert!(cheap_verify(&public.root, b"", &DIGEST, &signature).is_some());
    // It is saved already.
    assert_eq!(keys.seal_root(US), Err(RootError::AlreadySaved));
    assert_eq!(keys.sealed_root(US), Err(RootError::NotSealed));
    check(&mut keys, US, &kept).unwrap();
    keys.end_root(US).unwrap();
    assert_gone(&world, &mut keys, "the end");
}

/// The steps of `sign`: the entropy service's octets, a look, the
/// signature, a look.
#[test]
fn a_signature_takes_its_octets_and_a_look_after() {
    let (world, mut keys, ..) = with_root(2);
    let (ops, looks) = (world.see().trace.len(), world.see().looks);
    keys.sign_with_root(US, &DIGEST).unwrap();
    assert_eq!(world.see().trace[ops..], [Op::Generate(112)]);
    // One for the call itself, and the two of every signature.
    assert_eq!(world.see().looks, looks + 3);
}

/// Every method twice: the same key, the same file, and a signature that
/// counts.
#[test]
fn a_repeat_of_each_method() {
    let (world, mut keys) = ready(3);
    let public = make(&mut keys, US, 1).unwrap();
    let ops = world.see().trace.len();
    assert_eq!(make(&mut keys, US, 1).unwrap(), public);
    assert_eq!(world.see().trace.len(), ops, "a repeat asks nobody");
    // Another generation or realm is another key.
    assert_eq!(make(&mut keys, US, 2), Err(RootError::Busy));
    let other = AboutRoot {
        realm: id(0x3_0001, 0x0002),
        ..about(1)
    };
    assert_eq!(keys.make_root(US, other), Err(RootError::Busy));

    // Another `seal` gives another file and another key, and the first ones
    // are gone here, though not where they were saved.
    let first = save(&mut keys);
    let second = save(&mut keys);
    assert!(first.recovery != second.recovery && first.file != second.file);
    assert_eq!(keys.sealed_root(US).unwrap(), second.file);
    assert_eq!(*keys.root_recovery(US).unwrap(), second.recovery);

    for _ in 0..2 {
        fill(&mut keys, US, &second.file).unwrap();
        // The last piece again.
        let last = second.file.len() / ROOT_PIECE * ROOT_PIECE;
        keys.fill_root(US, last as u16, &second.file[last..])
            .unwrap();
    }
    for _ in 0..2 {
        assert_eq!(open(&mut keys, US, &second).unwrap(), public);
        check(&mut keys, US, &second).unwrap();
    }
    // A key that was checked and is sealed again must be checked again.
    let third = save(&mut keys);
    assert_eq!(keys.end_root(US), Err(RootError::Unchecked));
    fill(&mut keys, US, &third.file).unwrap();
    check(&mut keys, US, &third).unwrap();

    let a = keys.sign_with_root(US, &DIGEST).unwrap();
    let b = keys.sign_with_root(US, &DIGEST).unwrap();
    assert!(a != b);
    for _ in 0..2 {
        keys.end_root(US).unwrap();
    }

    // A second `open` of one file, too.
    fill(&mut keys, US, &first.file).unwrap();
    for _ in 0..2 {
        assert_eq!(open(&mut keys, US, &first).unwrap(), public);
    }
    assert_eq!(make(&mut keys, US, 1), Err(RootError::Busy));
    assert!(most_open_keys() <= 4);
}

/// The rule of the staging area: from 0 on, without a gap, or the last piece
/// again.
#[test]
fn pieces_come_in_order() {
    let (_, mut keys) = ready(4);
    let refused = |filled| Err(RootError::OutOfOrder { filled });
    let mut put = |at: usize, piece: &[u8]| keys.fill_root(US, at as u16, piece);
    assert_eq!(put(1, &[1]), refused(0));
    assert_eq!(put(0, &[]), refused(0));
    assert_eq!(put(0, &[1; ROOT_PIECE + 1]), refused(0));
    assert_eq!(put(0, &[1; 700]), Ok(()));
    assert_eq!(put(700, &[2; 10]), Ok(()));
    assert_eq!(put(700, &[2; 10]), Ok(()));
    // Not the last one, or not the same.
    for (at, piece) in [(700, [3; 10]), (690, [1; 10]), (711, [1; 10])] {
        assert_eq!(put(at, &piece), refused(710), "{at}");
    }
    assert_eq!(put(700, &[2; 9]), refused(710));
    assert_eq!(put(710, &[]), refused(710));
    assert_eq!(put(0, &[4; 5]), Ok(()));
    // Up to the area's end, and not past it.
    for at in (0..STAGED).step_by(512) {
        assert_eq!(put(at, &[5; 512]), Ok(()));
    }
    assert_eq!(put(STAGED, &[5; 1]), refused(4_096));
    assert_eq!(put(usize::from(u16::MAX), &[5; 1]), refused(4_096));

    let open = |keys: &mut Service, length| keys.open_root(US, length, &[1; 32]).map(|_| ());
    assert_eq!(open(&mut keys, 4_095), refused(4_096));
    assert_eq!(open(&mut keys, 4_096), Err(RootError::BadFile));
    // The rest of a longer file is gone when a new one begins.
    let old = old_file();
    fill(&mut keys, US, &old.file).unwrap();
    assert!(self::open(&mut keys, US, &old).is_ok());
}

/// A wrong recovery key opens nothing and checks nothing, and what is there
/// stays as it is.
#[test]
fn a_wrong_recovery_key() {
    let (_, mut keys, public, kept) = with_root(5);
    let wrong = |at: usize| {
        let mut wrong = kept.clone();
        wrong.recovery[at] ^= 1;
        wrong
    };
    let bad = Err(RootError::BadFile);
    for wrong in [wrong(0), wrong(31)] {
        assert_eq!(check(&mut keys, US, &wrong), bad);
        assert_eq!(open(&mut keys, US, &wrong).map(|_| ()), bad);
    }
    let zeros = Kept {
        recovery: [0; 32],
        ..kept.clone()
    };
    assert_eq!(check(&mut keys, US, &zeros), bad);
    assert_eq!(keys.end_root(US), Err(RootError::Unchecked));
    assert_eq!(*keys.root_recovery(US).unwrap(), kept.recovery);
    check(&mut keys, US, &kept).unwrap();
    keys.end_root(US).unwrap();

    fill(&mut keys, US, &kept.file).unwrap();
    assert_eq!(open(&mut keys, US, &wrong(9)).map(|_| ()), bad);
    assert!(!keys.status().root_key);
    assert_eq!(open(&mut keys, US, &kept).unwrap(), public);
}

/// A file of another realm's class, another generation or another key.
#[test]
fn a_file_that_is_not_this_keys() {
    let (_, mut keys, public, kept) = with_root(6);
    let bad = Err(RootError::BadFile);
    // Its own key, sealed by whoever has it, as another root.
    let own = RootFile::read(&kept.file).unwrap();
    let open_own = || {
        let recovery = RecoveryKey::new(&kept.recovery).unwrap();
        own.open(&recovery).unwrap()
    };
    let secrets = open_own();
    // Its own private key, with the emergency secret of another root.
    let swapped = RootSecrets {
        private_key: open_own().private_key,
        ..old_secrets()
    };
    let another = AboutRoot {
        realm: id(0x3_0009, 0x0002),
        ..about(1)
    };
    let others = [
        ("generation", seal_by_hand(about(2), &secrets, &public.root)),
        ("realm", seal_by_hand(another, &secrets, &public.root)),
        (
            "emergency secret",
            seal_by_hand(about(1), &swapped, &public.root),
        ),
        ("key", old_file()),
    ];
    for (what, other) in &others {
        fill(&mut keys, US, &other.file).unwrap();
        assert_eq!(check(&mut keys, US, other), bad, "{what}");
        assert_eq!(open(&mut keys, US, other), Err(RootError::Busy), "{what}");
        assert_eq!(keys.end_root(US), Err(RootError::Unchecked), "{what}");
    }
    // The class is no realm's, in the file and for `make`.
    let mut changed = kept.clone();
    changed.file[9 + 26] = 0x0f;
    fill(&mut keys, US, &changed.file).unwrap();
    assert_eq!(check(&mut keys, US, &changed), bad);
    fill(&mut keys, US, &kept.file).unwrap();
    check(&mut keys, US, &kept).unwrap();
    keys.end_root(US).unwrap();
    fill(&mut keys, US, &changed.file).unwrap();
    assert_eq!(open(&mut keys, US, &changed).map(|_| ()), bad);
    let key = AboutRoot {
        realm: id(1, 0x000f),
        ..about(1)
    };
    settle(&mut keys);
    assert_eq!(keys.make_root(US, key).map(|_| ()), bad);
    assert!(keys.status().spare, "it is still there");

    // Two halves of two keys, sealed by whoever has a private one.
    let halves = seal_by_hand(about(1), &secrets, &cheap_key(b"another").public[..]);
    fill(&mut keys, US, &halves.file).unwrap();
    assert_eq!(open(&mut keys, US, &halves).map(|_| ()), bad);
}

/// 16 signatures, whoever asked for them again, and not one more until the
/// key is opened anew.
#[test]
fn the_17th_signature() {
    assert_eq!(ROOT_SIGNATURES, 16);
    let (world, mut keys, _, kept) = with_root(7);
    // One that fails for want of octets isn't one.
    world.sim().entropy_answers = false;
    let entropy = Err(RootError::NotNow(WaitsFor::Entropy));
    assert_eq!(keys.sign_with_root(US, &DIGEST), entropy);
    world.sim().entropy_answers = true;
    let mut all = HashSet::new();
    for _ in 0..16 {
        assert!(all.insert(keys.sign_with_root(US, &DIGEST).unwrap()));
    }
    // Neither a repeat of `open`, nor a new file, gives more.
    open(&mut keys, US, &kept).unwrap();
    for _ in 0..2 {
        assert_eq!(keys.sign_with_root(US, &DIGEST), Err(RootError::UsedUp));
        save(&mut keys);
    }
    fill(&mut keys, US, &kept.file).unwrap();
    check(&mut keys, US, &kept).unwrap();
    assert_eq!(keys.sign_with_root(US, &DIGEST), Err(RootError::UsedUp));
    keys.end_root(US).unwrap();
    fill(&mut keys, US, &kept.file).unwrap();
    open(&mut keys, US, &kept).unwrap();
    keys.sign_with_root(US, &DIGEST).unwrap();
}

/// A second client gets nothing, and changes nothing.
#[test]
fn a_second_owner_is_refused() {
    let (_, mut keys, public, kept) = with_root(8);
    let busy = |r: Result<(), RootError>| assert_eq!(r, Err(RootError::Busy));
    let refuse_all = |keys: &mut Service| {
        busy(make(keys, THEM, 1).map(|_| ()));
        busy(fill(keys, THEM, &kept.file));
        busy(open(keys, THEM, &kept).map(|_| ()));
        busy(keys.sign_with_root(THEM, &DIGEST).map(|_| ()));
        busy(keys.seal_root(THEM));
        busy(keys.sealed_root(THEM).map(|_| ()));
        busy(keys.root_recovery(THEM).map(|_| ()));
        busy(keys.root_emergency(THEM).map(|_| ()));
        busy(check(keys, THEM, &kept));
        busy(keys.end_root(THEM));
        keys.root_client_left(THEM);
        assert_eq!(keys.root_client(), Some(US));
    };
    refuse_all(&mut keys);
    assert_eq!(make(&mut keys, US, 1).unwrap(), public);
    check(&mut keys, US, &kept).unwrap();
    keys.end_root(US).unwrap();
    // The staging area alone is somebody's too.
    fill(&mut keys, US, &kept.file[..700]).unwrap();
    assert!(!keys.status().root_key);
    refuse_all(&mut keys);
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    keys.root_client_left(US);
    fill(&mut keys, THEM, &kept.file).unwrap();
    assert_eq!(open(&mut keys, THEM, &kept).unwrap(), public);
}

// ---- The ends ---------------------------------------------------------------

/// Each of the six ways to end a session, from each state that it can be in.
#[test]
fn nothing_is_left_after_any_end() {
    type End = fn(&World, &mut Service);
    let left: End = |_, keys| keys.root_client_left(US);
    let late: End = |world, keys| {
        world.sim().now += ROOT_LIFE;
        keys.work();
    };
    let resumed: End = |world, keys| {
        world.sim().resume();
        keys.work();
    };
    let copied: End = |world, keys| {
        world.sim().become_a_copy();
        world.sim().look();
        keys.work();
    };
    let failed: End = |world, keys| {
        // The slot turns out to be damaged when a change of it is read back.
        world.sim().trouble = Some(Box::new(|op| {
            (op == Op::Replace).then_some(Trouble::Never { made: false })
        }));
        keys.create(Purpose::Tree).unwrap_err();
        world.sim().trouble = None;
        world.sim().disk.slot[0][100] ^= 1;
        world.sim().now += 700 * SECOND;
        for _ in 0..3 {
            keys.work();
        }
        assert_eq!(keys.phase(), Phase::Failed);
    };
    let cleared: End = |_, keys| keys.clear();
    let ended: End = |_, keys| {
        // Allowed once it is saved.
        if keys.end_root(US) == Err(RootError::Unchecked) {
            keys.root_client_left(US);
        }
    };
    let ends = [
        ("end", ended),
        ("no session left", left),
        ("3 hours", late),
        ("a resume", resumed),
        ("a copy", copied),
        ("a failure", failed),
        ("clear", cleared),
    ];
    for (n, (how, end)) in ends.into_iter().enumerate() {
        for state in 0..5 {
            let (world, mut keys) = ready(10 + n as u64);
            let old = old_file();
            fill(&mut keys, US, &old.file).unwrap();
            if state == 1 {
                open(&mut keys, US, &old).unwrap();
            }
            if state >= 2 {
                make(&mut keys, US, 1).unwrap();
                settle(&mut keys);
            }
            if state >= 3 {
                let kept = save(&mut keys);
                fill(&mut keys, US, &kept.file).unwrap();
                if state == 4 {
                    check(&mut keys, US, &kept).unwrap();
                }
            }
            assert_eq!(keys.status().root_key, state > 0);
            end(&world, &mut keys);
            assert_gone(&world, &mut keys, &format!("{how}, state {state}"));
        }
    }
}

/// A resume while the entropy service is silent. Whether the machine is a
/// copy isn't known then, and nothing signs, but the root key is gone at the
/// first look, and so is the spare, which could become one.
#[test]
fn a_resume_that_the_entropy_service_is_silent_about() {
    type Look = fn(&mut Service);
    let looks: [(&str, Look); 4] = [
        ("its own work", |keys| {
            keys.work();
        }),
        ("a signature", |keys| {
            let entropy = Err(RootError::NotNow(WaitsFor::Entropy));
            assert_eq!(keys.sign_with_root(US, &DIGEST), entropy);
        }),
        ("the recovery key", |keys| {
            let entropy = RootError::NotNow(WaitsFor::Entropy);
            assert_eq!(keys.root_recovery(US).unwrap_err(), entropy);
        }),
        ("the end", |keys| assert_eq!(keys.end_root(US), Ok(()))),
    ];
    for (n, (how, look)) in looks.into_iter().enumerate() {
        let (world, mut keys, ..) = with_root(90 + n as u64);
        settle(&mut keys);
        assert!(keys.status().spare);
        let stored = keys.list().len();
        world.sim().entropy_answers = false;
        world.sim().resume();
        look(&mut keys);
        for _ in 0..3 {
            let status = keys.status();
            assert!(!status.root_key && !status.spare, "{how}");
            assert_eq!(keys.root_client(), None, "{how}");
            assert_eq!(open_keys(), stored, "{how}");
            assert_eq!(keys.end_root(US), Ok(()), "{how}");
            world.sim().now += 10 * SECOND;
            keys.work();
            assert_eq!(keys.status().waits_for, Some(WaitsFor::Entropy));
        }
        // Once it answers, the stored keys sign again.
        world.sim().entropy_answers = true;
        settle(&mut keys);
        assert_gone(&world, &mut keys, how);
        drop(keys);

        // A machine that turns out to be a copy is still found out.
        let (world, mut keys, ..) = with_root(95 + n as u64);
        world.sim().entropy_answers = false;
        world.sim().become_a_copy();
        world.sim().look();
        look(&mut keys);
        assert!(!keys.status().root_key, "{how}");
        world.sim().entropy_answers = true;
        keys.work();
        assert_eq!(keys.phase(), Phase::Stopping, "{how}");
        assert_gone(&world, &mut keys, how);
    }
}

/// 3 hours, by the clock that no person sets: in each root call, and in the
/// service's own work.
#[test]
fn the_third_hour() {
    assert_eq!(ROOT_LIFE, 3 * HOUR);
    let start = || {
        let (world, mut keys) = ready(30);
        world.sim().now += HOUR;
        make(&mut keys, US, 1).unwrap();
        let since = world.see().now;
        let kept = save(&mut keys);
        fill(&mut keys, US, &kept.file).unwrap();
        (world, keys, since, kept)
    };
    type Call = fn(&mut Service, &Kept) -> Result<(), RootError>;
    let calls: [(&str, Call); 8] = [
        ("sign", |k, _| k.sign_with_root(US, &DIGEST).map(|_| ())),
        ("seal", |k, _| k.seal_root(US)),
        ("sealed", |k, _| k.sealed_root(US).map(|_| ())),
        ("recovery", |k, _| k.root_recovery(US).map(|_| ())),
        ("emergency", |k, _| k.root_emergency(US).map(|_| ())),
        ("check", check_ours),
        ("make", |k, _| make(k, US, 1).map(|_| ())),
        ("open", |k, kept| open(k, US, kept).map(|_| ())),
    ];
    for (name, call) in calls {
        let (world, mut keys, since, kept) = start();
        world.sim().now = since + ROOT_LIFE - SECOND;
        assert_eq!(call(&mut keys, &kept), Ok(()), "{name}");
        world.sim().now = since + ROOT_LIFE;
        let want = match name {
            "make" => RootError::NoSpare,
            "open" => RootError::OutOfOrder { filled: 0 },
            _ => RootError::NoRoot,
        };
        assert_eq!(call(&mut keys, &kept), Err(want), "{name}");
        assert!(!keys.status().root_key && keys.root_client().is_none());
    }
    // `work` alone, which comes at least every 5 seconds.
    let (world, mut keys, since, _) = start();
    world.sim().now = since + ROOT_LIFE - 1;
    keys.work();
    assert!(keys.status().root_key);
    world.sim().now = since + ROOT_LIFE;
    let changes = world.see().changes;
    keys.work();
    assert!(!keys.status().root_key);
    assert!(world.see().changes > changes, "the watchers hear of it");
    // And `end`, for one that was never checked.
    let (world, mut keys, since, _) = start();
    world.sim().now = since + ROOT_LIFE;
    assert_eq!(keys.end_root(US), Ok(()));

    // An `open` begins a time of its own.
    let (world, mut keys) = ready(31);
    let old = old_file();
    fill(&mut keys, US, &old.file).unwrap();
    world.sim().now += 2 * HOUR;
    open(&mut keys, US, &old).unwrap();
    world.sim().now += 2 * HOUR;
    keys.work();
    assert!(keys.status().root_key);
}

fn check_ours(keys: &mut Service, kept: &Kept) -> Result<(), RootError> {
    check(keys, US, kept)
}

// ---- Resumes and copies ------------------------------------------------------

/// The ten methods, called in a state in which each succeeds.
const METHODS: [&str; 10] = [
    "make",
    "fill",
    "open",
    "sign",
    "seal",
    "sealed",
    "recovery",
    "check",
    "end",
    "emergency",
];

/// A state for this method, and the file that it needs.
fn state_for(method: &str, seed: u64) -> (World, Service, Kept) {
    match method {
        "make" => {
            let (world, keys) = ready(seed);
            (world, keys, old_file())
        }
        "open" => {
            let (world, mut keys) = ready(seed);
            fill(&mut keys, US, &old_file().file).unwrap();
            (world, keys, old_file())
        }
        _ => {
            let (world, mut keys, _, kept) = with_root(seed);
            if method == "end" {
                check(&mut keys, US, &kept).unwrap();
            }
            (world, keys, kept)
        }
    }
}

/// What a client gets of a method: octets that are worth something to a
/// thief, or nothing.
fn call(method: &str, keys: &mut Service, kept: &Kept) -> Result<Vec<u8>, RootError> {
    let nothing = |()| Vec::new();
    match method {
        "make" => make(keys, US, 1).map(|p| p.root),
        "fill" => fill(keys, US, &kept.file).map(nothing),
        "open" => open(keys, US, kept).map(|p| p.root),
        "sign" => keys.sign_with_root(US, &DIGEST).map(|s| s.to_vec()),
        "seal" => keys.seal_root(US).map(nothing),
        "sealed" => keys.sealed_root(US).map(<[u8]>::to_vec),
        "recovery" => keys.root_recovery(US).map(|k| k.to_vec()),
        "emergency" => keys.root_emergency(US).map(<[u8]>::to_vec),
        "check" => check(keys, US, kept).map(nothing),
        _ => keys.end_root(US).map(nothing),
    }
}

/// The machine is resumed before each method, after it, and at each step in
/// it. No signature and no recovery key leaves after a resume, and by the
/// next call the key is gone.
#[test]
fn a_resume_around_each_root_method() {
    for method in METHODS {
        // Without a resume it works, and this is how many steps it has.
        let (world, mut keys, kept) = state_for(method, 40);
        let (ops, looks) = (world.see().ops, world.see().looks);
        call(method, &mut keys, &kept).unwrap();
        let steps = [world.see().ops - ops, world.see().looks - looks];
        drop(keys);

        // Before it.
        let (world, mut keys, kept) = state_for(method, 40);
        world.sim().resume();
        let got = call(method, &mut keys, &kept);
        let want = match method {
            // The spare went with the resume.
            "make" => Err(RootError::NoSpare),
            "fill" | "end" => Ok(Vec::new()),
            "open" => Err(RootError::OutOfOrder { filled: 0 }),
            _ => Err(RootError::NoRoot),
        };
        assert_eq!(got, want, "{method} after a resume");
        assert!(!keys.status().root_key, "{method}");
        drop(keys);

        // After it.
        let (world, mut keys, kept) = state_for(method, 40);
        call(method, &mut keys, &kept).unwrap();
        world.sim().resume();
        let secret = keys.sign_with_root(US, &DIGEST).map(|_| ());
        assert_eq!(secret, Err(RootError::NoRoot), "{method}");
        assert_gone(&world, &mut keys, method);
        drop(keys);

        // In it: before each question to the entropy service, and before each
        // look at the eventcount.
        for (kind, steps) in steps.into_iter().enumerate() {
            for step in 1..=steps {
                let (world, mut keys, kept) = state_for(method, 40);
                {
                    let mut sim = world.sim();
                    let next = sim.ops + step;
                    if kind == 0 {
                        sim.scripts.insert(next, Box::new(Sim::resume));
                    } else {
                        sim.on_look = Some((step, Box::new(Sim::resume)));
                    }
                }
                let got = call(method, &mut keys, &kept);
                let at = format!("{method}, kind {kind}, step {step}: {got:?}");
                // Pieces that come after the resume are a new session's.
                let harmless = matches!(method, "fill" | "end");
                assert!(got.is_err() || harmless, "{at}");
                assert!(!keys.status().root_key, "{at}");
                assert_eq!(open_keys(), 3, "{at}");
            }
        }
    }
    // While it signs.
    let (world, mut keys, _) = state_for("sign", 41);
    let there = world.clone();
    while_signing(move || there.sim().resume());
    assert_eq!(keys.sign_with_root(US, &DIGEST), Err(RESEED));
    assert_gone(&world, &mut keys, "a resume in a signature");
}

/// One state of a machine, saved in the middle of a session, goes on twice.
/// Whether each is told that it was resumed, or the entropy service finds
/// that it is another machine: neither copy signs, seals, shows a recovery
/// key, or makes or opens a root key.
#[test]
fn two_copies_of_one_state() {
    let methods = ["make", "open", "sign", "seal", "recovery"];
    for told in [true, false] {
        for method in methods {
            for after in 0..2 {
                // Two of the same: every run from one seed is the same run.
                let copies = [(); 2].map(|()| {
                    let (world, mut keys, kept) = state_for(method, 50);
                    for _ in 0..after {
                        call(method, &mut keys, &kept).unwrap();
                    }
                    (world, keys, kept)
                });
                assert!(copies[0].0.see().disk == copies[1].0.see().disk);
                for (copy, (world, mut keys, kept)) in copies.into_iter().enumerate() {
                    if told {
                        world.sim().resume();
                    } else {
                        world.sim().become_a_copy();
                    }
                    let at = format!("{method} in copy {copy}, told {told}, after {after}");
                    let got = call(method, &mut keys, &kept);
                    // A made or opened key's repeat only says its public half.
                    let public = after == 1 && !told && matches!(method, "make" | "open");
                    assert!(got.is_err() || public, "{at}: {got:?}");
                    for secret in ["sign", "seal", "recovery"] {
                        assert!(call(secret, &mut keys, &kept).is_err(), "{at}: {secret}");
                    }
                    assert!(!keys.status().root_key, "{at}");
                    let phase = if told {
                        Phase::Serving
                    } else {
                        Phase::Stopping
                    };
                    assert_eq!(keys.phase(), phase, "{at}");
                }
            }
        }
    }
}

// ---- Around it ---------------------------------------------------------------

/// The genesis key isn't opened beside a root key, so a renewal waits, and
/// whoever waits hears when it can go on. `status` says the realm.
#[test]
fn a_certificate_waits_for_the_root_key() {
    let world = World::new(60);
    let mut keys = world.start(true);
    settle(&mut keys);
    assert_eq!(keys.status().realm, None);
    let changes = world.see().changes;
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();
    let realm = keys.status().realm.unwrap();
    assert_eq!(realm.as_str(), REALM);
    assert_eq!(world.see().changes, changes + 1, "its realm is new");

    let changes = world.see().changes;
    make(&mut keys, US, 1).unwrap();
    assert!(world.see().changes > changes, "a root key is there");
    let waits = Err(ManageError::NotNow(WaitsFor::RootKey));
    let ops = world.see().trace.len();
    assert_eq!(
        keys.certify_node(REALM, NOW, None, Which::Operational),
        waits
    );
    assert_eq!(
        keys.certify_node("other.test", NOW, None, Which::Operational),
        waits
    );
    assert_eq!(world.see().trace.len(), ops, "nothing was done for it");
    // The other keys go on.
    let node = keys.bind(Purpose::Operational).unwrap();
    keys.sign(&node, &DIGEST).unwrap();
    settle(&mut keys);
    keys.create(Purpose::Tree).unwrap();

    let changes = world.see().changes;
    keys.root_client_left(US);
    assert_eq!(world.see().changes, changes + 1, "it is gone");
    keys.certify_node(REALM, NOW, None, Which::Operational)
        .unwrap();

    // The realm is there at the next start, and gone when the service
    // stops.
    drop(keys);
    world.reboot();
    let mut keys = world.start(true);
    settle(&mut keys);
    assert_eq!(keys.status().realm, Some(realm));
    keys.clear();
    assert_eq!(keys.status().realm, None);
}

/// A recovery key takes physical entropy, and is never one that nobody
/// filled in.
#[test]
fn a_recovery_key_is_drawn_from_physical_entropy() {
    let (world, mut keys, _, kept) = with_root(61);
    let entropy = Err(RootError::NotNow(WaitsFor::Entropy));
    let refused = |keys: &mut Service| {
        assert_eq!(keys.seal_root(US), entropy);
        // The last file is still there.
        assert_eq!(keys.sealed_root(US).unwrap(), kept.file);
    };
    world.sim().physical = false;
    refused(&mut keys);
    world.sim().physical = true;
    world.sim().zeros = 3;
    refused(&mut keys);
    let ops = world.see().trace.len();
    world.sim().zeros = 2;
    keys.seal_root(US).unwrap();
    assert_eq!(world.see().trace[ops..], [Op::GeneratePr(44); 3]);
    let file = keys.sealed_root(US).unwrap().to_vec();
    let recovery = RecoveryKey::new(keys.root_recovery(US).unwrap()).unwrap();
    RootFile::read(&file).unwrap().open(&recovery).unwrap();
}

/// Only a service that serves has a root key, and `end` works always.
#[test]
fn no_root_key_before_or_after_serving() {
    let world = World::new(62);
    let mut keys = world.start(true);
    let not_now = |waits_for| Err(RootError::NotNow(waits_for));
    let mut seen = HashSet::new();
    let mut bound = Bound::new(100, 20);
    while keys.phase() != Phase::Serving {
        bound.step();
        let want = match keys.phase() {
            Phase::Deciding => not_now(WaitsFor::Deciding),
            _ => not_now(WaitsFor::Renewing),
        };
        seen.insert(format!("{:?}", keys.phase()));
        for method in &METHODS[..8] {
            assert_eq!(call(method, &mut keys, &old_file()), want, "{method}");
        }
        assert_eq!(keys.end_root(US), Ok(()));
        turn(&mut keys);
    }
    assert_eq!(seen.len(), 2);
    assert_eq!(make(&mut keys, US, 1), Err(RootError::NoSpare));
    settle(&mut keys);
    make(&mut keys, US, 1).unwrap();
    keys.clear();
    for method in &METHODS[..8] {
        let got = call(method, &mut keys, &old_file());
        assert_eq!(got, Err(RootError::Stopped), "{method}");
    }
    assert_eq!(keys.end_root(US), Ok(()));
}

// ---- Every order --------------------------------------------------------------

/// What happens in a run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Thing {
    Make,
    Fill,
    Open,
    Sign,
    Seal,
    Sealed,
    Recovery,
    Check,
    End,
    Certify,
    Create,
    Resume,
    /// The client's last session ends.
    Leave,
}

use Thing::*;

const THINGS: [Thing; 13] = [
    Make, Fill, Open, Sign, Seal, Sealed, Recovery, Check, End, Certify, Create, Resume, Leave,
];

/// A root key's file, or a recovery key, by the `seal` that made it. The old
/// file is 0.
#[derive(Clone, PartialEq)]
struct Part<T> {
    seal: u64,
    octets: T,
}

type Staged = (Part<Vec<u8>>, Part<[u8; 32]>);

/// What the service must have of a root key.
struct Held {
    about: AboutRoot,
    public: Public,
    made: bool,
    saved: bool,
    /// The last `seal`, until a good `check`.
    sealed: Option<u64>,
    signatures: u32,
}

/// A service, what it must have, and what its clients have. It foretells
/// every answer.
struct Judge {
    world: World,
    keys: Service,
    spare: bool,
    tree: bool,
    /// The machine was resumed, and the service hasn't looked.
    resumed: bool,
    owner: Option<Client>,
    since: u64,
    held: Option<Held>,
    /// What is staged, and the recovery key that goes with it.
    staged: Option<Staged>,
    /// What each `seal` was of.
    seals: Vec<(AboutRoot, Public)>,
    /// The emergency key that the last `end` left, and the one that is stored.
    left: Option<EmergencyDigest>,
    stored: Option<EmergencyDigest>,
    file: Option<Part<Vec<u8>>>,
    recovery: Option<Part<[u8; 32]>>,
    recoveries: HashSet<[u8; 32]>,
    /// The most keys that were open at once.
    most_open: usize,
    totals: Totals,
}

#[derive(Default, Debug, Clone, Copy)]
struct Totals {
    made: u64,
    opened: u64,
    signed: u64,
    checked: u64,
    ended: u64,
    named: u64,
    expired: u64,
    resumed: u64,
    refused: u64,
}

impl Judge {
    fn new(world: World, keys: Service) -> Judge {
        assert_eq!(open_keys(), 3);
        Judge {
            world,
            keys,
            spare: true,
            tree: false,
            resumed: false,
            owner: None,
            since: 0,
            held: None,
            staged: None,
            seals: vec![(about(7), old_public())],
            left: None,
            stored: None,
            file: None,
            recovery: None,
            recoveries: HashSet::new(),
            most_open: 0,
            totals: Totals::default(),
        }
    }

    fn clear(&mut self) {
        self.owner = None;
        self.held = None;
        self.staged = None;
    }

    /// The service looks whether the machine was resumed.
    fn looks(&mut self) {
        if std::mem::take(&mut self.resumed) {
            self.totals.resumed += u64::from(self.held.is_some());
            self.clear();
            self.spare = false;
        }
    }

    fn expires(&mut self) {
        if self.owner.is_some() && self.world.see().now - self.since >= ROOT_LIFE {
            self.totals.expired += u64::from(self.held.is_some());
            self.clear();
        }
    }

    /// What comes before every root method.
    fn begins(&mut self, client: Client) -> Result<(), RootError> {
        self.expires();
        self.looks();
        match self.owner {
            Some(owner) if owner != client => Err(RootError::Busy),
            _ => Ok(()),
        }
    }

    /// Whether the entropy service still waits for a new seed. No question
    /// is asked so close to the end of that that it could go either way.
    fn paused(&self) -> bool {
        let mut sim = self.world.sim();
        if sim.paused_until.abs_diff(sim.now) < SECOND / 4 {
            sim.now += SECOND / 2;
        }
        sim.now < sim.paused_until
    }

    fn draws(&self) -> Result<(), RootError> {
        if self.paused() { Err(RESEED) } else { Ok(()) }
    }

    fn holds(&self) -> Result<&Held, RootError> {
        self.held.as_ref().ok_or(RootError::NoRoot)
    }

    /// Whether the staged file is what this recovery key opens, and whose it
    /// then is.
    fn staged_as(&self, right: bool) -> Result<&(AboutRoot, Public), RootError> {
        let empty = RootError::OutOfOrder { filled: 0 };
        let (file, recovery) = self.staged.as_ref().ok_or(empty)?;
        if !right || file.seal != recovery.seal {
            return Err(RootError::BadFile);
        }
        Ok(&self.seals[file.seal as usize])
    }

    fn is_ours(&self, staged: &(AboutRoot, Public)) -> bool {
        let held = self.held.as_ref();
        held.is_some_and(|h| h.about == staged.0 && h.public == staged.1)
    }

    fn holds_now(&mut self, client: Client, held: Held) {
        self.owner = Some(client);
        self.since = self.world.see().now;
        self.held = Some(held);
    }

    /// The octets that the client gives with the staged file.
    fn given(&self, right: bool) -> (u16, [u8; 32]) {
        let (len, mut recovery) = match &self.staged {
            Some((file, recovery)) => (file.octets.len(), recovery.octets),
            None => (2_879, [9; 32]),
        };
        recovery[3] ^= u8::from(!right);
        (len as u16, recovery)
    }

    // Each of these foretells what a method does, and calls it.

    fn make(&mut self, client: Client, generation: u32) {
        let about = about(generation);
        let want = self.begins(client).and_then(|()| match &self.held {
            Some(h) if h.made && h.about == about => Ok(false),
            Some(_) => Err(RootError::Busy),
            None if !self.spare => Err(RootError::NoSpare),
            None => self.draws().map(|()| true),
        });
        let got = make(&mut self.keys, client, generation);
        if let Ok(public) = &got {
            assert_emergency(&mut self.keys, client, public);
        }
        assert_eq!(got.as_ref().map(|_| ()), want.as_ref().map(|_| ()));
        match (got, want) {
            (Ok(public), Ok(true)) => {
                self.spare = false;
                self.totals.made += 1;
                self.holds_now(
                    client,
                    Held {
                        about,
                        public,
                        made: true,
                        saved: false,
                        sealed: None,
                        signatures: 0,
                    },
                );
            }
            (Ok(public), _) => assert_eq!(public, self.held.as_ref().unwrap().public),
            _ => self.totals.refused += 1,
        }
    }

    /// Puts the file that the client has, or the old one.
    fn fill(&mut self, client: Client, own: bool) {
        let want = self.begins(client);
        let (file, recovery) = match (&self.file, own) {
            (Some(file), true) => {
                // Without its recovery key it comes with a wrong one.
                let none = Part {
                    seal: u64::MAX,
                    octets: [8; 32],
                };
                (file.clone(), self.recovery.clone().unwrap_or(none))
            }
            _ => {
                let old = old_file();
                let file = Part {
                    seal: 0,
                    octets: old.file,
                };
                let recovery = Part {
                    seal: 0,
                    octets: old.recovery,
                };
                (file, recovery)
            }
        };
        assert_eq!(fill(&mut self.keys, client, &file.octets), want);
        if want.is_ok() {
            if self.owner.is_none() {
                self.owner = Some(client);
                self.since = self.world.see().now;
            }
            self.staged = Some((file, recovery));
        }
    }

    fn open(&mut self, client: Client, right: bool) {
        let want = self.begins(client).and_then(|()| {
            let staged = self.staged_as(right)?;
            match &self.held {
                Some(_) if self.is_ours(staged) => Ok((staged.clone(), false)),
                Some(_) => Err(RootError::Busy),
                None => self.draws().map(|()| (staged.clone(), true)),
            }
        });
        let (len, recovery) = self.given(right);
        let got = self.keys.open_root(client, len, &recovery);
        assert_eq!(got.map(Public::of), want.clone().map(|w| w.0.1));
        match want {
            Ok(((about, public), true)) => {
                self.totals.opened += 1;
                self.holds_now(
                    client,
                    Held {
                        about,
                        public,
                        made: false,
                        saved: true,
                        sealed: None,
                        signatures: 0,
                    },
                );
            }
            Ok(_) => {}
            Err(_) => self.totals.refused += 1,
        }
    }

    fn sign(&mut self, client: Client) {
        let want = self.begins(client).and_then(|()| {
            if self.holds()?.signatures == 16 {
                return Err(RootError::UsedUp);
            }
            self.draws()
        });
        let got = self.keys.sign_with_root(client, &DIGEST);
        assert_eq!(got.as_ref().map(|_| ()), want.as_ref().map(|_| ()));
        if let Ok(signature) = got {
            let held = self.held.as_mut().unwrap();
            held.signatures += 1;
            assert!(cheap_verify(&held.public.root, b"", &DIGEST, &signature).is_some());
            self.totals.signed += 1;
        }
    }

    fn seal(&mut self, client: Client) {
        let want = self.begins(client).and_then(|()| {
            if !self.holds()?.made {
                return Err(RootError::AlreadySaved);
            }
            self.draws()
        });
        assert_eq!(self.keys.seal_root(client), want);
        if want.is_ok() {
            let held = self.held.as_mut().unwrap();
            held.sealed = Some(self.seals.len() as u64);
            held.saved = false;
            self.seals.push((held.about, held.public.clone()));
        }
    }

    fn last_seal(&self) -> Result<u64, RootError> {
        self.holds()?.sealed.ok_or(RootError::NotSealed)
    }

    fn sealed(&mut self, client: Client) {
        let want = self.begins(client).and_then(|()| self.last_seal());
        let got = self.keys.sealed_root(client).map(<[u8]>::to_vec);
        assert_eq!(got.as_ref().map(|_| ()), want.as_ref().map(|_| ()));
        if let (Ok(octets), Ok(seal)) = (got, want) {
            let part = Part { seal, octets };
            let again = self.file.as_ref().filter(|f| f.seal == seal);
            assert!(again.is_none_or(|f| *f == part), "one seal, one file");
            self.file = Some(part);
        }
    }

    fn recovery(&mut self, client: Client) {
        let want = self
            .begins(client)
            .and_then(|()| self.last_seal())
            .and_then(|seal| self.draws().map(|()| seal));
        let got = self.keys.root_recovery(client).copied();
        assert_eq!(got.map(|_| ()), want.map(|_| ()));
        if let (Ok(octets), Ok(seal)) = (got, want) {
            let part = Part { seal, octets };
            match self.recovery.as_ref().filter(|r| r.seal == seal) {
                Some(before) => assert!(*before == part, "one seal, one recovery key"),
                None => assert!(self.recoveries.insert(octets), "a new one each time"),
            }
            assert!(octets != [0; 32]);
            self.recovery = Some(part);
        }
    }

    fn check(&mut self, client: Client, right: bool) {
        let want = self.begins(client).and_then(|()| {
            let held = self.holds()?;
            if !held.saved && held.sealed.is_none() {
                return Err(RootError::NotSealed);
            }
            if self.is_ours(self.staged_as(right)?) {
                Ok(())
            } else {
                Err(RootError::BadFile)
            }
        });
        let (len, recovery) = self.given(right);
        assert_eq!(self.keys.check_root(client, len, &recovery), want);
        if want.is_ok() {
            let held = self.held.as_mut().unwrap();
            held.saved = true;
            held.sealed = None;
            self.totals.checked += 1;
        }
    }

    fn end(&mut self, client: Client) {
        let want = match (self.begins(client), &self.held) {
            (Err(e), _) => Err(e),
            (_, Some(held)) if !held.saved => Err(RootError::Unchecked),
            _ => Ok(()),
        };
        assert_eq!(self.keys.end_root(client), want);
        if want.is_ok() {
            self.totals.ended += u64::from(self.held.is_some());
            // Nothing else that ends a session leaves one.
            if let Some(held) = &self.held {
                self.left = Some(held.public.emergency);
            }
            self.clear();
        }
    }

    /// With the emergency key that is there, if any, or with one that nobody
    /// has.
    fn certify(&mut self, right: bool) {
        let digest = if right {
            self.left.or(self.stored)
        } else {
            Some([0x55; 32])
        };
        let not_now = |waits_for| Err(ManageError::NotNow(waits_for));
        let want = if self.held.is_some() {
            not_now(WaitsFor::RootKey)
        } else if !right {
            Err(ManageError::NoEmergency)
        } else if self.resumed || self.paused() {
            self.looks();
            not_now(WaitsFor::Reseed)
        } else {
            Ok(())
        };
        let got = self
            .keys
            .certify_node(REALM, NOW, digest.as_ref(), Which::Operational);
        assert_eq!(got.map(|_| ()), want);
        if want.is_ok() {
            self.totals.named += u64::from(digest != self.stored);
            self.stored = digest;
        }
    }

    fn create(&mut self) {
        self.looks();
        let want = if self.tree {
            Err(None)
        } else if !self.spare {
            Err(Some(ManageError::NoSpare))
        } else if self.paused() {
            Err(Some(ManageError::NotNow(WaitsFor::Reseed)))
        } else {
            Ok(())
        };
        let got = self.keys.create(Purpose::Tree).map(|_| ());
        match (got, want) {
            (Err(ManageError::Exists(_)), Err(None)) => {}
            (got, want) => assert_eq!(got.map_err(Some), want),
        }
        if want.is_ok() {
            self.tree = true;
            self.spare = false;
        }
    }

    fn leave(&mut self, client: Client) {
        self.keys.root_client_left(client);
        if self.owner == Some(client) {
            self.clear();
        }
    }

    /// The service does its own work for a while.
    fn turns(&mut self, n: u64) {
        for _ in 0..n {
            self.expires();
            self.looks();
            turn(&mut self.keys);
        }
        self.spare = self.keys.status().spare;
    }

    fn does(&mut self, thing: Thing, client: Client, right: bool) {
        match thing {
            Make => self.make(client, 1),
            Fill => self.fill(client, right),
            Open => self.open(client, right),
            Sign => self.sign(client),
            Seal => self.seal(client),
            Sealed => self.sealed(client),
            Recovery => self.recovery(client),
            Check => self.check(client, right),
            End => self.end(client),
            Certify => self.certify(right),
            Create => self.create(),
            Resume => {
                self.world.sim().resume();
                self.resumed = true;
            }
            Leave => self.leave(client),
        }
        self.holds_what_it_must();
    }

    /// Exactly the keys that must be open are, and there never were six.
    fn holds_what_it_must(&mut self) {
        let root = usize::from(self.held.is_some());
        assert_eq!(open_keys(), 3 + usize::from(self.tree) + root);
        self.most_open = self.most_open.max(most_open_keys());
        assert!(self.most_open <= 5, "too many open keys");
        assert_eq!(self.keys.root_client(), self.owner);
        let status = self.keys.status();
        assert_eq!(status.root_key, self.held.is_some());
        assert_eq!(status.realm.unwrap().as_str(), REALM);
        assert_eq!(status.emergency, self.stored);
        assert_eq!(status.phase, Phase::Serving);
    }

    /// The next thing of a client that wants to get to the end.
    fn sensible(&self, rng: &mut Rng) -> (Thing, bool) {
        let file = self.file.as_ref().map(|f| f.seal);
        let staged = self.staged.as_ref().map(|(file, _)| file.seal);
        let thing = match &self.held {
            None if self.spare && rng.percent(60) => Make,
            None if self.staged.is_none() => return (Fill, rng.percent(50)),
            None => Open,
            Some(h) if h.saved => [Sign, End][rng.below(2) as usize],
            Some(h) if h.sealed.is_none() => Seal,
            Some(h) if file != h.sealed => Sealed,
            Some(h) if self.recovery.as_ref().map(|r| r.seal) != h.sealed => Recovery,
            Some(h) if staged != h.sealed => Fill,
            Some(_) => Check,
        };
        (thing, true)
    }
}

/// A run's service comes from one disk, so that each takes little time.
struct Start {
    disk: Disk,
}

impl Start {
    fn new() -> Start {
        let (world, keys) = ready(70);
        drop(keys);
        let disk = world.see().disk.clone();
        Start { disk }
    }

    fn judge(&self, seed: u64) -> Judge {
        let world = World::new(seed);
        world.sim().disk = self.disk.clone();
        let mut keys = world.start(true);
        settle(&mut keys);
        most_open_keys();
        Judge::new(world, keys)
    }
}

/// Runs `f`, and says what it was if it fails.
fn named(what: impl FnOnce() -> String, f: impl FnOnce()) {
    if let Err(e) = catch_unwind(AssertUnwindSafe(f)) {
        eprintln!("in {}", what());
        resume_unwind(e);
    }
}

/// Every order of four of the 13 things, 28,561, after `before`.
fn every_order_after(before: &[Thing]) {
    let (start, began) = (Start::new(), Instant::now());
    let (mut runs, mut most_open) = (0, 0);
    for n in 0..13u32.pow(4) {
        assert!(began.elapsed().as_secs() < 600, "too long");
        let things = [0, 1, 2, 3].map(|at| THINGS[(n / 13u32.pow(at) % 13) as usize]);
        named(
            || format!("{things:?} after {before:?}"),
            || {
                let mut judge = start.judge(1);
                for thing in before.iter().chain(&things) {
                    judge.does(*thing, US, true);
                }
                most_open = most_open.max(judge.most_open);
            },
        );
        runs += 1;
    }
    assert_eq!(runs, 28_561);
    assert_eq!(most_open, if before.is_empty() { 5 } else { 4 });
    println!("{runs} orders after {before:?} in {:?}", began.elapsed());
}

#[test]
fn every_order_of_four() {
    every_order_after(&[]);
}

/// The same with a key that is made, saved and staged, so that a check, an
/// end and what follows them are in reach.
#[test]
fn every_order_of_four_after_a_seal() {
    every_order_after(&[Make, Seal, Sealed, Recovery, Fill]);
}

/// 500 runs of 40 things, with a second client, wrong keys, the service's own
/// work and hours that pass. `KEYS_RUNS_SCALE` makes them more, and
/// `KEYS_ROOT_SEED` runs one.
#[test]
fn seeded_sessions() {
    const RUNS: u64 = 500;
    let start = Start::new();
    let mut totals = Totals::default();
    let one = std::env::var("KEYS_ROOT_SEED").ok();
    let one = one.map(|seed| seed.parse::<u64>().unwrap());
    let seeds = one.map_or(0..runs(RUNS), |seed| seed..seed + 1);
    let (began, count) = (Instant::now(), seeds.end - seeds.start);
    let most = 300 * count.div_ceil(RUNS);
    for seed in seeds {
        assert!(began.elapsed().as_secs() < most, "too long");
        named(
            || format!("KEYS_ROOT_SEED={seed}"),
            || {
                let mut rng = Rng::new(seed);
                let mut judge = start.judge(seed);
                for _ in 0..40 {
                    match rng.below(100) {
                        0..55 => {
                            let (thing, right) = judge.sensible(&mut rng);
                            judge.does(thing, US, right);
                        }
                        55..80 => {
                            let thing = THINGS[rng.below(13) as usize];
                            let client = if rng.percent(20) { THEM } else { US };
                            judge.does(thing, client, rng.percent(80));
                        }
                        80..97 => judge.turns(rng.below(4)),
                        _ => judge.world.sim().now += HOUR + rng.below(2) * HOUR,
                    }
                    judge.holds_what_it_must();
                }
                let t = judge.totals;
                totals.made += t.made;
                totals.opened += t.opened;
                totals.signed += t.signed;
                totals.checked += t.checked;
                totals.ended += t.ended;
                totals.named += t.named;
                totals.expired += t.expired;
                totals.resumed += t.resumed;
                totals.refused += t.refused;
            },
        );
    }
    println!("{count} runs in {:?}: {totals:?}", began.elapsed());
    if one.is_none() {
        // They reached what they are for.
        assert!(totals.made > count, "{totals:?}");
        assert!(totals.opened > count, "{totals:?}");
        assert!(totals.signed > count, "{totals:?}");
        assert!(totals.checked > count / 2, "{totals:?}");
        assert!(totals.ended > count / 2, "{totals:?}");
        assert!(totals.named > count / 20, "{totals:?}");
        assert!(totals.expired > count / 20, "{totals:?}");
        assert!(totals.resumed > count / 10, "{totals:?}");
        assert!(totals.refused > count, "{totals:?}");
    }
}
