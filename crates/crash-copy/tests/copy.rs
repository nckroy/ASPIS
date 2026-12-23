// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One copy: what comes out is what `aspis-core-dump` writes into a plain
//! buffer, whatever its size and wherever its last note lies, and nothing that
//! was changed is opened.

mod common;

use aspis_core_dump::{PAGE, SliceSink, write};
use aspis_crash_copy::derive::{Moment, Secrets};
use aspis_crash_copy::page::{self, PageError};
use aspis_crash_copy::types::{KeyKind, SealedKey};
use aspis_crash_copy::{
    CORE_LIMIT, CopyError, Failed, Name, OpenError, PIECE, PIECES, Place, RUNS, SEALED, Spare,
    copy, open,
};
use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_crypto::hash::sha3_256;
use aspis_crypto::xwing::{XWingPublicKey, XWingSecretKey};
use aspis_seal::{Salt, SealCost, UnlockKey, crash};
use common::cores::{Fixture, generated, minimal, two_threads};
use common::{
    BOTH, MORE, Memory, RANDOM, about, copied, copy_to, large, opened, recipients, room, secret,
    spare, try_open, with_pages,
};
use idl_rt::view::{Bytes, Seq};

const ADMINISTRATOR: KeyKind = KeyKind::Administrator;
const EMERGENCY: KeyKind = KeyKind::Emergency;

/// The core file as it is without any of this crate.
fn plain(server: &Fixture) -> Vec<u8> {
    let mut out = vec![0xEE; CORE_LIMIT as usize];
    let mut runs = vec![aspis_core_dump::Run::EMPTY; RUNS];
    let written = write(
        &mut server.clone(),
        &mut SliceSink(&mut out),
        CORE_LIMIT,
        &mut runs,
    );
    out.truncate(written.unwrap().size as usize);
    out
}

/// Copies a server, opens the copy and compares. Gives the core's length.
fn round_trip(mut server: Fixture, what: &str) -> usize {
    let want = plain(&server);
    let (mut memory, done) = copied(&mut server, &[ADMINISTRATOR]);
    assert_eq!(done.core.size, want.len() as u64);
    assert_eq!(usize::from(done.pieces), want.len().div_ceil(PIECE));
    assert!(opened(&mut memory, ADMINISTRATOR) == want, "{what}");
    want.len()
}

/// A server whose notes end `more` octets, a multiple of 4, behind 60 threads'
/// worth, and with `pages` of memory.
fn long_notes(more: usize, pages: u64) -> Fixture {
    let mut server = with_pages(pages);
    if pages == 0 {
        server.resident.clear();
    }
    let one = server.threads[0].clone();
    server.threads = (0..60)
        .map(|join| {
            let mut thread = one.clone();
            thread.join = join;
            thread
        })
        .collect();
    server.id = Some(vec![b'x'; more]);
    server
}

/// The last note, 172 octets, at every place about a piece's edge that it can
/// have, with memory behind it and with nothing. Without memory the file ends
/// with it, so this is every size about an edge too.
#[test]
fn the_last_note_lies_across_a_pieces_edge() {
    for pages in [0, 1, 20] {
        // The notes of the shortest one end before the edge.
        let first = |more| {
            let core = plain(&long_notes(more, pages));
            // The note's own type, in little-endian octets.
            let kind = 0x4153_0004u32.to_le_bytes();
            let at = core.windows(4).rposition(|w| w == kind).unwrap();
            at - 8
        };
        let start = first(0);
        let most = PIECE + 8 - start;
        assert!(start < PIECE - 200 && most < 8 << 10, "{start}");
        let from = most.next_multiple_of(4) - 212;
        let (mut across, mut ends) = (0, 0);
        for more in (from..=most.next_multiple_of(4)).step_by(4) {
            let at = first(more);
            across += usize::from(at < PIECE && at + 172 > PIECE);
            let size = round_trip(long_notes(more, pages), &format!("{pages} pages, {more}"));
            ends += usize::from(size == PIECE);
        }
        assert!(across > 40, "{across}");
        assert_eq!(ends, usize::from(pages == 0));
    }
}

/// Sizes about the edges of the first pieces, by whole pages.
#[test]
fn sizes_about_a_pieces_edge() {
    let mut exact = 0;
    for pages in 0..=40 {
        let size = round_trip(with_pages(pages), &format!("{pages}"));
        exact += usize::from(size.is_multiple_of(PIECE));
    }
    assert!(exact >= 2);
    round_trip(minimal(), "minimal");
    round_trip(large(), "large");
}

/// `aspis-core-dump`'s own servers from a seed.
#[test]
fn generated_servers() {
    for seed in 0..300 {
        let mut server = generated(seed);
        // Its own limit and table of runs aren't this crate's.
        server.asked.clear();
        round_trip(server, &format!("seed {seed}"));
    }
}

/// More memory than a copy holds: 127 pieces at most, the crashed thread's
/// stack first, and the head says what is missing.
#[test]
fn the_longest_copy() {
    let mut server = with_pages(2200);
    let want = plain(&server);
    let (mut memory, done) = copied(&mut server, &BOTH);
    assert_eq!(usize::from(done.pieces), PIECES);
    assert!(done.core.left_out > 100 && done.core.size > CORE_LIMIT - PAGE as u64);
    let head = memory.page();
    let head = page::read(&head).unwrap().unwrap();
    assert_eq!(head.pages_left_out, done.core.left_out);
    assert_eq!(u64::from(head.core_length), done.core.size);
    assert!(opened(&mut memory, EMERGENCY) == want);
}

/// The memory can't be read any more, from any page on.
#[test]
fn reads_that_fail_from_any_page_on() {
    let pages: Vec<u64> = large().resident.iter().copied().collect();
    for from in 0..pages.len() {
        let mut server = large();
        server.evicted = pages[from..].iter().copied().collect();
        let want = plain(&server);
        let (mut memory, done) = copied(&mut server, &[EMERGENCY]);
        assert_eq!(done.core.holes, (pages.len() - from) as u64);
        let head = memory.page();
        assert_eq!(page::read(&head).unwrap().unwrap().holes, done.core.holes);
        assert!(opened(&mut memory, EMERGENCY) == want, "from {from}");
    }
}

/// The medium fails at each access in turn, for good or at that one alone. The
/// random octets and the buffers are gone all the same. If the medium works
/// again, there is no head: the place was cleared.
#[test]
fn a_medium_that_fails() {
    // The head's clearing, three pieces, a flush after each, the hash's reads
    // and the head.
    const ACCESSES: usize = 2 + 3 + 1 + 3 + 2;
    for (works, once) in (0..=ACCESSES).flat_map(|n| [(n, false), (n, true)]) {
        let what = format!("{works} accesses work, once: {once}");
        let mut memory = Memory {
            left: Some(works),
            once,
            ..Memory::default()
        };
        // An older copy's head, or the like.
        memory.set(0, &[0xAB; PAGE]);
        let (mut spare, mut room) = (spare(), room());
        let done = copy(
            &mut large(),
            &mut Place::first(&mut memory),
            &about("one"),
            &recipients(&BOTH),
            (1, 1),
            &mut spare,
            &mut room,
        );
        assert!(spare.is_clear() && room.is_clear(), "{what}");
        let head = memory.page();
        if works == ACCESSES {
            assert!(done.is_ok() && page::read(&head).unwrap().is_some());
            continue;
        }
        assert_eq!(done, Err(CopyError::Medium), "{what}");
        if once {
            assert!(head == [0; PAGE], "{what}");
        } else if memory.log.len() < 5 {
            assert!(head == [0; PAGE] || head == [0xAB; PAGE], "{what}");
        } else {
            // The last write is the head's. Only the flush behind it failed,
            // and then the clearing.
            assert!(page::read(&head).unwrap().is_some(), "{what}");
            assert_eq!(memory.flushes.len(), 2);
        }
    }
}

/// If nothing can be encrypted to one of two public keys, there is no copy:
/// one that opens in one way only would say nothing of the other's loss.
#[test]
fn a_public_key_that_cannot_be_used() {
    for bad in BOTH {
        let mut octets = secret(bad).public_key().to_bytes();
        // The X25519 half: with zeros every shared secret is zeros.
        octets[1184..].fill(0);
        let key = Some(XWingPublicKey::from_bytes(&octets).unwrap());
        let mut to = recipients(&BOTH);
        match bad {
            ADMINISTRATOR => to.administrator = key,
            EMERGENCY => to.emergency = key,
        }
        let mut memory = Memory::default();
        memory.set(0, &[0xAB; PAGE]);
        let (mut spare, mut room) = (spare(), room());
        let done = copy(
            &mut two_threads(),
            &mut Place::first(&mut memory),
            &about("one"),
            &to,
            (1, 1),
            &mut spare,
            &mut room,
        );
        assert_eq!(done, Err(CopyError::BadKey(bad)));
        assert_eq!(memory.page(), [0; PAGE], "{bad:?}");
        assert!(spare.is_clear() && room.is_clear());
    }
}

/// What is wrong from the start leaves the place as it was.
#[test]
fn refused_before_anything_is_touched() {
    let try_with = |spare: &mut Spare, kinds: &[KeyKind], sequence| {
        let mut memory = Memory::default();
        memory.set(0, &[0xAB; PAGE]);
        let done = copy(
            &mut two_threads(),
            &mut Place::first(&mut memory),
            &about("one"),
            &recipients(kinds),
            (sequence, 1),
            spare,
            &mut room(),
        );
        assert!(spare.is_clear() && memory.log.is_empty());
        done.unwrap_err()
    };
    let none = &mut Spare::empty();
    assert_eq!(try_with(none, &BOTH, 1), CopyError::NoRandom);
    assert_eq!(try_with(&mut spare(), &[], 1), CopyError::NoKey);
    assert_eq!(try_with(&mut spare(), &BOTH, 0), CopyError::Sequence);
    assert_eq!(try_with(&mut spare(), &BOTH, 1 << 63), CopyError::Sequence);
}

/// A server that `aspis-core-dump` refuses: no copy, and no head.
#[test]
fn a_server_that_cannot_be_written() {
    let mut server = two_threads();
    server.mappings.swap(0, 1);
    let mut memory = Memory::default();
    memory.set(0, &[0xAB; PAGE]);
    let done = copy_to(&mut memory, &mut server, &BOTH);
    let why = aspis_core_dump::Error::Mappings;
    assert_eq!(done, Err(CopyError::Core(why)));
    assert_eq!(memory.page(), [0; PAGE]);
}

/// Puts the page's own hash right again.
fn hashed(mut page: [u8; PAGE]) -> [u8; PAGE] {
    let hash = sha3_256(&page[..PAGE - 32]);
    page[PAGE - 32..].copy_from_slice(&hash);
    page
}

/// Every octet of the head's page, changed: refused. And so it is if whoever
/// changed it also put the page's hash right. Only two things can be changed
/// then: the 48 octets that hold the copy's key for the *other* key pair, which
/// are nothing to this one, and the number in the disk's order, which is the
/// disk's and not the copy's.
#[test]
fn every_octet_of_the_head_changed() {
    let (mut memory, _) = copied(&mut two_threads(), &BOTH);
    let good = memory.page();
    let keys = BOTH.map(|kind| (kind, secret(kind)));
    let head = u32::from_be_bytes(good[..4].try_into().unwrap()) as usize;
    // Each pair's `wrapped`: the emergency key's lies before the body's hash,
    // and a kind, a ciphertext and a length before that lies the other's.
    let last = 4 + head - 32;
    let first = last - 48 - 4 - 1120 - 1;
    let wrapped = [first - 48..first, last - 48..last];
    let mut refused = std::collections::BTreeMap::new();
    for at in 0..PAGE {
        let mut bad = good;
        bad[at] ^= 1 << (at % 8);
        assert_eq!(page::read(&bad), Err(PageError::Damaged), "{at}");
        if at >= PAGE - 32 {
            continue;
        }
        let bad = hashed(bad);
        memory.set(0, &bad);
        for ((kind, secret), other) in keys.iter().zip(wrapped.iter().rev()) {
            let (out, done) = try_open(&mut memory, *kind, secret);
            if other.contains(&at) || (PAGE - 40..PAGE - 32).contains(&at) {
                assert_eq!(done, Ok(36_864), "{at}");
                continue;
            }
            let why = done.expect_err(&format!("octet {at}"));
            assert_eq!(out, [], "{at}");
            *refused.entry(format!("{why:?}")).or_insert(0) += 1;
            if at >= 4 + head {
                assert_eq!(why, OpenError::Head(PageError::Damaged));
            }
        }
    }
    // It isn't one check that finds them all.
    assert!(refused["Refused"] > 2 * 2 * 1120, "{refused:?}");
    for why in ["Body", "Head(Method(65))", "Head(Format(33))"] {
        assert!(refused.contains_key(why), "{why}: {refused:?}");
    }
    memory.set(0, &good);
    for (kind, secret) in &keys {
        assert!(try_open(&mut memory, *kind, secret).1.is_ok());
    }
}

/// Where piece `n` of `large`'s copy lies, and how long it is.
fn piece(n: usize) -> (u64, usize) {
    let left = plain(&large()).len() - n * PIECE;
    ((PAGE + n * SEALED) as u64, left.min(PIECE) + 16)
}

/// Every way to change the body that leaves its hash in the head wrong.
#[test]
fn the_body_changed() {
    let (memory, _) = copied(&mut large(), &BOTH);
    let refused = |memory: &mut Memory, what: &str| {
        let (out, done) = try_open(memory, ADMINISTRATOR, &secret(ADMINISTRATOR));
        assert_eq!((out, done), (Vec::new(), Err(OpenError::Body)), "{what}");
    };
    for n in 0..3 {
        let (at, len) = piece(n);
        for offset in [0, 1, len / 2, len - 17, len - 16, len - 1] {
            let mut changed = memory.clone();
            let mut octet = changed.octets(at + offset as u64, 1);
            octet[0] ^= 0x10;
            changed.set(at + offset as u64, &octet);
            refused(&mut changed, &format!("piece {n}, octet {offset}"));
        }
        let mut lost = memory.clone();
        lost.set(at, &vec![0; len]);
        refused(&mut lost, &format!("piece {n} not written"));
    }
}

/// Makes the head right for a changed body, as only somebody can who knows the
/// copy's key: the hash, the lengths, and the wraps.
fn put_right(memory: &mut Memory, body: &[u8], pieces: u16) {
    let secrets = Secrets::draw(
        &RANDOM,
        &Moment {
            server: &Name::new("storage-server").unwrap(),
            run: 3,
            sequence: 7,
            clock: 0x01_2345_6789,
        },
    );
    let key: &[u8; 32] = secrets.octets().first_chunk().unwrap();
    memory.set(PAGE as u64, body);
    let page = memory.page();
    let mut head = page::read(&page).unwrap().unwrap();
    head.pieces = pieces;
    head.body_length = body.len() as u32;
    head.core_length = (body.len() - 16 * usize::from(pieces)) as u32;
    let hash = sha3_256(body);
    head.body_hash = idl_rt::view::Array(Seq::Slice(&hash));
    let mut bare = [0; PAGE];
    let bare = page::associated_data(&head, &mut bare).unwrap();
    let old: Vec<SealedKey<'_>> = head.keys.iter().collect();
    let wrapped: Vec<Vec<u8>> = old
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            // X-Wing's secret from the sender's side.
            let randomness = secrets.octets()[32 + 64 * i..][..64].try_into().unwrap();
            let public = secret(entry.kind).public_key();
            let (_, shared) = public.encapsulate(randomness).unwrap();
            let mut input = b"aspis-crash1-wrp".to_vec();
            input.push(entry.kind.value());
            input.extend(shared.as_bytes());
            let mut out = vec![0; 48];
            ChaCha20Poly1305Key::from_bytes(&sha3_256(&input))
                .seal(&[0; 12], bare, key, &mut out)
                .unwrap();
            out
        })
        .collect();
    let keys: Vec<SealedKey<'_>> = old
        .into_iter()
        .zip(&wrapped)
        .map(|(entry, wrapped)| SealedKey {
            wrapped: Bytes::Borrowed(wrapped),
            ..entry
        })
        .collect();
    head.keys = Seq::Slice(&keys);
    let mut page = [0; PAGE];
    page::write(&head, &mut page).unwrap();
    memory.set(0, &page);
}

/// The pieces hold together by themselves too: with the hash, the lengths and
/// the wraps made right for it, a body whose pieces were changed, swapped,
/// dropped or doubled is refused at the first wrong piece.
#[test]
fn pieces_changed_swapped_dropped_or_doubled() {
    let (memory, _) = copied(&mut large(), &BOTH);
    let core = plain(&large());
    let part = |n| {
        let (at, len) = piece(n);
        memory.octets(at, len)
    };
    let [a, b, c] = [part(0), part(1), part(2)];
    // The control: nothing changed.
    let mut same = memory.clone();
    put_right(&mut same, &[&a[..], &b, &c].concat(), 3);
    assert!(same.page() == memory.page());
    assert!(opened(&mut same, EMERGENCY) == core);

    let mut changed = b.clone();
    changed[77] ^= 1;
    let mut short = c.clone();
    short.remove(0);
    let full_last = c.len() == SEALED;
    assert!(!full_last);
    let cases: [(&str, Vec<&[u8]>, u16); 10] = [
        ("the second changed", vec![&a, &changed, &c], 1),
        ("the last changed", vec![&a, &b, &short], 2),
        ("two swapped", vec![&b, &a, &c], 0),
        ("the first dropped", vec![&b, &c], 0),
        ("the second dropped", vec![&a, &c], 1),
        ("the last dropped", vec![&a, &b], 1),
        ("the last two dropped", vec![&a], 0),
        ("the first doubled", vec![&a, &a, &b, &c], 1),
        ("the second doubled", vec![&a, &b, &b, &c], 2),
        ("the first behind the last", vec![&a, &b, &a], 2),
    ];
    for (what, parts, wrong) in cases {
        let mut changed = memory.clone();
        put_right(&mut changed, &parts.concat(), parts.len() as u16);
        for kind in BOTH {
            let (out, done) = try_open(&mut changed, kind, &secret(kind));
            assert_eq!(done, Err(OpenError::Piece(wrong)), "{what}");
            // Only pieces that were checked came out.
            assert!(out == core[..usize::from(wrong) * PIECE], "{what}");
        }
    }
}

#[test]
fn a_wrong_key() {
    let (mut memory, _) = copied(&mut two_threads(), &BOTH);
    let refused = Err(OpenError::Refused);
    let strange = XWingSecretKey::from_bytes(&[9; 32]).unwrap();
    for kind in BOTH {
        assert_eq!(try_open(&mut memory, kind, &strange).1, refused);
    }
    // Each pair's key under the other's name.
    assert_eq!(
        try_open(&mut memory, ADMINISTRATOR, &secret(EMERGENCY)).1,
        refused
    );
    assert_eq!(
        try_open(&mut memory, EMERGENCY, &secret(ADMINISTRATOR)).1,
        refused
    );
    // A copy for one alone says that there is nothing for the other.
    for (has, asked) in [(ADMINISTRATOR, EMERGENCY), (EMERGENCY, ADMINISTRATOR)] {
        let (mut memory, _) = copied(&mut two_threads(), &[has]);
        let done = try_open(&mut memory, asked, &secret(asked)).1;
        assert_eq!(done, Err(OpenError::NoSuchKey));
        assert_eq!(opened(&mut memory, has).len(), 36_864);
    }
}

/// The administrator's pair, from the passphrase on: the right one with the
/// salt in the head opens the copy, and with another salt it doesn't.
#[test]
fn the_passphrase_and_its_salt() {
    let pair = |passphrase: &[u8], salt| {
        let cost = SealCost::check(64 << 10, 1).unwrap();
        let salt = Salt::new(salt).unwrap();
        let mut memory = cost.reserve().unwrap();
        UnlockKey::derive(passphrase, &salt, cost, &mut memory).unwrap()
    };
    let mut to = recipients(&[]);
    to.administrator = Some(crash::public_key(&pair(b"the passphrase", to.salt)).unwrap());
    let mut memory = Memory::default();
    copy(
        &mut two_threads(),
        &mut Place::first(&mut memory),
        &about("one"),
        &to,
        (1, 1),
        &mut spare(),
        &mut room(),
    )
    .unwrap();
    let page = memory.page();
    let salt = page::read(&page).unwrap().unwrap().salt;
    let salt: Vec<u8> = salt.iter().collect();
    let salt: [u8; 16] = salt.try_into().unwrap();
    let mut with = |passphrase: &[u8], salt| {
        let secret = crash::secret_key(&pair(passphrase, salt)).unwrap();
        try_open(&mut memory, ADMINISTRATOR, &secret).1
    };
    assert_eq!(with(b"the passphrase", salt), Ok(36_864));
    assert_eq!(with(b"another", salt), Err(OpenError::Refused));
    assert_eq!(with(b"the passphrase", [1; 16]), Err(OpenError::Refused));
}

#[test]
fn heads_that_are_not_ones() {
    let (mut memory, _) = copied(&mut two_threads(), &BOTH);
    let good = memory.page();
    let mut with = |page: [u8; PAGE]| {
        memory.set(0, &page);
        try_open(&mut memory, ADMINISTRATOR, &secret(ADMINISTRATOR)).1
    };
    assert_eq!(with([0; PAGE]), Err(OpenError::Empty));
    let changed = |at: usize, octets: &[u8]| {
        let mut page = good;
        page[at..at + octets.len()].copy_from_slice(octets);
        hashed(page)
    };
    let head = |e| Err(OpenError::Head(e));
    // The format comes before the method, and both before all else.
    assert_eq!(with(changed(4, &[0, 2])), head(PageError::Format(2)));
    assert_eq!(
        with(changed(4, &[9, 9, 9])),
        head(PageError::Format(0x0909))
    );
    assert_eq!(with(changed(6, &[2])), head(PageError::Method(2)));
    // A sequence number of 2^63, and none.
    assert_eq!(with(changed(7, &[0x80])), head(PageError::Damaged));
    assert_eq!(with(changed(7, &[0; 8])), head(PageError::Damaged));
    // A length past the page's room, and of nothing.
    for length in [0u32, 2, 4053, 4061, u32::MAX] {
        let page = changed(0, &length.to_be_bytes());
        assert_eq!(with(page), head(PageError::Damaged), "{length}");
    }
    assert_eq!(with(good), Ok(36_864));
}

/// What `take` refuses ends the opening, and the buffer is cleared.
#[test]
fn a_file_that_cannot_be_written() {
    let (mut memory, _) = copied(&mut large(), &BOTH);
    let mut buffer = Box::new([0xEE; SEALED]);
    let mut calls = 0;
    let done = open(
        &mut Place::first(&mut memory),
        EMERGENCY,
        &secret(EMERGENCY),
        &mut buffer,
        &mut |_| {
            calls += 1;
            if calls == 2 { Err(Failed) } else { Ok(()) }
        },
    );
    assert_eq!((done, calls), (Err(OpenError::Medium), 2));
    assert!(buffer.iter().all(|o| *o == 0));
    assert_eq!(MORE % PAGE as u64, 0);
}

/// Nothing that is random or damaged makes the reader stop.
#[test]
fn pages_of_noise() {
    let mut state = 1u64;
    let mut noise = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as u8
    };
    let (mut memory, _) = copied(&mut two_threads(), &BOTH);
    let good = memory.page();
    for turn in 0..3000 {
        let mut page = good;
        for _ in 0..=turn % 7 {
            let at = usize::from(noise()) << 4 | usize::from(noise() & 15);
            page[at] = noise();
        }
        memory.set(0, &hashed(page));
        let _ = try_open(&mut memory, ADMINISTRATOR, &secret(ADMINISTRATOR));
    }
}
