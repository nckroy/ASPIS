// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The provider's stored object: what the ceremony makes, how a slot is read,
//! and what is refused. The rows are written here by the interface's binding,
//! and not by the library.

mod world;

use aspis_interfaces::aspis::people::v1::types::{self as stored, u1::Date};
use aspis_object_id::ObjectId;
use aspis_provider::{
    login::Refused,
    outside::Note,
    rows::{
        FIRST_PERSON, FIRST_UNKNOWN, OBJECT, PAD_SLOT, Rows, SLOT, SLOTS, Slot, first_contents,
    },
};
use aspis_seal::SealCost;
use idl_rt::{
    view::{Array, Seq, Unknown},
    wire::{EncodeCx, Writer},
};
use world::{BENS, MINUTE, NEW, PAD, Stand, World, ada, first_code, tree};

fn weak() -> SealCost {
    SealCost::weak_for_tests()
}

/// A slot with these octets as its record.
fn slot(encode: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    let mut octets = vec![0; SLOT];
    let mut writer = Writer::new(&mut octets[4..]);
    encode(&mut writer);
    let len = u32::try_from(writer.len()).unwrap();
    octets[..4].copy_from_slice(&len.to_be_bytes());
    octets
}

fn passphrase(memory_kib: u32, passes: u32) -> stored::StoredPassphrase<'static> {
    stored::StoredPassphrase {
        salt: Array(Seq::Slice(&[3; 16])),
        hash: Array(Seq::Slice(&[4; 32])),
        memory_kib,
        passes,
        unknown_: Unknown::default(),
    }
}

fn row(id: &ObjectId) -> stored::StoredPerson<'static> {
    stored::StoredPerson {
        format: 1,
        person: id.octets(),
        pending: false,
        credential: Some(stored::Credential::Passphrase(passphrase(64 << 10, 3))),
        code: Some(stored::StoredCode {
            hash: Array(Seq::Slice(&[5; 32])),
            by: Some(tree::person(9).octets()),
            made: Some(Date {
                seconds: 5,
                nanos: 0,
            }),
            ends: Some(Date {
                seconds: 6,
                nanos: 0,
            }),
            used: true,
            unknown_: Unknown::default(),
        }),
        wrong_tries: u32::MAX,
        told: 8,
        wait_tries: 7,
        turn: 9,
        unknown_: Unknown::default(),
    }
}

fn person_slot(row: &stored::StoredPerson<'_>) -> Vec<u8> {
    slot(|w| row.encode(w, &EncodeCx::ANY).unwrap())
}

fn reads(n: usize, octets: &[u8]) -> Slot {
    let read = Slot::read(n, octets, weak());
    // Whatever is taken is written in the same octets, and stays there.
    if let Some(write) = read.write(n) {
        assert_eq!(write.octets.as_slice(), octets);
        assert_eq!(write.slot, n);
    } else {
        assert_eq!(read, Slot::Damaged);
    }
    read
}

#[test]
fn the_first_contents_have_one_person_and_a_code_without_an_end() {
    let world = World::new(1);
    assert_eq!(world.store.len(), OBJECT);
    assert_eq!(OBJECT, 545 * 512);
    let people = world.people();
    let [(FIRST_PERSON, first)] = &people[..] else {
        panic!("{people:?}")
    };
    assert_eq!(first.person, ada().octets());
    assert!(first.credential.is_none() && !first.pending);
    let code = first.code.as_ref().unwrap();
    let hash: [u8; 32] = world::octets(&code.hash);
    assert_eq!(hash, first_code().hash(&ada()));
    assert_eq!(
        (code.by, code.ends.is_none(), code.used),
        (None, true, false)
    );
    assert_eq!((first.wrong_tries, first.told, first.turn), (0, 0, 1));
    assert_eq!(world.pad().codes, 1);
    let key: [u8; 32] = world::octets(&world.pad().key);
    assert_eq!((key, world.pad().wrong_tries), ([7; 32], 0));
    assert!(world.unknown().is_empty());
    // The code itself is nowhere in it.
    assert!(!world.store.windows(16).any(|w| w == [0xc0; 16]));

    let dated = first_contents(&ada(), &first_code(), Some(77), &[7; 32]).unwrap();
    let mut world = World::new(1);
    world.store = dated.to_vec();
    let row = world.person(&ada()).unwrap();
    let made = row.code.unwrap().made.unwrap();
    assert_eq!((made.seconds, made.nanos), (77, 0));
}

#[test]
fn a_key_that_nobody_drew_makes_no_object() {
    assert!(first_contents(&ada(), &first_code(), None, &[0; 32]).is_none());
}

#[test]
fn a_person_is_read_whole_and_written_the_same() {
    let id = tree::person(2);
    let octets = person_slot(&row(&id));
    let Slot::Person(person) = reads(FIRST_PERSON, &octets) else {
        panic!("not read")
    };
    assert_eq!((person.id, person.pending), (id, false));
    assert_eq!((person.wrong_tries, person.told), (u32::MAX, 8));
    assert_eq!((person.wait_tries, person.turn), (7, 9));
    let cost = person.passphrase.as_ref().unwrap().cost();
    assert_eq!((cost.memory_kib(), cost.passes()), (64 << 10, 3));
    let code = person.code.as_ref().unwrap();
    assert_eq!((code.by, code.used), (Some(tree::person(9)), true));
    assert_eq!((code.made, code.ends), (Some(5), Some(6)));
    assert!(person.can_log_in());
    // The last slot takes one too, and none beyond it.
    assert!(matches!(reads(SLOTS - 1, &octets), Slot::Person(_)));
    assert_eq!(Slot::read(SLOTS, &octets, weak()), Slot::Damaged);
}

#[test]
fn the_longest_person_fits() {
    let mut row = row(&tree::person(2));
    row.pending = true;
    row.credential = None;
    row.code.as_mut().unwrap().used = false;
    let long = person_slot(&row);
    assert!(matches!(reads(FIRST_PERSON, &long), Slot::Person(_)));
    let len = u32::from_be_bytes(long[..4].try_into().unwrap());
    assert!(len < 300, "{len}");
}

#[test]
fn a_record_in_another_kind_of_slot_is_damaged() {
    let person = person_slot(&row(&tree::person(2)));
    for n in [PAD_SLOT, FIRST_UNKNOWN, FIRST_PERSON - 1] {
        assert_eq!(reads(n, &person), Slot::Damaged, "{n}");
    }
    let world = World::new(1);
    assert!(matches!(
        reads(PAD_SLOT, world.slot(PAD_SLOT)),
        Slot::Pad(_)
    ));
    for n in [FIRST_UNKNOWN, FIRST_PERSON] {
        assert_eq!(reads(n, world.slot(PAD_SLOT)), Slot::Damaged, "{n}");
    }
    let unknown = stored::StoredUnknownName {
        format: 1,
        name: Array(Seq::Slice(&[6; 32])),
        wrong_tries: 1,
        turn: 1,
        unknown_: Unknown::default(),
    };
    let unknown = slot(|w| unknown.encode(w, &EncodeCx::ANY).unwrap());
    assert!(matches!(reads(FIRST_UNKNOWN, &unknown), Slot::Unknown(_)));
    for n in [PAD_SLOT, FIRST_PERSON] {
        assert_eq!(reads(n, &unknown), Slot::Damaged, "{n}");
    }
    // Zeros are nothing anywhere.
    for n in [PAD_SLOT, FIRST_UNKNOWN, FIRST_PERSON, SLOTS - 1] {
        assert_eq!(reads(n, &[0; SLOT]), Slot::Empty);
    }
}

#[test]
fn what_a_row_cannot_mean_is_refused() {
    let good = row(&tree::person(2));
    let refused = |what: &str, change: &dyn Fn(&mut stored::StoredPerson<'static>)| {
        let mut row = good.clone();
        change(&mut row);
        let read = reads(FIRST_PERSON, &person_slot(&row));
        assert_eq!(read, Slot::Damaged, "{what}");
    };
    refused("another format", &|row| row.format = 2);
    refused("a pending person with a passphrase", &|row| {
        row.pending = true
    });
    refused("a passphrase beside an unused code", &|row| {
        row.code.as_mut().unwrap().used = false;
    });
    refused("a date with nanoseconds", &|row| {
        row.code.as_mut().unwrap().ends.as_mut().unwrap().nanos = 1;
    });
    refused("a date of making with nanoseconds", &|row| {
        row.code.as_mut().unwrap().made.as_mut().unwrap().nanos = 1;
    });
    // The costs' bounds are checked before anybody reserves memory for them.
    for (memory, passes) in [
        (0, 3),
        ((64 << 10) - 1, 3),
        ((1 << 20) + 1, 3),
        (u32::MAX, 3),
        (64 << 10, 0),
        (64 << 10, 11),
        (weak().memory_kib(), weak().passes() + 1),
        (weak().memory_kib() + 1, weak().passes()),
    ] {
        refused("a cost out of bounds", &|row| {
            let stored = passphrase(memory, passes);
            row.credential = Some(stored::Credential::Passphrase(stored));
        });
    }
}

/// Only the cost that this provider gives new passphrases may be lower.
#[test]
fn a_weak_cost_counts_only_where_new_ones_are_weak() {
    let mut row = row(&tree::person(2));
    let (memory, passes) = (weak().memory_kib(), weak().passes());
    row.credential = Some(stored::Credential::Passphrase(passphrase(memory, passes)));
    let octets = person_slot(&row);
    assert!(matches!(reads(FIRST_PERSON, &octets), Slot::Person(_)));
    let real = aspis_provider::passphrase::new_cost().unwrap();
    assert_eq!((real.memory_kib(), real.passes()), (64 << 10, 3));
    assert_eq!(Slot::read(FIRST_PERSON, &octets, real), Slot::Damaged);
}

/// No octet of a slot can be changed so that it reads as the same thing, and
/// nothing that is read makes the library panic.
#[test]
fn a_changed_octet_is_never_overlooked() {
    let world = World::new(1);
    let person = person_slot(&row(&tree::person(2)));
    for (n, octets) in [
        (FIRST_PERSON, &person[..]),
        (PAD_SLOT, world.slot(PAD_SLOT)),
    ] {
        let good = reads(n, octets);
        for at in 0..SLOT {
            for bit in [1, 0x80] {
                let mut changed = octets.to_vec();
                changed[at] ^= bit;
                assert_ne!(reads(n, &changed), good, "octet {at}");
            }
        }
        for len in [0, 3, SLOT - 1] {
            assert_eq!(Slot::read(n, &octets[..len], weak()), Slot::Damaged);
        }
    }
    // What follows a record are zeros.
    let mut changed = person.clone();
    changed[SLOT - 1] = 1;
    assert_eq!(reads(FIRST_PERSON, &changed), Slot::Damaged);
}

#[test]
fn somebody_who_is_there_twice_counts_once() {
    let id = tree::person(2);
    let octets = person_slot(&row(&id));
    let read = || Slot::read(FIRST_PERSON, &octets, weak());
    let mut rows = Rows::new();
    assert!(rows.put(FIRST_PERSON + 4, read()));
    assert!(!rows.put(FIRST_PERSON, read()));
    assert_eq!(rows.get(FIRST_PERSON), &Slot::Damaged);
    assert_eq!(rows.people().count(), 1);
    assert_eq!(rows.person(&id).unwrap().0, FIRST_PERSON + 4);
    // A damaged slot isn't used again.
    assert_eq!(rows.free(), Some(FIRST_PERSON + 1));
    assert!(!rows.put(SLOTS, Slot::Empty));
}

/// Ben's slot can't be read for a while. Ada makes him a new code, and then the
/// old slot is there again. **The new code counts, and the old passphrase
/// doesn't,** whichever slot comes first.
#[test]
fn an_old_row_never_comes_back() {
    for old_is_first in [true, false] {
        let mut stand = Stand::founded(1);
        let filler = stand.person("filler", BENS);
        let ben = stand.person("ben", BENS);
        if !old_is_first {
            stand.call(|p| p.remove_person(&ada(), &filler)).unwrap();
        }
        let place = |stand: &Stand| {
            let world = stand.world.borrow();
            let mut people = world.people().into_iter();
            people.find(|(_, p)| p.person == ben.octets()).unwrap().0
        };
        let old = place(&stand);
        let octets = stand.world.borrow().slot(old).to_vec();
        let write = |stand: &mut Stand, octets: &[u8]| {
            stand.world.borrow_mut().store[old * SLOT..][..SLOT].copy_from_slice(octets);
            stand.restart();
            stand.settle();
        };
        write(&mut stand, &[0xff; SLOT]);
        assert!(stand.call(|p| p.log_in(&PAD, "ben", BENS)).is_err());
        // The first minute after a start is over.
        stand.wait(2 * MINUTE);
        let made = stand.call(|p| p.make_code(&ada(), &ben)).unwrap();
        let new = place(&stand);
        assert_eq!(new > old, old_is_first);

        write(&mut stand, &octets);
        let notes = stand.world.borrow().notes.clone();
        assert!(notes.contains(&Note::OldSlot(old)));
        let done = stand.call(|p| p.log_in(&PAD, "ben", BENS));
        assert_eq!(done, Err(Refused::Wrong(0)));
        let code = made.code.text().as_str().to_owned();
        let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &code, NEW));
        assert!(done.is_ok(), "{done:?}");
        // The old one is gone from the store too, so it can't count when the
        // new one can't be read.
        assert!(stand.world.borrow().slot(old).iter().all(|o| *o == 0));
        stand.is_sound();
    }
}

/// Two rows for one code never come from this library. Then nobody can say
/// which is the newer, and neither counts until there is a new code.
#[test]
fn two_rows_of_one_code_are_both_no_good() {
    let mut stand = Stand::founded(1);
    let ben = stand.person("ben", BENS);
    {
        let mut world = stand.world.borrow_mut();
        let octets = world.slot(FIRST_PERSON + 1).to_vec();
        world.store[(FIRST_PERSON + 5) * SLOT..][..SLOT].copy_from_slice(&octets);
    }
    stand.restart();
    stand.settle();
    for n in [1, 5] {
        let note = Note::DamagedSlot(FIRST_PERSON + n);
        assert!(stand.world.borrow().notes.contains(&note));
    }
    let done = stand.call(|p| p.log_in(&PAD, "ben", BENS));
    assert_eq!(done, Err(Refused::Wrong(0)));
    let made = stand.call(|p| p.make_code(&ada(), &ben)).unwrap();
    for _ in 0..2 {
        // The newest row counts from now on, and the other two go.
        stand.restart();
        stand.settle();
    }
    stand.is_sound();
    let code = made.code.text().as_str().to_owned();
    let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &code, NEW));
    assert!(done.is_ok(), "{done:?}");
}

#[test]
fn a_provider_without_a_pad_serves_nobody() {
    for damage in [false, true] {
        let mut world = World::new(1);
        world.store[PAD_SLOT * SLOT..][..SLOT].fill(0);
        world.store[PAD_SLOT * SLOT + 9] = u8::from(damage);
        let mut stand = Stand::over(world, weak());
        assert!(!stand.provider.serves());
        let notes = stand.world.borrow().notes.clone();
        assert!(notes.contains(&Note::NotFounded));
        // It looks again after a while, and not all the time.
        for _ in 0..50 {
            stand.settle();
            stand.wait(world::MINUTE);
        }
        assert!(stand.world.borrow().calls.len() < 1_000);
        assert_eq!(stand.world.borrow().commits, 0);
    }
}

#[test]
fn a_damaged_person_is_named_and_kept() {
    let mut world = World::new(1);
    let at = (FIRST_PERSON + 3) * SLOT;
    world.store[at..at + SLOT].fill(0x55);
    let stand = Stand::over(world, weak());
    assert!(stand.provider.serves());
    let world = stand.world.borrow();
    assert!(world.notes.contains(&Note::DamagedSlot(FIRST_PERSON + 3)));
    assert!(world.slot(FIRST_PERSON + 3).iter().all(|o| *o == 0x55));
}
