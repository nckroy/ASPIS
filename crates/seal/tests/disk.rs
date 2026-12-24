// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk's lock and the storage server's page: their golden octets,
//! which `data/golden.py` works out from the tables apart from the crate,
//! what is refused and in which order, and that neither kind of page or of
//! key does for the other. That a page can be cut off anywhere is tested in
//! `src/disk.rs`, which sees each write.

mod common;

use aspis_seal::{
    Error, KEY_LEN, Nonce, Salt, SealCost, Step, UnlockKey,
    disk::DiskPage,
    lock::{LEN, Lock, LockKey, NextLock, VolumeKey},
    page,
    slot::{self, PAGE_LEN, SlotPage},
};
use common::{array, golden, nonce, number, salt, step, weak_unlock_key};

const UUID: [u8; 16] = [0x55; 16];
const VOLUME: [u8; KEY_LEN] = [0x77; KEY_LEN];

fn volume_key() -> VolumeKey<'static> {
    VolumeKey::new(&VOLUME).unwrap()
}

/// The unlock key and the lock of a passphrase at the weak cost of tests.
fn weak_lock(passphrase: &[u8]) -> (UnlockKey, Lock) {
    let unlock = weak_unlock_key(passphrase, &salt(1)).unwrap();
    let wrapping = unlock.disk_wrapping_key(&step(2));
    let next = wrapping.next(SealCost::weak_for_tests(), salt(1));
    let lock = next.wrap(volume_key(), &UUID, nonce(3)).unwrap();
    assert!(next.made(&lock));
    (unlock, lock)
}

/// Unwraps into a place that isn't zeros, and gives what it leaves.
fn unwrap(lock: &Lock, key: LockKey<'_>, uuid: &[u8; 16]) -> (Result<(), Error>, [u8; KEY_LEN]) {
    let mut place = [0xee; KEY_LEN];
    (lock.unwrap(key, uuid, &mut place), place)
}

const NOTHING: [u8; KEY_LEN] = [0; KEY_LEN];

#[test]
fn golden_octets_at_the_real_cost() {
    let cost = SealCost::check(number("memory_kib"), number("passes")).unwrap();
    let salt = Salt::new(array("salt")).unwrap();
    let mut memory = cost.reserve().unwrap();
    let unlock = UnlockKey::derive(&golden("passphrase"), &salt, cost, &mut memory).unwrap();
    let lock_step = Step::new(array("lock_step")).unwrap();
    let wrapping = unlock.disk_wrapping_key(&lock_step);
    assert_eq!(
        wrapping.key().octets(),
        &array::<KEY_LEN>("disk_wrapping_key")
    );

    let uuid = array("uuid");
    let key: [u8; KEY_LEN] = array("volume_key");
    let volume = VolumeKey::new(&key).unwrap();
    let next = wrapping.next(cost, salt);
    let nonce = Nonce::new(array("lock_nonce")).unwrap();
    let lock = next.wrap(volume, &uuid, nonce).unwrap();
    assert_eq!(lock.octets(), array::<LEN>("lock"));
    assert_eq!(Lock::judge(&array("lock")), Ok((lock, cost)));
    assert_eq!((lock.salt(), lock.step()), (&salt, &lock_step));
    assert_eq!(unwrap(&lock, wrapping.key(), &uuid), (Ok(()), key));

    for (name, has_key, has_next) in [
        ("disk_page_neither", false, false),
        ("disk_page_present", true, false),
        ("disk_page_next", false, true),
        ("disk_page_both", true, true),
    ] {
        let mut octets = [0; page::LEN];
        let mut made = DiskPage::make(&mut octets);
        if has_key {
            let (key, uuid) = (wrapping.key(), &uuid);
            made.unlock(&lock, key, uuid, |k| k == volume).unwrap();
        }
        if has_next {
            made.put_next(&next);
        }
        assert_eq!(octets, array::<{ page::LEN }>(name), "{name}");

        let mut octets = array(name);
        let read = DiskPage::open(&mut octets).unwrap();
        assert_eq!((read.has_key(), read.has_next()), (has_key, has_next));
        assert_eq!(read.key(), Ok(has_key.then_some(volume)), "{name}");
        assert_eq!(read.next(), Ok(has_next.then_some(next)), "{name}");
        let (key, mut following) = read.split().unwrap();
        assert_eq!(key, has_key.then_some(volume), "{name}");
        assert_eq!(following.is_there(), has_next, "{name}");
        assert_eq!(following.get(), Ok(has_next.then_some(next)), "{name}");
        // The key is still borrowed.
        following.clear();
        assert!(!following.is_there());
        assert_eq!(key, has_key.then_some(volume), "{name}");
        let left = ["disk_page_neither", "disk_page_present"][usize::from(has_key)];
        assert_eq!(octets, array::<{ page::LEN }>(left), "{name}");
    }
}

/// Every octet of a lock counts. None can be changed so that the key still
/// comes out, and what is left in its place is zeros.
#[test]
fn a_change_of_any_octet_is_refused_at_a_weak_cost() {
    let (unlock, lock) = weak_lock(b"the right words");
    let wrapping = unlock.disk_wrapping_key(&step(2));
    assert_eq!(unwrap(&lock, wrapping.key(), &UUID), (Ok(()), VOLUME));
    let octets = lock.octets();
    for at in 0..LEN {
        for mask in [1, 0x80, 0xff] {
            let mut other = octets;
            other[at] ^= mask;
            let r = Lock::read(&other).and_then(|lock| {
                assert_eq!(lock.octets(), other, "an octet that nobody reads");
                let (r, place) = unwrap(&lock, wrapping.key(), &UUID);
                assert_eq!(place, NOTHING, "octet {at}");
                r
            });
            let want = match at {
                0..=1 | 3 | 104.. => Error::Format,
                2 => Error::Method,
                _ => Error::Refused,
            };
            assert_eq!(r, Err(want), "octet {at}");
            // The next lock's fields know which lock is theirs.
            let next = wrapping.next(SealCost::weak_for_tests(), salt(1));
            if let Ok(lock) = Lock::read(&other) {
                assert_eq!(next.made(&lock), at >= 44, "octet {at}");
            }
        }
    }
}

/// Another passphrase, another step, another disk, and the slot's own key.
#[test]
fn another_key_or_another_disk_is_refused_at_a_weak_cost() {
    let (unlock, lock) = weak_lock(b"the right words");
    let wrapping = unlock.disk_wrapping_key(&step(2));
    let (wrong, _) = weak_lock(b"the wrong words");
    let mut other = UUID;
    other[15] ^= 1;
    for (key, uuid) in [
        (wrong.disk_wrapping_key(&step(2)), &UUID),
        (unlock.disk_wrapping_key(&step(4)), &UUID),
        (unlock.disk_wrapping_key(&step(2)), &other),
    ] {
        let r = unwrap(&lock, key.key(), uuid);
        assert_eq!(r, (Err(Error::Refused), NOTHING));
    }
    // One passphrase, one salt and one step: the disk's wrapping key and the
    // slot's key are two all the same. The slot's doesn't open the lock, and
    // the volume's key sealed under the slot's is no lock.
    let slot = unlock.slot_key(&step(2));
    let mut key = NOTHING;
    slot.key().copy_to(&mut key);
    let r = unwrap(&lock, LockKey::new(&key).unwrap(), &UUID);
    assert_eq!(r, (Err(Error::Refused), NOTHING));
    let mut octets = lock.octets();
    slot::seal(slot.key(), b"", &VOLUME, &mut octets[56..104]).unwrap();
    let lock = Lock::read(&octets).unwrap();
    let r = unwrap(&lock, wrapping.key(), &UUID);
    assert_eq!(r, (Err(Error::Refused), NOTHING));
}

/// Format, method, cost, then what must be zero, then what mustn't.
#[test]
fn what_is_refused_first_at_a_weak_cost() {
    let mut octets = golden("lock");
    // From the last reason to the first: each goes before the ones that are
    // there already.
    let steps: [(usize, u8, Error); 7] = [
        (44, 0, Error::Zero),
        (28, 0, Error::Zero),
        (12, 0, Error::Zero),
        (127, 1, Error::Format),
        (8, 0xff, Error::Cost),
        (2, 2, Error::Method),
        (0, 0xff, Error::Format),
    ];
    for (at, value, why) in steps {
        let len = match at {
            12 | 28 => 16,
            44 => 12,
            _ => 1,
        };
        octets[at..at + len].fill(value);
        let lock = octets[..].try_into().unwrap();
        assert_eq!(Lock::judge(lock).map(|_| ()), Err(why), "octet {at}");
        // Who derives nothing doesn't judge the cost.
        let read = Lock::read(lock).map(|_| ());
        let want = if why == Error::Cost {
            Error::Format
        } else {
            why
        };
        assert_eq!(read, Err(want), "octet {at}");
    }
    assert_eq!(Lock::read(&[0; LEN]), Err(Error::Format));
    assert_eq!(Lock::read(&[0xff; LEN]), Err(Error::Format));
    // The bounds of a cost are the slot's, and a cost that is only judged
    // reserves nothing.
    for (memory, passes, right) in [
        (64 << 10, 1, true),
        (1 << 20, 10, true),
        ((64 << 10) - 1, 1, false),
        ((1 << 20) + 1, 1, false),
        (64 << 10, 0, false),
        (64 << 10, 11, false),
        (u32::MAX, u32::MAX, false),
    ] {
        let mut lock: [u8; LEN] = array("lock");
        lock[4..8].copy_from_slice(&u32::to_be_bytes(memory));
        lock[8..12].copy_from_slice(&u32::to_be_bytes(passes));
        assert!(Lock::read(&lock).is_ok());
        let judged = Lock::judge(&lock).map(|(_, cost)| (cost.memory_kib(), cost.passes()));
        let want = right.then_some((memory, passes)).ok_or(Error::Cost);
        assert_eq!(judged, want);
        // The tests' own judge takes one cost more, and no other.
        let judged = Lock::judge_allowing_the_weak_cost_for_tests(&lock);
        let judged = judged.map(|(_, cost)| (cost.memory_kib(), cost.passes()));
        assert_eq!(judged, want);
    }
    // The weak one, which a product refuses.
    let mut lock: [u8; LEN] = array("lock");
    lock[4..8].copy_from_slice(&256u32.to_be_bytes());
    lock[8..12].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(Lock::judge(&lock).err(), Some(Error::Cost));
    let (_, cost) = Lock::judge_allowing_the_weak_cost_for_tests(&lock).unwrap();
    assert_eq!(cost, SealCost::weak_for_tests());
}

/// Zeros are no key, wherever they come from.
#[test]
fn a_key_of_zeros_is_refused_at_a_weak_cost() {
    assert_eq!(VolumeKey::new(&NOTHING), Err(Error::Zero));
    assert_eq!(LockKey::new(&NOTHING).map(|_| ()), Err(Error::Zero));
    // A lock that was made around zeros, by hand: it opens, and is refused.
    let (unlock, lock) = weak_lock(b"the right words");
    let wrapping = unlock.disk_wrapping_key(&step(2));
    let octets = lock.octets();
    let mut bound = b"aspis-seal/1 disk wrapped key\0".to_vec();
    bound.extend_from_slice(&octets[..3]);
    bound.extend_from_slice(&octets[4..44]);
    bound.extend_from_slice(&UUID);
    let cipher = aspis_crypto::aead::ChaCha20Poly1305Key::from_bytes(wrapping.key().octets());
    let mut sealed = [0; 48];
    for (key, want) in [
        (VOLUME, (Ok(()), VOLUME)),
        (NOTHING, (Err(Error::Zero), NOTHING)),
    ] {
        cipher.seal(&[3; 12], &bound, &key, &mut sealed).unwrap();
        let mut other = octets;
        other[56..104].copy_from_slice(&sealed);
        let lock = Lock::read(&other).unwrap();
        assert_eq!(unwrap(&lock, wrapping.key(), &UUID), want);
    }

    // In a page.
    let mut octets = [0; page::LEN];
    let mut made = DiskPage::make(&mut octets);
    assert_eq!(made.drawn().map(|_| ()), Err(Error::Zero));
    assert_eq!(made.keep_key(), Err(Error::Zero));
    assert!(!made.has_key());
    let whole: [u8; page::LEN] = array("disk_page_both");
    for field in [16..48, 48..64, 72..88, 88..120] {
        let mut zeros = whole;
        zeros[field.clone()].fill(0);
        let read = DiskPage::open(&mut zeros).unwrap();
        let bad = if field.start == 16 {
            read.key().map(|_| ())
        } else {
            read.next().map(|_| ())
        };
        assert_eq!(bad, Err(Error::Zero), "{field:?}");
    }
}

/// One kind of page is refused as the other, and so is every other change
/// of its head.
#[test]
fn neither_page_does_for_the_other_at_a_weak_cost() {
    // The two have different lengths. The first octets of the one are tried
    // as the other.
    let unlock = weak_unlock_key(b"any words", &salt(2)).unwrap();
    let (present, next) = (unlock.slot_key(&step(3)), unlock.slot_key(&step(4)));
    for has_next in [false, true] {
        let mut slot = [0; page::LEN];
        let next = has_next.then(|| next.key());
        SlotPage::write(slot.first_chunk_mut().unwrap(), present.key(), next);
        let first: &[u8; PAGE_LEN] = slot.first_chunk().unwrap();
        assert!(SlotPage::read(first).is_ok());
        assert_eq!(DiskPage::open(&mut slot).err(), Some(Error::Format));
    }
    for disk in [
        "disk_page_neither",
        "disk_page_present",
        "disk_page_next",
        "disk_page_both",
    ] {
        let mut disk: [u8; page::LEN] = array(disk);
        assert!(DiskPage::open(&mut disk).is_ok());
        let first: &[u8; PAGE_LEN] = disk.first_chunk().unwrap();
        assert_eq!(SlotPage::read(first), Err(Error::Format));
    }
    let whole: [u8; page::LEN] = array("disk_page_both");
    for bit in (0..16 * 8).filter(|bit| ![80, 81].contains(bit)) {
        let mut other = whole;
        other[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(
            DiskPage::open(&mut other).err(),
            Some(Error::Format),
            "bit {bit}"
        );
    }
    for octets in [[0; page::LEN], [0xff; page::LEN]] {
        assert_eq!(DiskPage::open(&mut { octets }).err(), Some(Error::Format));
    }
    // A field without its flag isn't there, whatever its octets are.
    let mut none = whole;
    none[10] = 0;
    let read = DiskPage::open(&mut none).unwrap();
    assert_eq!((read.key(), read.next()), (Ok(None), Ok(None)));
    let mut cleared = whole;
    page::clear(&mut cleared);
    assert_eq!(cleared, array::<{ page::LEN }>("disk_page_neither"));
}

/// What storage does after a run that ended between the format and the page:
/// the key comes out of the lock, or the page is left without one.
#[test]
fn a_key_comes_back_out_of_its_lock_at_a_weak_cost() {
    let (unlock, lock) = weak_lock(b"the right words");
    let wrapping = unlock.disk_wrapping_key(&step(2));
    let next: NextLock<'_> = wrapping.next(SealCost::weak_for_tests(), salt(1));
    let fresh = || {
        let mut octets = [0; page::LEN];
        DiskPage::make(&mut octets).put_next(&next);
        octets
    };
    let mut octets = fresh();
    let mut page = DiskPage::open(&mut octets).unwrap();
    let is_right = |k: VolumeKey<'_>| k == volume_key();
    page.unlock_with_next(&lock, &UUID, is_right).unwrap();
    assert_eq!(page.key(), Ok(Some(volume_key())));
    assert_eq!(page.next(), Ok(Some(next)));

    // It opens, and isn't this volume's. It is another disk's.
    let mut asked = 0;
    for (uuid, right) in [(UUID, false), ([1; 16], true)] {
        let mut octets = fresh();
        let mut page = DiskPage::open(&mut octets).unwrap();
        let r = page.unlock_with_next(&lock, &uuid, |_| {
            asked += 1;
            right
        });
        assert_eq!(r, Err(Error::Refused));
        assert_eq!(octets, fresh(), "the page is as it was");
    }
    assert_eq!(asked, 1, "it asks of a lock that opens, and of no other");

    // A page that had a key loses it before its place changes.
    let mut octets: [u8; page::LEN] = array("disk_page_both");
    let mut page = DiskPage::open(&mut octets).unwrap();
    let r = page.unlock_with_next(&lock, &UUID, is_right);
    assert_eq!((r, page.key()), (Err(Error::Refused), Ok(None)));
    let mut octets: [u8; page::LEN] = array("disk_page_present");
    let mut page = DiskPage::open(&mut octets).unwrap();
    let r = page.unlock_with_next(&lock, &UUID, is_right);
    assert_eq!(r, Err(Error::NoNext));
    assert!(page.has_key());
}
