// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The disk's lock on a real volume: a new passphrase with a power cut at
//! each write, after which exactly one of two passphrases opens the lock
//! *and* the key service's slot; a start that takes an older state; the key
//! out of the volume's own lock, and every lock that it doesn't come out
//! of; a wrong key and an older disk over a restart of the server.

use std::cell::Cell;

use aspis_object_id::Uuid;
use aspis_seal::{
    Nonce, Salt, SealCost, Step, UnlockKey,
    disk::DiskPage,
    lock::{self, Lock, VolumeKey},
    slot,
};
use aspis_storage::{
    disk::Line,
    handed::{NotKept, Page as Handed, Passphrase},
    start::{Begun, End, begin},
    testing::{Asked, Outside, Page, Rooms, outside::opens},
};
use aspis_store::{
    BLOCK_SIZE, Block, BlockDevice, Error, KEY_LEN, LOCK_LEN, Work,
    format::{MIN_BLOCKS, root::slot_of},
    mount::{Shown, records},
    testing::{Image, Loss, SimDisk, plant, restart, samples},
};

type Up<'m, 'l, D> = Begun<'m, 'l, D, Outside, Outside, Passphrase>;

fn up<'m, 'l, D: BlockDevice>(
    device: D,
    rooms: &'m mut Rooms,
    page: Handed<'m>,
    out: &Outside,
    line: &'l Line,
) -> Result<Up<'m, 'l, D>, End> {
    begin(
        device,
        rooms.room(),
        page,
        out.clone(),
        line,
        &mut out.clone(),
    )
}

/// One run of the server, for as long as `f` has it.
fn run<D: BlockDevice, R>(
    device: D,
    page: Handed<'_>,
    out: &Outside,
    f: impl FnOnce(&mut Up<'_, '_, D>) -> R,
) -> Result<R, End> {
    let (mut rooms, line) = (Rooms::new(MIN_BLOCKS), Line::new());
    let mut begun = up(device, &mut rooms, page, out, &line)?;
    Ok(f(&mut begun))
}

fn shown(image: &Image) -> [Option<Shown>; 2] {
    let mut disk = SimDisk::from_image(image.clone());
    records(&mut disk, &mut Box::new(Work::NEW)).unwrap()
}

fn same(a: &Image, b: &Image) -> bool {
    (0..a.blocks().max(b.blocks())).all(|n| a.block(n) == b.block(n))
}

// ---- Two passphrases ---------------------------------------------------------

/// What the boot stub has of a passphrase: the unlock key that it derived
/// with this salt.
struct Typed {
    unlock: UnlockKey,
    cost: SealCost,
    salt: Salt,
}

fn typed(passphrase: &[u8], salt: u8) -> Typed {
    let cost = SealCost::check(64 << 10, 1).unwrap();
    let salt = Salt::new([salt; 16]).unwrap();
    let mut memory = cost.reserve().unwrap();
    let unlock = UnlockKey::derive(passphrase, &salt, cost, &mut memory).unwrap();
    Typed { unlock, cost, salt }
}

/// What a slot here has in the open, before its `iv` and its body.
const OPEN: &[u8] = b"format, sealing and the emergency key";

impl Typed {
    /// A slot as the key service would store it, sealed beside the lock with
    /// this step.
    fn slot(&self, step: u8, contents: &[u8]) -> Vec<u8> {
        let key = self.unlock.slot_key(&Step::new([step; 16]).unwrap());
        let mut body = vec![0; contents.len() + slot::OVERHEAD];
        let iv = slot::seal(key.key(), OPEN, contents, &mut body).unwrap();
        [&iv[..], &body].concat()
    }

    /// Whether this passphrase opens the slot beside the lock with this step,
    /// with these contents in it.
    fn opens_slot(&self, slot: &[u8], step: &Step, contents: &[u8]) -> bool {
        let (iv, body) = slot.split_first_chunk().unwrap();
        let mut own = vec![0; body.len() - slot::OVERHEAD];
        let key = self.unlock.slot_key(step);
        slot::open(key.key(), iv, OPEN, body, &mut own).is_ok() && own == contents
    }

    /// The volume's key out of a record's lock, if this passphrase opens it.
    fn opens_lock(&self, shown: &Shown) -> Option<[u8; KEY_LEN]> {
        let (lock, cost) = Lock::judge(&shown.lock).unwrap();
        assert_eq!(cost, self.cost);
        let wrapping = self.unlock.disk_wrapping_key(lock.step());
        let mut key = [0; KEY_LEN];
        let opened = lock.unwrap(wrapping.key(), shown.uuid.as_octets(), &mut key);
        opened.ok()?;
        assert!(shown.is_of(&key));
        Some(key)
    }

    /// The page with this key, and with what the next lock is made with.
    fn page(&self, key: Option<&[u8; KEY_LEN]>, next: Option<u8>) -> [u8; 312] {
        let mut octets = [0; 312];
        let mut disk = DiskPage::make(octets.first_chunk_mut().unwrap());
        if let Some(key) = key {
            disk.place().copy_from_slice(key);
            disk.keep_key().unwrap();
        }
        if let Some(step) = next {
            let wrapping = self
                .unlock
                .disk_wrapping_key(&Step::new([step; 16]).unwrap());
            disk.put_next(&wrapping.next(self.cost, self.salt));
        }
        octets
    }
}

/// A new passphrase, and the power goes at each write and flush of the
/// change, with every kind of loss. Then one of the two passphrases opens
/// the disk, and the same one opens the slot, and the other one opens
/// neither.
#[test]
fn one_passphrase_opens_both_after_a_power_cut() {
    let (old, new) = (
        typed(b"the old passphrase", 1),
        typed(b"the new passphrase", 2),
    );
    // Each lies beside a lock with the same step.
    let contents = [&b"the old slot's keys"[..], b"the new slot's keys"];
    let slots = [old.slot(21, contents[0]), new.slot(22, contents[1])];

    // The first start, with the old one. The key service stores its slot.
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = old.page(None, Some(21));
    let out = Outside::new(1);
    run(&mut disk, Handed::open(&mut page), &out, |begun| {
        assert!(!begun.relock.is_prepared() && !begun.relock.is_withheld());
        let kept = begun.relock.keep(&mut begun.store, &slots[0], false);
        assert_eq!(kept, Ok(()));
        begun.store.create(samples::a(), 9, 0).unwrap();
        begun.store.commit(&[samples::a()]).unwrap();
    })
    .unwrap();
    let [newest, _] = shown(disk.image());
    let key = old.opens_lock(&newest.unwrap()).unwrap();
    assert_eq!(page[16..48], key);

    // The next start: the new one is typed.
    disk.settle();
    let mut page = new.page(Some(&key), Some(22));
    let from = Cell::new(0);
    run(&mut disk, Handed::open(&mut page), &out, |begun| {
        assert!(begun.relock.is_prepared());
        // Nothing of it is on the disk yet.
        assert_eq!(begun.store.lock(), newest.unwrap().lock);
        assert_eq!(begun.store.genesis(), slots[0]);
        from.set(aspis_store::testing::objects::device(&mut begun.store).events());
        let kept = begun.relock.keep(&mut begun.store, &slots[1], true);
        assert_eq!(kept, Ok(()));
        assert!(!begun.relock.is_prepared());
    })
    .unwrap();
    // The page has the key alone now.
    assert_eq!(page[..120], new.page(Some(&key), None)[..120]);

    let mut took = [0; 2];
    for point in from.get()..=disk.events() {
        let losses = [Loss::All, Loss::None, Loss::AllButLast];
        for loss in losses.into_iter().chain((0..5).map(Loss::Random)) {
            let case = format!("{loss:?} after {point}");
            let image = disk.crash(point, loss);
            let [newest, _] = shown(&image);
            let newest = newest.unwrap();
            let lock = [&old, &new].map(|typed| typed.opens_lock(&newest));
            // The computer starts again, with the one that opens it.
            let which = usize::from(lock[1].is_some());
            assert_eq!(lock[which], Some(key), "{case}");
            assert_eq!(lock[1 - which], None, "{case}: both open the lock");
            took[which] += 1;
            let mut next = [&old, &new][which].page(Some(&key), None);
            let mut disk = SimDisk::from_image(image);
            // Its numbers are its own.
            let out = Outside::new(100 + point as u64 * 10 + took.iter().sum::<u64>() * 1_000);
            let stored = run(&mut disk, Handed::open(&mut next), &out, |begun| {
                assert_eq!(begun.report.generation, newest.generation, "{case}");
                begun.store.genesis().to_vec()
            });
            let stored = stored.expect(&case);
            // With the step of the lock that the slot lies beside.
            let (beside, _) = Lock::judge(&newest.lock).unwrap();
            let slot = [
                old.opens_slot(&stored, beside.step(), contents[0]),
                new.opens_slot(&stored, beside.step(), contents[1]),
            ];
            assert_eq!(
                slot,
                lock.map(|key| key.is_some()),
                "{case}: two passphrases"
            );
            // The other one opens neither slot with any step.
            let other = [&old, &new][1 - which];
            for step in [21, 22].map(|n| Step::new([n; 16]).unwrap()) {
                assert!(!contents.iter().any(|c| other.opens_slot(&stored, &step, c)));
            }
        }
    }
    assert!(took.iter().all(|n| *n > 10), "{took:?}");
}

// ---- The change, step by step ------------------------------------------------

/// A volume with one object and a slot, its page as it is with the key
/// alone, and the key.
fn volume(seed: u64) -> (Image, Page, [u8; KEY_LEN]) {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    run(&mut disk, page.handed(), &Outside::new(seed), |begun| {
        begun
            .relock
            .keep(&mut begun.store, b"slot 1", false)
            .unwrap();
        begun
            .store
            .create(samples::a(), 9, BLOCK_SIZE as u64)
            .unwrap();
        begun.store.commit(&[samples::a()]).unwrap();
        while begun.store.work(9).unwrap() {}
        begun.store.checkpoint().unwrap();
        begun.store.checkpoint().unwrap();
    })
    .unwrap();
    page.reboot(&mut disk);
    let key = page.key().unwrap();
    (disk.image().clone(), page, key)
}

/// Stores the second slot with the new lock: one of the same identity, or of
/// a new one.
fn change_to_2<D: BlockDevice>(begun: &mut Up<'_, '_, D>, renews: bool) -> Result<(), NotKept> {
    let new = Uuid::from_octets([0x77; 16]);
    match renews {
        false => begun.relock.keep(&mut begun.store, b"slot 2", true),
        true => begun.relock.renew(&mut begun.store, b"slot 2", &new, true),
    }
}

/// The server ends at any write or flush of a change, and is started again
/// in the same boot, with the page and the witness that it left. The key
/// service then stores its new slot, if the volume doesn't have it. In the
/// end the lock and the slot are the new ones, and the page has the key
/// alone.
#[test]
fn a_restart_at_every_write_of_a_change() {
    let (image, page, key) = volume(2);
    let mut ends = [0; 3];
    for (flush, renews) in [(false, false), (true, false), (false, true), (true, true)] {
        for at in 0.. {
            assert!(at < 100, "no end");
            restart(0);
            let case = format!("{at}, flush: {flush}, renews: {renews}");
            let mut disk = SimDisk::from_image(image.clone());
            let mut page = page.clone();
            page.change(&mut disk);
            match flush {
                false => disk.fail_write(at, true),
                true => disk.fail_flush(at, true),
            }
            let old = shown(&image)[0].unwrap().lock;
            let out = Outside::new(3);
            let kept = run(&mut disk, page.handed(), &out, |begun| {
                assert!(begun.relock.is_prepared(), "{case}");
                change_to_2(begun, renews)
            });
            let done = kept == Ok(Ok(()));
            // The fields go once both root records have the new lock.
            assert_eq!(page.has_next(), !done, "{case}");
            assert_eq!(page.key(), Some(key), "{case}");
            if done {
                break;
            }
            disk.mend();
            let kept = run(&mut disk, page.handed(), &out, |begun| {
                let has_it = begun.store.genesis() == b"slot 2";
                assert_eq!(begun.store.lock() != old, has_it, "{case}: torn apart");
                assert_eq!(begun.relock.is_prepared(), !has_it, "{case}");
                let counts = begun.store.has_authorities();
                assert_eq!(counts, has_it && renews, "{case}");
                ends[usize::from(has_it)] += 1;
                if !has_it {
                    assert_eq!(change_to_2(begun, renews), Ok(()), "{case}");
                }
                begun.store.lock()
            });
            let lock = kept.expect(&case);
            assert!(!page.has_next(), "{case}");
            assert_ne!(lock, old, "{case}");
            assert_eq!(opens(&mut disk), Some(key), "{case}");
            ends[2] += 1;
        }
    }
    assert!(ends.iter().all(|n| *n > 1), "{ends:?}");
}

/// The lock changes with the slot of the new passphrase and with nothing
/// else: not with a slot that is stored before it, and not at a start
/// without a new passphrase.
#[test]
fn only_the_new_slot_brings_the_new_lock() {
    let (image, page, key) = volume(4);
    let old = shown(&image)[0].unwrap().lock;
    let mut disk = SimDisk::from_image(image);
    let out = Outside::new(5);
    // Without a new passphrase `relock` changes nothing.
    let mut plain = page.clone();
    run(&mut disk, plain.handed(), &out, |begun| {
        assert!(!begun.relock.is_prepared());
        for relock in [false, true] {
            let kept = begun.relock.keep(&mut begun.store, b"slot", relock);
            assert_eq!((kept, begun.store.lock()), (Ok(()), old));
        }
    })
    .unwrap();
    assert_eq!(out.asked().len(), 1, "no nonce is drawn for nothing");

    let mut page = page.clone();
    page.change(&mut disk);
    run(&mut disk, page.handed(), &out, |begun| {
        let kept = begun.relock.keep(&mut begun.store, b"a mark", false);
        assert_eq!((kept, begun.store.lock()), (Ok(()), old));
        assert!(begun.relock.is_prepared());
        // A slot that is too long isn't stored, and the lock isn't either.
        let kept = begun.relock.keep(&mut begun.store, &[1; 8193], true);
        assert_eq!(kept, Err(NotKept::Store(Error::Invalid)));
        assert_eq!(begun.store.lock(), old);
        let kept = begun.relock.keep(&mut begun.store, b"slot 2", true);
        assert_eq!(kept, Ok(()));
        let new = begun.store.lock();
        assert_ne!(new, old);
        // The next slot is under the same passphrase.
        let kept = begun.relock.keep(&mut begun.store, b"slot 3", true);
        assert_eq!((kept, begun.store.lock()), (Ok(()), new));
    })
    .unwrap();
    let locks = shown(disk.image()).map(|shown| shown.unwrap().lock);
    assert!(locks[0] == locks[1] && locks[0] != old);
    assert_eq!((page.has_next(), opens(&mut disk)), (false, Some(key)));
}

/// The newest state has the new lock, and its tree is damaged. The start
/// takes the older one, with the older lock and the older slot, and then
/// that passphrase is the disk's. If another new one was typed, no lock is
/// prepared, and a slot under it isn't stored.
#[test]
fn a_fallback_after_a_change() {
    let (image, page, key) = volume(6);
    let old = shown(&image)[0].unwrap();
    let mut disk = SimDisk::from_image(image);
    let out = Outside::new(7);
    let mut changed = page.clone();
    changed.change(&mut disk);
    // The change's first root record is durable, with a tree of its own, and
    // the second isn't there.
    let from = run(&mut disk, changed.handed(), &out, |begun| {
        let store = &mut begun.store;
        store
            .write_page(samples::a(), 0, &Block([2; BLOCK_SIZE]))
            .unwrap();
        store.commit(&[samples::a()]).unwrap();
        let device = aspis_store::testing::objects::device(store);
        let from = device.events();
        begun
            .relock
            .keep(&mut begun.store, b"slot 2", true)
            .unwrap();
        from
    })
    .unwrap();
    // The first image after which the newest record has the new lock.
    let points = from..=disk.events();
    let images = points.map(|point| disk.crash(point, Loss::All));
    let is_new = |image: &Image| shown(image)[0].unwrap().lock != old.lock;
    let mut image = images.into_iter().find(is_new).unwrap();
    let [newest, older] = shown(&image).map(Option::unwrap);
    assert_eq!(older.lock, old.lock);
    let [node, before] = [newest, older].map(|shown| tree(&image, &shown, &key));
    assert_ne!(node, before, "one tree for both");
    image.flip(node, 1_000, 1);

    for next in [false, true] {
        restart(0);
        let mut disk = SimDisk::from_image(image.clone());
        let mut page = Page::new(Some(key), false);
        if next {
            page.renew();
            page.renew();
        }
        let out = Outside::new(8 + u64::from(next));
        run(&mut disk, page.handed(), &out, |begun| {
            assert!(begun.report.fell_back.is_some());
            assert_eq!(begun.report.generation, older.generation);
            let store = &mut begun.store;
            assert_eq!((store.lock(), store.genesis()), (old.lock, &b"slot 1"[..]));
            assert_eq!(begun.relock.is_withheld(), next);
            assert!(!begun.relock.is_prepared());
            if next {
                let info = begun.store.info().generation;
                let kept = begun.relock.keep(&mut begun.store, b"slot 3", true);
                assert_eq!(kept, Err(NotKept::Withheld));
                assert_eq!(change_to_2(begun, true), Err(NotKept::Withheld));
                assert_eq!(begun.store.info().generation, info, "it was written");
            }
            // A slot under the passphrase of this state is stored.
            let kept = begun.relock.keep(&mut begun.store, b"slot 1b", false);
            assert_eq!(kept, Ok(()));
        })
        .unwrap();
        assert_eq!(page.has_next(), next);
        let said = out
            .lines()
            .iter()
            .any(|l| l.contains("lock stays as it is"));
        assert_eq!(said, next);
        // Both records have the older lock again, and one passphrase.
        let locks = shown(disk.image()).map(|shown| shown.unwrap().lock);
        assert_eq!(locks, [old.lock; 2]);
    }
}

/// The address of the root node of a record's tree.
fn tree(image: &Image, shown: &Shown, key: &[u8; KEY_LEN]) -> u64 {
    let mut root = plant::raw(image, slot_of(shown.generation));
    root.open(key).unwrap();
    root.fields().tree.address
}

// ---- The key out of the volume's own lock --------------------------------------

/// Puts a lock into both root records, as anybody with the disk can.
fn put(image: &mut Image, lock: &[u8; LOCK_LEN], slots: &[usize]) {
    for &slot in slots {
        plant::forge(image, slot, |octets| {
            octets[10_040..10_168].copy_from_slice(lock);
        });
    }
}

/// A start on this image with a page that has the fields of the volume's own
/// lock alone. After a refusal the page is as it was, nothing was written,
/// and nothing was drawn.
fn without_a_key(image: &Image, seed: u64) -> Result<[u8; KEY_LEN], End> {
    let mut page = Page::new(None, true);
    let before = *page.octets();
    let mut disk = SimDisk::from_image(image.clone());
    let out = Outside::new(seed);
    let r = run(&mut disk, page.handed(), &out, |begun| {
        assert!(!begun.formatted && !begun.relock.is_prepared());
    });
    if r.is_err() {
        assert_eq!(disk.events(), 0);
        assert!(same(disk.image(), image));
        // The volume's own key came out, and then the record didn't open.
        if !matches!(r, Err(End::Mount(_))) {
            assert!(*page.octets() == before, "the page was changed: {r:?}");
            assert_eq!(out.asked().len(), 0);
        }
    } else {
        assert!(!page.has_next());
        let made = |a: &Asked| matches!(a, Asked::Key(_));
        assert!(!out.asked().iter().any(made), "a key was made again");
    }
    r.map(|()| page.key().unwrap())
}

#[test]
fn the_key_comes_out_of_the_right_lock_alone() {
    let (image, _, key) = volume(10);
    assert_eq!(without_a_key(&image, 11), Ok(key));
    let own = shown(&image)[0].unwrap();
    let both = |lock: &[u8; LOCK_LEN]| {
        let mut image = image.clone();
        put(&mut image, lock, &[0, 1]);
        image
    };

    // Each octet of the lock is changed.
    let mut why = [0; 2];
    for at in 0..LOCK_LEN {
        for mask in [1, 0xff] {
            let mut lock = own.lock;
            lock[at] ^= mask;
            let want = match at {
                // It isn't the lock that this page's fields made: another
                // format, method, cost, salt or step.
                0..44 | 104.. => End::NoKey,
                _ => End::WrongKey,
            };
            why[usize::from(want == End::WrongKey)] += 1;
            assert_eq!(without_a_key(&both(&lock), 12), Err(want), "octet {at}");
        }
    }
    assert_eq!(why, [2 * 68, 2 * 60]);

    // Another disk's lock, though the passphrase and all its fields are the
    // same.
    let (other, _, others) = volume(13);
    assert_ne!(others, key);
    let theirs = shown(&other)[0].unwrap();
    assert_eq!(theirs.lock[..44], own.lock[..44]);
    let swapped = both(&theirs.lock);
    assert_eq!(without_a_key(&swapped, 14), Err(End::WrongKey));

    // One that somebody made for this very disk, with a key of his own. It
    // opens, and isn't the volume's.
    let mut fields = Page::new(None, true);
    let disk = DiskPage::open(fields.disk()).unwrap();
    let next = disk.next().unwrap().unwrap();
    let nonce = Nonce::new([9; 12]).unwrap();
    let wrap = |key: &[u8; KEY_LEN]| {
        let key = VolumeKey::new(key).unwrap();
        next.wrap(key, own.uuid.as_octets(), nonce)
            .unwrap()
            .octets()
    };
    assert_eq!(
        without_a_key(&both(&wrap(&[5; 32])), 15),
        Err(End::WrongKey)
    );
    // Not even the right key in a lock that the store didn't write will do:
    // the root record's own seal is over its lock.
    let corrupt = End::Mount(Error::Corrupt);
    assert_eq!(without_a_key(&both(&wrap(&key)), 15), Err(corrupt));
    assert_eq!(without_a_key(&both(&[0; lock::LEN]), 15), Err(End::NoKey));

    // One record alone has the right one. It is enough, whichever it is.
    for bad in 0..2 {
        for lock in [theirs.lock, [0; LOCK_LEN]] {
            restart(0);
            let mut image = image.clone();
            put(&mut image, &lock, &[bad]);
            assert_eq!(without_a_key(&image, 16), Ok(key), "slot {bad}");
        }
    }
}

// ---- Over a restart of the server ---------------------------------------------

/// The disk goes back between two runs of one boot. It is refused, and
/// nothing is written, for as long as the page lives. After a start of the
/// computer the older state is taken.
#[test]
fn an_older_disk_is_refused_in_the_same_boot() {
    let (image, page, key) = volume(20);
    for change in [false, true] {
        restart(0);
        let mut disk = SimDisk::from_image(image.clone());
        let mut page = page.clone();
        if change {
            page.change(&mut disk);
        }
        let out = Outside::new(21);
        run(&mut disk, page.handed(), &out, |begun| {
            let kept = begun.relock.keep(&mut begun.store, b"slot 2", change);
            assert_eq!(kept, Ok(()));
        })
        .unwrap();
        let left = *page.octets();
        for older in [&image, &disk.crash(disk.events() / 2, Loss::All)] {
            for _ in 0..2 {
                let mut disk = SimDisk::from_image((*older).clone());
                let r = run(&mut disk, page.handed(), &out, |_| ());
                assert_eq!(r, Err(End::Older));
                assert_eq!(disk.events(), 0);
                assert!(same(disk.image(), older) && *page.octets() == left);
            }
        }
        // The disk itself is taken, in this boot and in the next.
        run(&mut disk, page.handed(), &out, |_| ()).unwrap();
        let mut disk = SimDisk::from_image(image.clone());
        page.reboot(&mut disk);
        assert_eq!(page.key(), Some(key));
        run(&mut disk, page.handed(), &Outside::new(22), |_| ()).unwrap();
    }
}

/// A key that isn't the volume's, at the first run and at a later one.
#[test]
fn a_wrong_key_is_refused() {
    let (image, _, key) = volume(23);
    for octet in [0, 31] {
        for next in [false, true] {
            let mut wrong = key;
            wrong[octet] ^= 0x10;
            let mut page = Page::new(Some(wrong), next);
            for _ in 0..2 {
                let before = *page.octets();
                let mut disk = SimDisk::from_image(image.clone());
                let r = run(&mut disk, page.handed(), &Outside::new(24), |_| ());
                assert_eq!(r, Err(End::WrongKey));
                assert_eq!(disk.events(), 0);
                assert!(same(disk.image(), &image) && *page.octets() == before);
            }
        }
    }
}
