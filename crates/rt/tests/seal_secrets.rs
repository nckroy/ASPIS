// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-seal` leaves behind (ADR 0069, rule 5): no key on the stack
//! that it used, nor any of a slot's contents, and none in the heap memory
//! that it freed. Each secret type is zeros by the time its memory is freed.
//!
//! The boot stub, which has no process isolation, is what this is for. Its
//! keys would open every slot and lock of a passphrase, older ones too.
//!
//! The storage server's work with a lock is held to the same: it leaves the
//! volume key in the page that the server was handed, and nowhere else. The
//! store's work isn't. It hashes the volume key for each block, and leaves
//! pieces of it on the storage server's own stack, which nobody else sees.
//!
//! Everything runs at the least cost that a node accepts, 64 MiB and one
//! pass.

mod used_stack;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::hint::black_box;

use aspis_crypto::aead::ChaCha20Poly1305Key;
use aspis_crypto::argon2::{Cost, Memory, derive};
use aspis_crypto::hash::{Sha3_256, sha3_256};
use aspis_seal::{
    Nonce, Phrase, STACK, Salt, SealCost, Step, UnlockKey,
    disk::DiskPage,
    lock::{Lock, LockKey, VolumeKey},
    page,
    slot::{self, IV_LEN, MOST_BODY, OVERHEAD, PAGE_LEN, SlotKey, SlotPage},
};
use aspis_store::seal::key_id;
use used_stack::{depth, found, on_own_stack, want};

const PASSPHRASE: &[u8] = b"a phrase that this test looks for";
const KIB: u32 = 64 << 10;
const SALT: [u8; 16] = *b"0123456789abcdef";
/// The step of the lock beside the stored slot, and that of the next lock.
const STEPS: [[u8; 16]; 2] = [*b"the stored step.", *b"and the next one"];
/// The disk's key, the volume's UUID, and the step of its lock.
const VOLUME: [u8; 32] = *b"the key of the whole disk, once.";
const UUID: [u8; 16] = *b"the disk's UUID.";
const LOCK_STEP: [u8; 16] = *b"the lock's step.";
/// What a slot has in the open.
const OPEN: &[u8] = b"the open part that the slot's tag binds, no secret";

// What was freed.

thread_local! {
    /// The blocks that this thread has freed, while it keeps them.
    static FREED: Cell<Option<Vec<Vec<u8>>>> = const { Cell::new(None) };
}

/// The system's allocator, which can keep a copy of each block as it is
/// freed.
struct Watching;

// SAFETY: every block is the system allocator's.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: the caller's promise, passed on, here and below. The block
        // is made of zeros, so that `dealloc` never reads what nobody wrote.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // While a block is kept there is no list, so keeping it doesn't
        // come back here for its own memory.
        if let Some(mut list) = FREED.try_with(Cell::take).ok().flatten() {
            // SAFETY: the block is the caller's until it is freed below, and
            // every octet of it was written.
            list.push(unsafe { std::slice::from_raw_parts(p, l.size()) }.to_vec());
            FREED.set(Some(list));
        }
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
    // A block that grows is freed through `dealloc` by the default.
}

#[global_allocator]
static HEAP: Watching = Watching;

/// What `run` frees.
fn freed(run: impl FnOnce()) -> Vec<Vec<u8>> {
    FREED.set(Some(Vec::new()));
    run();
    FREED.take().unwrap()
}

// The keys, worked out apart from `aspis-seal`.

/// SHA3-256 of a label, its zero octet, a key and what follows it.
fn hashed(label: &str, key: &[u8; 32], more: &[u8]) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    for part in [b"aspis-seal/1 ", label.as_bytes(), b"\0", key, more] {
        hash.update(part);
    }
    hash.finalize()
}

/// Contents as long as a slot's can be. No piece of them comes twice, and
/// `which` makes others.
fn contents(which: u8) -> Vec<u8> {
    let piece = |n: u32| hashed("a test's contents", &[which; 32], &n.to_be_bytes());
    let mut out: Vec<u8> = (0..206).flat_map(piece).collect();
    out.truncate(MOST_BODY - OVERHEAD);
    assert_eq!(out.len(), MOST_BODY - OVERHEAD);
    out
}

/// How many octets of contents lie in the hash's first block with the slot
/// key and what is before them. That block is what the hash leaves readable. A
/// longer record is mixed with the rest before the end.
const SHORT: usize = 48;

struct Keys {
    unlock: [u8; 32],
    /// The present slot key, and the next.
    slot: [[u8; 32]; 2],
    /// The body key of the present slot.
    body: [u8; 32],
    /// The key that the volume key is wrapped under.
    disk: [u8; 32],
    wanted: HashMap<[u8; 16], String>,
}

/// Every secret of the slot, the present one and the next, and of the lock.
/// Each is at work as it is: SHA3-256 takes it into a state of zeros, and the
/// cipher and BLAKE2b keep numbers whose octets lie in its order. `iv` isn't
/// here, since it is stored in the open.
fn keys() -> Keys {
    let cost = Cost::new(KIB, 1).unwrap();
    let mut memory = Memory::new(cost).unwrap();
    let unlock = *derive(PASSPHRASE, &SALT, cost, &mut memory)
        .unwrap()
        .as_bytes();
    let mut wanted = HashMap::new();
    let mut add = |name: &str, key: &[u8]| want(&mut wanted, name, key);
    add("the unlock key", &unlock);
    let disk = hashed("disk wrapping key", &unlock, &LOCK_STEP);
    add("the disk's wrapping key", &disk);
    add("the volume key", &VOLUME);
    let slot = STEPS.map(|step| hashed("slot key", &unlock, &step));
    let bodies = [0, 1].map(|n| {
        add("a slot key", &slot[n]);
        let contents = contents(n as u8);
        add("the contents", &contents);
        let mut body_key = |contents: &[u8]| {
            let more = [&sha3_256(OPEN)[..], contents].concat();
            let iv = hashed("slot iv", &slot[n], &more);
            let key = hashed("slot body key", &slot[n], &iv);
            add("a body key", &key);
            key
        };
        body_key(&contents[..SHORT]);
        body_key(&contents)
    });
    add("the passphrase", PASSPHRASE);
    Keys {
        unlock,
        slot,
        body: bodies[0],
        disk,
        wanted,
    }
}

fn cost() -> SealCost {
    SealCost::check(KIB, 1).unwrap()
}

fn salt() -> Salt {
    Salt::new(SALT).unwrap()
}

fn step(n: usize) -> Step {
    Step::new(STEPS[n]).unwrap()
}

fn nonce(n: u8) -> Nonce {
    Nonce::new([n; 12]).unwrap()
}

/// What is stored: `iv`, and a body as long as one can be.
type Stored = ([u8; IV_LEN], Vec<u8>);

fn stored(unlock: &UnlockKey) -> Stored {
    let mut body = vec![0; MOST_BODY];
    let key = unlock.slot_key(&step(0));
    let iv = slot::seal(key.key(), OPEN, &contents(0), &mut body).unwrap();
    (iv, body)
}

/// Everything that the boot stub does with the slot's keys at a start with a
/// change of the passphrase. The next one has the same salt here.
fn stub(memory: &mut Memory, out: &mut [u8; PAGE_LEN]) {
    let unlock = UnlockKey::derive(PASSPHRASE, &salt(), cost(), memory).unwrap();
    let (present, next) = (unlock.slot_key(&step(0)), unlock.slot_key(&step(1)));
    SlotPage::write(out, present.key(), Some(next.key()));
}

/// Memory that is cleared before it is freed, as the key service's heap does
/// it (`aspis_rt::heap`).
struct Cleared<T: AsMut<[u8]>>(Box<T>);

impl<T: AsMut<[u8]>> Drop for Cleared<T> {
    fn drop(&mut self) {
        (*self.0).as_mut().fill(0);
        black_box(&mut self.0);
    }
}

/// Everything that the key service does with them: it copies them out of the
/// page, opens the slot, and writes the next one.
fn service((iv, body): &Stored, page: &[u8; PAGE_LEN], new: &[u8], out: &mut [u8]) {
    let read = SlotPage::read(page).unwrap();
    let copy = |key: SlotKey<'_>| {
        let mut own = Cleared(Box::new([0; 32]));
        key.copy_to(&mut own.0);
        own
    };
    let [present, next] = [read.present, read.next].map(|key| copy(key.unwrap()));
    let [present, next] = [&present, &next].map(|key| SlotKey::new(&key.0).unwrap());
    let mut inside = Cleared(Box::new([0; MOST_BODY - OVERHEAD]));
    let inside = &mut inside.0[..];
    assert!(slot::open(next, iv, OPEN, body, inside).is_err());
    slot::open(present, iv, OPEN, body, inside).unwrap();
    let new_iv = slot::seal(next, OPEN, new, out).unwrap();
    assert!(new_iv != *iv && out != body);
    // It reads back what it wrote.
    slot::open(next, &new_iv, OPEN, out, inside).unwrap();
    assert!(*inside == *new);
}

fn volume() -> VolumeKey<'static> {
    VolumeKey::new(&VOLUME).unwrap()
}

/// Whether a key that came out of a lock is the volume's, as the boot stub
/// and the storage server find it: a root record shows the key's ID, which
/// is a hash of the key. `aspis_store::mount::Shown::is_of` does the same.
fn is_the_disks(key: &VolumeKey<'_>) -> bool {
    key_id(key.octets()) == key_id(&VOLUME)
}

/// What the boot stub does with the disk's lock, and leaves in the storage
/// server's page, with the fields of a next lock.
fn stub_for_the_disk(lock: &[u8; 128], memory: &mut Memory, out: &mut [u8; page::LEN]) {
    let (lock, cost) = Lock::judge(lock).unwrap();
    let unlock = UnlockKey::derive(PASSPHRASE, lock.salt(), cost, memory).unwrap();
    let wrapping = unlock.disk_wrapping_key(lock.step());
    let mut page = DiskPage::make(out);
    let right = |key: VolumeKey<'_>| is_the_disks(&key);
    page.unlock(&lock, wrapping.key(), &UUID, right).unwrap();
    page.put_next(&wrapping.next(cost, salt()));
}

/// What the storage server does: it takes the key out of the lock, wraps it
/// again, and clears what it was wrapped with.
fn storage(lock: &Lock, page: &mut [u8; page::LEN]) {
    let mut page = DiskPage::open(page).unwrap();
    let right = |key: VolumeKey<'_>| is_the_disks(&key);
    page.unlock_with_next(lock, &UUID, right).unwrap();
    let (key, mut following) = page.split().unwrap();
    let next = following.get().unwrap().unwrap();
    let new = next.wrap(key.unwrap(), &UUID, nonce(9)).unwrap();
    assert!(new != *lock && next.made(&new));
    following.clear();
}

const NOTHING: Vec<String> = Vec::new();

/// [`on_own_stack`], for a thread that has used `FREED` already. On macOS a
/// thread's first use of such a value puts every register on the stack, and
/// after an operation some still hold pieces of a key: `aspis-seal` clears
/// no registers, and says so.
fn stack_of(mut run: impl FnMut()) -> Vec<u8> {
    on_own_stack(|| {
        drop(black_box(Box::new(0u8)));
        run();
    })
}

/// How far down a stack an operation of `aspis-seal` may use it: what it
/// wipes, with the frames above that.
const DEEPEST: usize = STACK + (2 << 10);

#[test]
fn no_operation_leaves_a_key_on_the_stack() {
    let Keys {
        slot: slot_keys,
        disk,
        wanted,
        ..
    } = keys();
    let mut memory = cost().reserve().unwrap();
    let unlock = UnlockKey::derive(PASSPHRASE, &salt(), cost(), &mut memory).unwrap();
    let (iv, body) = stored(&unlock);
    let [key, other] = slot_keys.each_ref().map(|k| SlotKey::new(k).unwrap());
    assert_eq!(unlock.slot_key(&step(0)).key(), key);

    let disk_key = unlock.disk_wrapping_key(&Step::new(LOCK_STEP).unwrap());
    assert_eq!(disk_key.key(), LockKey::new(&disk).unwrap());
    let next_lock = disk_key.next(cost(), salt());
    let lock = next_lock.wrap(volume(), &UUID, nonce(5)).unwrap();
    // The places that the caller gives are on no stack.
    let inside = contents(0);
    let mut short_body = vec![0; SHORT + OVERHEAD];
    let short_iv = slot::seal(key, OPEN, &inside[..SHORT], &mut short_body).unwrap();
    let room = std::cell::RefCell::new(vec![0; MOST_BODY]);
    let slot_page = std::cell::RefCell::new(Box::new([0; PAGE_LEN]));
    SlotPage::write(&mut slot_page.borrow_mut(), key, Some(other));
    let place = std::cell::RefCell::new(Box::new([0; 32]));
    let disk_page = std::cell::RefCell::new(Box::new([0; page::LEN]));
    DiskPage::make(&mut disk_page.borrow_mut()).put_next(&next_lock);

    let operations: [(&str, bool, &dyn Fn()); 18] = [
        ("disk_wrapping_key", true, &|| {
            let step = Step::new(LOCK_STEP).unwrap();
            drop(black_box(unlock.disk_wrapping_key(&step)))
        }),
        ("NextLock::wrap", true, &|| {
            assert!(next_lock.wrap(volume(), &UUID, nonce(6)).is_ok())
        }),
        ("Lock::unwrap", true, &|| {
            lock.unwrap(disk_key.key(), &UUID, &mut place.borrow_mut())
                .unwrap()
        }),
        ("Lock::unwrap, refused", true, &|| {
            let other = LockKey::new(&slot_keys[0]).unwrap();
            assert!(lock.unwrap(other, &UUID, &mut place.borrow_mut()).is_err())
        }),
        ("DiskPage::unlock_with_next", true, &|| {
            let mut page = disk_page.borrow_mut();
            let mut page = DiskPage::open(&mut page).unwrap();
            let right = |key: VolumeKey<'_>| is_the_disks(&key);
            page.unlock_with_next(&lock, &UUID, right).unwrap()
        }),
        ("DiskPage::unlock_with_next, another key", true, &|| {
            let mut page = disk_page.borrow_mut();
            let mut page = DiskPage::open(&mut page).unwrap();
            let wrong = |key: VolumeKey<'_>| !is_the_disks(&key);
            assert!(page.unlock_with_next(&lock, &UUID, wrong).is_err());
            assert!(!page.has_key());
            // The next one needs it.
            let right = |key: VolumeKey<'_>| is_the_disks(&key);
            page.unlock_with_next(&lock, &UUID, right).unwrap()
        }),
        ("DiskPage::split", false, &|| {
            let mut page = disk_page.borrow_mut();
            drop(black_box(DiskPage::open(&mut page).unwrap().split()))
        }),
        ("slot_key", true, &|| {
            drop(black_box(unlock.slot_key(&step(0))))
        }),
        ("slot::seal", true, &|| {
            let own = slot::seal(key, OPEN, &inside, &mut room.borrow_mut());
            assert_eq!(own, Ok(iv))
        }),
        ("slot::seal, a short record", true, &|| {
            let room = &mut room.borrow_mut()[..SHORT + OVERHEAD];
            let own = slot::seal(key, OPEN, &inside[..SHORT], room);
            assert_eq!(own, Ok(short_iv))
        }),
        ("slot::seal, refused", false, &|| {
            let room = &mut room.borrow_mut()[1..];
            assert!(slot::seal(key, OPEN, &inside, room).is_err())
        }),
        ("slot::open", true, &|| {
            let room = &mut room.borrow_mut()[OVERHEAD..];
            slot::open(key, &iv, OPEN, &body, room).unwrap();
            assert!(*room == inside)
        }),
        ("slot::open, a short record", true, &|| {
            let room = &mut room.borrow_mut()[..SHORT];
            slot::open(key, &short_iv, OPEN, &short_body, room).unwrap();
            assert!(*room == inside[..SHORT])
        }),
        ("slot::open, refused", true, &|| {
            let room = &mut room.borrow_mut()[OVERHEAD..];
            assert!(slot::open(other, &iv, OPEN, &body, room).is_err());
            assert!(room.iter().all(|o| *o == 0))
        }),
        ("slot::open, a changed iv", true, &|| {
            let room = &mut room.borrow_mut()[OVERHEAD..];
            assert!(slot::open(key, &[1; IV_LEN], OPEN, &body, room).is_err())
        }),
        ("SlotPage::write", false, &|| {
            SlotPage::write(&mut slot_page.borrow_mut(), key, Some(other))
        }),
        ("SlotPage::read", false, &|| {
            let page = slot_page.borrow();
            let read = SlotPage::read(&page).unwrap();
            assert!(read.present == Some(key) && read.next == Some(other))
        }),
        ("SlotKey::copy_to", false, &|| {
            key.copy_to(&mut place.borrow_mut())
        }),
    ];
    for (name, wipes, run) in operations {
        // The first run in a process can go deeper, to find a function or
        // what the processor offers.
        run();
        let stack = stack_of(run);
        assert_eq!(found(&stack, &wanted), NOTHING, "{name}");
        let depth = depth(&stack);
        println!("{name}: {depth} octets down");
        if wipes {
            assert!((STACK..DEEPEST).contains(&depth), "{name}: {depth}");
        } else {
            assert!(depth < STACK, "{name}: {depth}");
        }
    }
}

#[test]
fn neither_program_leaves_a_key_on_the_stack_or_the_heap() {
    let Keys { wanted, .. } = keys();
    let mut memory = cost().reserve().unwrap();
    let unlock = UnlockKey::derive(PASSPHRASE, &salt(), cost(), &mut memory).unwrap();
    let old = stored(&unlock);

    let mut slot_page = Box::new([0; PAGE_LEN]);
    let stack = stack_of(|| stub(&mut memory, &mut slot_page));
    assert_eq!(found(&stack, &wanted), NOTHING, "the stub's stack");
    let (new, mut out) = (contents(1), vec![0; MOST_BODY]);
    let stack = stack_of(|| service(&old, &slot_page, &new, &mut out));
    assert_eq!(found(&stack, &wanted), NOTHING, "the key service's stack");
    assert_eq!(found(&out, &wanted), NOTHING, "the slot that it wrote");
    let keys = [0, 1].map(|piece| format!("a slot key, piece {piece}"));
    assert_eq!(found(&*slot_page, &wanted), keys, "the page has them");

    // The disk's lock, and the storage server's page, which isn't on the
    // stack. Nothing that was freed has the volume key either: the server
    // frees nothing.
    let lock = {
        let wrapping = unlock.disk_wrapping_key(&Step::new(LOCK_STEP).unwrap());
        let next = wrapping.next(cost(), salt());
        next.wrap(volume(), &UUID, nonce(5)).unwrap()
    };
    let mut disk_page = Box::new([0; page::LEN]);
    let octets = lock.octets();
    let stack = stack_of(|| stub_for_the_disk(&octets, &mut memory, &mut disk_page));
    assert_eq!(found(&stack, &wanted), NOTHING, "the stub's stack");
    let blocks = freed(|| stub_for_the_disk(&octets, &mut memory, &mut [0; page::LEN]));
    for block in &blocks {
        assert_eq!(found(block, &wanted), NOTHING, "the stub's freed memory");
    }
    let mut own = disk_page.clone();
    let stack = stack_of(|| storage(&lock, &mut own));
    assert_eq!(
        found(&stack, &wanted),
        NOTHING,
        "the storage server's stack"
    );
    assert_eq!(freed(|| storage(&lock, &mut disk_page)).len(), 0);
    let key = ["the volume key, piece 0", "the volume key, piece 1"];
    assert_eq!(found(&*disk_page, &wanted), key, "the page has it alone");

    // What each frees that had a secret in it: the stub the unlock key and two
    // slot keys, the key service its copies of those and the contents.
    let blocks = [
        freed(|| stub(&mut memory, &mut [0; PAGE_LEN])),
        freed(|| service(&old, &slot_page, &new, &mut out)),
    ];
    let of = |blocks: &[Vec<u8>], len| blocks.iter().filter(|b| b.len() == len).count();
    assert!(of(&blocks[0], 32) >= 3 && of(&blocks[1], 32) >= 2);
    assert_eq!(of(&blocks[1], new.len()), 1);
    for (blocks, who) in blocks.iter().zip(["the stub", "the key service"]) {
        for block in blocks {
            assert_eq!(found(block, &wanted), NOTHING, "{who}'s freed memory");
        }
    }
}

/// The control: the same work by hand, without the wipe, leaves keys and
/// contents behind, and goes less than half as deep as the wipe.
#[test]
fn the_same_work_without_the_wipe_leaves_keys_on_the_stack() {
    let Keys {
        unlock,
        slot: slot_keys,
        body: body_key,
        disk,
        wanted,
    } = keys();
    let long = contents(0);
    let mut out = vec![0; MOST_BODY];
    let mut key = Box::new([0; 32]);
    let mut place = Box::new([0; 48]);
    let works: [(&str, &str, &mut dyn FnMut()); 7] = [
        ("the store's check of a key", "the volume key", &mut || {
            assert!(is_the_disks(&volume()));
        }),
        ("the disk's derivation", "the unlock key", &mut || {
            assert_eq!(hashed("disk wrapping key", &unlock, &LOCK_STEP), disk);
        }),
        ("the disk's cipher", "the disk's wrapping key", &mut || {
            let cipher = ChaCha20Poly1305Key::from_bytes(&disk);
            cipher
                .seal(&[5; 12], OPEN, &VOLUME, &mut place[..])
                .unwrap();
        }),
        ("the slot's derivation", "the unlock key", &mut || {
            *key = hashed("slot key", &unlock, &STEPS[0]);
        }),
        ("iv's derivation", "the contents", &mut || {
            let more = [&[1; 32], &long[..SHORT]].concat();
            assert_ne!(hashed("slot iv", &slot_keys[0], &more), [0; 32]);
        }),
        ("the body key's derivation", "a slot key", &mut || {
            assert_ne!(hashed("slot body key", &slot_keys[0], &[1; 32]), [0; 32]);
        }),
        ("the slot's cipher", "a body key", &mut || {
            let cipher = ChaCha20Poly1305Key::from_bytes(&body_key);
            cipher.seal(&[0; 12], OPEN, &long, &mut out).unwrap();
        }),
    ];
    for (name, left, run) in works {
        run();
        let stack = stack_of(run);
        let found = found(&stack, &wanted);
        let depth = depth(&stack);
        println!("{name}: {depth} octets down, and left {found:?}");
        assert!(found.iter().any(|n| n.starts_with(left)), "{name}");
        assert!(depth <= STACK / 2, "{name}: {depth}");
    }
}

/// Each type that says it clears itself on drop does so before its memory is
/// freed. `Memory` is the one that isn't here: after a derivation it is
/// clear already, so its own test is in `crates/crypto/src/argon2.rs`.
#[test]
fn each_secret_type_is_zeros_when_it_is_freed() {
    let mut phrase = Phrase::new();
    for _ in 0..128 {
        assert!(phrase.push('~'));
    }
    let mut memory = cost().reserve().unwrap();
    let unlock = UnlockKey::derive(PASSPHRASE, &salt(), cost(), &mut memory).unwrap();
    let slot = unlock.slot_key(&step(0));
    let disk = unlock.disk_wrapping_key(&step(0));

    let zeros = |len: usize| vec![vec![0; len]];
    assert_eq!(freed(|| drop(phrase)), zeros(128), "Phrase");
    assert_eq!(freed(|| drop(unlock)), zeros(32), "UnlockKey");
    assert_eq!(freed(|| drop(slot)), zeros(32), "HeldSlotKey");
    assert_eq!(freed(|| drop(disk)), zeros(32), "DiskWrappingKey");
    // The control: a plain box isn't cleared, and that shows.
    let plain = black_box(Box::new(VOLUME));
    assert_eq!(freed(|| drop(plain)), [VOLUME.to_vec()]);
}
