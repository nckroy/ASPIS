// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-seal` leaves behind (ADR 0069, rule 5): no key on the stack
//! that it used, and none in the heap memory that it freed. Each secret type
//! is zeros by the time its memory is freed.
//!
//! The boot stub, which has no process isolation, is what this is for. Its
//! keys would open every stored envelope of a passphrase, older ones too.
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
use aspis_crypto::mac::{HmacSha256, hkdf_sha256_extract};
use aspis_seal::{
    DataKey, Head, Next, Nonce, Phrase, STACK, Salt, SealCost, Step, UnlockKey, WrappingKey,
    check_mark, mark, open_body, page, seal_body,
};
use used_stack::{depth, found, on_own_stack, want};

const PASSPHRASE: &[u8] = b"a phrase that this test looks for";
const KIB: u32 = 64 << 10;
const SALT: [u8; 16] = *b"0123456789abcdef";
/// The step of the stored envelope, and that of the next.
const STEPS: [[u8; 16]; 2] = [*b"the stored step.", *b"and the next one"];
/// The data key of the stored envelope, and that of the next.
const DATA: [[u8; 32]; 2] = [
    *b"the stored data key, 32 octets..",
    *b"and here is the next data key...",
];
const RECORD: &[u8] = b"the record that both tags bind, which is no secret";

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

fn labeled(name: &str, step: &[u8]) -> Vec<u8> {
    [b"aspis-seal/1 ", name.as_bytes(), b"\0", step].concat()
}

/// Extract and Expand of `key`.
fn expanded(key: &[u8; 32], info: &[u8]) -> ([u8; 32], [u8; 32]) {
    let prk = hkdf_sha256_extract(None, key);
    let mut out = [0; 32];
    prk.expand(info, &mut out).unwrap();
    (*prk.as_bytes(), out)
}

struct Keys {
    unlock: [u8; 32],
    wrapping: [[u8; 32]; 2],
    wanted: HashMap<[u8; 16], String>,
}

/// Every secret of both envelopes, in each form that it takes at work.
fn keys() -> Keys {
    let cost = Cost::new(KIB, 1).unwrap();
    let mut memory = Memory::new(cost).unwrap();
    let unlock = *derive(PASSPHRASE, &SALT, cost, &mut memory)
        .unwrap()
        .as_bytes();
    let mut wanted = HashMap::new();
    let mut add = |name: &str, key: &[u8; 32]| {
        // As it is, and as HMAC pads it. SHA-256 also has each as numbers of
        // 32 bits, whose octets lie the other way round.
        for (form, pad) in [("", 0), (" with ipad", 0x36), (" with opad", 0x5c)] {
            let mut octets = key.map(|o| o ^ pad);
            want(&mut wanted, &format!("{name}{form}"), &octets);
            octets
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .for_each(|w| w.reverse());
            want(&mut wanted, &format!("{name}{form}, as numbers"), &octets);
        }
    };
    add("the unlock key", &unlock);
    let wrapping = STEPS.map(|step| {
        let (prk, key) = expanded(&unlock, &labeled("wrapping key", &step));
        add("the unlock key's PRK", &prk);
        add("a wrapping key", &key);
        key
    });
    for data in &DATA {
        add("a data key", data);
        let (prk, body) = expanded(data, &labeled("body key", b""));
        add("a data key's PRK", &prk);
        add("a body key", &body);
        add("a mark key", &expanded(data, &labeled("mark key", b"")).1);
    }
    want(&mut wanted, "the passphrase", PASSPHRASE);
    Keys {
        unlock,
        wrapping,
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

/// What is stored: the head, and a body as long as one can be.
fn stored(unlock: &UnlockKey) -> (Head, Vec<u8>) {
    let data = DataKey::new(&DATA[0]).unwrap();
    let head = Next::new(unlock, cost(), salt(), step(0))
        .wrap(&data, nonce(1))
        .unwrap();
    let body = seal_body(&data, nonce(2), RECORD, &[0x11; 7884]).unwrap();
    (head, body)
}

/// Everything that the boot stub does with keys at a start.
fn stub(head: &Head, memory: &mut Memory, out: &mut [u8; page::LEN]) {
    let unlock = UnlockKey::derive(PASSPHRASE, &salt(), cost(), memory).unwrap();
    let data = head.unwrap(&unlock.wrapping_key(&step(0))).unwrap();
    let next = Next::new(&unlock, cost(), salt(), step(1));
    page::write(out, Some(&data), Some(&next));
}

/// Everything that the key service does with them.
fn service(head: &Head, body: &[u8], page: &mut [u8; page::LEN]) {
    let read = page::read(page).unwrap();
    let (present, next) = (read.present.unwrap(), read.next.unwrap());
    let inside = open_body(&present, &[2; 12], RECORD, body).unwrap();
    let tag = mark(&present, RECORD);
    check_mark(&present, RECORD, &tag).unwrap();
    assert!(check_mark(&present, RECORD, &[0; 32]).is_err());
    let data = DataKey::new(&DATA[1]).unwrap();
    let new = next.wrap(&data, nonce(3)).unwrap();
    assert!(next.made(&new) && !next.made(head));
    assert!(next.unwrap(&new).unwrap() == data && data != present);
    black_box(seal_body(&data, nonce(4), RECORD, &inside).unwrap());
    page::replace_data_key(page, &data).unwrap();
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
        wrapping, wanted, ..
    } = keys();
    let mut memory = cost().reserve().unwrap();
    let unlock = UnlockKey::derive(PASSPHRASE, &salt(), cost(), &mut memory).unwrap();
    let (head, body) = stored(&unlock);
    let [key, other] = wrapping.map(|k| WrappingKey::new(&k).unwrap());
    assert_eq!(unlock.wrapping_key(&step(0)), key);
    let data = DataKey::new(&DATA[0]).unwrap();
    let next = Next::new(&unlock, cost(), salt(), step(1));
    let tag = mark(&data, RECORD);
    let mut full = [0; page::LEN];
    page::write(&mut full, Some(&data), Some(&next));

    let operations: [(&str, bool, &dyn Fn()); 11] = [
        ("wrapping_key", true, &|| {
            drop(black_box(unlock.wrapping_key(&step(0))))
        }),
        ("Head::unwrap", true, &|| {
            drop(black_box(head.unwrap(&key).unwrap()))
        }),
        ("Head::unwrap, refused", true, &|| {
            assert!(head.unwrap(&other).is_err())
        }),
        ("Next::new", true, &|| {
            drop(black_box(Next::new(&unlock, cost(), salt(), step(1))));
        }),
        ("Next::wrap", true, &|| {
            assert!(next.wrap(&data, nonce(3)).is_ok())
        }),
        ("seal_body", true, &|| {
            drop(black_box(seal_body(&data, nonce(4), RECORD, &[0x11; 7884])));
        }),
        ("open_body", true, &|| {
            drop(black_box(
                open_body(&data, &[2; 12], RECORD, &body).unwrap(),
            ));
        }),
        ("mark", true, &|| assert_eq!(mark(&data, RECORD), tag)),
        ("check_mark", true, &|| {
            check_mark(&data, RECORD, &tag).unwrap()
        }),
        ("DataKey::new", false, &|| {
            drop(black_box(DataKey::new(&DATA[1])))
        }),
        ("page::read", false, &|| {
            drop(black_box(page::read(&full).unwrap()))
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
    let (head, body) = stored(&unlock);

    let mut full = [0; page::LEN];
    let stack = stack_of(|| stub(&head, &mut memory, &mut full));
    assert_eq!(found(&stack, &wanted), NOTHING, "the stub's stack");
    let mut own = full;
    let stack = stack_of(|| service(&head, &body, &mut own));
    assert_eq!(found(&stack, &wanted), NOTHING, "the key service's stack");

    let blocks = [
        freed(|| stub(&head, &mut memory, &mut [0; page::LEN])),
        freed(|| service(&head, &body, &mut full)),
    ];
    for (blocks, who) in blocks.iter().zip(["the stub", "the key service"]) {
        assert!(
            blocks.iter().filter(|b| b.len() == 32).count() >= 4,
            "{who}"
        );
        for block in blocks {
            assert_eq!(found(block, &wanted), NOTHING, "{who}'s freed memory");
        }
    }
}

/// The control: the same work by hand, without the wipe, leaves keys behind,
/// and goes less than half as deep as the wipe.
#[test]
fn the_same_work_without_the_wipe_leaves_keys_on_the_stack() {
    let Keys {
        unlock,
        wrapping,
        wanted,
    } = keys();
    let info = labeled("wrapping key", &STEPS[0]);
    let long = vec![0x11; 7884];
    let mut out = vec![0; 7900];
    let mut key = Box::new([0; 32]);
    let works: [(&str, &str, &mut dyn FnMut()); 3] = [
        ("HKDF", "the unlock key's PRK", &mut || {
            let prk = hkdf_sha256_extract(None, &unlock);
            prk.expand(&info, &mut key[..]).unwrap();
        }),
        ("the cipher", "a wrapping key", &mut || {
            let cipher = ChaCha20Poly1305Key::from_bytes(&wrapping[0]);
            cipher.seal(&[1; 12], RECORD, &long, &mut out).unwrap();
        }),
        ("HMAC", "a mark key", &mut || {
            let mut tag = HmacSha256::new(&expanded(&DATA[0], &labeled("mark key", b"")).1);
            tag.update(RECORD);
            assert!(tag.verify(&[0; 32]).is_err());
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
    let next = Next::new(&unlock, cost(), salt(), step(1));
    let data = DataKey::new(&DATA[0]).unwrap();
    let body = seal_body(&data, nonce(2), RECORD, &[0x11; 100]).unwrap();
    let inside = open_body(&data, &[2; 12], RECORD, &body).unwrap();
    let wrapping = unlock.wrapping_key(&step(0));

    let zeros = |len: usize| vec![vec![0; len]];
    assert_eq!(freed(|| drop(phrase)), zeros(128), "Phrase");
    assert_eq!(freed(|| drop(unlock)), zeros(32), "UnlockKey");
    assert_eq!(freed(|| drop(wrapping)), zeros(32), "WrappingKey");
    assert_eq!(freed(|| drop(next)), zeros(32), "Next");
    assert_eq!(freed(|| drop(data)), zeros(32), "DataKey");
    assert_eq!(freed(|| drop(inside)), zeros(100), "an opened body");
    // The control: a plain box isn't cleared, and that shows.
    let plain = black_box(Box::new(DATA[0]));
    assert_eq!(freed(|| drop(plain)), [DATA[0].to_vec()]);
}
