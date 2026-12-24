// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What the emergency secret leaves on the stack and in freed memory (ADR
//! 0098, rule 3), and how deep the root key's calls go in the key service.
//!
//! Whoever has the secret can open every copy of a crashed server's memory
//! that was encrypted to its public key, on every node that has it. So the
//! service must have no piece of it when the root key's session has ended.
//! What the root key itself leaves is the RSA library's, and the program
//! clears that (ADR 0086, rule 8, and `heap_key.rs`).

#[path = "../../keys/tests/common/mod.rs"]
mod common;
mod used_stack;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::hint::black_box;

use aspis_crypto::aead;
use aspis_crypto::hash::shake256;
use aspis_crypto::xwing::XWingSecretKey;
use aspis_keys::job::Found;
use aspis_keys::secret::STACK;
use aspis_keys::service::{Client, Keys, ROOT_PIECE, Which};
use aspis_keys::{Composite, EmergencySecret, PrivateKey, RecoveryKey, RootFile, Scheme, root};
use common::model::*;
use common::*;
use used_stack::{depth, found, on_own_stack, want};

const NOTHING: Vec<String> = Vec::new();
const US: Client = Client(1);

thread_local! {
    /// The octets of what was freed, while somebody wants them.
    static FREED: Cell<Option<Vec<Vec<u8>>>> = const { Cell::new(None) };
}

/// The system's allocator, which can keep a copy of each block as it is
/// freed (`seal_secrets.rs`).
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
}

#[global_allocator]
static HEAP: Watching = Watching;

/// [`on_own_stack`], without what a thread's first use of the heap leaves
/// (`seal_secrets.rs`). Also what `run` freed.
fn stack_of(run: &mut dyn FnMut()) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut freed = Vec::new();
    let stack = on_own_stack(|| {
        drop(black_box(Box::new(0u8)));
        FREED.set(Some(Vec::with_capacity(1 << 12)));
        run();
        freed = FREED.take().unwrap();
    });
    (stack, freed)
}

/// Everything of an emergency secret to look for: its octets, and ML-KEM's
/// seed and X25519's secret key, which X-Wing makes of them.
fn wanted(secret: &[u8; 32]) -> HashMap<[u8; 16], String> {
    let mut wanted = HashMap::new();
    want(&mut wanted, "the emergency secret", secret);
    let mut expanded = [0; 96];
    shake256(secret, &mut expanded);
    want(&mut wanted, "the expanded secret", &expanded);
    wanted
}

/// A service with real keys, the test's own.
fn service() -> (World, Keys<World, Composite>) {
    let world = World::new(5);
    let names = ["genesis", "node", "root", "spare", "tree"];
    let found = |name: &str| Found {
        private: PrivateKey::copied(&key(name).private).unwrap(),
        public: Box::new(key(name).public.as_slice().try_into().unwrap()),
    };
    world.sim().stock = names.map(found).into();
    let mut keys = world.start_with::<Composite>(true);
    settle(&mut keys);
    (world, keys)
}

/// A call's name, the stack that it used, and what it freed.
type Used = (&'static str, Vec<u8>, Vec<Vec<u8>>);

/// The root key's session of a founding, the certificate after it, and the
/// file opened again, each call on a stack of its own. Then the secret, which
/// only the file says.
fn calls() -> (Vec<Used>, [u8; 32]) {
    let (_, mut keys) = service();
    let mut all = Vec::new();
    let mut on = |name, run: &mut dyn FnMut()| {
        let (stack, freed) = stack_of(run);
        all.push((name, stack, freed));
    };
    let mut digest = [0; 32];
    on("make", &mut || {
        digest = *keys.make_root(US, about_root()).unwrap().emergency;
    });
    on("emergency", &mut || {
        drop(black_box(keys.root_emergency(US).unwrap().to_vec()))
    });
    on("seal", &mut || keys.seal_root(US).unwrap());
    let file = keys.sealed_root(US).unwrap().to_vec();
    let recovery = *keys.root_recovery(US).unwrap();
    let len = file.len() as u16;
    let fill = |keys: &mut Keys<World, Composite>| {
        for (n, piece) in file.chunks(ROOT_PIECE).enumerate() {
            keys.fill_root(US, (n * ROOT_PIECE) as u16, piece).unwrap();
        }
    };
    fill(&mut keys);
    on("check", &mut || {
        keys.check_root(US, len, &recovery).unwrap()
    });
    let mut wrong = recovery;
    wrong[0] ^= 1;
    on("check, refused", &mut || {
        assert!(keys.check_root(US, len, &wrong).is_err())
    });
    on("end", &mut || keys.end_root(US).unwrap());
    on("certify_node", &mut || {
        let made = keys.certify_node(REALM, 1_800_000_000, Some(&digest), Which::Operational);
        drop(black_box(made.unwrap()));
    });
    fill(&mut keys);
    on("open", &mut || {
        assert_eq!(
            *keys.open_root(US, len, &recovery).unwrap().emergency,
            digest
        )
    });
    on("a client that left", &mut || keys.root_client_left(US));

    // What the calls that open a composite key are as deep as.
    let root = key("root");
    let private = PrivateKey::copied(&root.private).unwrap();
    on("opening a composite key, by itself", &mut || {
        drop(black_box(Composite::open(&private, &root.public).unwrap()))
    });

    let recovery = RecoveryKey::new(&recovery).unwrap();
    let secrets = RootFile::read(&file).unwrap().open(&recovery).unwrap();
    assert_eq!(*secrets.emergency.public_key().unwrap().digest(), digest);
    (all, *secrets.emergency.octets())
}

/// No call of the root key's session leaves a piece of the emergency secret,
/// and how deep each goes is printed, for whoever sizes the program's stack.
#[test]
fn no_call_leaves_the_emergency_secret() {
    // The first run in a process can go deeper, to find a function or what
    // the processor offers.
    calls();
    let (all, secret) = calls();
    let wanted = wanted(&secret);
    for (name, stack, freed) in &all {
        println!("{name}: {} octets down", depth(stack));
        assert_eq!(found(stack, &wanted), NOTHING, "{name}: the stack");
        for block in freed {
            assert_eq!(found(block, &wanted), NOTHING, "{name}: freed memory");
        }
    }
    // The emergency key adds nothing to what the program's stack must hold:
    // `make`, `open` and `certify_node` go as deep as the opening of a
    // composite key, and the others are far from it.
    let deep = |name: &str| depth(&all.iter().find(|u| u.0 == name).unwrap().1);
    let open = deep("opening a composite key, by itself");
    for name in ["make", "open", "certify_node"] {
        let deep = deep(name);
        assert!(deep < open.max(STACK) + (8 << 10), "{name}: {deep}");
    }
    for name in ["seal", "check", "check, refused"] {
        let deep = deep(name);
        assert!((root::STACK..root::STACK + (8 << 10)).contains(&deep));
    }
    let sizes: Vec<_> = all[0].2.iter().map(Vec::len).collect();
    assert!(sizes.contains(&32), "the search looks at freed blocks");
}

/// The calls of a node that asks its realm for a certificate (C36). Each goes
/// as deep as the opening of a composite key, and no deeper, so the program's
/// stack needn't grow for them.
#[test]
fn a_change_of_keys_needs_no_more_stack() {
    let run = || {
        let (world, mut keys) = service();
        let mut all = Vec::new();
        let mut on = |name, run: &mut dyn FnMut()| {
            let (stack, _) = stack_of(run);
            all.push((name, depth(&stack)));
        };
        let node = key("node");
        let private = PrivateKey::copied(&node.private).unwrap();
        on("opening a composite key, by itself", &mut || {
            drop(black_box(Composite::open(&private, &node.public).unwrap()))
        });
        keys.certify_node(REALM, 1_800_000_000, None, Which::Operational)
            .unwrap();
        let mut next = None;
        on("make_next", &mut || next = Some(keys.make_next().unwrap()));
        on("certify_node for the next key", &mut || {
            let made = keys.certify_node(REALM, 1_800_000_000, None, Which::Next);
            drop(black_box(made.unwrap()))
        });
        let ca = world.see().disk.slot().unwrap().authority();
        for (name, which) in [
            ("request by the next key", Which::Next),
            ("request by the operational key", Which::Operational),
        ] {
            on(name, &mut || {
                drop(black_box(keys.request(which, &ca).unwrap()))
            });
        }
        on("succession", &mut || {
            drop(black_box(keys.succession().unwrap()))
        });
        on("take_emergency", &mut || {
            keys.take_emergency(REALM, &emergency_octets().1).unwrap()
        });
        on("switch_key", &mut || {
            keys.switch_key(&next.unwrap()).unwrap()
        });
        let authority = world.see().disk.slot().unwrap().authority();
        on("renounce", &mut || keys.renounce(&authority).unwrap());
        assert!(keys.wants_reboot());
        all
    };
    run();
    let all = run();
    let (_, open) = all[0];
    for (name, deep) in all {
        println!("{name}: {deep} octets down");
        assert!(deep < open.max(STACK) + (8 << 10), "{name}: {deep}");
    }
}

/// The control for the file: its encryption without the wipe leaves the
/// secret behind, and goes less than a third as deep as the wipe.
#[test]
fn the_file_without_the_wipe_stays_on_the_stack() {
    let (secret, _) = emergency_octets();
    let plain = [&key("root").private[..], &secret].concat();
    let mut wrapped = vec![0; plain.len() + aead::TAG_LEN];
    let mut opened = vec![0; plain.len()];
    let mut seal = || {
        let key = aead::ChaCha20Poly1305Key::from_bytes(&RECOVERY);
        key.seal(&[1; 12], b"", &plain, &mut wrapped).unwrap();
        key.open(&[1; 12], b"", &wrapped, &mut opened).unwrap();
    };
    seal();
    let (stack, _) = stack_of(&mut seal);
    let (found, depth) = (found(&stack, &wanted(&secret)), depth(&stack));
    println!("a file's cipher: {depth} octets down, and it left {found:?}");
    assert!(!found.is_empty());
    assert!(depth <= root::STACK / 3, "{depth}");
}

/// The public key's derivation wipes what it used, and the same work without
/// the wipe leaves the secret behind, and goes less than a third as deep.
#[test]
fn the_derivation_is_wiped() {
    let (octets, _) = emergency_octets();
    let wanted = wanted(&octets);
    let secret = EmergencySecret::new(&octets).unwrap();
    let mut wiped = || drop(black_box(secret.public_key().unwrap()));
    wiped();
    let (stack, freed) = stack_of(&mut wiped);
    assert_eq!(found(&stack, &wanted), NOTHING);
    for block in &freed {
        assert_eq!(found(block, &wanted), NOTHING);
    }
    let whole = depth(&stack);
    assert!((STACK..STACK + (8 << 10)).contains(&whole), "{whole}");

    let mut control = || {
        let key = XWingSecretKey::from_bytes(secret.octets()).unwrap();
        drop(black_box(key.public_key()));
    };
    control();
    let (stack, _) = stack_of(&mut control);
    let (found, depth) = (found(&stack, &wanted), depth(&stack));
    println!("wiped: {whole} octets down; the work: {depth}, and it left {found:?}");
    assert!(!found.is_empty());
    assert!(depth <= STACK / 3, "{depth}");
}
