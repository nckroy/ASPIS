// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis-provider` leaves of a passphrase and of a code: nothing on the
//! stack that it used, and nothing in the memory that it freed (ADR 0069, rule
//! 5; ADR 0099, rule 16, proposed). It is here because an allocator takes
//! `unsafe` code, which that crate forbids. It also says how much stack and
//! heap a login takes.
//!
//! Whoever hands the typed octets in clears them: they are borrowed here, and
//! never on the stack that is searched.

mod used_stack;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hint::black_box;

use aspis_crypto::argon2::STACK;
use aspis_interfaces::aspis::login::v1::types::Ending;
use aspis_provider::login::Refused;
use aspis_seal::SealCost;
use aspis_token::{Checker, Now};
use used_stack::{depth, found, on_own_stack, want};
use world::{ADAS, BAD, PAD, PROGRAM_KEY, Stand, TOKEN_KEY, World, ada, first_code, public};

#[path = "../../provider/tests/world/outside.rs"]
mod world;

const NEW: &str = "a new passphrase, which is longer than two pieces of 16";

thread_local! {
    /// The blocks that this thread has freed, while it keeps them.
    static FREED: Cell<Option<Vec<Vec<u8>>>> = const { Cell::new(None) };
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static MOST_LIVE: Cell<isize> = const { Cell::new(0) };
}

/// The longest block that is searched. The hash's own memory is longer. It is
/// clear when it is freed, which `crates/crypto/src/argon2.rs` tests.
const LONGEST: usize = 4 << 20;

/// The system's allocator, which can keep a copy of each block as it is
/// freed, and counts what each thread has.
struct Watching;

fn change(by: isize) {
    let live = LIVE.get() + by;
    LIVE.set(live);
    MOST_LIVE.set(MOST_LIVE.get().max(live));
}

// SAFETY: every block is the system allocator's.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        change(l.size() as isize);
        // SAFETY: the caller's promise, passed on, here and below. The block
        // is made of zeros, so that `dealloc` never reads what nobody wrote.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        change(-(l.size() as isize));
        // While a block is kept there is no list, so keeping it doesn't
        // come back here for its own memory.
        if l.size() <= LONGEST
            && let Some(mut list) = FREED.try_with(Cell::take).ok().flatten()
        {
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

/// What `run` frees, and the most octets that it had at once.
fn freed(run: impl FnOnce()) -> (Vec<Vec<u8>>, usize) {
    let before = LIVE.get();
    MOST_LIVE.set(before);
    FREED.set(Some(Vec::new()));
    run();
    let most = usize::try_from(MOST_LIVE.get() - before).unwrap();
    (FREED.take().unwrap(), most)
}

/// The least cost that a node accepts: 64 MiB and one pass.
fn stand() -> Stand {
    let cost = SealCost::check(64 << 10, 1).unwrap();
    Stand::founded_over(World::new(1), cost)
}

/// Octets that begin and end in the middle of a piece are looked for too: at
/// each of the first 16 places.
fn wanted(secrets: &[(&str, &[u8])]) -> HashMap<[u8; 16], String> {
    let mut wanted = HashMap::new();
    for (name, octets) in secrets {
        for from in 0..16.min(octets.len() - 15) {
            want(&mut wanted, name, &octets[from..]);
        }
    }
    wanted
}

#[test]
fn a_login_leaves_nothing_of_what_was_typed() {
    let stand = RefCell::new(stand());
    let opened = |name: &str, typed: &str| {
        let mut stand = stand.borrow_mut();
        let done = stand.call(|p| p.log_in(&PAD, name, typed));
        done.map(|opened| opened.login)
    };
    let login = opened("ada", ADAS).unwrap();
    let made = stand.borrow_mut().call(|p| p.create_person(&ada(), "ben"));
    let made = made.unwrap();
    let text = made.code.text().as_str().to_owned();
    let founders = first_code().text().as_str().to_owned();
    let mut octets = [0; 16];
    for (to, pair) in octets
        .iter_mut()
        .zip(text.replace('-', "").as_bytes().chunks(2))
    {
        *to = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let wanted = wanted(&[
        ("Ada's passphrase", ADAS.as_bytes()),
        ("a wrong one", BAD.as_bytes()),
        ("the new one", NEW.as_bytes()),
        ("the code's text", text.as_bytes()),
        ("the code", &octets),
    ]);
    let login = Cell::new(login);
    let key = public(PROGRAM_KEY).to_bytes();
    let works: [(&str, &dyn Fn()); 6] = [
        ("log_in", &|| login.set(opened("ada", ADAS).unwrap())),
        ("log_in, wrong", &|| assert!(opened("ada", BAD).is_err())),
        ("log_in, a passphrase as the name", &|| {
            assert!(opened(ADAS, BAD).is_err())
        }),
        ("first_passphrase", &|| {
            let mut stand = stand.borrow_mut();
            // It works once, and later says that it was used.
            let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &text, NEW));
            black_box(done).ok();
        }),
        ("first_passphrase, wrong", &|| {
            let mut stand = stand.borrow_mut();
            let done = stand.call(|p| p.first_passphrase(&PAD, "ben", &founders, NEW));
            assert!(done.is_err());
        }),
        ("change_passphrase", &|| {
            let mut stand = stand.borrow_mut();
            for (old, new) in [(ADAS, NEW), (NEW, ADAS)] {
                let done = stand.call(|p| p.change_passphrase(&PAD, login.get(), old, new));
                assert_eq!(done, Ok(()));
            }
        }),
    ];
    for (name, work) in works {
        let (blocks, most) = freed(work);
        assert!(!blocks.is_empty(), "{name}");
        for block in &blocks {
            assert_eq!(found(block, &wanted), [""; 0], "{name}, freed memory");
        }
        let mut run = || {
            // On macOS a thread's first use of a thread's own value puts every
            // register on the stack.
            drop(black_box(Box::new(0u8)));
            work();
        };
        let stack = on_own_stack(&mut run);
        assert_eq!(found(&stack, &wanted), [""; 0], "{name}, the stack");
        let depth = depth(&stack);
        println!(
            "{name}: {depth} octets of stack, {} KiB of heap",
            most >> 10
        );
        // What the hash clears, and the frames above it.
        assert!((STACK..STACK + (16 << 10)).contains(&depth), "{name}");
        // The hash's 64 MiB, and what this test's world and the two rows take.
        assert!(most < (64 << 20) + (512 << 10), "{name}: {most}");
    }
    // A token takes no such memory. The key service signs it, here the world,
    // which takes much more stack than the provider. So this looks at what
    // comes before the signature, and at the check of one.
    let renew = || {
        let mut stand = stand.borrow_mut();
        stand.call(|p| p.renew(&PAD, login.get(), &key[..], "aspis.pdp/1/@ask"))
    };
    let token = renew().unwrap();
    let keys = [public(TOKEN_KEY).clone()];
    let checker = Checker::new(world::realm().domain, &keys).unwrap();
    let now = Now::new(u64::try_from(token.ends).unwrap() - 300, 0);
    stand.borrow().world.borrow_mut().signs = false;
    let works: [(&str, &dyn Fn()); 2] = [
        ("renew, up to the signature", &|| assert!(renew().is_err())),
        ("the check of a signature", &|| {
            let read = checker.access_token(token.text.as_bytes(), now);
            assert!(read.is_ok());
        }),
    ];
    for (name, work) in works {
        work();
        let (_, most) = freed(work);
        let depth = depth(&on_own_stack(work));
        println!(
            "{name}: {depth} octets of stack, {} KiB of heap",
            most >> 10
        );
        assert!(depth < 128 << 10 && most < 256 << 10, "{name}");
    }
}

/// A token whose person was removed while the key service signed it goes to
/// nobody, and is cleared. What is looked for is a block that a manager would
/// take as a token: the signature alone, which the world has a copy of, is
/// none.
#[test]
fn a_token_that_is_refused_at_the_end_is_cleared() {
    let mut stand = stand();
    let ben = stand.person("ben", NEW);
    let login = stand.call(|p| p.log_in(&PAD, "ben", NEW)).unwrap().login;
    let key = public(PROGRAM_KEY).to_bytes();
    let keys = [public(TOKEN_KEY).clone()];
    let checker = Checker::new(world::realm().domain, &keys).unwrap();
    let takes = |blocks: &[Vec<u8>], ends: i64| {
        let now = Now::new(u64::try_from(ends).unwrap() - 300, 0);
        blocks.iter().any(|block| {
            // A block may be longer than the text in it.
            let is_text = |octet: &u8| octet.is_ascii_graphic();
            let len = block.iter().take_while(|octet| is_text(octet)).count();
            checker.access_token(&block[..len], now).is_ok()
        })
    };
    // The control: the text of one that was given, freed as it is.
    let token = stand
        .call(|p| p.renew(&PAD, login, &key[..], "aspis.pdp/1/@ask"))
        .unwrap();
    let (blocks, _) = freed(|| drop(black_box(String::from(token.text.as_str()))));
    assert!(takes(&blocks, token.ends));

    stand.world.borrow_mut().during_sign = Some(Box::new(move |world| {
        world.tree_now().revoke_id(&ben);
    }));
    let (blocks, _) = freed(|| {
        let done = stand.call(|p| p.renew(&PAD, login, &key[..], "aspis.pdp/1/@ask"));
        assert_eq!(done.unwrap_err(), Refused::Ended(Ending::PERSON));
    });
    assert!(!takes(&blocks, token.ends), "the token stayed");
}

/// The control: what isn't cleared is found, on the heap and on the stack.
#[test]
fn a_copy_that_nobody_clears_is_found() {
    let wanted = wanted(&[("Ada's passphrase", ADAS.as_bytes())]);
    let copy = || drop(black_box(ADAS.to_owned()));
    let (blocks, _) = freed(copy);
    assert!(blocks.iter().any(|block| !found(block, &wanted).is_empty()));
    let stack = on_own_stack(|| {
        let mut buffer = [0; ADAS.len()];
        buffer.copy_from_slice(ADAS.as_bytes());
        black_box(&buffer);
    });
    assert!(!found(&stack, &wanted).is_empty());
}
