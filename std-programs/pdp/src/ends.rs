// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The boot test `pdp-ends`: that ASPIS's `std` works between two threads,
//! what it doesn't have, and every way in which a program with it ends (ADR
//! 0090, rule 7). Each is an entry of its own, since each but the first ends
//! its process. What the root server says of the end is the result.

use aspis_rt::interfaces::sched_control::v1::Calls as _;
use aspis_rt::kernel::SchedControl;
use aspis_rt::start::Start;
use aspis_rt::thread::{Builder, Tls};
use idl_rt::kernel::Slot;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hint::black_box;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

const PAGE: u64 = 4096;
const HERE: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 80);

/// How often the value goes to the other thread and comes back.
const ROUNDS: u64 = 1_000;
/// The most that a thread waits for the other one. A wake that is lost would
/// take all of it, and fails.
const WAIT: Duration = Duration::from_secs(2);
/// The second thread's share: 2 ms in 20.
const SHARE: (u64, u64) = (2_000, 20_000);

/// How often the value was passed on: at an even number it is the main
/// thread's turn, and at an odd one the second one's.
static PASSED: Mutex<u64> = Mutex::new(0);
static CHANGED: Condvar = Condvar::new();

/// What a thread writes into its own values, and what the second one read
/// there: before it wrote, and in the end.
const MAIN_WROTE: u64 = 11;
const SECOND_WROTE: u64 = 22;
static SECOND_READ: [AtomicU64; 4] = [const { AtomicU64::new(u64::MAX) }; 4];

/// What the later value begins with, which only the running program knows.
static FIRST: AtomicU64 = AtomicU64::new(8);

thread_local! {
    /// Made with the thread, and made when it is first used.
    static EARLY: Cell<u64> = const { Cell::new(7) };
    static LATE: RefCell<u64> = RefCell::new(FIRST.load(Ordering::Relaxed));
}

/// Waits until the turn is this thread's, whose numbers leave `rest`.
fn turn(rest: u64) -> MutexGuard<'static, u64> {
    let mut passed = PASSED.lock().expect("the lock");
    while *passed % 2 != rest {
        let (guard, late) = CHANGED.wait_timeout(passed, WAIT).expect("the lock");
        assert!(!late.timed_out(), "no wake in {WAIT:?}, at {}", *guard);
        passed = guard;
    }
    passed
}

/// Passes the value on as often as the other thread does.
fn pass(rest: u64) {
    for round in 0..ROUNDS {
        let mut passed = turn(rest);
        assert_eq!(*passed, 2 * round + rest);
        *passed += 1;
        drop(passed);
        CHANGED.notify_one();
    }
}

fn read() -> [u64; 2] {
    [EARLY.get(), LATE.with_borrow(|n| *n)]
}

fn write(n: u64) {
    EARLY.set(n);
    LATE.set(n + 1);
}

/// It never touches the heap, which is the main thread's.
extern "C" fn second(_: u64) -> ! {
    let before = read();
    write(SECOND_WROTE);
    pass(1);
    for (to, n) in SECOND_READ.iter().zip(before.into_iter().chain(read())) {
        to.store(n, Ordering::Relaxed);
    }
    // The main thread waits for one turn more.
    *turn(1) += 1;
    CHANGED.notify_one();
    loop {
        std::thread::sleep(Duration::from_secs(3_600));
    }
}

pub fn std(start: &mut Start<'_>, say: &dyn Fn(&str)) {
    write(MAIN_WROTE);
    let control = SchedControl::from(Slot(start.cap("control_0").expect("no control")));
    let b = Builder::new(start.block.self_, 0)
        .priority(100, 100)
        .tls(Tls::of(&start.block.main_thread));
    let pages = b.span().expect("the thread's addresses").div_ceil(PAGE);
    let area = start.area().expect("the free addresses");
    let (area, _) = area.split(pages).expect("room for a thread");
    let made = b.make_in(area, start.untyped, &mut start.slots, second, 0);
    let made = made.expect("a second thread");
    let (budget, period) = SHARE;
    let configured = control.configure(made.sc.slot(), budget, period, 0, 0, 0);
    configured.expect("the second thread's share");
    made.bind_and_resume().expect("the second thread's start");

    pass(0);
    *turn(0) += 1;
    CHANGED.notify_one();
    let passed = *turn(0);
    assert_eq!(passed, 2 * ROUNDS + 2);
    say(&format!("two threads passed a value {ROUNDS} times"));

    assert_eq!(read(), [MAIN_WROTE, MAIN_WROTE + 1]);
    let second = SECOND_READ.each_ref().map(|n| n.load(Ordering::Relaxed));
    assert_eq!(second, [7, 8, SECOND_WROTE, SECOND_WROTE + 1]);
    say("each thread has its own values");

    let all = [
        ("a file", std::fs::File::open("/a").map(drop)),
        ("a new file", std::fs::write("/a", "b")),
        ("a connection", std::net::TcpStream::connect(HERE).map(drop)),
        ("a socket", std::net::UdpSocket::bind(HERE).map(drop)),
        (
            "a thread",
            std::thread::Builder::new().spawn(|| ()).map(drop),
        ),
        (
            "a process",
            std::process::Command::new("/a").spawn().map(drop),
        ),
    ];
    for (what, answer) in all {
        let kind = answer.map_err(|e| e.kind());
        assert_eq!(kind, Err(ErrorKind::Unsupported), "{what}");
    }
    say("a file, a socket, a thread and a process: Unsupported");
}

/// A hash map before there is a key for it.
pub fn early_map() -> ! {
    let mut map = HashMap::new();
    map.insert(1, 2);
    panic!("a map without a key: {:?}", map.get(&black_box(1)));
}

pub fn panic() -> ! {
    panic!("a panic with the number {}", black_box(42));
}

pub fn exit() -> ! {
    std::process::exit(7);
}

pub fn abort() -> ! {
    std::process::abort();
}

/// Takes the heap in pieces and keeps them, until there is no more.
pub fn full_heap() -> ! {
    let mut all: Vec<Vec<u8>> = Vec::new();
    // Far more than there is.
    for _ in 0..1_000 {
        all.push(Vec::with_capacity(1 << 20));
    }
    panic!("the heap gave out {} MiB", black_box(all).len());
}

/// Goes deeper than its stack is long, and into the page below it.
pub fn deep_stack() -> ! {
    fn deeper(left: u32) -> u64 {
        let frame = black_box([u64::from(left); 64]);
        if left == 0 {
            return 0;
        }
        deeper(left - 1) + frame[left as usize % 64]
    }
    // 512 octets each at least, of 1 MiB.
    let n = deeper(black_box(1 << 20));
    panic!("the stack held all of it: {n}");
}
