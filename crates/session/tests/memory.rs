// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! How a process asks for memory (C83; ADR 0074, rule 4): when it asks
//! again, and when it doesn't. The server is a closure that says what each
//! call gets. A clock that stands still but for waits shows how long each
//! wait is, and the last test has many of the host's threads ask at once.

#[path = "common/threads.rs"]
mod threads;

use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use aspis_call::{
    client::Stopped,
    header::{Answer as Is, Info as HeadInfo, Message, ResponseHead},
    limits::Timing,
};
use aspis_interfaces::aspis::memory::pager::v1::{self as pager, errors as paging};
use aspis_interfaces::aspis::memory::v1::{self as v1, errors::Error, methods, types::Level};
use aspis_rt::slots::{CSlot, Slots};
use aspis_session::{
    Caller, Kernel, Memory, Space,
    memory::{Info, Lock, MOST_PAGES, NoMemory, NoPiece, Pager, Short, TRIES},
};
use idl_rt::{
    cap::{CapRef, Indexes},
    envelope,
    error::{AppError, Disposition, ErrorKey, Outcome, RpcError},
    rpc::v1::errors::detail as rpc,
    view::Unknown,
    wire::{DecodeCx, EncodeCx, Mode, Reader, Writer},
};
use threads::{Answer, Threads};

const UNTYPED: &str = "aspis.kernel.untyped";
const EVENTCOUNT: &str = "aspis.kernel.eventcount";
/// A count is a nanosecond.
const MS: u64 = 1_000_000;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// What a call asked.
#[derive(Debug, Clone, PartialEq)]
enum Ask {
    Pages(u32),
    Piece(u32, u8),
    Release(u32),
    Info,
    Pressure,
    Registration,
}

/// What a call gets.
#[derive(Debug, Clone)]
enum Say {
    Lent(u32),
    Piece,
    Done,
    Info,
    /// The eventcount, or the registration.
    Cap,
    /// Told to ask again after so many milliseconds.
    Exhausted(u32),
    Own(Error<'static>),
    /// The runtime's `overloaded`, with its time in nanoseconds.
    Overloaded(Option<u64>),
    /// No answer, or none to read.
    None(Stopped),
    Garbage,
}

/// One call, as the server saw it.
#[derive(Debug, Clone, PartialEq)]
struct Call {
    at: u64,
    ask: Ask,
    id: [u8; 16],
    deadline: u64,
}

fn asked(at: u64, octets: &[u8]) -> Call {
    let Ok(Message::Request(r)) = Message::decode(octets) else {
        panic!("a request");
    };
    let body = r.body.inline();
    let (mut b, mut cx) = (Reader::new(body), DecodeCx::new(0, Mode::Strict, 0));
    let ask = match r.head.method {
        methods::pages::NUMBER => Ask::Pages(
            methods::pages::Request::decode(&mut b, &mut cx)
                .unwrap()
                .count,
        ),
        methods::piece::NUMBER => {
            let p = methods::piece::Request::decode(&mut b, &mut cx).unwrap();
            Ask::Piece(p.number, p.size_bits)
        }
        methods::release::NUMBER => {
            let p = methods::release::Request::decode(&mut b, &mut cx).unwrap();
            Ask::Release(p.number)
        }
        methods::info::NUMBER => Ask::Info,
        methods::pressure::NUMBER => Ask::Pressure,
        methods::registration::NUMBER => Ask::Registration,
        n => panic!("method {n}"),
    };
    Call {
        at,
        ask,
        id: r.head.id.0,
        deadline: r.head.deadline,
    }
}

const INFO: Info = Info {
    reserved: 1,
    borrowed: 2,
    free: 3,
    limit: 4,
    subtree: 5,
    level: Level::WARNING,
};

/// The answer to a call, as a server writes it.
fn answer(call: &Call, say: Say) -> Answer {
    let method = match call.ask {
        Ask::Pages(_) => methods::pages::NUMBER,
        Ask::Piece(..) => methods::piece::NUMBER,
        Ask::Release(_) => methods::release::NUMBER,
        Ask::Info => methods::info::NUMBER,
        Ask::Pressure => methods::pressure::NUMBER,
        Ask::Registration => methods::registration::NUMBER,
    };
    let mut buf = [0; 960];
    let mut w = Writer::new(&mut buf);
    let head = |w: &mut Writer<'_>, answer| {
        let head = ResponseHead {
            answer,
            info: HeadInfo::NONE,
            method,
        };
        head.encode(w, None).unwrap();
    };
    let reply = Is::Reply { stream: false };
    let cx = &EncodeCx::ANY;
    let mut caps = Indexes::new();
    let mut gives = None;
    let own = |w: &mut Writer<'_>, e: Error<'_>| {
        let fields = envelope::Fields {
            outcome: e.outcome(),
            disposition: e.disposition(),
            key: AppError::key(&e),
            cause: None,
            retry_after: None,
        };
        envelope::encode(w, &fields, &mut |w| e.encode_detail(w, cx)).unwrap();
    };
    match say {
        Say::None(s) => return Err(s),
        Say::Garbage => return Ok((vec![1; 5], None)),
        Say::Lent(lent) => {
            head(&mut w, reply);
            let r = methods::pages::Reply {
                lent,
                unknown_: u(),
            };
            r.encode(&mut w, cx).unwrap();
        }
        Say::Piece => {
            head(&mut w, reply);
            let r = methods::piece::Reply {
                piece: CapRef(0),
                unknown_: u(),
            };
            r.encode(&mut w, cx, &mut caps).unwrap();
            gives = Some(UNTYPED);
        }
        Say::Done => {
            head(&mut w, reply);
            let r = methods::release::Reply { unknown_: u() };
            r.encode(&mut w, cx).unwrap();
        }
        Say::Info => {
            head(&mut w, reply);
            let r = methods::info::Reply {
                reserved: INFO.reserved,
                borrowed: INFO.borrowed,
                free: INFO.free,
                limit: INFO.limit,
                subtree: INFO.subtree,
                level: INFO.level,
                unknown_: u(),
            };
            r.encode(&mut w, cx).unwrap();
        }
        Say::Cap if call.ask == Ask::Pressure => {
            head(&mut w, reply);
            let r = methods::pressure::Reply {
                eventcount: CapRef(0),
                unknown_: u(),
            };
            r.encode(&mut w, cx, &mut caps).unwrap();
            gives = Some(EVENTCOUNT);
        }
        Say::Cap => {
            head(&mut w, reply);
            let r = methods::registration::Reply {
                registration: CapRef(0),
                unknown_: u(),
            };
            r.encode(&mut w, cx, &mut caps).unwrap();
            gives = Some("session");
        }
        Say::Exhausted(retry_after_ms) => {
            head(&mut w, Is::Error);
            own(&mut w, exhausted(retry_after_ms));
        }
        Say::Own(e) => {
            head(&mut w, Is::Error);
            own(&mut w, e);
        }
        Say::Overloaded(retry_after) => {
            head(&mut w, Is::Error);
            let fields = envelope::Fields {
                outcome: Outcome::Refused,
                disposition: Disposition::LATER,
                key: overloaded(),
                cause: None,
                retry_after,
            };
            envelope::encode(&mut w, &fields, &mut |w| w.tail()?.finish(w)).unwrap();
        }
    }
    let n = w.len();
    Ok((buf[..n].to_vec(), gives))
}

fn overloaded() -> ErrorKey {
    RpcError::Overloaded(rpc::Overloaded { unknown_: u() }).key()
}

fn exhausted(retry_after_ms: u32) -> Error<'static> {
    Error::Exhausted(v1::errors::detail::Exhausted {
        retry_after_ms,
        unknown_: u(),
    })
}

/// A process with one thread, whose server says one thing after the other.
struct World {
    k: Threads,
    space: Space,
    lock: Lock,
    session: CSlot,
    freed: CSlot,
    calls: Arc<Mutex<Vec<Call>>>,
}

const START: u64 = 1_000 * MS;

impl World {
    fn new(says: impl IntoIterator<Item = Say>) -> World {
        let calls = Arc::<Mutex<Vec<Call>>>::default();
        let mut says: Vec<Say> = says.into_iter().collect();
        says.reverse();
        let seen = calls.clone();
        let server = Box::new(move |now, octets: &[u8]| {
            let call = asked(now, octets);
            seen.lock().unwrap().push(call.clone());
            let say = says.pop().expect("a call too many");
            answer(&call, say)
        });
        let k = Threads::new(Some(START), server);
        let mut slots = Threads::slots();
        let (session, freed) = (slots.slot(8).unwrap(), slots.slot(20).unwrap());
        k.eventcount(freed);
        World {
            k,
            space: Space::new(&mut slots),
            lock: Lock::new(),
            session,
            freed,
            calls,
        }
    }

    fn memory(&self) -> Memory<'_, Threads> {
        let caller = caller(&self.k, &self.space);
        Memory::new(&caller, self.session, &self.lock, self.freed)
    }

    fn took(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }

    /// The milliseconds of the calls since the start, and what they asked.
    fn asks(&self) -> Vec<(u64, Ask)> {
        let ms = |at: u64| {
            assert_eq!((at - START) % MS, 0);
            (at - START) / MS
        };
        let all = self.took().into_iter();
        all.map(|c| (ms(c.at), c.ask)).collect()
    }
}

fn caller<'a>(k: &Threads, space: &'a Space) -> Caller<'a, Threads> {
    Caller {
        kernel: k.clone(),
        space,
        prefix: || Some(*b"client01"),
        timing: Timing::at(1_000_000_000),
    }
}

/// Far enough for every wait of these tests.
const LONG: u64 = START + 100_000 * MS;

fn after(ms: u64) -> NoMemory {
    NoMemory::Exhausted {
        again: START + ms * MS,
    }
}

// ---- Pages ------------------------------------------------------------------

/// It asks for 1,024 pages at a time until it has what it needs, and takes
/// more than it asked for.
#[test]
fn pages_come_a_thousand_at_a_time() {
    let w = World::new([1_024, 1_024, 500, 5, 9].map(Say::Lent));
    let mut m = w.memory();
    assert_eq!(m.pages(2_500, LONG), Ok(2_548));
    let asks = [1_024, 1_024, 452].map(|n| (0, Ask::Pages(n)));
    assert_eq!(w.asks(), asks);
    assert_eq!(m.pages(0, LONG), Ok(0));
    assert!(w.took().is_empty(), "nothing is asked for");
    assert_eq!(m.pages(1, LONG), Ok(5));
    assert_eq!(m.pages(9, LONG), Ok(9));
    assert_eq!(MOST_PAGES, 1_024);
}

/// Told to wait, it waits that long, and asks for the same. Four tries for
/// each thousand, and it keeps what it got before the last.
#[test]
fn it_waits_as_told_and_tries_four_times() {
    let w = World::new([
        Say::Exhausted(250),
        Say::Exhausted(10),
        Say::Lent(1_024),
        Say::Exhausted(1),
        Say::Exhausted(2),
        Say::Exhausted(3),
        Say::Exhausted(400),
    ]);
    let mut m = w.memory();
    let lent = 1_024;
    let why = after(666);
    assert_eq!(m.pages(2_000, LONG), Err(Short { lent, why }));
    let (a, b) = (Ask::Pages(1_024), Ask::Pages(976));
    let first = [(0, a.clone()), (250, a.clone()), (260, a)];
    let then = [260, 261, 263, 266].map(|at| (at, b.clone()));
    assert_eq!(w.asks(), [&first[..], &then].concat());
    assert_eq!(TRIES, 4);
}

/// The time that the server told is for the job, so the next request waits
/// for it too, whatever it is, and whichever thread makes it.
#[test]
fn what_one_request_was_told_holds_for_the_next() {
    let mut says = vec![Say::Exhausted(100); 4];
    says.extend([Say::Info, Say::Done]);
    let w = World::new(says);
    let mut m = w.memory();
    assert_eq!(m.pages(1, LONG).unwrap_err().why, after(400));
    let mut other = w.memory();
    assert_eq!(other.info(LONG), Ok(INFO));
    let slot = w.space.alloc().unwrap();
    assert_eq!(m.release(3, slot, LONG), Ok(()));
    let at: Vec<u64> = w.asks().iter().map(|a| a.0).collect();
    assert_eq!(at, [0, 100, 200, 300, 400, 400]);
}

/// A caller whose time comes before that gets its answer at once: it doesn't
/// wait for nothing, and doesn't ask too early.
#[test]
fn it_never_waits_past_the_callers_time() {
    let w = World::new([Say::Exhausted(50), Say::Exhausted(50), Say::Lent(1)]);
    let mut m = w.memory();
    let until = START + 80 * MS;
    let short = Short {
        lent: 0,
        why: after(100),
    };
    assert_eq!(m.pages(1, until), Err(short));
    assert_eq!((w.k.now() - START) / MS, 50);
    assert_eq!(w.asks().len(), 2);
    // The next is told the same without a call.
    assert_eq!(m.pages(1, until), Err(short));
    assert!(w.took().is_empty());
    // Its time is over before it begins.
    let over = NoMemory::TimedOut;
    assert_eq!(m.info(START), Err(over));
    assert_eq!(m.pages(1, 0).unwrap_err().why, over);
    assert_eq!(m.pages(1, START + 101 * MS), Ok(1));
    let one = w.took();
    assert_eq!((one.len(), one[0].at), (1, START + 100 * MS));
    assert_eq!(one[0].deadline, START + 101 * MS);
}

/// A lost answer: the same request goes again at once, by its ID when no
/// answer came, so that the server knows it.
#[test]
fn a_lost_answer_is_asked_for_again() {
    let w = World::new([
        Say::None(Stopped::ServerExited),
        Say::Lent(7),
        Say::Garbage,
        Say::Lent(8),
    ]);
    let mut m = w.memory();
    assert_eq!(m.pages(7, LONG), Ok(7));
    let two = w.took();
    assert_eq!(two[0], two[1], "the same call, with its ID");
    // One that came and can't be read spent its ID.
    assert_eq!(m.pages(8, LONG), Ok(8));
    let two = w.took();
    assert_eq!((two.len(), &two[0].ask), (2, &two[1].ask));
    assert_ne!(two[0].id, two[1].id);

    // Every time: four tries, and an end.
    let w = World::new(vec![Say::None(Stopped::ServerExited); 4]);
    let r = w.memory().pages(7, LONG).unwrap_err();
    let NoMemory::Failed { outcome, .. } = r.why else {
        panic!("{r:?}");
    };
    assert_eq!((r.lent, outcome), (0, Outcome::Indeterminate));
    assert_eq!(w.took().len(), 4);
    assert_eq!(w.k.now(), START);
}

/// What isn't "later" ends it with the first answer.
#[test]
fn a_refusal_ends_it() {
    use v1::errors::detail as d;
    let own = |e| Say::Own(e);
    let limit = own(Error::AtLimit(d::AtLimit {
        up: 3,
        unknown_: u(),
    }));
    let gone = own(Error::NotRegistered(d::NotRegistered { unknown_: u() }));
    let large = own(Error::TooLarge(d::TooLarge { unknown_: u() }));
    let in_use = own(Error::PieceInUse(d::PieceInUse { unknown_: u() }));
    let refused = [
        (limit, NoMemory::AtLimit { up: 3 }),
        (gone, NoMemory::NotRegistered),
        (large, NoMemory::TooLarge),
        (in_use, NoMemory::PieceInUse),
        (Say::None(Stopped::TimedOutBefore), NoMemory::TimedOut),
        (Say::None(Stopped::TimedOutAfter), NoMemory::TimedOut),
        (Say::None(Stopped::CanceledBefore), NoMemory::Canceled),
        (Say::None(Stopped::CanceledAfter), NoMemory::Canceled),
    ];
    for (say, why) in refused {
        let w = World::new([say.clone()]);
        let r = w.memory().piece(1, 20, LONG, |_| Ok::<_, ()>(()));
        assert_eq!(r, Err(NoPiece::Memory(why)), "{say:?}");
        assert_eq!((w.took().len(), w.k.now()), (1, START));
        assert_eq!(w.space.available(), 128);
    }
}

/// The runtime's own "later" may say when, or not.
#[test]
fn an_overloaded_server_is_asked_later() {
    let w = World::new([
        Say::Overloaded(None),
        Say::Overloaded(Some(7 * MS)),
        Say::Lent(1),
    ]);
    assert_eq!(w.memory().pages(1, LONG), Ok(1));
    let at: Vec<u64> = w.asks().iter().map(|a| a.0).collect();
    assert_eq!(at, [0, 10, 17]);
}

/// A server that breaks its promise can't keep a caller for ever.
#[test]
fn a_server_that_lends_too_little_is_asked_four_times() {
    let w = World::new([0, 3, 0, 1].map(Say::Lent));
    let r = w.memory().pages(100, LONG).unwrap_err();
    assert_eq!((r.lent, r.why), (4, after(0)));
    let asks: Vec<Ask> = w.asks().into_iter().map(|a| a.1).collect();
    assert_eq!(asks, [100, 100, 97, 97].map(Ask::Pages));
}

// ---- Pieces -----------------------------------------------------------------

#[test]
fn a_piece_comes_with_its_first_object() {
    let w = World::new([Say::Piece, Say::Done]);
    let mut m = w.memory();
    let mut made = 0;
    let (slot, r) = m
        .piece(5, 20, LONG, |s| {
            assert!(w.k.identify(*s).is_some());
            made += 1;
            Ok::<_, ()>("made")
        })
        .unwrap();
    assert_eq!(
        (r, made, w.k.full(), w.space.available()),
        ("made", 1, 1, 127)
    );
    assert_eq!(m.release(5, slot, LONG), Ok(()));
    assert_eq!((w.k.full(), w.space.available()), (0, 128));
    assert_eq!(w.asks(), [(0, Ask::Piece(5, 20)), (0, Ask::Release(5))]);
}

/// A piece may be taken back before its first use. The caller asks for the
/// number again, and its slot is not lost.
#[test]
fn a_dead_piece_is_asked_for_again() {
    // A number whose piece is on its way back is told to wait, too.
    let w = World::new([Say::Piece, Say::Exhausted(10), Say::Piece]);
    let mut m = w.memory();
    let mut runs = 0;
    let (slot, n) = m
        .piece(5, 20, LONG, |s| {
            runs += 1;
            if runs == 1 {
                // The server takes it back, which empties the slot.
                w.k.empty(*s);
                return Err("dead");
            }
            Ok(runs)
        })
        .unwrap();
    assert_eq!((n, w.k.full(), w.space.available()), (2, 1, 127));
    assert!(w.k.identify(slot).is_some());
    let asks = [0, 0, 10].map(|at| (at, Ask::Piece(5, 20)));
    assert_eq!(w.asks(), asks);

    // Always dead: four pieces, and an end.
    let w = World::new([Say::Piece, Say::Piece, Say::Piece, Say::Piece]);
    let r = w.memory().piece(5, 20, LONG, |s| {
        w.k.empty(*s);
        Err::<(), _>("dead")
    });
    assert_eq!(r, Err(NoPiece::Memory(after(0))));
    assert_eq!((w.took().len(), w.space.available()), (4, 128));
}

/// When the piece is there and the first object can't be made of it, the
/// piece goes back, and the caller learns why.
#[test]
fn a_piece_that_is_no_use_goes_back() {
    for end in [Say::Done, Say::None(Stopped::TimedOutAfter)] {
        let w = World::new([Say::Piece, end]);
        let r = w.memory().piece(5, 12, LONG, |_| Err::<(), _>("too small"));
        assert_eq!(r, Err(NoPiece::First("too small")));
        assert_eq!(w.asks(), [(0, Ask::Piece(5, 12)), (0, Ask::Release(5))]);
        assert_eq!(w.space.available() as usize + w.k.full(), 128);
    }
}

/// A lost answer to `piece`: the server answers that the first one is on its
/// way back, and then gives another.
#[test]
fn a_lost_piece_comes_as_another() {
    for lost in [Say::None(Stopped::ServerExited), Say::Garbage] {
        let w = World::new([lost, Say::Exhausted(10), Say::Piece]);
        let r = w.memory().piece(9, 14, LONG, |_| Ok::<_, ()>(()));
        assert!(r.is_ok());
        let asks = [0, 0, 10].map(|at| (at, Ask::Piece(9, 14)));
        assert_eq!(w.asks(), asks);
        assert_eq!((w.k.full(), w.space.available()), (1, 127));
    }
}

#[test]
fn a_piece_that_is_gone_is_released() {
    let gone = v1::errors::detail::NoSuchPiece { unknown_: u() };
    let in_use = v1::errors::detail::PieceInUse { unknown_: u() };
    let w = World::new([
        Say::Own(Error::PieceInUse(in_use)),
        Say::Own(Error::NoSuchPiece(gone)),
    ]);
    let mut m = w.memory();
    let slot = w.space.alloc().unwrap();
    w.k.fill(slot, UNTYPED);
    assert_eq!(m.release(1, slot, LONG), Err(NoMemory::PieceInUse));
    assert_eq!((w.k.full(), w.space.available()), (1, 127));
    assert_eq!(m.release(1, slot, LONG), Ok(()));
    assert_eq!((w.k.full(), w.space.available()), (0, 128));
}

#[test]
fn the_other_methods_give_their_capabilities() {
    let w = World::new([Say::Cap, Say::Exhausted(5), Say::Cap]);
    let mut m = w.memory();
    let kind = |s| w.k.identify(s).unwrap().kind;
    let ec = m.pressure(LONG).unwrap();
    assert_eq!(kind(ec), idl_rt::meta::Kind::Object(EVENTCOUNT));
    let r = m.registration(LONG).unwrap();
    assert_eq!(kind(r), idl_rt::meta::Kind::Endpoint);
    assert_eq!(
        w.asks(),
        [
            (0, Ask::Pressure),
            (0, Ask::Registration),
            (5, Ask::Registration)
        ]
    );
}

// ---- The lock ---------------------------------------------------------------

/// Every end leaves the lock free. A thread that is canceled, or whose
/// eventcount is gone, says so.
#[test]
fn the_lock_is_free_after_every_end() {
    let w = World::new([Say::Exhausted(5), Say::Lent(1), Say::Lent(1)]);
    let mut m = w.memory();
    w.k.cancel();
    let r = m.pages(1, LONG).unwrap_err();
    assert_eq!(r.why, NoMemory::Canceled);
    assert_eq!(w.took().len(), 1);
    let w2 = World::new([Say::Lent(1)]);
    let caller = caller(&w2.k, &w2.space);
    let nothing = w2.space.alloc().unwrap();
    let mut bad = Memory::new(&caller, w2.session, &w2.lock, nothing);
    let r = bad.pages(1, LONG).unwrap_err().why;
    assert!(matches!(r, NoMemory::Failed { outcome, .. } if outcome == Outcome::Refused));
    assert_eq!(w2.memory().pages(1, LONG), Ok(1));
}

/// A thread that never lets the lock go keeps another no longer than its own
/// time. Here the first is still in its call when the second asks.
#[test]
fn a_lock_that_is_taken_costs_only_the_callers_time() {
    static LOCK: Lock = Lock::new();
    static K: OnceLock<Threads> = OnceLock::new();
    let until = START + 30 * MS;
    let [session, freed] = [8, 20].map(|i| Threads::slots().slot(i).unwrap());
    let server = Box::new(move |now, octets: &[u8]| {
        let k = K.get().unwrap();
        let space = Space::new(&mut Threads::slots());
        let mut second = Memory::new(&caller(k, &space), session, &LOCK, freed);
        assert_eq!(second.info(until), Err(NoMemory::TimedOut));
        assert_eq!(k.now(), until);
        answer(&asked(now, octets), Say::Info)
    });
    let k = K.get_or_init(|| Threads::new(Some(START), server));
    k.eventcount(freed);
    let space = Space::new(&mut Threads::slots());
    let mut first = Memory::new(&caller(k, &space), session, &LOCK, freed);
    assert_eq!(first.info(LONG), Ok(INFO));
    assert_eq!((k.calls(), k.count(freed)), (1, Some(1)));
}

/// Many threads of a process are short at once: one asks at a time, none
/// asks before the time that any was told, and each gets what it needs or
/// says why, by its own time.
#[test]
fn many_threads_ask_one_at_a_time() {
    const THREADS: usize = 24;
    const TURNS: u32 = 8;
    static LOCK: Lock = Lock::new();
    /// What the server knows of the job.
    #[derive(Default)]
    struct Job {
        not_before: u64,
        early: u32,
        calls: u32,
        lent: u32,
        inside: bool,
    }
    let job = Arc::<Mutex<Job>>::default();
    let theirs = job.clone();
    let server = Box::new(move |now, octets: &[u8]| {
        let call = asked(now, octets);
        let mut j = theirs.lock().unwrap();
        assert!(!std::mem::replace(&mut j.inside, true));
        j.calls += 1;
        j.early += u32::from(now < j.not_before);
        // Two in three are told to wait a millisecond or two.
        let say = if j.calls.is_multiple_of(3) {
            j.lent += 1;
            Say::Lent(1)
        } else {
            let ms = 1 + j.calls % 2;
            j.not_before = now + u64::from(ms) * MS;
            Say::Exhausted(ms)
        };
        j.inside = false;
        answer(&call, say)
    });
    let k = Threads::new(None, server);
    let mut all = Threads::slots();
    let (session, freed) = (all.slot(8).unwrap(), all.slot(20).unwrap());
    k.eventcount(freed);
    let got = AtomicU32::new(0);
    // Far past what it takes, on a slow host too.
    let until = k.now() + Duration::from_secs(50).as_nanos() as u64;
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            let mut mine: Slots = all.split_off(4).unwrap();
            let (k, got) = (k.clone(), &got);
            s.spawn(move || {
                let space = Space::new(&mut mine);
                let caller = caller(&k, &space);
                let mut m = Memory::new(&caller, session, &LOCK, freed);
                for _ in 0..TURNS {
                    // Of four tries in a row, one at least is lent.
                    assert_eq!(m.pages(1, until), Ok(1));
                    got.fetch_add(1, Ordering::Relaxed);
                }
                assert_eq!(space.available(), 4);
            });
        }
    });
    let j = job.lock().unwrap();
    assert_eq!(j.early, 0, "of {} calls", j.calls);
    let all = THREADS as u32 * TURNS;
    assert_eq!((j.lent, got.into_inner()), (all, all));
    assert_eq!(j.calls, all * 3, "each asked as often as it was told");
}

// ---- A pager ----------------------------------------------------------------

/// What the pager's calls get: the number of its registration, nothing, or
/// how long to wait.
#[derive(Clone, Copy)]
enum Heard {
    Number(u32),
    Yes,
    Wait(u32),
    No,
}

fn heard(octets: &[u8], how: Heard) -> (u16, Answer) {
    let Ok(Message::Request(r)) = Message::decode(octets) else {
        panic!("a request");
    };
    let method = r.head.method;
    let mut buf = [0; 960];
    let mut w = Writer::new(&mut buf);
    let answer = match how {
        Heard::Number(_) | Heard::Yes => Is::Reply { stream: false },
        _ => Is::Error,
    };
    let info = HeadInfo::NONE;
    let head = ResponseHead {
        answer,
        info,
        method,
    };
    head.encode(&mut w, None).unwrap();
    let cx = &EncodeCx::ANY;
    let mut own = |e: paging::Error<'_>| {
        let fields = envelope::Fields {
            outcome: e.outcome(),
            disposition: e.disposition(),
            key: AppError::key(&e),
            cause: None,
            retry_after: None,
        };
        envelope::encode(&mut w, &fields, &mut |w| e.encode_detail(w, cx)).unwrap();
    };
    let unknown_ = u();
    match how {
        Heard::Number(number) => pager::methods::register::Reply { number, unknown_ }
            .encode(&mut w, cx)
            .unwrap(),
        Heard::Yes => pager::methods::done::Reply { unknown_ }
            .encode(&mut w, cx)
            .unwrap(),
        Heard::Wait(retry_after_ms) => {
            own(paging::Error::Exhausted(paging::detail::Exhausted {
                retry_after_ms,
                unknown_,
            }));
        }
        Heard::No => own(paging::Error::NotRegistered(
            paging::detail::NotRegistered { unknown_ },
        )),
    }
    let n = w.len();
    (method, Ok((buf[..n].to_vec(), None)))
}

type Heards = Arc<Mutex<Vec<(u64, u16)>>>;

/// A kernel whose server answers a pager, and the calls that it had: their
/// milliseconds, and their methods.
fn pagers_world(says: Vec<Heard>) -> (Threads, Heards) {
    let calls = Heards::default();
    let (seen, mut says) = (calls.clone(), says.into_iter());
    let server = Box::new(move |now: u64, octets: &[u8]| {
        let (method, answer) = heard(octets, says.next().expect("a call too many"));
        seen.lock().unwrap().push(((now - START) / MS, method));
        answer
    });
    (Threads::new(Some(START), server), calls)
}

/// A pager that was told to wait says nothing until then, however much it
/// does. Else its own job's sessions would end.
#[test]
fn a_busy_pager_is_never_early() {
    use pager::methods::{done, register};
    let says = [
        Heard::Wait(5),
        Heard::Number(7),
        Heard::Yes,
        Heard::Wait(40),
        Heard::Yes,
        Heard::No,
    ];
    let (k, calls) = pagers_world(says.to_vec());
    let mut slots = Threads::slots();
    let (session, endpoint) = (slots.slot(8).unwrap(), slots.slot(20).unwrap());
    let space = Space::new(&mut slots);
    let lock = Lock::new();
    let mut p = Pager::new(&caller(&k, &space), session, &lock);
    k.takes();
    assert_eq!(p.register(endpoint, LONG), Ok(7));
    assert_eq!(k.takes(), [endpoint.address; 2], "it goes with each try");
    assert!(p.done(1, 3, LONG));
    assert!(!p.done(2, 3, LONG));
    // A hundred requests in 40 ms.
    for ask in 0..100 {
        assert!(!p.done(3 + ask, 64, LONG), "{ask}");
        assert!(k.sleep_until(k.now() + 390_000));
    }
    assert!(k.sleep_until(START + 45 * MS));
    assert!(p.done(200, 0, LONG));
    assert!(!p.done(201, 0, LONG), "the job isn't registered");
    let all = std::mem::take(&mut *calls.lock().unwrap());
    let (a, b) = (register::NUMBER, done::NUMBER);
    assert_eq!(all, [(0, a), (5, a), (5, b), (5, b), (45, b), (45, b)]);
}

/// What one of the job's threads was told holds for its pager, and the other
/// way round. The pager doesn't wait for the lock.
#[test]
fn a_pager_shares_the_jobs_time() {
    let w = World::new([
        Say::Exhausted(30),
        Say::Exhausted(30),
        Say::Exhausted(30),
        Say::Exhausted(30),
    ]);
    let mut m = w.memory();
    assert_eq!(m.info(LONG), Err(after(120)));
    let mut p = Pager::new(&caller(&w.k, &w.space), w.session, &w.lock);
    // It would be a call too many.
    assert!(!p.done(1, 1, LONG));
    let until = START + 100 * MS;
    assert_eq!(p.register(w.freed, until), Err(after(120)));
    assert_eq!(w.took().len(), 4);
}
