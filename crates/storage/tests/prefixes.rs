// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The source of prefixes: when it draws a new one, what it does without an
//! entropy service, and that not one block is sealed between a signaled
//! restore and the new prefix, wherever in a commit the signal comes.
//!
//! The store's own ledger has every number that a block was sealed with,
//! and its guard ends a test in which one is given twice.

use std::cell::RefCell;

use aspis_storage::{
    calls::{ENTROPY_MS, HOLD_MS},
    disk::Line,
    handed::Passphrase,
    open::Table,
    pager::{Machine, Storage},
    prefixes::{HOLD_TRIES, NEAR_END, Prefixes, RENEW_MS, RETRY_MS},
    serve::{Refused, Server, Step},
    start::{Begun, End, Unanswered, Waits, begin},
    testing::{Asked, Cache, Outside, Page, Rooms, cache::slots_from, outside::REASONS},
};
use aspis_store::{
    Answer, BLOCK_SIZE, Block, BlockDevice, Error, Numbers, Source, Store,
    format::MIN_BLOCKS,
    testing::{Image, KEY, LOCK, SimDisk, ledger, ledger::Entry, restart, samples},
};

type Own<'l> = Prefixes<'l, Outside, Outside>;

fn own<'l>(out: &Outside, line: &'l Line) -> Own<'l> {
    Prefixes::begun(out.clone(), out.clone(), line).unwrap()
}

/// Asks once in a turn of its own.
fn ask(source: &mut Own<'_>, line: &Line, sealed: u32) -> Answer {
    line.turn();
    source.ask(Some(sealed))
}

fn new(answer: Answer) -> [u8; 12] {
    match answer {
        Answer::New(prefix) => prefix,
        answer => panic!("{answer:?}"),
    }
}

/// How many questions went out since the last time.
fn asked(out: &Outside) -> usize {
    out.asked().len()
}

#[test]
fn the_first_prefix_is_given_once() {
    let (out, line) = (Outside::new(1), Line::new());
    let mut source = own(&out, &line);
    let first = new(source.ask(None));
    let [Asked::Draw(drawn)] = &out.asked()[..] else {
        panic!("one draw");
    };
    assert_eq!(first[..], drawn[..]);
    assert_eq!(source.ask(None), Answer::Stop);
    assert_eq!(ask(&mut source, &line, 0), Answer::Keep);
    assert_eq!((asked(&out), out.lines().len()), (0, 0));
}

/// A minute of sealing, the word of the generation page, and the end of the
/// count each ask for a new one. Nothing else does.
#[test]
fn when_it_draws_a_new_one() {
    let (out, line) = (Outside::new(2), Line::new());
    let mut source = own(&out, &line);
    let mut last = new(source.ask(None));
    out.asked();
    out.pass(RENEW_MS - 1);
    for sealed in [0, 1, 1 << 20, NEAR_END - 1] {
        assert_eq!(ask(&mut source, &line, sealed), Answer::Keep);
    }
    assert_eq!(asked(&out), 0);
    let mut again = |source: &mut Own<'_>, sealed, why| {
        let next = new(ask(source, &line, sealed));
        assert_ne!(next, last, "{why}");
        last = next;
        assert_eq!(ask(source, &line, 0), Answer::Keep, "{why}");
        assert_eq!(asked(&out), 1, "{why}");
    };
    out.pass(1);
    again(&mut source, 5, "a minute");
    out.pass(RENEW_MS * 1_000);
    again(&mut source, 5, "an idle day");
    out.new_generation();
    again(&mut source, 5, "the word");
    again(&mut source, NEAR_END, "the count");
    again(&mut source, u32::MAX, "the count's end");
}

/// A service that fails, gives zeros or is slow changes nothing for the
/// volume: it goes on with the prefix it has. A turn waits for a second at
/// most, and there are five between two questions.
#[test]
fn a_service_that_gives_nothing() {
    let failures = REASONS.into_iter().filter(|why| {
        // This one says that there was a restore: below.
        *why != Unanswered::NotYet(Waits::Reseed)
    });
    let mut kinds: Vec<(Option<Unanswered>, u64)> = failures.map(|why| (Some(why), 3)).collect();
    // Zeros, and no answer in time.
    kinds.extend([(None, 3), (Some(Unanswered::Gone), u64::MAX)]);
    for (n, (why, takes)) in kinds.into_iter().enumerate() {
        let (out, line) = (Outside::new(10 + n as u64), Line::new());
        let mut source = own(&out, &line);
        let first = new(source.ask(None));
        match why {
            Some(why) => out.fail(0, usize::MAX, why),
            None => out.gives_zeros(true),
        }
        out.pass(RENEW_MS);
        out.asked();
        let each = takes.min(ENTROPY_MS);
        for round in 0..5 {
            let from = out.now();
            out.takes(takes);
            // A turn that seals many blocks asks once.
            line.turn();
            for sealed in 0..100 {
                assert_eq!(source.ask(Some(sealed)), Answer::Keep);
            }
            assert_eq!((asked(&out), out.now() - from), (1, each), "{round}");
            // Nor does any other turn within five seconds.
            for _ in 0..4 {
                out.pass(RETRY_MS / 5);
                assert_eq!(ask(&mut source, &line, 100), Answer::Keep);
            }
            assert_eq!(asked(&out), 0);
            out.pass(RETRY_MS / 5);
        }
        // It is there again.
        out.takes(0);
        out.gives_zeros(false);
        out.fail(usize::MAX, 0, Unanswered::Gone);
        assert_ne!(new(ask(&mut source, &line, 100)), first);
        assert_eq!(out.lines().len(), 0);
    }
}

/// A question that is slow and answered counts against the turn's second.
#[test]
fn a_turn_has_one_second_for_all_of_it() {
    let (out, line) = (Outside::new(20), Line::new());
    let mut source = own(&out, &line);
    source.ask(None);
    out.takes(400);
    out.asked();
    let from = out.now();
    line.turn();
    let mut answers = [0; 2];
    for _ in 0..50 {
        // Each prefix is asked for again at once.
        out.new_generation();
        match source.ask(Some(1)) {
            Answer::New(_) => answers[0] += 1,
            Answer::Keep => answers[1] += 1,
            Answer::Stop => panic!("it stopped"),
        }
    }
    // The third had 200 ms, and would have needed 400.
    assert_eq!((answers, asked(&out)), ([2, 48], 3));
    assert_eq!(out.now() - from, ENTROPY_MS);
}

/// After a signal the old prefix is never given again: not while the
/// service reseeds, and not if it takes too long.
#[test]
fn a_restore_is_waited_for() {
    // How long the reseed takes, how long a call does, and whether a new
    // prefix comes.
    for (reseeds, takes, comes) in [
        (Some(0), 0, true),
        (Some(1), 0, true),
        (Some(4_000), 0, true),
        (Some(4_000), 300, true),
        (Some(HOLD_MS - 1), 0, true),
        (Some(HOLD_MS), 0, false),
        (Some(HOLD_MS + 1), 0, false),
        (None, 0, false),
        (None, 700, false),
        (Some(0), u64::MAX, false),
    ] {
        let case = format!("reseeds after {reseeds:?}, {takes} ms a call");
        let (out, line) = (Outside::new(30), Line::new());
        let mut source = own(&out, &line);
        let first = new(source.ask(None));
        out.asked();
        out.reseeds_after(reseeds);
        out.takes(takes);
        out.restore();
        let from = out.now();
        let answer = ask(&mut source, &line, 7);
        let took = out.now() - from;
        assert!(took <= HOLD_MS, "{case}: {took} ms");
        assert!(asked(&out) <= HOLD_TRIES as usize, "{case}");
        if comes {
            assert_ne!(new(answer), first, "{case}");
            assert_eq!(ask(&mut source, &line, 0), Answer::Keep, "{case}");
            assert_eq!(out.lines().len(), 0, "{case}");
            continue;
        }
        assert_eq!(answer, Answer::Stop, "{case}");
        assert_eq!(took, HOLD_MS, "{case}");
        let lines = out.lines();
        assert_eq!(lines.len(), 1, "{case}");
        assert!(
            lines[0].contains("no new numbers came in time"),
            "{lines:?}"
        );
        // That is for good, and costs nothing more.
        out.takes(0);
        out.pass(HOLD_MS * 100);
        for sealed in [None, Some(7), Some(0)] {
            line.turn();
            assert_eq!(source.ask(sealed), Answer::Stop, "{case}");
        }
        assert_eq!((asked(&out), out.lines().len()), (0, 0), "{case}");
    }
}

/// A signal that comes while an answer is on its way, a service that knows
/// of a restore before its count does, and a second signal.
#[test]
fn a_restore_at_any_time() {
    // Reads of the count from here: 0 is the check before the block, 1 the
    // one before the question, 2 the one after it. Then the wait.
    let run = |reads: &[u64], due: bool| {
        let (out, line) = (Outside::new(40), Line::new());
        let mut source = own(&out, &line);
        let first = new(source.ask(None));
        if due {
            out.pass(RENEW_MS);
        }
        out.asked();
        out.restore_at(reads.iter().copied());
        line.turn();
        let answer = source.ask(Some(3));
        let drawn: Vec<_> = out.asked().into_iter().collect();
        // What was drawn before the last signal isn't used.
        if let Answer::New(prefix) = answer {
            assert_ne!(prefix, first);
            assert!(matches!(drawn.last(), Some(Asked::Draw(d)) if d[..] == prefix));
        }
        (answer, out)
    };
    for at in 0..3 {
        let (answer, out) = run(&[at], true);
        new(answer);
        assert_eq!(out.lines().len(), 0, "{at}");
    }
    // A second one in the same turn, wherever the wait is.
    let mut stopped = 0;
    for second in 1..8 {
        let (answer, out) = run(&[0, second], false);
        match answer {
            Answer::Stop => {
                stopped += 1;
                assert!(out.lines()[0].contains("a second time in one turn"));
            }
            // It came after the wait was over, or before the first of them
            // was counted: the draw was after both.
            answer => {
                new(answer);
            }
        }
    }
    assert!(stopped >= 3, "{stopped}");

    // In two turns there may be two.
    let (out, line) = (Outside::new(41), Line::new());
    let mut source = own(&out, &line);
    let mut last = new(source.ask(None));
    for _ in 0..5 {
        out.restore();
        line.turn();
        let next = new(source.ask(Some(1)));
        assert_ne!(next, last);
        last = next;
    }
    // And in one turn not, though the first one is dealt with.
    out.restore();
    assert_eq!(source.ask(Some(1)), Answer::Stop);

    // The service says that it must reseed, and the count hasn't moved. Then
    // it moves once, for the same restore.
    for moves in [0, 1, 2] {
        let (out, line) = (Outside::new(42), Line::new());
        let mut source = own(&out, &line);
        source.ask(None);
        out.pass(RENEW_MS);
        out.restore_unseen();
        // Within the wait's first question, and within its second.
        out.restore_at([4, 7].into_iter().take(moves));
        line.turn();
        let answer = source.ask(Some(1));
        assert_eq!(answer == Answer::Stop, moves == 2, "{moves}: {answer:?}");
    }

    // Whoever can't say how often the computer was restored seals nothing.
    let (out, line) = (Outside::new(43), Line::new());
    let mut source = own(&out, &line);
    source.ask(None);
    out.hides_restores();
    assert_eq!(ask(&mut source, &line, 1), Answer::Stop);
    assert!(out.lines()[0].contains("can't be read"));
}

// ---- Over a volume ---------------------------------------------------------

type OnDisk<'m, 'l, D> = Begun<'m, 'l, D, Outside, Outside, Passphrase>;

fn up<'m, 'l, D: BlockDevice>(
    device: D,
    rooms: &'m mut Rooms,
    page: &'m mut Page,
    out: &Outside,
    line: &'l Line,
) -> Result<OnDisk<'m, 'l, D>, End> {
    let (entropy, mut process) = (out.clone(), out.clone());
    let page = page.handed();
    begin(device, rooms.room(), page, entropy, line, &mut process)
}

fn a_page(octet: u8) -> Block {
    Block([octet; BLOCK_SIZE])
}

/// A turn that seals a block of every kind.
fn busy<D: BlockDevice, S: Source>(store: &mut Store<'_, D, S>, octet: u8) -> Result<(), Error> {
    let (a, b) = (samples::a(), samples::b());
    for (id, page) in [(a, 0), (a, 1), (b, 0)] {
        store.write_page(id, page, &a_page(octet))?;
    }
    store.commit(&[a])?;
    store.commit(&[b])?;
    store.checkpoint()
}

fn prefix(entry: &Entry) -> [u8; 12] {
    *entry.number.first_chunk().unwrap()
}

/// A volume with two objects, and its page.
fn volume() -> (Image, Page) {
    let mut disk = SimDisk::new(MIN_BLOCKS);
    let mut page = Page::new(None, true);
    let (mut rooms, line) = (Rooms::new(MIN_BLOCKS), Line::new());
    let out = Outside::new(77);
    let mut store = up(&mut disk, &mut rooms, &mut page, &out, &line)
        .unwrap()
        .store;
    for id in [samples::a(), samples::b()] {
        store.create(id, 9, 2 * BLOCK_SIZE as u64).unwrap();
        store.commit(&[id]).unwrap();
    }
    page.reboot(&mut disk);
    (disk.image().clone(), page)
}

/// The signal comes at each point of a turn, before each block that it
/// seals. Every block before it has the old prefix, and none after it. What
/// was committed is there, whether the service reseeds or not.
#[test]
fn a_signal_at_each_point_of_a_commit() {
    let (image, page) = volume();
    let (mut went_on, mut stopped) = (0, 0);
    for reseeds in [Some(300), None] {
        for at in 0..200 {
            restart(0);
            let case = format!("before block {at}, reseeds: {reseeds:?}");
            let mut disk = SimDisk::from_image(image.clone());
            let (mut page, mut rooms) = (page.clone(), Rooms::new(MIN_BLOCKS));
            let (out, line) = (Outside::new(50), Line::new());
            let mut store = up(&mut disk, &mut rooms, &mut page, &out, &line)
                .unwrap()
                .store;
            busy(&mut store, 1).unwrap();

            line.turn();
            ledger::record();
            out.reseeds_after(reseeds);
            // The count is read once before each block.
            out.restore_at([at]);
            let from = out.count_reads();
            let result = busy(&mut store, 2);
            let sealed = ledger::take();
            if out.count_reads() - from <= at {
                assert_eq!(result, Ok(()), "{case}");
                assert_eq!(sealed.len() as u64, out.count_reads() - from, "{case}");
                break;
            }
            let (before, after) = sealed.split_at(at as usize);
            assert!(before.windows(2).all(|w| prefix(&w[0]) == prefix(&w[1])));
            if reseeds.is_some() {
                went_on += 1;
                assert_eq!(result, Ok(()), "{case}");
                let new = prefix(&after[0]);
                assert!(after.iter().all(|e| prefix(e) == new), "{case}");
                assert!(before.iter().all(|e| prefix(e) != new), "{case}");
                assert_eq!(after[0].number[12..], [0; 4], "{case}");
            } else {
                stopped += 1;
                assert_eq!(result, Err(Error::NoNumber), "{case}");
                assert_eq!(after, [], "{case}: sealed after the signal");
                // The volume is offline, and nothing more is sealed.
                ledger::record();
                line.turn();
                assert!(busy(&mut store, 3).is_err(), "{case}");
                assert_eq!(ledger::take(), [], "{case}");
            }
            // The next run of the server takes what is there.
            let (next, line) = (Outside::new(51), Line::new());
            let mut rooms = Rooms::new(MIN_BLOCKS);
            let begun = up(&mut disk, &mut rooms, &mut page, &next, &line);
            let mut store = begun.unwrap_or_else(|e| panic!("{case}: {e}")).store;
            let mut read = Block::ZERO;
            for id in [samples::a(), samples::b()] {
                store.read_page(id, 0, &mut read).unwrap();
                let octet = read.0[0];
                assert!(read.0 == [octet; BLOCK_SIZE], "{case}");
                assert!(octet == 2 || (octet == 1 && result.is_err()), "{case}");
            }
        }
    }
    assert!(went_on > 6 && stopped == went_on, "{went_on}, {stopped}");
}

/// The signal comes at each point of a start. What the start seals after it
/// has another prefix than what it sealed before, and no number is given
/// twice.
#[test]
fn a_signal_at_each_point_of_a_start() {
    let (image, page) = volume();
    let mut signals = [0; 2];
    for (n, image) in [image, Image::new(MIN_BLOCKS)].into_iter().enumerate() {
        for at in 0..100 {
            restart(0);
            let mut disk = SimDisk::from_image(image.clone());
            let mut page = page.clone();
            page.reboot(&mut disk);
            let (out, line) = (Outside::new(60), Line::new());
            let mut rooms = Rooms::new(MIN_BLOCKS);
            out.restore_at([at]);
            ledger::record();
            let begun = up(&mut disk, &mut rooms, &mut page, &out, &line);
            let sealed = ledger::take();
            begun.unwrap_or_else(|e| panic!("{at}: {e}"));
            if out.count_reads() <= at {
                break;
            }
            signals[n] += 1;
            // Two reads are of the first question, and one is before it is
            // given. Then there is one before each block. A new volume's key
            // has two before all of these.
            let first = 3 + 2 * n;
            let before = (at as usize).saturating_sub(first).min(sealed.len());
            let (before, after) = sealed.split_at(before);
            for entry in after {
                assert!(before.iter().all(|b| prefix(b) != prefix(entry)), "{at}");
            }
            let first = after.first().map(prefix);
            assert!(after.iter().all(|e| Some(prefix(e)) == first), "{at}");
        }
    }
    assert!(signals.iter().all(|n| *n >= 5), "{signals:?}");
}

/// The count near its end: a new prefix in time, and if none ever comes, the
/// volume stops with its last number.
#[test]
fn the_count_near_its_end() {
    for comes in [true, false] {
        restart(0);
        let mut disk = SimDisk::new(MIN_BLOCKS);
        let (mut rooms, line) = (Rooms::new(MIN_BLOCKS), Line::new());
        let out = Outside::new(70);
        let mut source = own(&out, &line);
        source.ask(None);
        let mut last = [9; 16];
        last[12..].copy_from_slice(&(u32::MAX - 12).to_be_bytes());
        let mut numbers = Numbers::at(source, &last);
        if !comes {
            out.fail(0, usize::MAX, Unanswered::Gone);
        }
        let uuid = samples::a().authority();
        let formatted = aspis_store::mount::format(
            &mut disk,
            &mut Box::new(aspis_store::Work::NEW),
            uuid,
            &KEY,
            &LOCK,
            &mut numbers,
        );
        formatted.unwrap();
        let memory = rooms.memory();
        let mounted = aspis_store::mount::mount(&mut disk, memory, &KEY, numbers);
        let (mut store, _) = mounted.unwrap();
        ledger::record();
        let made = store.create(samples::a(), 9, 2 * BLOCK_SIZE as u64);
        made.and(store.commit(&[samples::a()])).unwrap();
        let mut result = Ok(());
        for n in 0..20 {
            line.turn();
            result = store.write_page(samples::a(), 0, &a_page(n));
            result = result.and_then(|()| store.commit(&[samples::a()]));
            if result.is_err() {
                break;
            }
        }
        let sealed = ledger::take();
        let count = |e: &Entry| u32::from_be_bytes(*e.number.last_chunk().unwrap());
        if comes {
            assert_eq!(result, Ok(()));
            assert!(sealed.iter().all(|e| prefix(e) != [9; 12]));
        } else {
            assert_eq!(result, Err(Error::NoNumber));
            assert!(sealed.iter().all(|e| prefix(e) == [9; 12]));
            assert_eq!(sealed.last().map(count), Some(u32::MAX - 1));
        }
    }
}

/// The server, whose numbers come from the entropy service.
struct Real;

impl Machine for Real {
    type Device = SimDisk;
    type Source = Prefixes<'static, Outside, Outside>;
    type Memory = Cache;
    type Process = Outside;
    type Random = Outside;
}

/// A client's commit in the middle of which the computer was restored: with
/// a reseed in time it is durable, and without one the volume is offline.
/// The server says once that it failed, within one turn's time.
#[test]
fn what_a_client_sees_of_a_restore() {
    const A: u32 = 7;
    let (image, page) = volume();
    for reseeds in [Some(2_000), None] {
        restart(0);
        let line: &'static Line = Box::leak(Box::new(Line::new()));
        let rooms: &'static mut Rooms = Box::leak(Box::new(Rooms::new(MIN_BLOCKS)));
        let page: &'static mut Page = Box::leak(Box::new(page.clone()));
        let (out, cache) = (Outside::new(80), Cache::new(8));
        let disk = SimDisk::from_image(image.clone());
        let store = up(disk, rooms, page, &out, line).unwrap().store;
        let mut buffer = Block::ZERO;
        let table = Table::new(1, slots_from(1_000)).unwrap();
        let storage = Storage::<Real>::new(
            store,
            line,
            &mut buffer,
            table,
            cache,
            out.clone(),
            out.clone(),
        );
        let storage = RefCell::new(storage);
        let mut server = Server::new(&storage, 1_000).unwrap();
        let id = samples::object(50, [1; 5]);
        let commit = |server: &Server<'_, '_, Real>, size| {
            let mut s = server.turn().unwrap();
            s.resize(id, A, size).and_then(|()| s.commit(&[id], A))
        };
        let mut s = server.turn().unwrap();
        s.create(id, A, 0, 1 << 20).unwrap();
        s.commit(&[id], A).unwrap();
        drop(s);
        out.lines();

        out.reseeds_after(reseeds);
        out.restore();
        let from = out.now();
        let result = commit(&server, 4_096);
        let took = out.now() - from;
        assert!(took <= HOLD_MS, "{took} ms");
        let mut reports = 0;
        for _ in 0..10 {
            match server.step() {
                Step::Report => reports += 1,
                Step::Receive { .. } => break,
                Step::Do(piece) => {
                    server.work(piece);
                }
            }
        }
        match reseeds {
            Some(_) => {
                assert_eq!((result, reports), (Ok(()), 0));
                assert_eq!(commit(&server, 8_192), Ok(()));
            }
            None => {
                assert_eq!((result, reports), (Err(Refused::Failed), 1));
                assert_eq!(commit(&server, 8_192), Err(Refused::Offline));
                assert!(!server.storage().unwrap().takes_changes());
                assert!(out.now() - from <= HOLD_MS, "it waited again");
            }
        }
    }
}
