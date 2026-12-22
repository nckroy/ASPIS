// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! R27: a stream on a real eventcount. [`read`] reads it, on another core
//! than the server when there is one, and [`push`], in a process of its own,
//! has the server put the items in.

use aspis_call::{
    stream::{StreamBatch, StreamEntry},
    streams::{Next, Reader},
};
use aspis_rt::{slots::CSlot, start::Start};
use aspis_session::{Binder, Kernel, Pull, stream::Pulled};
use idl_rt::{
    view::Unknown,
    wire::{DecodeCx, Mode, Opened, decode_all},
};

use crate::{
    Calls,
    client::{Two, free_slots, two},
    interfaces::org::example::calls::v2,
    limit, named, opts, passes,
};

/// How many items [`push`] puts into the stream, one by one.
const ITEMS: u64 = 25;

/// How long after the reader says that it goes for the next the last of them
/// comes, in round trips of a call to the server, which is what a pull is.
/// The others come at even steps before that. So they span the reader's pull
/// and all that it does before it waits, on a slow host as on a fast one.
const TRIPS: u64 = 3;

fn watch<'c>(c: &'c mut Two<'_>) -> Opened<v2::methods::watch::Reply<'c>> {
    let unknown_ = Unknown::default();
    let req = v2::methods::watch::Request {
        after: None,
        unknown_,
    };
    match c.watch(&opts(), req) {
        Ok(o) => o,
        Err(e) => panic!("watch: {e:?}"),
    }
}

fn put(c: &mut Two<'_>, position: u64) {
    let unknown_ = Unknown::default();
    match c.push(&opts(), v2::methods::push::Request { unknown_ }) {
        Ok(r) => assert_eq!(r.position, position),
        Err(e) => panic!("push {position}: {e:?}"),
    }
}

/// Checks that a batch is the one item at this position.
fn is_item(b: &StreamBatch<'_>, at: u64) {
    let mut entries = b.iter();
    match (entries.next(), entries.next()) {
        (Some(StreamEntry::Item { position, item }), None) => {
            let mut cx = DecodeCx::new(v2::MINOR, Mode::Tolerant, 0);
            let tick = decode_all(item, &mut cx, v2::types::Tick::decode);
            assert_eq!(tick.map(|t| (position, t.position)), Ok((at, at)));
        }
        other => panic!("not one item at {at}: {other:?}"),
    }
}

/// Reads one item with `aspis-call`'s reader alone. The item comes after a
/// pull that was empty, and before the wait.
fn by_hand(caller: &Calls<'_>, c: &mut Two<'_>, other: &mut Two<'_>) {
    let k = &caller.kernel;
    let o = watch(c);
    let (id, start) = (o.id, o.start);
    let mut reader = Reader::opened(start, 1, &caller.timing);
    let mut ready: Option<CSlot> = None;
    let mut waits = 0;
    let count = |ready: Option<CSlot>| match ready.and_then(|ec| k.count(ec)) {
        Some(n) => n,
        None => panic!("the stream's eventcount can't be read"),
    };
    // Pull, ready, count, pull, wait, count, and the pull that gets it.
    for _ in 0..7 {
        match reader.next() {
            Next::Pull { after, max_items } => {
                let d = limit().deadline();
                let batch = match c.channel.stream_next(id, after, max_items, d) {
                    Ok(Pulled::Batch(b)) => b,
                    other => panic!("a pull: {other:?}"),
                };
                if let Err(e) = reader.on_batch(&batch) {
                    panic!("a batch against the rules: {e:?}");
                }
                if !batch.is_empty() {
                    is_item(&batch, 1);
                }
            }
            Next::Ready => match c.channel.stream_ready(id, limit().deadline()) {
                Ok(ec) => {
                    ready = Some(ec);
                    reader.on_ready();
                }
                Err(e) => panic!("no eventcount: {e:?}"),
            },
            Next::Count => reader.on_count(count(ready)),
            Next::WaitPast { count: seen, .. } => {
                assert_eq!(seen, 0, "the count before the item");
                put(other, 1);
                // The item is there, so this doesn't wait for another.
                if let Some(ec) = ready {
                    passes(caller, ec, seen + 1);
                }
                waits += 1;
                reader.woke();
            }
            n @ (Next::Close | Next::Done(_)) => panic!("the reader says {n:?}"),
        }
    }
    assert_eq!((reader.after(), waits), (1, 1), "the item, after one wait");
    c.channel.stream_close(id);
    if let Some(ec) = ready {
        caller.space.discard(k, ec);
    }
}

/// Reads a stream: once by hand, then with [`Pull`]. It advances the
/// eventcount that CAPS names `got` before it goes for each item, so that a
/// lost wakeup has no later item to make up for it.
#[inline(never)]
pub fn read(start: &mut Start<'_>, caller: &Calls<'_>) {
    let mut b = Binder::new(caller, named(start, "grant"));
    let (mut c, mut other) = (two(&mut b), two(&mut b));
    let free = free_slots(&mut other);
    by_hand(caller, &mut c, &mut other);
    assert_eq!(free_slots(&mut other), free, "the server lost a slot");

    let got = named(start, "got");
    let o = watch(&mut c);
    let (id, start) = (o.id, o.start);
    let mut pull = Pull::new(&mut c.channel, id, start, 4);
    for at in 1..=ITEMS {
        assert!(caller.kernel.advance(got), "an eventcount that is gone");
        match pull.next(limit()) {
            Ok(Pulled::Batch(b)) => is_item(&b, at),
            other => panic!("item {at}: {other:?}"),
        }
    }
    drop(pull);
    // The other process's session has a slot until this one says that it has
    // counted.
    assert_eq!(free_slots(&mut other), free - 1, "the server lost a slot");
    assert!(caller.kernel.advance(got), "an eventcount that is gone");
}

/// Puts the items into the stream that [`read`] reads, each a little later
/// after its cue than the one before. It binds at the first cue, and closes
/// its session at the one after the last. It doesn't sleep in between, since
/// a sleep can take longer than the pull that the item is to come after.
#[inline(never)]
pub fn push(start: &mut Start<'_>, caller: &Calls<'_>) {
    let got = named(start, "got");
    passes(caller, got, 1);
    let mut c = two(&mut Binder::new(caller, named(start, "grant")));
    // The shortest of a few, which nothing interrupted.
    let k = &caller.kernel;
    let mut trip = u64::MAX;
    for _ in 0..5 {
        let from = k.now();
        free_slots(&mut c);
        trip = trip.min(k.now() - from);
    }
    for at in 1..=ITEMS {
        passes(caller, got, at);
        let then = k.now() + at * TRIPS * trip / ITEMS;
        while k.now() < then {
            core::hint::spin_loop();
        }
        put(&mut c, at);
    }
    passes(caller, got, ITEMS + 1);
}
