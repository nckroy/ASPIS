// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The TCP client, case by case, and in seeded runs over a bad link against
//! the test's own server: 1,000 seeds of at most 5,000 turns,
//! `KSCHED_RUNS_SCALE` times as many nightly. The same against smoltcp's TCP
//! is in the fuzz workspace.

mod common;
#[path = "common/peer.rs"]
mod peer;
#[path = "../../time/tests/common/mod.rs"]
mod time;

use aspis_nts::tcp::{
    CannotSend, End, FLIGHT, GIVE_UP, HEADER, LEAST_DATA, MAX_DATA, MAX_RECEIVED, MAX_SEGMENT,
    MAX_SENT, Segment, State, Tcp, WINDOW, flag,
};
use common::pattern;
use peer::Peer;
use time::{MS, Rng, S, runs};

const FIRST: u32 = 0xffff_fff0;
const THEIRS: u32 = 0xffff_ff00;
const ACK: u8 = flag::ACK;

/// What the client sends next, as its octets.
fn next(tcp: &mut Tcp, now: u64) -> Option<Vec<u8>> {
    let mut out = [0; MAX_SEGMENT];
    let len = tcp.poll(now, &mut out)?;
    Some(out[..len].to_vec())
}

/// A segment from the server: how far its number and what it acknowledges
/// are after the first ones.
fn from(seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    window(seq, ack, flags, data, 10_000)
}

fn window(seq: u32, ack: u32, flags: u8, data: &[u8], window: u16) -> Vec<u8> {
    let mut out = vec![0; HEADER + 4 + data.len()];
    let segment = Segment {
        seq: THEIRS.wrapping_add(seq),
        ack: FIRST.wrapping_add(ack),
        flags,
        window,
        mss: (flags & flag::SYN != 0).then_some(1_000),
        data,
    };
    let len = segment.write(&mut out).unwrap();
    out.truncate(len);
    out
}

/// The next segment, as (number, what it acknowledges, flags, data).
fn sent(tcp: &mut Tcp, now: u64) -> Option<(u32, u32, u8, Vec<u8>)> {
    let octets = next(tcp, now)?;
    let s = Segment::read(&octets).unwrap();
    assert_eq!((s.window, s.mss), (WINDOW, None));
    let numbers = (s.seq.wrapping_sub(FIRST), s.ack.wrapping_sub(THEIRS));
    Some((numbers.0, numbers.1, s.flags, s.data.to_vec()))
}

/// A connection that the server has just accepted, at 0.
fn open() -> Tcp {
    let mut tcp = Tcp::open(FIRST);
    next(&mut tcp, 0).unwrap();
    assert!(tcp.receive(&from(0, 1, flag::SYN | ACK, &[])).is_empty());
    assert_eq!(tcp.state(), State::Open);
    assert_eq!(sent(&mut tcp, 0), Some((1, 1, ACK, vec![])));
    assert_eq!(sent(&mut tcp, 0), None);
    assert_eq!(tcp.due(0), None);
    tcp
}

#[test]
fn the_first_segment() {
    let mut tcp = Tcp::open(0x0102_0304);
    assert_eq!(tcp.due(5), Some(5));
    let want = [
        0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0, 0x60, 2, 0x40, 0, 0, 0, 0, 0, 2, 4, 4, 0xbc,
    ];
    assert_eq!(next(&mut tcp, 5).unwrap(), want);
    // Again after 1, 3 and 7 s, and given up after 15 s.
    for after in [1, 3, 7] {
        let at = 5 + after * S;
        assert_eq!(next(&mut tcp, at - 1), None);
        assert_eq!(tcp.due(at - 1), Some(at));
        assert_eq!(next(&mut tcp, at).unwrap(), want);
        assert_eq!(next(&mut tcp, at), None);
    }
    assert_eq!(tcp.due(5 + 7 * S), Some(5 + GIVE_UP));
    assert_eq!(next(&mut tcp, 4 + GIVE_UP), None);
    assert_eq!(tcp.state(), State::SynSent);
    assert_eq!(next(&mut tcp, 5 + GIVE_UP), None, "nobody to tell");
    assert_eq!(tcp.state(), State::Done(End::TimedOut));
    assert_eq!(tcp.due(u64::MAX), None);
    // A turn that comes late sends it once.
    let mut tcp = Tcp::open(1);
    next(&mut tcp, 0).unwrap();
    assert!(next(&mut tcp, 10 * S).is_some());
    assert_eq!(next(&mut tcp, 10 * S), None);
}

#[test]
fn who_may_answer_the_first() {
    let syn = flag::SYN | ACK;
    let answers = |segment: Vec<u8>| {
        let mut tcp = Tcp::open(FIRST);
        next(&mut tcp, 0).unwrap();
        tcp.receive(&segment);
        tcp.state()
    };
    assert_eq!(answers(from(0, 1, syn, &[])), State::Open);
    assert_eq!(
        answers(from(9, 1, flag::RST | ACK, &[])),
        State::Done(End::Refused)
    );
    for other in [
        from(0, 0, syn, &[]),
        from(0, 2, syn, &[]),
        from(0, 0, flag::RST | ACK, &[]),
        from(0, 2, flag::RST | ACK, &[]),
        from(0, 1, flag::RST, &[]),
        from(0, 1, flag::SYN, &[]),
        from(0, 1, ACK, &[1]),
        vec![0; 19],
        vec![0; 20],
    ] {
        assert_eq!(answers(other), State::SynSent);
    }
    // Data that comes with it isn't acknowledged, so it comes again.
    let mut tcp = Tcp::open(FIRST);
    next(&mut tcp, 0).unwrap();
    assert!(tcp.receive(&from(0, 1, syn, b"early")).is_empty());
    assert_eq!(sent(&mut tcp, 0), Some((1, 1, ACK, vec![])));
}

#[test]
fn options_and_their_ends() {
    let with = |options: &[u8]| {
        let mut octets = from(0, 1, flag::SYN | ACK, &[]);
        octets.truncate(HEADER);
        octets.extend(options);
        octets[12] = ((octets.len() / 4) as u8) << 4;
        Segment::read(&octets).map(|s| s.mss)
    };
    assert_eq!(with(&[]), Some(None));
    assert_eq!(with(&[1, 1, 4, 2, 2, 4, 5, 0xa0]), Some(Some(1_440)));
    assert_eq!(with(&[0, 2, 4, 0]), Some(None), "after the end");
    assert_eq!(with(&[2, 3, 4, 0]), Some(None), "another length");
    for bad in [[2, 5, 0, 0], [8, 0, 0, 0], [8, 1, 0, 0], [1, 1, 1, 8]] {
        assert_eq!(with(&bad), None, "{bad:?}");
    }
    // A header that is shorter than itself, or longer than the segment.
    let mut octets = from(0, 1, ACK, &[]);
    for words in [0, 4, 6, 15] {
        octets[12] = words << 4;
        assert_eq!(Segment::read(&octets), None);
    }
}

#[test]
fn octets_in_order() {
    let mut tcp = open();
    assert_eq!(tcp.receive(&from(1, 1, ACK, b"one")), b"one");
    assert_eq!(tcp.receive(&from(4, 1, ACK, b"two")), b"two");
    // One acknowledgment for both.
    assert_eq!(tcp.due(1), Some(1));
    assert_eq!(sent(&mut tcp, 1), Some((1, 7, ACK, vec![])));
    assert_eq!(sent(&mut tcp, 1), None);
    // Too early, and one that was there before. Both are answered.
    assert_eq!(tcp.receive(&from(8, 1, ACK, b"x")), b"");
    assert_eq!(sent(&mut tcp, 1), Some((1, 7, ACK, vec![])));
    assert_eq!(tcp.receive(&from(1, 1, ACK, b"onetwo")), b"");
    assert_eq!(sent(&mut tcp, 1), Some((1, 7, ACK, vec![])));
    // One that begins with what is old.
    assert_eq!(tcp.receive(&from(5, 1, ACK, b"wothree")), b"three");
    assert_eq!(sent(&mut tcp, 1), Some((1, 12, ACK, vec![])));
    // Without anything new, nothing is owed.
    assert_eq!(tcp.receive(&from(12, 1, ACK, b"")), b"");
    assert_eq!(sent(&mut tcp, 1), None);
    // Without the flag, it is nothing.
    assert_eq!(tcp.receive(&from(12, 1, 0, b"x")), b"");
    assert_eq!(sent(&mut tcp, 1), None);
    // It acknowledges what was never sent.
    assert_eq!(tcp.receive(&from(12, 2, ACK, b"x")), b"");
    assert_eq!(sent(&mut tcp, 1), Some((1, 12, ACK, vec![])));
    // The end, twice.
    assert_eq!(tcp.receive(&from(12, 1, ACK | flag::FIN, b"end")), b"end");
    assert!(tcp.ended());
    assert_eq!(sent(&mut tcp, 1), Some((1, 16, ACK, vec![])));
    assert_eq!(tcp.receive(&from(15, 1, ACK | flag::FIN, b"")), b"");
    assert_eq!(sent(&mut tcp, 1), Some((1, 16, ACK, vec![])));
    assert_eq!(tcp.receive(&from(16, 1, ACK, b"more")), b"");
}

#[test]
fn resets() {
    // Only the exact number counts. One inside the window is answered, and
    // one outside is nothing.
    for (seq, state, answered) in [
        (1, State::Done(End::Reset), false),
        (2, State::Open, true),
        (u32::from(WINDOW), State::Open, true),
        (u32::from(WINDOW) + 1, State::Open, false),
        (0, State::Open, false),
    ] {
        let mut tcp = open();
        tcp.receive(&from(seq, 1, flag::RST, &[]));
        assert_eq!(tcp.state(), state, "{seq}");
        assert_eq!(sent(&mut tcp, 0).is_some(), answered, "{seq}");
    }
    // A new beginning is answered, whatever its number.
    let mut tcp = open();
    tcp.receive(&from(1, 1, flag::SYN | ACK, &[]));
    assert_eq!(sent(&mut tcp, 0), Some((1, 1, ACK, vec![])));
    // However many come, one answer goes out.
    for n in 0..1_000 {
        tcp.receive(&from(2 + n, 1, flag::RST, &[]));
    }
    assert!(sent(&mut tcp, 0).is_some());
    assert_eq!(sent(&mut tcp, 0), None);
}

#[test]
fn what_is_sent() {
    let mut tcp = open();
    let data = pattern(2_500, 1);
    tcp.write(&data).unwrap();
    let psh = ACK | flag::PSH;
    // The server takes 1,000 octets at a time.
    assert_eq!(sent(&mut tcp, S), Some((1, 1, psh, data[..1_000].to_vec())));
    assert_eq!(
        sent(&mut tcp, S),
        Some((1_001, 1, psh, data[1_000..2_000].to_vec()))
    );
    assert_eq!(
        sent(&mut tcp, S),
        Some((2_001, 1, psh, data[2_000..].to_vec()))
    );
    assert_eq!(sent(&mut tcp, S), None);
    assert_eq!(tcp.due(S), Some(2 * S));
    // A part is acknowledged, and the schedule starts again.
    tcp.receive(&from(1, 1_501, ACK, &[]));
    assert_eq!(sent(&mut tcp, 2 * S), None);
    assert_eq!(tcp.due(2 * S), Some(3 * S));
    assert_eq!(
        sent(&mut tcp, 3 * S),
        Some((1_501, 1, psh, data[1_500..].to_vec()))
    );
    assert_eq!(sent(&mut tcp, 3 * S), None);
    // An older acknowledgment changes nothing.
    tcp.receive(&from(1, 1_001, ACK, &[]));
    assert_eq!(sent(&mut tcp, 3 * S), None);
    tcp.receive(&from(1, 2_501, ACK, &[]));
    assert_eq!(tcp.due(3 * S), None);
    // It takes 4 KiB in all.
    assert_eq!(tcp.room(), MAX_SENT - 2_500);
    assert_eq!(tcp.write(&vec![0; MAX_SENT - 2_499]), Err(CannotSend));
    assert_eq!(tcp.write(&vec![0; MAX_SENT - 2_500]), Ok(()));
    assert_eq!(tcp.write(&[0]), Err(CannotSend));
    // Nobody answers any more.
    let parts = [(); 3].map(|()| sent(&mut tcp, 4 * S).map_or(0, |s| s.3.len()));
    assert_eq!(parts, [1_000, 596, 0]);
    assert!(sent(&mut tcp, 4 * S + GIVE_UP - 1).is_some());
    let (seq, _, flags, _) = sent(&mut tcp, 4 * S + GIVE_UP).unwrap();
    assert_eq!((seq, flags), (1 + MAX_SENT as u32, flag::RST | ACK));
    assert_eq!(tcp.state(), State::Done(End::TimedOut));
    assert_eq!(sent(&mut tcp, 4 * S + GIVE_UP), None);
}

#[test]
fn a_servers_segment_size() {
    for (mss, want) in [
        (None, MAX_DATA),
        (Some(0), LEAST_DATA),
        (Some(63), LEAST_DATA),
        (Some(64), 64),
        (Some(400), 400),
        (Some(535), 535),
        (Some(1_000), 1_000),
        (Some(1_212), 1_212),
        (Some(9_000), 1_212),
    ] {
        let mut tcp = Tcp::open(FIRST);
        next(&mut tcp, 0).unwrap();
        let segment = Segment {
            seq: THEIRS,
            ack: FIRST.wrapping_add(1),
            flags: flag::SYN | ACK,
            window: 5_000,
            mss,
            data: &[],
        };
        let mut out = [0; 24];
        let len = segment.write(&mut out).unwrap();
        tcp.receive(&out[..len]);
        tcp.write(&[1; 3_000]).unwrap();
        assert_eq!(sent(&mut tcp, 0).unwrap().3.len(), want, "{mss:?}");
        // No more than ten wait for an acknowledgment.
        let mut octets = want;
        while let Some(segment) = sent(&mut tcp, 0) {
            octets += segment.3.len();
        }
        assert_eq!(octets, 3_000.min(FLIGHT * want), "{mss:?}");
        // One of them makes room for one more.
        let first = 1 + want as u32;
        tcp.receive(&window(1, first, ACK, &[], 5_000));
        let next = sent(&mut tcp, 0).map_or(0, |s| s.3.len());
        assert_eq!(next, want.min(3_000 - octets), "{mss:?}");
    }
}

#[test]
fn a_window_that_is_closed() {
    let mut tcp = open();
    tcp.receive(&window(1, 1, ACK, &[], 3));
    tcp.write(b"abcdef").unwrap();
    assert_eq!(sent(&mut tcp, 0).unwrap().3, b"abc");
    assert_eq!(sent(&mut tcp, 0), None);
    tcp.receive(&window(1, 4, ACK, &[], 0));
    assert_eq!(sent(&mut tcp, 1), None);
    // It asks with one octet, and the server takes it, or doesn't.
    assert_eq!(sent(&mut tcp, 1 + S).unwrap().3, b"d");
    assert_eq!(sent(&mut tcp, 1 + S), None);
    tcp.receive(&window(1, 4, ACK, &[], 0));
    assert_eq!(sent(&mut tcp, 1 + 3 * S).unwrap().3, b"d");
    tcp.receive(&window(1, 5, ACK, &[], 0));
    assert_eq!(sent(&mut tcp, 4 * S), None);
    // It opens again. An older segment doesn't close it.
    tcp.receive(&window(1, 5, ACK, &[], 9));
    tcp.receive(&window(1, 4, ACK, &[], 0));
    assert_eq!(sent(&mut tcp, 4 * S).unwrap().3, b"ef");
    // One that stays closed ends it.
    let mut tcp = open();
    tcp.receive(&window(1, 1, ACK, &[], 0));
    tcp.write(b"x").unwrap();
    let mut asked = 0;
    for now in 0..200 {
        asked += u32::from(sent(&mut tcp, now * 100 * MS).is_some_and(|s| s.3 == b"x"));
        tcp.receive(&window(1, 1, ACK, &[], 0));
    }
    assert_eq!((asked, tcp.state()), (3, State::Done(End::TimedOut)));
}

#[test]
fn too_much() {
    let mut tcp = open();
    let data = [7; 1_024];
    let mut seq = 1;
    for _ in 0..MAX_RECEIVED / data.len() {
        assert_eq!(tcp.receive(&from(seq, 1, ACK, &data)), data);
        seq += data.len() as u32;
    }
    assert_eq!(tcp.state(), State::Open);
    assert_eq!(tcp.receive(&from(seq, 1, ACK, &[7])), b"");
    assert_eq!(tcp.state(), State::Done(End::TooMuch));
    assert_eq!(sent(&mut tcp, 0), Some((1, seq, flag::RST | ACK, vec![])));
    assert_eq!(sent(&mut tcp, 0), None);
}

#[test]
fn the_end() {
    let fin = ACK | flag::FIN;
    // The server ends first, second, or not at all.
    let mut tcp = open();
    tcp.write(b"bye").unwrap();
    tcp.close();
    assert_eq!(tcp.write(b"x"), Err(CannotSend));
    assert_eq!(
        sent(&mut tcp, 0),
        Some((1, 1, fin | flag::PSH, b"bye".to_vec()))
    );
    assert_eq!(tcp.receive(&from(1, 5, ACK, b"last")), b"last");
    assert_eq!(tcp.state(), State::Closing);
    tcp.receive(&from(5, 5, fin, &[]));
    assert_eq!(tcp.state(), State::Done(End::Closed));

    let mut tcp = open();
    tcp.receive(&from(1, 1, fin, &[]));
    assert_eq!(sent(&mut tcp, 0), Some((1, 2, ACK, vec![])));
    tcp.close();
    assert_eq!(sent(&mut tcp, 0), Some((1, 2, fin, vec![])));
    // It is lost, and goes out again.
    assert_eq!(sent(&mut tcp, S), Some((1, 2, fin, vec![])));
    tcp.receive(&from(2, 2, ACK, &[]));
    assert_eq!(tcp.state(), State::Done(End::Closed));

    let mut tcp = open();
    tcp.close();
    assert!(sent(&mut tcp, 0).is_some());
    tcp.receive(&from(1, 2, ACK, &[]));
    assert_eq!(sent(&mut tcp, 10), None);
    assert_eq!(sent(&mut tcp, 9 + GIVE_UP), None);
    assert_eq!(
        sent(&mut tcp, 10 + GIVE_UP),
        Some((2, 1, flag::RST | ACK, vec![]))
    );
    assert_eq!(tcp.state(), State::Done(End::Closed));

    let mut tcp = open();
    tcp.abort();
    assert_eq!(sent(&mut tcp, 0), Some((1, 1, flag::RST | ACK, vec![])));
    assert_eq!(sent(&mut tcp, 0), None);
    let mut tcp = Tcp::open(1);
    next(&mut tcp, 0).unwrap();
    tcp.close();
    assert_eq!((tcp.state(), tcp.room()), (State::Done(End::Closed), 0));
    assert_eq!(next(&mut tcp, 0), None);
}

/// A link that loses, repeats, delays and reorders.
struct Link {
    /// Out of 100.
    loses: u64,
    late: u64,
    /// When it arrives, whether at the server, and the segment.
    way: Vec<(u64, bool, Vec<u8>)>,
}

impl Link {
    fn put(&mut self, rng: &mut Rng, now: u64, to_server: bool, segment: Vec<u8>) {
        for _ in 0..1 + u64::from(rng.below(100) < self.loses) {
            if rng.below(100) >= self.loses {
                let at = now + MS + rng.below(self.late);
                self.way.push((at, to_server, segment.clone()));
            }
        }
    }

    /// The first segment that has arrived.
    fn take(&mut self, now: u64) -> Option<(bool, Vec<u8>)> {
        let first = (0..self.way.len()).min_by_key(|i| self.way[*i].0)?;
        (self.way[first].0 <= now).then(|| {
            let (_, to_server, segment) = self.way.remove(first);
            (to_server, segment)
        })
    }
}

/// How the runs ended.
#[derive(Default, Debug)]
struct Seen {
    whole: u64,
    cut: u64,
    timed_out: u64,
    turns: u64,
    most: u64,
}

#[test]
fn over_a_bad_link() {
    let mut seen = Seen::default();
    for seed in 0..runs(1_000) {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(seed, &mut seen)));
        if let Err(e) = run {
            eprintln!("over_a_bad_link: seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
    println!("{seen:?}");
    assert!(seen.whole >= 600 && seen.timed_out >= 10, "{seen:?}");
}

fn run(seed: u64, seen: &mut Seen) {
    let mut rng = Rng::seeded(seed);
    let mut link = Link {
        loses: rng.pick(&[0, 5, 20, 40]),
        late: rng.pick(&[1, 100 * MS, 900 * MS]),
        way: Vec::new(),
    };
    let mut now = rng.below(S);
    let mut tcp = Tcp::open(rng.next() as u32);
    let mut server = Peer::new(rng.next() as u32);
    server.takes = rng.pick(&[0, 64, 400, 1_220, 9_000]);
    let ours = pattern(rng.below(MAX_SENT as u64 + 1) as usize, 1);
    let theirs = pattern(rng.below(MAX_RECEIVED as u64 + 1) as usize, 2);
    // In 60 pieces at most, each a segment of its own.
    let mut asked = ours.chunks(ours.len() / 60 + 1 + rng.below(700) as usize);
    let (mut heard, mut got) = (Vec::new(), Vec::new());
    for turn in 1..=5_000 {
        while let Some((to_server, segment)) = link.take(now) {
            if to_server {
                heard.extend(server.receive(now, &segment));
                // It answers once it has heard all.
                if server.ended && !server.closed() {
                    server.write(&theirs);
                    server.close();
                }
            } else {
                got.extend(tcp.receive(&segment));
            }
        }
        match asked.next() {
            Some(piece) => tcp.write(piece).unwrap(),
            None if tcp.state() == State::Open => tcp.close(),
            None => {}
        }
        while let Some(segment) = next(&mut tcp, now) {
            assert!(segment.len() <= MAX_SEGMENT);
            link.put(&mut rng, now, true, segment);
        }
        while let Some(segment) = server.poll(now) {
            link.put(&mut rng, now, false, segment);
        }
        assert!(ours.starts_with(&heard) && theirs.starts_with(&got));
        if let State::Done(end) = tcp.state() {
            seen.turns += turn;
            seen.most = seen.most.max(turn);
            match end {
                // The server never ended, 15 s after it had all of ours.
                End::Closed if !tcp.ended() => {
                    // It sends all again after each gap, so it is slow.
                    assert!(link.loses > 0 || link.late > 1, "on a good link");
                    seen.cut += 1;
                }
                End::Closed => {
                    assert_eq!((heard, got), (ours, theirs));
                    seen.whole += 1;
                }
                End::TimedOut => {
                    // With 64 octets each there are so many segments that one
                    // of them is lost four times in a row now and then.
                    let least = if server.takes == 64 { 5 } else { 20 };
                    assert!(link.loses >= least, "given up on a good link");
                    seen.timed_out += 1;
                }
                other => panic!("{other:?}"),
            }
            return;
        }
        let arrives = link.way.iter().map(|w| w.0).min().unwrap_or(u64::MAX);
        let due = tcp.due(now).expect("it waits for nothing");
        let soon = if asked.len() > 0 { now + MS } else { u64::MAX };
        now = arrives.min(due).min(server.due()).min(soon).max(now + 1);
    }
    panic!("no end after 5,000 turns: {:?}", tcp.state());
}
