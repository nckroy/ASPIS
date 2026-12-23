// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's side of one TCP connection, simple and right: it takes
//! octets in order, and sends all again after a second of silence. The
//! client's segments are read and written with the crate's own code. The
//! fuzz workspace has the test against somebody else's TCP.

#![allow(dead_code)]

use aspis_nts::tcp::{Segment, flag};

const AGAIN: u64 = 1_000_000_000;

pub struct Peer {
    /// The first sequence number, which its SYN has.
    first: u32,
    wanted: Option<u32>,
    /// What it sends: octets, and then the end if `closed`.
    out: Vec<u8>,
    closed: bool,
    acked: usize,
    next: usize,
    window: usize,
    mss: usize,
    /// How much it takes in a segment, and how much it says it can take.
    pub takes: u16,
    pub room: u16,
    /// Whether its SYN was acknowledged, and is due.
    open: bool,
    syn: bool,
    owes: bool,
    since: u64,
    /// The client has said that no more comes.
    pub ended: bool,
    pub reset: bool,
}

impl Peer {
    pub fn new(first: u32) -> Peer {
        Peer {
            first,
            wanted: None,
            out: Vec::new(),
            closed: false,
            acked: 0,
            next: 0,
            window: 0,
            mss: 536,
            takes: 1_220,
            room: 60_000,
            open: false,
            syn: false,
            owes: false,
            since: 0,
            ended: false,
            reset: false,
        }
    }

    pub fn write(&mut self, octets: &[u8]) {
        assert!(!self.closed);
        self.out.extend(octets);
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Whether all it sent was acknowledged, and its end too.
    pub fn done(&self) -> bool {
        self.closed && self.acked == self.out.len() + 1
    }

    /// Takes a segment, and gives back what is new in it.
    pub fn receive(&mut self, now: u64, octets: &[u8]) -> Vec<u8> {
        let segment = Segment::read(octets).expect("the client's segment");
        assert_eq!(octets[..4], [0; 4], "the ports aren't the client's");
        assert_eq!(octets[16..20], [0; 4], "nor is the checksum");
        assert_eq!(segment.window, aspis_nts::tcp::WINDOW);
        if self.reset {
            return Vec::new();
        }
        if segment.flags & flag::SYN != 0 {
            assert_eq!(segment.flags, flag::SYN);
            let wanted = segment.seq.wrapping_add(1);
            assert!(self.wanted.is_none_or(|w| w == wanted) || self.open);
            if !self.open {
                self.wanted = Some(wanted);
                self.mss = segment.mss.unwrap().into();
                (self.syn, self.since) = (true, now);
            }
            return Vec::new();
        }
        let Some(wanted) = self.wanted else {
            return Vec::new();
        };
        if segment.flags & flag::RST != 0 {
            self.reset |= segment.seq == wanted || segment.seq.wrapping_sub(wanted) < 60_000;
            return Vec::new();
        }
        assert_ne!(segment.flags & flag::ACK, 0);
        let place = segment.ack.wrapping_sub(self.first.wrapping_add(1)) as i32;
        let place = usize::try_from(place).expect("it acknowledges less than our SYN");
        assert!(place <= self.out.len() + 1, "it acknowledges too much");
        if !self.open {
            (self.open, self.syn, self.since) = (true, false, now);
        }
        if place > self.acked {
            (self.acked, self.since) = (place, now);
            self.next = self.next.max(place);
        }
        self.window = segment.window.into();
        let early = segment.seq.wrapping_sub(wanted) as i32;
        let fin = segment.flags & flag::FIN != 0;
        self.owes |= !segment.data.is_empty() || fin;
        if early > 0 || self.ended {
            return Vec::new();
        }
        let Some(new) = segment.data.get(early.unsigned_abs() as usize..) else {
            return Vec::new();
        };
        let new = &new[..new.len().min(self.room.into())];
        let all = new.as_ptr_range().end == segment.data.as_ptr_range().end;
        self.wanted = Some(wanted.wrapping_add(new.len() as u32 + u32::from(fin && all)));
        self.ended |= fin && all;
        new.to_vec()
    }

    /// The next segment to send, if there is one.
    pub fn poll(&mut self, now: u64) -> Option<Vec<u8>> {
        let ack = self.wanted.filter(|_| !self.reset)?;
        let mut segment = Segment {
            seq: self.first,
            ack,
            flags: flag::ACK,
            window: self.room,
            mss: None,
            data: &[],
        };
        let mut out = [0; 2_000];
        if !self.open {
            self.syn |= now >= self.since + AGAIN;
            if !std::mem::take(&mut self.syn) {
                return None;
            }
            self.since = now;
            segment.flags |= flag::SYN;
            segment.mss = Some(self.takes);
            let len = segment.write(&mut out)?;
            return Some(out[..len].to_vec());
        }
        let last = self.out.len() + usize::from(self.closed);
        if self.acked < last && now >= self.since + AGAIN {
            (self.next, self.since) = (self.acked, now);
        }
        let end = last.min(self.acked + self.window).min(self.next + self.mss);
        segment.seq = self.first.wrapping_add(1 + self.next as u32);
        if end > self.next {
            if self.next == self.acked {
                self.since = now;
            }
            segment.data = &self.out[self.next..end.min(self.out.len())];
            if end > self.out.len() {
                segment.flags |= flag::FIN;
            }
            self.next = end;
        } else if !self.owes {
            return None;
        }
        self.owes = false;
        let len = segment.write(&mut out)?;
        Some(out[..len].to_vec())
    }

    /// When it has something to do, if nothing comes.
    pub fn due(&self) -> u64 {
        let last = self.out.len() + usize::from(self.closed);
        if self.wanted.is_none() || self.reset || self.open && self.acked == last {
            u64::MAX
        } else {
            self.since + AGAIN
        }
    }
}
