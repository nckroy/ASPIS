// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! TCP for a client with one connection (RFC 9293), as far as asking a time
//! server needs it.
//!
//! [`Tcp`] is a state machine that calls nothing. [`Tcp::receive`] takes a
//! segment from the server and gives back what is new in it, and
//! [`Tcp::poll`] writes the next segment to send. Moments are nanoseconds of
//! the node's count.
//!
//! **What it leaves out:** listening, a second connection, options but the
//! segment size, a window that changes, urgent data, congestion control
//! (what waits for an acknowledgment is never more than what RFC 6928 lets a
//! sender begin with: [`FLIGHT`] segments, and [`MAX_SENT`] octets), and
//! waiting out old segments at the end, since each connection has a random
//! port and a random first sequence number.
//!
//! # Limits
//!
//! - **It sends at most [`MAX_SENT`] octets,** in segments of [`MAX_DATA`]
//!   at most, or less if the server asks for less.
//! - **It takes octets in order alone,** [`MAX_RECEIVED`] in all. What comes
//!   too early is dropped, and answered with the number that is wanted.
//! - **One schedule** holds for the first segment, for data and for the
//!   end: sent at once, and after 1, 3 and 7 s, and given up after
//!   [`GIVE_UP`]. Each new acknowledgment starts it again. A server that
//!   closes its window is asked by the same schedule, with one octet.
//! - **At most one acknowledgment for each time that [`Tcp::poll`] has
//!   nothing else to send,** however many segments came before.
//! - **A reset counts only with the exact sequence number,** and one inside
//!   the window is answered (RFC 5961, section 3).
//!
//! # Ports and the checksum
//!
//! A segment here is TCP's header with the data. **Both ports and the
//! checksum are zero in what this writes, and it doesn't look at them in
//! what it reads.** They are the network server's: it knows the flow and the
//! node's address, writes all three over whatever the client put there, and
//! passes on only segments of the flow with a good checksum.

use alloc::vec::Vec;

use aspis_time::SECOND;

/// The most data in a segment. With TCP's header it is the largest payload
/// of an IPv6 packet of 1,280 octets with a fragment header's room to spare,
/// which every link carries.
pub const MAX_DATA: usize = 1_212;
/// The header without options.
pub const HEADER: usize = 20;
/// The longest segment that is sent.
pub const MAX_SEGMENT: usize = HEADER + MAX_DATA;
/// The least that a server's segment size counts as. RFC 9293 has the client
/// keep to whatever the server names (section 3.7.1), and IPv6 carries
/// 1,220 octets everywhere. So this only keeps a server that names next to
/// nothing from getting a segment for each octet.
pub const LEAST_DATA: usize = 64;
/// How many full segments may wait for an acknowledgment. It counts only for
/// a server with small ones.
pub const FLIGHT: usize = 10;
/// The most octets that a connection sends.
pub const MAX_SENT: usize = 4_096;
/// The most octets that it takes.
pub const MAX_RECEIVED: usize = 40 * 1_024;
/// The window that it always offers. Whatever comes is passed on at once.
pub const WINDOW: u16 = 16 * 1_024;
/// When a segment that nobody acknowledged is sent again, counted from the
/// first time.
pub const AGAIN: [u64; 3] = [SECOND, 3 * SECOND, 7 * SECOND];
/// When the connection is given up.
pub const GIVE_UP: u64 = 15 * SECOND;

/// The header's flags.
pub mod flag {
    pub const FIN: u8 = 1;
    pub const SYN: u8 = 2;
    pub const RST: u8 = 4;
    pub const PSH: u8 = 8;
    pub const ACK: u8 = 16;
}

/// A segment as it came, but for its ports, checksum and urgent pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    /// The segment size that the sender wants, if it says so.
    pub mss: Option<u16>,
    pub data: &'a [u8],
}

impl<'a> Segment<'a> {
    /// Reads a segment. None if its header isn't whole, or an option isn't.
    pub fn read(octets: &'a [u8]) -> Option<Segment<'a>> {
        let (header, _) = octets.split_first_chunk::<HEADER>()?;
        let [
            _,
            _,
            _,
            _,
            s0,
            s1,
            s2,
            s3,
            a0,
            a1,
            a2,
            a3,
            len,
            flags,
            w0,
            w1,
            ..,
        ] = *header;
        let len = usize::from(len >> 4).checked_mul(4)?;
        let mut options = octets.get(HEADER..len)?;
        let mut mss = None;
        while let [kind, rest @ ..] = options {
            match (kind, rest) {
                (0, _) => break,
                (1, _) => options = rest,
                (_, [n, ..]) => {
                    let n = usize::from(*n);
                    if n < 2 {
                        return None;
                    }
                    let (option, more) = options.split_at_checked(n)?;
                    if let [2, 4, high, low] = option {
                        mss = Some(u16::from_be_bytes([*high, *low]));
                    }
                    options = more;
                }
                _ => return None,
            }
        }
        Some(Segment {
            seq: u32::from_be_bytes([s0, s1, s2, s3]),
            ack: u32::from_be_bytes([a0, a1, a2, a3]),
            flags,
            window: u16::from_be_bytes([w0, w1]),
            mss,
            data: octets.get(len..)?,
        })
    }

    /// Writes it, and says how long it is. None if it doesn't fit.
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let options = match self.mss {
            Some(mss) => {
                let [high, low] = mss.to_be_bytes();
                [2, 4, high, low]
            }
            None => [0; 4],
        };
        let options = options.get(..if self.mss.is_some() { 4 } else { 0 })?;
        let head = HEADER.checked_add(options.len())?;
        let len = head.checked_add(self.data.len())?;
        let out = out.get_mut(..len)?;
        let [s0, s1, s2, s3] = self.seq.to_be_bytes();
        let [a0, a1, a2, a3] = self.ack.to_be_bytes();
        let [w0, w1] = self.window.to_be_bytes();
        let words = u8::try_from(head / 4).ok()?;
        let header = [
            0,
            0,
            0,
            0,
            s0,
            s1,
            s2,
            s3,
            a0,
            a1,
            a2,
            a3,
            words << 4,
            self.flags,
            w0,
            w1,
            0,
            0,
            0,
            0,
        ];
        let (first, rest) = out.split_at_mut_checked(HEADER)?;
        first.copy_from_slice(&header);
        let (second, data) = rest.split_at_mut_checked(options.len())?;
        second.copy_from_slice(options);
        data.copy_from_slice(self.data);
        Some(len)
    }

    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// How a connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    /// Both sides closed it, or this one did and the other said nothing
    /// more.
    Closed,
    /// The server doesn't listen.
    Refused,
    /// The server broke it off.
    Reset,
    /// Nothing was acknowledged for [`GIVE_UP`].
    TimedOut,
    /// The server sent more than [`MAX_RECEIVED`].
    TooMuch,
    /// [`Tcp::abort`].
    Aborted,
}

/// Where a connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// The first segment was sent, or is about to be.
    SynSent,
    Open,
    /// This side has no more to send.
    Closing,
    Done(End),
}

/// More than [`MAX_SENT`], or the connection is closing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CannotSend;

/// How far `b` is ahead of `a`. Both ends wrap.
fn ahead(a: u32, b: u32) -> i32 {
    b.wrapping_sub(a).cast_signed()
}

/// One connection, from the client's side (module docs).
#[derive(Debug)]
pub struct Tcp {
    state: State,
    /// The sequence number of the first octet of data.
    base: u32,
    /// All that was ever written. What follows are places in it. The end of
    /// the stream (FIN) takes one more.
    queue: Vec<u8>,
    acked: usize,
    /// The next to send. After a silence it goes back to `acked`.
    next: usize,
    /// The furthest that was ever sent.
    most: usize,
    /// The server's window, and the numbers of the segment that said so.
    window: usize,
    said: (u32, u32),
    /// How much data the server takes in a segment.
    mss: usize,
    /// The next sequence number wanted from the server.
    wanted: u32,
    received: usize,
    /// The server has no more to send.
    ended: bool,
    /// An acknowledgment is due.
    owes: bool,
    /// The first segment is due, or one octet for a closed window.
    again: bool,
    /// The server is to be told that the connection is broken off.
    resets: bool,
    /// Since when something waits for an acknowledgment, and how often it
    /// was sent again.
    since: Option<u64>,
    tries: usize,
}

impl Tcp {
    /// A connection whose first segment is still to be sent. `first` is
    /// random: whoever can't see the segments can't guess it.
    pub fn open(first: u32) -> Tcp {
        Tcp {
            state: State::SynSent,
            base: first.wrapping_add(1),
            queue: Vec::new(),
            acked: 0,
            next: 0,
            most: 0,
            window: 0,
            said: (0, 0),
            mss: MAX_DATA,
            wanted: 0,
            received: 0,
            ended: false,
            owes: false,
            again: true,
            resets: false,
            since: None,
            tries: 0,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Whether the server has said that no more comes. All before that was
    /// given on.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// How many octets can still be written.
    pub fn room(&self) -> usize {
        match self.state {
            State::SynSent | State::Open => MAX_SENT.saturating_sub(self.queue.len()),
            _ => 0,
        }
    }

    /// Adds octets to what is to be sent: all of them, or none.
    pub fn write(&mut self, octets: &[u8]) -> Result<(), CannotSend> {
        if octets.len() > self.room() {
            return Err(CannotSend);
        }
        self.queue.extend_from_slice(octets);
        Ok(())
    }

    /// Ends this side's stream once all of it is sent. What the server still
    /// sends is taken, for [`GIVE_UP`] after it has all of ours.
    pub fn close(&mut self) {
        match self.state {
            State::SynSent => self.state = State::Done(End::Closed),
            State::Open => self.state = State::Closing,
            _ => {}
        }
    }

    /// Breaks the connection off, and tells the server so with the next
    /// segment.
    pub fn abort(&mut self) {
        self.end(End::Aborted, true);
    }

    fn end(&mut self, end: End, tell: bool) {
        match self.state {
            State::Done(_) => {}
            // The server knows nothing of it yet, and won't be asked.
            State::SynSent => self.state = State::Done(end),
            _ => {
                self.state = State::Done(end);
                (self.resets, self.owes) = (tell, false);
            }
        }
    }

    fn closing(&self) -> bool {
        self.state == State::Closing
    }

    /// The place after the last that is to be sent.
    fn last(&self) -> usize {
        self.queue.len().saturating_add(self.closing().into())
    }

    /// Whether this side waits for the server.
    fn waits(&self) -> bool {
        match self.state {
            State::SynSent => true,
            State::Open => self.acked < self.last(),
            // Its own end of the stream too, but not for ever.
            State::Closing => true,
            State::Done(_) => false,
        }
    }

    fn number(&self, place: usize) -> u32 {
        // A place is at most `MAX_SENT` and one more.
        self.base
            .wrapping_add(u32::try_from(place).unwrap_or(u32::MAX))
    }

    /// When [`Tcp::poll`] has something to do, if nothing comes before.
    pub fn due(&self, now: u64) -> Option<u64> {
        if self.resets || self.owes || self.sendable() > 0 {
            return Some(now);
        }
        if !self.waits() {
            return None;
        }
        let Some(since) = self.since else {
            return Some(now);
        };
        let after = AGAIN.get(self.tries).unwrap_or(&GIVE_UP);
        Some(since.saturating_add(*after))
    }

    /// How many places can be sent now.
    fn sendable(&self) -> usize {
        match self.state {
            State::SynSent => self.again.into(),
            State::Open | State::Closing => {
                let left = self.last().saturating_sub(self.next);
                let flight = self.mss.saturating_mul(FLIGHT);
                let end = self.acked.saturating_add(self.window.min(flight));
                let room = end.saturating_sub(self.next);
                let probe = usize::from(self.again && self.next == self.acked);
                left.min(room.max(probe))
            }
            State::Done(_) => 0,
        }
    }

    /// Writes the next segment into `out`, and says how long it is. None: it
    /// has nothing to send now. It is to be called until it says so, and
    /// again at [`Tcp::due`].
    pub fn poll(&mut self, now: u64, out: &mut [u8; MAX_SEGMENT]) -> Option<usize> {
        if self.waits() {
            let since = *self.since.get_or_insert(now);
            let waited = now.saturating_sub(since);
            if waited >= GIVE_UP {
                if self.closing() && self.acked == self.last() {
                    // The server has all, and keeps its own side open.
                    self.end(End::Closed, true);
                } else {
                    self.end(End::TimedOut, true);
                }
            } else {
                while AGAIN.get(self.tries).is_some_and(|at| waited >= *at) {
                    self.tries = self.tries.saturating_add(1);
                    (self.next, self.again) = (self.acked, true);
                }
            }
        }
        let sendable = self.sendable();
        let segment = if core::mem::take(&mut self.resets) {
            self.segment(flag::RST | flag::ACK, self.most, &[])
        } else if self.state == State::SynSent && sendable > 0 {
            self.again = false;
            Segment {
                seq: self.base.wrapping_sub(1),
                ack: 0,
                flags: flag::SYN,
                window: WINDOW,
                mss: u16::try_from(MAX_DATA).ok(),
                data: &[],
            }
        } else if sendable > 0 {
            let from = self.next;
            let to = from.saturating_add(sendable.min(self.mss));
            let data = self.queue.get(from..to.min(self.queue.len()));
            let data = data.unwrap_or_default();
            // The last place is the end of the stream.
            let ends = to > self.queue.len();
            let mut flags = flag::ACK;
            if !data.is_empty() {
                flags |= flag::PSH;
            }
            if ends {
                flags |= flag::FIN;
            }
            let written = self.segment(flags, from, data).write(out);
            self.next = to;
            self.most = self.most.max(to);
            (self.owes, self.again) = (false, false);
            return written;
        } else if core::mem::take(&mut self.owes) {
            self.segment(flag::ACK, self.most, &[])
        } else {
            return None;
        };
        segment.write(out)
    }

    fn segment<'a>(&self, flags: u8, place: usize, data: &'a [u8]) -> Segment<'a> {
        Segment {
            seq: self.number(place),
            ack: self.wanted,
            flags,
            window: WINDOW,
            mss: None,
            data,
        }
    }

    /// Takes a segment, and gives back the octets in it that come next in
    /// the server's stream.
    pub fn receive<'a>(&mut self, octets: &'a [u8]) -> &'a [u8] {
        let Some(segment) = Segment::read(octets) else {
            return &[];
        };
        match self.state {
            State::SynSent => {
                self.answered(&segment);
                &[]
            }
            State::Open | State::Closing => self.take(&segment),
            State::Done(_) => &[],
        }
    }

    /// The server's answer to the first segment.
    fn answered(&mut self, segment: &Segment<'_>) {
        // Whatever doesn't acknowledge our number is somebody else's.
        if !segment.has(flag::ACK) || segment.ack != self.base {
            return;
        }
        if segment.has(flag::RST) {
            self.state = State::Done(End::Refused);
        } else if segment.has(flag::SYN) {
            self.state = State::Open;
            self.wanted = segment.seq.wrapping_add(1);
            self.window = segment.window.into();
            self.said = (segment.seq, segment.ack);
            // Without a word from the server it is 1,220 over IPv6.
            let mss = segment.mss.map_or(MAX_DATA, usize::from);
            self.mss = mss.clamp(LEAST_DATA, MAX_DATA);
            // Data that came with it comes again.
            self.owes = true;
            self.progressed();
        }
    }

    /// The server has acknowledged something new.
    fn progressed(&mut self) {
        (self.since, self.tries, self.again) = (None, 0, false);
    }

    /// Takes a segment of an open connection.
    fn take<'a>(&mut self, segment: &Segment<'a>) -> &'a [u8] {
        // How far the segment begins after what is wanted.
        let early = ahead(self.wanted, segment.seq);
        let inside = (0..i32::from(WINDOW)).contains(&early);
        if segment.has(flag::RST) {
            if early == 0 {
                self.end(End::Reset, false);
            } else if inside {
                self.owes = true;
            }
            return &[];
        }
        if segment.has(flag::SYN) {
            // The server didn't get our answer to its first segment.
            self.owes = true;
            return &[];
        }
        if !segment.has(flag::ACK) {
            return &[];
        }
        // What is new in it: after what was taken before.
        let old = usize::try_from(early.unsigned_abs()).unwrap_or(usize::MAX);
        let new = if early > 0 {
            None
        } else {
            segment.data.get(old..)
        };
        let ends = segment.has(flag::FIN);
        if !inside && !new.is_some_and(|n| !n.is_empty() || ends) {
            // All of it was taken before, or it is far off.
            self.owes = true;
            return &[];
        }
        let place = usize::try_from(segment.ack.wrapping_sub(self.base)).unwrap_or(usize::MAX);
        if place > self.most {
            // It acknowledges what wasn't sent.
            self.owes = true;
            return &[];
        }
        if place > self.acked {
            self.acked = place;
            self.next = self.next.max(place);
            self.progressed();
        }
        let (seq, ack) = self.said;
        let newer = ahead(seq, segment.seq);
        if newer > 0 || newer == 0 && ahead(ack, segment.ack) >= 0 {
            self.window = segment.window.into();
            self.said = (segment.seq, segment.ack);
        }
        self.owes |= !segment.data.is_empty() || ends;
        let new = self.pass(new, ends);
        if self.ended && self.closing() && self.acked == self.last() {
            self.state = State::Done(End::Closed);
        }
        new
    }

    /// Counts what is new in the server's stream, if it comes next.
    fn pass<'a>(&mut self, new: Option<&'a [u8]>, ends: bool) -> &'a [u8] {
        let Some(new) = new.filter(|_| !self.ended) else {
            return &[];
        };
        self.received = self.received.saturating_add(new.len());
        if self.received > MAX_RECEIVED {
            self.end(End::TooMuch, true);
            return &[];
        }
        // It is at most what a segment holds.
        let taken = u32::try_from(new.len()).unwrap_or(0);
        self.wanted = self.wanted.wrapping_add(taken);
        if ends {
            self.ended = true;
            self.wanted = self.wanted.wrapping_add(1);
        }
        new
    }
}
