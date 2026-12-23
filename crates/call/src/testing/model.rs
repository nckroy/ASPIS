// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a server's runtime must answer, worked out from the records alone,
//! to hold a [`Core`](crate::server::Core) to: [`Model::check`] takes each
//! message and the answer it got, and says what is wrong with it.
//!
//! The model keeps every request it saw run in a map with no bound. It
//! counts what each account holds, and derives each bound from the
//! [`Limits`], with no code of the runtime's.
//!
//! It keeps who has each buffer too, and holds every one that the server
//! takes back to the rule of [`crate::loans`]: a buffer isn't written while
//! its loan lasts, unless for the same badge or once that badge has ended.
//!
//! It learns which answers nobody got ([`Model::unheard`]). The badges of the
//! server's own in one that isn't kept end with the next message. Those of a
//! kept one end once it has expired, or when the badge that asked is closed,
//! unless a retry got the answer since.
//!
//! **One thing isn't exact.** The runtime frees what has expired a few
//! entries at a time. So a request is refused for want of room
//!
//! - always, when the entries that are still alive leave it none;
//! - never, when even those that expired and may still be there leave some;
//! - perhaps, in between. That time is short: each message sweeps a part of
//!   the table.

use std::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};

use idl_rt::{
    cap::Rights,
    error::{Disposition, Outcome},
};

use super::{
    fixtures::{Ask, BIG_MAX, LONG_ITEM, how, method},
    net::{Got, buffers},
    port::Ledger,
};
use crate::{
    badge::Badge,
    header::{Answer, Info},
    limits::{Bound, Limits, Table, Timing},
    stream::{EndReason, StreamBatch, StreamEnd, StreamOpen},
};

/// The counter's groups, by name: all of its methods but `rare` are in the
/// one, and `rare` in the other. Where there may be none, that is the whole
/// interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    pub all: bool,
    pub rare: bool,
}

/// What a message asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum What {
    /// A method of the counter's.
    Counter {
        method: u16,
        ask: Ask,
        /// The badge that it names as its first argument.
        arg: Option<u64>,
    },
    /// A bind of the counter's first major, on a grant.
    Bind {
        groups: Option<Named>,
    },
    Dup,
    Close,
    Cancel,
    Next {
        stream: u32,
        after: u64,
        credit: u32,
    },
    StreamClose {
        stream: u32,
    },
    StreamReady {
        stream: u32,
    },
    /// Another node uses the badge from now on.
    Exported {
        peer: [u8; 32],
    },
}

/// A client's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub badge: u64,
    pub id: [u8; 16],
    /// The header's: 0 is none.
    pub deadline: u64,
    /// Its body came in a memory object.
    pub long: bool,
    pub what: What,
}

/// When a message arrived, when it was answered, and how many methods ran
/// meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Took {
    pub from: u64,
    pub to: u64,
    pub ran: u32,
}

/// What an account holds of each kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Holds {
    pub badges: u32,
    pub held: u32,
    pub streams: u32,
    pub cells: u32,
    pub marks: u32,
    pub far_cells: u32,
    pub far_marks: u32,
    pub spilled: u32,
}

impl Holds {
    fn add(&mut self, o: &Holds) {
        self.badges += o.badges;
        self.held += o.held;
        self.streams += o.streams;
        self.cells += o.cells;
        self.marks += o.marks;
        self.far_cells += o.far_cells;
        self.far_marks += o.far_marks;
        self.spilled += o.spilled;
    }
}

/// A request that ran.
#[derive(Debug, Clone)]
struct Entry {
    account: usize,
    what: What,
    /// None of a one-way request.
    first: Option<Got>,
    /// The badges of the server's that the answer gave, and the rights of
    /// all that it gave.
    gave: Vec<(Option<Badge>, Rights)>,
    /// The last count at which a retry can come. A client chooses its deadline,
    /// so this can lie past the end of a 64-bit count, and is exact here.
    expires: u128,
    uses: Holds,
    /// It ran on a badge that another node uses.
    remote: bool,
    /// Unlike that of any other entry.
    birth: u64,
    /// How many messages came since it expired.
    lag: usize,
    /// Nobody got it the last time that it was sent.
    unheard: bool,
}

impl Entry {
    /// Whether a retry can still come.
    fn is_alive(&self, now: u64) -> bool {
        u128::from(now) <= self.expires
    }

    /// The badges of the server's own that it gave.
    fn badges(&self) -> impl Iterator<Item = u64> + '_ {
        self.gave.iter().filter_map(|(b, _)| Some((*b)?.0))
    }
}

#[derive(Debug, Clone)]
struct Session {
    account: usize,
    /// What its bind was given.
    groups: Option<Named>,
    badges: Vec<u64>,
    /// The last stream ID it got.
    last: u32,
    /// A remote session gave it, or it was bound on a network server's grant.
    remote: bool,
    /// It was bound on such a grant, so its peers are believed.
    for_peers: bool,
    /// The badges that were exported, or are dups of one that was, each with
    /// the node that is believed to use it.
    away: BTreeMap<u64, Option<[u8; 32]>>,
}

#[derive(Debug, Clone)]
struct Stream {
    session: usize,
    id: u32,
    last_pull: u64,
    items: Vec<u64>,
    /// The octets of each item.
    size: usize,
    end: Option<EndReason>,
    lag: usize,
}

/// Who has a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Free,
    Lent {
        account: usize,
        badge: u64,
        until: u64,
    },
    Lost,
}

/// The buffers that the server asked for during a message, with whether each
/// was taken back.
type Readied = [(u8, bool)];

/// How a bound applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    Yes,
    Perhaps,
    No,
}

/// What an answer must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Must {
    /// This error.
    No(&'static str, Outcome),
    /// A reply with no body.
    Empty,
    /// A reply that gives a capability or a result.
    Reply,
}

#[derive(Debug, Clone)]
pub struct Model {
    limits: Limits,
    timing: Timing,
    /// The tables' lengths: cells, marks and streams.
    tables: [usize; 3],
    grants: BTreeMap<u64, (usize, Option<Named>)>,
    /// Those of a network server's.
    remote: BTreeSet<u64>,
    sessions: BTreeMap<usize, Session>,
    entries: BTreeMap<(u64, [u8; 16]), Entry>,
    streams: Vec<Stream>,
    births: u64,
    shares: Table,
    rows: Vec<Row>,
    /// The badges of the last answer, if it isn't kept and nobody got it.
    nobodys: Vec<u64>,
    /// What [`Model::took_back`] gives.
    took_back: Vec<&'static str>,
}

type Checked = Result<(), String>;

fn wrong<T>(what: impl ToString) -> Result<T, String> {
    Err(what.to_string())
}

macro_rules! ensure {
    ($right:expr, $($why:tt)+) => {
        if !$right { return wrong(format!($($why)+)); }
    };
}

impl Model {
    /// For a server with these limits, and tables of this many cells, marks
    /// and streams.
    pub fn new(limits: Limits, timing: Timing, tables: [usize; 3]) -> Model {
        Model {
            limits,
            timing,
            tables,
            grants: BTreeMap::new(),
            remote: BTreeSet::new(),
            sessions: BTreeMap::new(),
            entries: BTreeMap::new(),
            streams: Vec::new(),
            births: 0,
            shares: buffers(&limits),
            rows: std::vec![Row::Free; buffers(&limits).total.into()],
            nobodys: Vec::new(),
            took_back: Vec::new(),
        }
    }

    /// The server has these buffers, not [`buffers`]' of its limits.
    pub fn set_buffers(&mut self, shares: Table) {
        self.shares = shares;
        self.rows = std::vec![Row::Free; shares.total.into()];
    }

    /// A grant was minted, whose sessions this account pays for: 1 for the
    /// first row, and so on. It allows the counter's first major, whole or
    /// only these groups.
    pub fn granted(&mut self, badge: u64, account: usize, allows: Option<Named>) {
        self.grants.insert(badge, (account, allows));
    }

    /// The grant is a network server's, so each session that it binds is
    /// for another node.
    pub fn remote_grant(&mut self, badge: u64) {
        self.remote.insert(badge);
    }

    /// Whether another node uses a session's badge, and which one is
    /// believed to. None of a badge that no session has.
    pub fn away(&self, badge: u64) -> Option<(bool, Option<[u8; 32]>)> {
        let s = &self.sessions[&self.session_of(badge)?];
        let away = s.away.get(&badge);
        Some((s.remote || away.is_some(), away.copied().flatten()))
    }

    fn is_remote(&self, badge: u64) -> bool {
        self.remote.contains(&badge) || self.away(badge).is_some_and(|a| a.0)
    }

    /// The server took a message, any message, at this time.
    pub fn tick(&mut self, now: u64) {
        let nobodys = std::mem::take(&mut self.nobodys);
        self.take_back(nobodys, "unheard-ended");
        let late = self.unheard_where(|_, e| !e.is_alive(now));
        self.take_back(late, "unheard-expired");
        let [cells, marks, streams] = self.tables;
        let swept = |lag: usize, table: usize, budget: u8| lag * usize::from(budget) >= table;
        let budget = self.limits.expiry_per_message;
        self.entries.retain(|_, e| {
            e.lag += usize::from(!e.is_alive(now));
            let table = if e.first.is_some() { cells } else { marks };
            !swept(e.lag, table, budget)
        });
        let idle = self.timing.stream_idle;
        self.streams.retain_mut(|s| {
            s.lag += usize::from(now - s.last_pull >= idle);
            !swept(s.lag, streams, budget)
        });
    }

    /// The server was told that nobody got the answer to its last message, whose
    /// badges are these, or which is kept in this place.
    pub fn unheard(&mut self, kept: Option<u64>, badges: impl Iterator<Item = Badge>) {
        match kept {
            Some(birth) => {
                let e = self.entries.values_mut().find(|e| e.birth == birth);
                if let Some(e) = e {
                    e.unheard = true;
                }
            }
            None => {
                // An answer on a remote session is kept for its full time, and
                // no transport says who has it. So it isn't the server's to
                // take back.
                let away = |e: &&Entry| e.remote;
                let kept: Vec<u64> = self
                    .entries
                    .values()
                    .filter(away)
                    .flat_map(Entry::badges)
                    .collect();
                self.nobodys = badges.map(|b| b.0).filter(|b| !kept.contains(b)).collect();
            }
        }
    }

    /// How badges ended by themselves since the last time that this was asked,
    /// one name for each badge.
    pub fn took_back(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.took_back)
    }

    /// The badges of the answers that nobody got, of those that `which` picks.
    /// Each is named once.
    fn unheard_where(&mut self, which: impl Fn(&(u64, [u8; 16]), &Entry) -> bool) -> Vec<u64> {
        let mut all = Vec::new();
        for (key, e) in &mut self.entries {
            if e.unheard && which(key, e) {
                e.unheard = false;
                all.extend(e.badges());
            }
        }
        all
    }

    fn take_back(&mut self, badges: Vec<u64>, how: &'static str) {
        for b in badges {
            if self.session_of(b).is_none() {
                continue;
            }
            // And whatever nobody got through it.
            let more = self.unheard_where(|(asked, _), _| *asked == b);
            self.take_back(more, how);
            self.close(b);
            self.took_back.push(how);
        }
    }

    /// A badge ends, and with a session's last the session.
    fn close(&mut self, badge: u64) {
        self.entries.retain(|(b, _), _| *b != badge);
        let Some(session) = self.session_of(badge) else {
            return;
        };
        let row = self.sessions.get_mut(&session).unwrap();
        row.badges.retain(|b| *b != badge);
        row.away.remove(&badge);
        if row.badges.is_empty() {
            self.sessions.remove(&session);
            self.streams.retain(|x| x.session != session);
        }
    }

    /// The grant's sessions ended, all of them.
    pub fn ended(&mut self, grant: u64) {
        let (account, _) = self.grants[&grant];
        self.entries.retain(|_, e| e.account != account);
        let gone: Vec<usize> = self.of_account(account).map(|(i, _)| *i).collect();
        for i in gone {
            self.sessions.remove(&i);
            self.streams.retain(|s| s.session != i);
        }
    }

    fn of_account(&self, account: usize) -> impl Iterator<Item = (&usize, &Session)> {
        let mine = move |s: &Session| s.account == account;
        self.sessions.iter().filter(move |(_, s)| mine(s))
    }

    /// An item came for a stream.
    pub fn item(&mut self, badge: u64, stream: u32, position: u64) {
        if let Some(s) = self.stream(badge, stream) {
            s.items.push(position);
        }
    }

    /// A stream has no more to come.
    pub fn complete(&mut self, badge: u64, stream: u32) {
        if let Some(s) = self.stream(badge, stream) {
            s.end = Some(EndReason::COMPLETE);
        }
    }

    fn stream(&mut self, badge: u64, id: u32) -> Option<&mut Stream> {
        let session = self.session_of(badge)?;
        let mut all = self.streams.iter_mut();
        all.find(|s| s.session == session && s.id == id)
    }

    fn session_of(&self, badge: u64) -> Option<usize> {
        let mut all = self.sessions.iter();
        all.find(|(_, s)| s.badges.contains(&badge))
            .map(|(i, _)| *i)
    }

    fn live(&self, badge: u64) -> bool {
        self.grants.contains_key(&badge) || self.session_of(badge).is_some()
    }

    /// The place of the answer to a request, for [`confirmed`](Self::confirmed).
    pub fn birth(&self, s: &Sent) -> Option<u64> {
        self.entries.get(&(s.badge, s.id)).map(|e| e.birth)
    }

    /// The runtime was told that the caller has the answer with this place,
    /// and says whether it still had it.
    pub fn confirmed(&mut self, birth: u64, went: bool, now: u64) -> Checked {
        let found = self.entries.iter().find(|(_, e)| e.birth == birth);
        ensure!(
            !found.is_some_and(|(_, e)| e.remote),
            "an answer that may be lost between two nodes can be confirmed"
        );
        match found.map(|(k, e)| (*k, e.is_alive(now))) {
            Some((key, alive)) => {
                ensure!(went || !alive, "a confirmed answer stays");
                self.entries.remove(&key);
                Ok(())
            }
            None => {
                ensure!(!went, "an old confirmation freed another answer");
                Ok(())
            }
        }
    }

    /// What an account holds: what is alive, and with `stale` what expired
    /// and may still be there.
    pub fn holds(&self, account: usize, now: u64, stale: bool) -> Holds {
        let mut h = Holds::default();
        for (_, s) in self.of_account(account) {
            h.badges += s.badges.len() as u32;
        }
        for e in self.entries.values() {
            if e.account == account && (stale || e.is_alive(now)) {
                h.add(&e.uses);
            }
        }
        h.streams =
            self.streams_where(now, stale, |s| self.sessions[&s.session].account == account);
        h
    }

    fn streams_where(&self, now: u64, stale: bool, which: impl Fn(&Stream) -> bool) -> u32 {
        let idle = self.timing.stream_idle;
        let alive = |s: &&Stream| stale || now - s.last_pull < idle;
        self.streams
            .iter()
            .filter(|s| which(s))
            .filter(alive)
            .count() as u32
    }

    /// How many accounts there are, the server's own the first.
    pub fn accounts(&self) -> usize {
        usize::from(self.limits.accounts())
    }

    /// Whether an account may hold this much more, on top of `running`.
    fn room(&self, account: usize, now: u64, running: &Holds, more: &Holds) -> Room {
        let fits = |stale| {
            let l = &self.limits;
            let bound = |t: &crate::limits::Table| Bound {
                floor: t.floor,
                max: t.max,
            };
            let floors = [l.badges, l.held, l.streams].map(|b| i64::from(b.floor));
            let floors = floors.iter().sum::<i64>();
            let n = self.accounts() as i64;
            let own = i64::from(l.runtime_slots).max(floors);
            // The server's own account holds the minter's badge, which its
            // floor covers.
            let table = |t: &crate::limits::Table| i64::from(t.total) - n * i64::from(t.floor);
            let mut pools = [
                i64::from(l.slots) - own - i64::from(l.grants) - (n - 1) * floors,
                table(&l.cells),
                table(&l.marks),
            ];
            let above = |n: u32, b: Bound| i64::from(n.saturating_sub(b.floor.into()));
            let mut fits = true;
            // Only an account that draws on a pool is refused when it is
            // empty.
            let mut draws = [0; 3];
            for a in 1..self.accounts() {
                let mut h = self.holds(a, now, stale);
                let used = |h: &Holds| {
                    [
                        above(h.badges, l.badges)
                            + above(h.held, l.held)
                            + above(h.streams, l.streams),
                        above(h.cells, bound(&l.cells)),
                        above(h.marks, bound(&l.marks)),
                    ]
                };
                if a == account {
                    h.add(running);
                    let before = used(&h);
                    h.add(more);
                    draws = [0, 1, 2].map(|i| used(&h)[i] - before[i]);
                    fits = h.badges <= l.badges.max.into()
                        && h.held <= l.held.max.into()
                        && h.streams <= l.streams.max.into()
                        && h.cells <= l.cells.max.into()
                        && h.marks <= l.marks.max.into()
                        && h.far_cells <= l.cells.floor.into()
                        && h.far_marks <= l.marks.floor.into()
                        && h.spilled <= l.spilled_per_account;
                }
                for (pool, n) in pools.iter_mut().zip(used(&h)) {
                    *pool -= n;
                }
            }
            fits && pools
                .iter()
                .zip(draws)
                .all(|(pool, d)| d == 0 || *pool >= 0)
        };
        match (fits(false), fits(true)) {
            (_, true) => Room::Yes,
            (true, false) => Room::Perhaps,
            (false, false) => Room::No,
        }
    }

    /// How many requests of a badge's are remembered.
    fn of_badge(&self, badge: u64, one_way: bool, now: u64, stale: bool) -> usize {
        let mine = self.entries.iter().filter(|((b, _), e)| {
            *b == badge && e.first.is_none() == one_way && (stale || e.is_alive(now))
        });
        mine.count()
    }

    /// How long a request that finds no room is told to wait, in
    /// nanoseconds: until the first answer goes that is in its way. Those of
    /// its badge are when the badge has as many as it may, and else its
    /// account's. None when the account has none, and others took all there
    /// is.
    fn room_after(&self, s: &Sent, one_way: bool, now: u64) -> Option<u64> {
        let most = if one_way {
            self.limits.marks_per_badge
        } else {
            self.limits.cells_per_badge
        };
        let whole = self.of_badge(s.badge, one_way, now, false) >= usize::from(most);
        let account = match self.grants.get(&s.badge) {
            Some((a, _)) => *a,
            None => self.sessions[&self.session_of(s.badge)?].account,
        };
        let first = self
            .entries
            .iter()
            .filter(|(_, e)| e.first.is_none() == one_way && e.is_alive(now))
            .filter(|((b, _), e)| {
                if whole {
                    *b == s.badge
                } else {
                    e.account == account
                }
            })
            .map(|(_, e)| e.expires)
            .min()?;
        // An answer goes once the count is past it.
        let wait = (first - u128::from(now) + 1) * 1_000_000_000;
        let wait = wait.div_ceil(u128::from(self.timing.hz));
        // The envelope's field ends there.
        Some(wait.min(u64::MAX.into()) as u64)
    }

    /// The buffers that the server may take for a badge: every one that is
    /// as good as any. Or how long until there is one, in nanoseconds, and
    /// None when no wait would help.
    fn choice(&self, account: usize, badge: u64, now: u64) -> Result<Vec<usize>, Option<u64>> {
        let all = || self.rows.iter().copied().enumerate();
        let (floor, max) = (usize::from(self.shares.floor), usize::from(self.shares.max));
        // The first rows are each account's own. Account 0 is the server's.
        let owner = |i: usize| {
            let a = i.checked_div(floor).map_or(usize::MAX, |a| a + 1);
            (a < self.accounts()).then_some(a)
        };
        // When each is idle: from the start, or from a count on.
        let from = |r: Row| match r {
            Row::Free => Some(0),
            Row::Lent { badge, .. } if !self.live(badge) => Some(0),
            Row::Lent { until, .. } => Some(until),
            Row::Lost => None,
        };
        let busy = |r: Row| from(r).is_some_and(|t| t > now);
        let borrows = |i: usize, r: Row| {
            let mine = matches!(r, Row::Lent { account: a, .. } if a == account);
            owner(i).is_none() && mine && busy(r)
        };
        let full = all().filter(|(i, r)| borrows(*i, *r)).count() >= max - floor;
        // The badge's last one, unless it is a shared one that went back when
        // its loan ended, and the account has all that it may borrow.
        let mut last =
            all().filter(|(_, r)| matches!(r, Row::Lent { badge: b, .. } if *b == badge));
        if let Some((i, _)) = last.find(|(i, r)| owner(*i).is_some() || busy(*r) || !full) {
            return Ok(std::vec![i]);
        }
        let own: Vec<_> = all().filter(|(i, _)| owner(*i) == Some(account)).collect();
        let shared: Vec<_> = all()
            .filter(|(i, r)| owner(*i).is_none() && (!full || borrows(*i, *r)))
            .collect();
        for (rows, may) in [(&own, true), (&shared, !full)] {
            let idle = rows.iter().filter(|(_, r)| may && !busy(*r));
            let idle: Vec<_> = idle.filter_map(|(i, r)| Some((from(*r)?, *i))).collect();
            if let Some(first) = idle.iter().map(|(t, _)| *t).min() {
                let best = idle.iter().filter(|(t, _)| *t == first);
                return Ok(best.map(|(_, i)| *i).collect());
            }
        }
        let first = own
            .iter()
            .chain(&shared)
            .filter_map(|(_, r)| from(*r))
            .min();
        Err(first.map(|t| {
            let wait = u128::from(t - now) * 1_000_000_000;
            wait.div_ceil(u128::from(self.timing.hz)) as u64
        }))
    }

    /// Holds the buffers that the server asked for to the rule. Gives the one
    /// that it has now, or how long the client must wait.
    fn takes(
        &mut self,
        account: usize,
        badge: u64,
        now: u64,
        readied: &Readied,
    ) -> Result<Result<usize, Option<u64>>, String> {
        let mut readied = readied.iter();
        loop {
            let may = match (self.choice(account, badge, now), readied.next()) {
                (Err(wait), None) => return Ok(Err(wait)),
                (Err(_), Some((i, _))) => return wrong(format!("buffer {i} is somebody's")),
                (Ok(may), None) => return wrong(format!("none of {may:?} was taken")),
                (Ok(may), Some(r)) => (may, *r),
            };
            let (may, (i, went)) = may;
            let i = usize::from(i);
            ensure!(may.contains(&i), "buffer {i}, not one of {may:?}");
            self.rows[i] = if went { Row::Free } else { Row::Lost };
            if went {
                ensure!(readied.next().is_none(), "it took more than one");
                return Ok(Ok(i));
            }
        }
    }

    /// A long body for a badge is in a buffer, from now on.
    fn lent(
        &mut self,
        i: usize,
        account: usize,
        s: &Sent,
        got: &Got,
        now: u64,
        port: &Ledger,
    ) -> Checked {
        let object = got.object.ok_or("no memory object")?;
        ensure!(
            port.buffer_of(object) == Some(i as u8),
            "it isn't in buffer {i}"
        );
        let copy = self.timing.copy as u128 * got.body.len() as u128;
        self.rows[i] = Row::Lent {
            account,
            badge: s.badge,
            until: now + self.timing.lent + copy.div_ceil(1 << 20) as u64,
        };
        self.shares_hold(account, now)
    }

    /// However it came to them, an account has no more shared buffers on loan
    /// than it may borrow.
    fn shares_hold(&self, account: usize, now: u64) -> Checked {
        let (floor, max) = (usize::from(self.shares.floor), usize::from(self.shares.max));
        let own = floor * (self.accounts() - 1);
        let on_loan = |r: &&Row| match **r {
            Row::Lent {
                account: a,
                badge,
                until,
            } => a == account && until > now && self.live(badge),
            _ => false,
        };
        let has = self.rows.iter().skip(own).filter(on_loan).count();
        ensure!(
            has <= max - floor,
            "account {account} has {has} shared buffers, and may have {}",
            max - floor
        );
        Ok(())
    }

    /// The server refused a message that the model has no words for. It may
    /// have taken a buffer first.
    pub fn refused(&mut self, badge: u64, now: u64, port: &Ledger) -> Checked {
        self.tick(now);
        let readied = port.take_readied();
        if readied.is_empty() {
            return Ok(());
        }
        let session = self.session_of(badge).ok_or("a buffer for no session")?;
        let account = self.sessions[&session].account;
        self.takes(account, badge, now, &readied).map(|_| ())
    }

    /// Checks the answer to a message, and remembers what it did.
    pub fn check(&mut self, s: &Sent, got: &Got, took: Took, port: &Ledger) -> Checked {
        let now = took.from;
        self.tick(now);
        let readied = port.take_readied();
        let late = s.deadline != 0 && now >= s.deadline;
        let must = if !self.live(s.badge) {
            Must::No("session_ended", Outcome::Refused)
        } else if s.what == What::Cancel {
            Must::Empty
        } else if s.id == [0; 16] {
            Must::No("malformed", Outcome::Refused)
        } else if late {
            let d = got.error.as_ref().map(|e| e.disposition);
            ensure!(
                d == Some(Disposition::NONE),
                "a late request may come again"
            );
            Must::No("overloaded", Outcome::Refused)
        } else {
            return match &s.what {
                What::Counter { .. } | What::Bind { .. } => {
                    self.method(s, got, took, &readied, port)
                }
                _ => {
                    ensure!(took.ran == 0, "a protocol method ran something");
                    self.protocol(s, got, now, &readied, port)
                }
            };
        };
        ensure!(took.ran == 0, "it ran");
        ensure!(readied.is_empty(), "a buffer for a refusal");
        must.of(got)
    }

    fn method(
        &mut self,
        s: &Sent,
        got: &Got,
        took: Took,
        readied: &Readied,
        port: &Ledger,
    ) -> Checked {
        let now = took.from;
        let grant = self.grants.get(&s.badge).copied();
        let (account, granted) = match grant {
            Some(g) => g,
            None => {
                let s = &self.sessions[&self.session_of(s.badge).unwrap()];
                (s.account, s.groups)
            }
        };
        // On a grant only binds are asked for, and on a session none.
        let (m, a, arg) = match &s.what {
            What::Counter { method, ask, arg } => (*method, *ask, *arg),
            _ => (0, super::fixtures::ask(how::REPLY, 0), None),
        };
        // A session runs what its bind was given, and nothing else, whatever
        // the server remembers. What a bind asks for is all within its
        // grant, or it opens nothing.
        let mut given = None;
        let remote = self.is_remote(s.badge);
        let outside = match (&s.what, granted) {
            (What::Bind { groups }, may) => {
                given = *groups;
                match (*groups, may) {
                    (None, may) => may.is_some(),
                    (Some(g), None) => !g.all && !g.rare,
                    (Some(g), Some(may)) => {
                        (g.all && !may.all) || (g.rare && !may.rare) || (!g.all && !g.rare)
                    }
                }
            }
            (_, Some(may)) => {
                let ours = if m == method::RARE { may.rare } else { may.all };
                if !ours {
                    ensure!(took.ran == 0, "a method outside the session's groups ran");
                    return Must::No("method_not_granted", Outcome::Refused).of(got);
                }
                false
            }
            (_, None) => false,
        };
        if s.long && !matches!(m, method::STORE | method::VIEW) {
            ensure!(
                took.ran == 0,
                "a body in memory that may not be, and it ran"
            );
            ensure!(readied.is_empty(), "a buffer for a refusal");
            return Must::No("malformed", Outcome::Refused).of(got);
        }
        // Only a method whose long answer isn't kept needs a buffer, and it
        // needs one whatever it answers.
        let mut buffer = None;
        if m == method::VIEW {
            match self.takes(account, s.badge, now, readied)? {
                Ok(i) => buffer = Some(i),
                Err(wait) => {
                    ensure!(took.ran == 0, "its answer has no place, and it ran");
                    return wait_for(wait, got);
                }
            }
        } else {
            ensure!(readied.is_empty(), "a buffer for method {m}");
        }
        let one_way = m == method::NOTE;
        let opens = matches!(m, method::WATCH | method::SCAN);
        let cached = !opens && !matches!(m, method::PEEK | method::SET | method::VIEW);
        let key = (s.badge, s.id);
        // Nothing is remembered of a method that may run twice, and nothing
        // looked up.
        if let Some(e) = self.entries.get(&key).filter(|_| cached) {
            if e.is_alive(now) {
                ensure!(took.ran == 0, "it ran again");
                if !same_request(&e.what, &s.what) {
                    return Must::No("request_id_conflict", Outcome::Refused).of(got);
                }
                self.replay(e, got, port)?;
                // It is out again, and somebody may have it.
                if let Some(e) = self.entries.get_mut(&key)
                    && got.replayed
                {
                    e.unheard = false;
                }
                return Ok(());
            }
            self.entries.remove(&key);
        }
        let far = s.deadline > now + self.timing.window;
        // All that its answer may take is set aside before it runs.
        let running = match (cached, one_way) {
            (false, _) => Holds::default(),
            (true, true) => Holds {
                marks: 1,
                far_marks: far.into(),
                ..Holds::default()
            },
            (true, false) => Holds {
                cells: 1,
                far_cells: far.into(),
                held: match m {
                    method::GIVE => 3,
                    method::OPEN | method::BIG => 1,
                    _ => 0,
                },
                spilled: if m == method::BIG { BIG_MAX as u32 } else { 0 },
                ..Holds::default()
            },
        };
        let none = Holds::default();
        if cached {
            let most = if one_way {
                self.limits.marks_per_badge
            } else {
                self.limits.cells_per_badge
            };
            let full = |stale| self.of_badge(s.badge, one_way, now, stale) >= usize::from(most);
            let room = match (full(false), full(true)) {
                (true, _) => Room::No,
                (false, true) => match self.room(account, now, &none, &running) {
                    Room::No => Room::No,
                    _ => Room::Perhaps,
                },
                (false, false) => self.room(account, now, &none, &running),
            };
            if refused_for(room, got, "overloaded")? {
                ensure!(took.ran == 0, "it was refused, and ran");
                let (hint, want) = (got.error().retry_after, self.room_after(s, one_way, now));
                ensure!(hint == want, "room after {hint:?} ns, not {want:?}");
                return Ok(());
            }
        }
        // What the method itself makes of it.
        let more = match m {
            0 | method::OPEN => Holds { badges: 1, ..none },
            _ if opens => Holds { streams: 1, ..none },
            _ => none,
        };
        let session = self.session_of(s.badge);
        let ran = u32::from(m != 0);
        let mut keep = true;
        let must = if remote && m == method::HERE {
            Must::No("local_only", Outcome::Refused)
        } else if arg.is_some_and(|b| self.session_of(b).is_none()) {
            Must::No("capability_rights", Outcome::Refused)
        } else if outside {
            Must::No("no_such_object", Outcome::Refused)
        } else if a.how == how::REFUSE {
            Must::No("own", Outcome::Refused)
        } else if a.how == how::FAIL {
            Must::No("own", Outcome::Failed)
        } else if a.how == how::ABANDON && !one_way {
            Must::No("internal", Outcome::Failed)
        } else {
            let mut room = self.room(account, now, &running, &more);
            if opens {
                let most = u32::from(self.limits.streams_per_session);
                let open = |stale| self.streams_where(now, stale, |x| Some(x.session) == session);
                if open(false) >= most {
                    room = Room::No;
                } else if open(true) >= most && room == Room::Yes {
                    room = Room::Perhaps;
                }
            }
            if refused_for(room, got, "resource_limit")? {
                ensure!(took.ran == 0, "it was refused, and ran");
                return Ok(());
            }
            match a.how {
                how::LATE_FAIL => Must::No("own", Outcome::Failed),
                _ if one_way => Must::Empty,
                _ => Must::Reply,
            }
        };
        if let Must::No(_, Outcome::Refused) = must {
            ensure!(took.ran == 0, "it was refused, and ran");
            keep = false;
        } else {
            ensure!(took.ran == ran, "it ran {} times", took.ran);
        }
        must.of(got)?;

        let gave: Vec<(Option<Badge>, Rights)> = got
            .caps
            .iter()
            .map(|c| (port.badge(*c), port.rights(*c).unwrap()))
            .collect();
        let count = match (m, &must) {
            (_, Must::No(..) | Must::Empty) => 0,
            (0 | method::OPEN, _) => 1,
            (method::GIVE, _) => a.n.min(3) as usize,
            _ => 0,
        };
        ensure!(gave.len() == count, "it gave {} capabilities", gave.len());
        for (b, rights) in &gave {
            ensure!(
                b.is_none() || !rights.contains(Rights::READ),
                "a client got the right to receive"
            );
        }
        if must == Must::Reply && more.badges > 0 {
            let b = gave[0].0.ok_or("it gave no session")?;
            ensure!(!self.live(b.0), "it gave a badge that is someone's");
            self.births += 1;
            let new = Session {
                account,
                // One that `open` gives is whole.
                groups: given,
                badges: std::vec![b.0],
                last: 0,
                remote,
                for_peers: remote && grant.is_some(),
                away: BTreeMap::new(),
            };
            self.sessions.insert(self.births as usize, new);
        }
        if let Some(i) = buffer
            && got.object.is_some()
        {
            self.lent(i, account, s, got, took.to, port)?;
        }
        if must == Must::Reply && opens {
            ensure!(got.answer == Answer::Reply { stream: true }, "no stream");
            let (o, _) = StreamOpen::decode(&got.body).map_err(|e| format!("{e:?}"))?;
            let size = if m == method::SCAN { LONG_ITEM } else { 8 };
            self.open(session.unwrap(), o.stream, took.to, size)?;
        } else if opens && a.how == how::LATE_FAIL {
            // It had an ID, and closed.
            self.sessions.get_mut(&session.unwrap()).unwrap().last += 1;
        }
        if !cached || !keep {
            return Ok(());
        }
        let spilled = got.octets[3] & 1 != 0;
        let foreign = gave.iter().filter(|(b, _)| b.is_none()).count() as u32;
        let uses = Holds {
            held: foreign + u32::from(spilled),
            spilled: if spilled { got.body.len() as u32 } else { 0 },
            ..running
        };
        // A mark is made before the method runs, and an answer kept after.
        let from = if one_way { took.from } else { took.to };
        self.births += 1;
        let entry = Entry {
            account,
            what: s.what.clone(),
            first: (!one_way).then(|| got.clone()),
            gave,
            expires: match s.deadline {
                0 => u128::from(from) + u128::from(self.timing.window),
                d => u128::from(d) + u128::from(self.timing.allowance),
            },
            uses,
            remote,
            birth: self.births,
            lag: 0,
            unheard: false,
        };
        self.entries.insert(key, entry);
        Ok(())
    }

    /// The answer to a request that ran before.
    fn replay(&self, e: &Entry, got: &Got, port: &Ledger) -> Checked {
        let Some(first) = &e.first else {
            return Must::Empty.of(got);
        };
        if e.gave
            .iter()
            .any(|(b, _)| b.is_some_and(|b| !self.live(b.0)))
        {
            return Must::No("session_ended", Outcome::Failed).of(got);
        }
        let mut octets = got.octets.clone();
        ensure!(
            octets[2] == Info::REPLAYED.0,
            "a replay that doesn't say so"
        );
        octets[2] = 0;
        ensure!(octets == first.octets, "a replay with other octets");
        ensure!(got.body == first.body, "a replay with another body");
        let gave: Vec<_> = got
            .caps
            .iter()
            .map(|c| (port.badge(*c), port.rights(*c).unwrap()))
            .collect();
        ensure!(gave == e.gave, "a replay with other capabilities");
        Ok(())
    }

    fn open(&mut self, session: usize, id: u32, now: u64, size: usize) -> Checked {
        let s = self.sessions.get_mut(&session).unwrap();
        ensure!(id > s.last, "stream {id} was another's");
        s.last = id;
        self.streams.push(Stream {
            session,
            id,
            last_pull: now,
            items: Vec::new(),
            size,
            end: None,
            lag: 0,
        });
        Ok(())
    }

    fn protocol(
        &mut self,
        s: &Sent,
        got: &Got,
        now: u64,
        readied: &Readied,
        port: &Ledger,
    ) -> Checked {
        ensure!(
            readied.is_empty() || matches!(s.what, What::Next { .. }),
            "a buffer for one of the protocol's methods"
        );
        let gone = Must::No("no_such_method", Outcome::Refused);
        let Some(session) = self.session_of(s.badge) else {
            return gone.of(got);
        };
        let account = self.sessions[&session].account;
        let last = self.sessions[&session].last;
        let never = Must::No("no_such_stream", Outcome::Refused);
        let idle = self.timing.stream_idle;
        let find = |m: &Self, id| {
            let mut all = m.streams.iter();
            all.position(|x| x.session == session && x.id == id)
        };
        match s.what {
            What::Dup => {
                let one = Holds {
                    badges: 1,
                    ..Holds::default()
                };
                let most = usize::from(self.limits.badges_per_session);
                let mut room = self.room(account, now, &Holds::default(), &one);
                if self.sessions[&session].badges.len() >= most {
                    room = Room::No;
                }
                if refused_for(room, got, "resource_limit")? {
                    return Ok(());
                }
                Must::Reply.of(got)?;
                let b = got.caps.first().and_then(|c| port.badge(*c));
                let b = b.ok_or("a dup gave no badge")?.0;
                ensure!(!self.live(b), "a dup gave a badge that is someone's");
                let row = self.sessions.get_mut(&session).unwrap();
                row.badges.push(b);
                // Whoever has the one has the other.
                if let Some(peer) = row.away.get(&s.badge).copied() {
                    row.away.insert(b, peer);
                }
                Ok(())
            }
            What::Exported { peer } => {
                Must::Empty.of(got)?;
                let row = self.sessions.get_mut(&session).unwrap();
                let believed = row.for_peers.then_some(peer);
                let was = row.away.entry(s.badge).or_default();
                // The first that is named stays.
                *was = was.or(believed);
                Ok(())
            }
            What::Close => {
                // Nobody can ask for its answers again.
                let gone = self.unheard_where(|(b, _), _| *b == s.badge);
                self.take_back(gone, "unheard-closed");
                self.close(s.badge);
                Must::Empty.of(got)
            }
            What::StreamClose { stream } => {
                if let Some(i) = find(self, stream) {
                    self.streams.remove(i);
                    return Must::Empty.of(got);
                }
                if (1..=last).contains(&stream) {
                    return Must::Empty.of(got);
                }
                never.of(got)
            }
            What::StreamReady { stream } => {
                let Some(i) = find(self, stream) else {
                    return never.of(got);
                };
                // One that nobody pulled may be there still.
                if now - self.streams[i].last_pull >= idle && got.error.is_some() {
                    return never.of(got);
                }
                Must::Reply.of(got)?;
                let rights = got.caps.first().and_then(|c| port.rights(*c));
                ensure!(
                    rights == Some(Rights::READ),
                    "an eventcount with {rights:?}"
                );
                Ok(())
            }
            What::Next {
                stream,
                after,
                credit,
            } => {
                let ended = |why: EndReason| {
                    let end = StreamEnd::decode(&got.body).map(|e| e.reason);
                    ensure!(got.answer == Answer::End, "no end: {:?}", got.answer);
                    ensure!(end == Ok(why), "it ended with {end:?}, not {why:?}");
                    Ok(())
                };
                let Some(i) = find(self, stream) else {
                    if (1..=last).contains(&stream) {
                        return ended(EndReason::CLOSED);
                    }
                    return never.of(got);
                };
                let x = &mut self.streams[i];
                if now - x.last_pull >= idle {
                    self.streams.remove(i);
                    return ended(EndReason::CLOSED);
                }
                x.last_pull = now;
                x.lag = 0;
                let mut want: Vec<u64> = x.items.iter().copied().filter(|p| *p > after).collect();
                if let (true, Some(why)) = (want.is_empty(), x.end) {
                    self.streams.remove(i);
                    return ended(why);
                }
                // How many entries fit in one message. One that doesn't goes
                // alone, in memory.
                let fit = (960 - 8 - 4) / (13 + x.size);
                let long = !want.is_empty() && fit == 0;
                want.truncate(credit.min(fit.max(1) as u32) as usize);
                if long {
                    match self.takes(account, s.badge, now, readied)? {
                        // The stream stays, and nothing of it is lost.
                        Err(wait) => return wait_for(wait, got),
                        Ok(i) => self.lent(i, account, s, got, now, port)?,
                    }
                } else {
                    ensure!(readied.is_empty(), "a buffer for a short batch");
                }
                ensure!(got.answer == Answer::Item, "no batch: {:?}", got.answer);
                let b = StreamBatch::decode(&got.body).map_err(|e| format!("{e:?}"))?;
                let have: Vec<u64> = b.iter().map(|e| e.position()).collect();
                ensure!(have == want, "a batch of {have:?}, not {want:?}");
                Ok(())
            }
            What::Counter { .. } | What::Bind { .. } | What::Cancel => {
                wrong("not one of the protocol's methods")
            }
        }
    }

    /// How many slots of the server's the sessions, the answers and the
    /// streams fill: at least, and at most.
    pub fn slots(&self, now: u64) -> (usize, usize) {
        let of = |stale| {
            let all = (1..self.accounts()).map(|a| self.holds(a, now, stale));
            all.map(|h| (h.badges + h.held + h.streams) as usize).sum()
        };
        (of(false), of(true))
    }
}

/// The refusal of what needs a buffer, when the client may have none.
fn wait_for(wait: Option<u64>, got: &Got) -> Checked {
    Must::No("overloaded", Outcome::Refused).of(got)?;
    let hint = got.error().retry_after;
    ensure!(hint == wait, "a buffer after {hint:?} ns, not {wait:?}");
    Ok(())
}

fn same_request(a: &What, b: &What) -> bool {
    match (a, b) {
        // Which capability came doesn't make another request.
        (
            What::Counter { method, ask, .. },
            What::Counter {
                method: m, ask: k, ..
            },
        ) => method == m && ask == k,
        _ => a == b,
    }
}

/// Whether the answer is a refusal for want of room, if it may be one.
fn refused_for(room: Room, got: &Got, name: &str) -> Result<bool, String> {
    let is = got.error.as_ref().is_some_and(|e| e.name == Some(name));
    match (room, is) {
        (Room::Yes, true) => wrong(format!("{name}, and there is room")),
        (Room::No, false) => wrong(format!("there is no room, and no {name}: {got:?}")),
        (_, true) => {
            ensure!(got.no().1 == Outcome::Refused, "{name} isn't a refusal");
            Ok(true)
        }
        _ => Ok(false),
    }
}

impl Must {
    fn of(self, got: &Got) -> Checked {
        match self {
            Must::No(name, outcome) => {
                let is = got.error.as_ref().map(|_| got.no());
                ensure!(
                    is == Some((name, outcome)),
                    "{is:?}, not {name} {outcome:?}: {got:?}"
                );
            }
            Must::Empty => {
                ensure!(
                    got.is_reply() && got.body.is_empty(),
                    "no empty reply: {got:?}"
                );
                ensure!(got.caps.is_empty(), "an empty reply gave something");
            }
            Must::Reply => ensure!(got.is_reply(), "no reply: {got:?}"),
        }
        ensure!(!got.replayed, "a first answer says that it is a replay");
        Ok(())
    }
}
