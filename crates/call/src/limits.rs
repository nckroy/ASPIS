// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a server declares about itself before it serves: the interfaces it
//! offers, and its limits, which must add up (ADR 0071, rules 4 and 8;
//! docs/design/call-language.md, "Stream limits and rundown").
//!
//! The kernel never tells a server that a client is gone, and a process
//! holds a fixed number of capability slots. So every bound is kept for an
//! account ([`crate::accounts`]): one for each grant, one for each holder
//! of sessions that no bind made, and the server's own. An account has a
//! floor, which is kept for it whatever the others do, and a maximum. What
//! lies between comes from a pool that all share.
//!
//! [`check`] refuses limits that don't add up, and tables that could fill
//! while an account is still within its bounds. So a server that starts
//! never lets one client take what another counts on.

use idl_rt::{
    cap::Rights,
    meta::{InterfaceMeta, MethodMeta},
};

/// What one account may hold of something.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// Kept for the account, whatever others hold.
    pub floor: u8,
    pub max: u8,
}

/// The same, of something with a table of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    /// All the rows there are.
    pub total: u16,
    pub floor: u8,
    pub max: u8,
}

impl Table {
    fn bound(&self) -> Bound {
        Bound {
            floor: self.floor,
            max: self.max,
        }
    }
}

/// A server's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The capability slots the process has for its whole life.
    pub slots: u16,
    /// The slots of the runtime and the server itself, with those of the
    /// server's own account, which the grant minter's calls are charged to.
    pub runtime_slots: u16,
    /// Grants the server can hold. Each keeps one slot, for its badge.
    pub grants: u8,
    /// Accounts for sessions that no bind made
    /// ([`Registry::issue`](crate::session::Registry::issue)), besides the
    /// server's own.
    pub issued: u8,
    /// Session badges. Each keeps a slot.
    pub badges: Bound,
    /// Capabilities that cached replies hold. Each keeps a slot.
    pub held: Bound,
    /// Open streams. Each keeps a slot, for its eventcount.
    pub streams: Bound,
    /// The reply cache's cells.
    pub cells: Table,
    /// The marks of one-way requests seen.
    pub marks: Table,
    /// At most [`MAX_BADGES_PER_SESSION`].
    pub badges_per_session: u8,
    pub cells_per_badge: u8,
    pub marks_per_badge: u8,
    pub streams_per_session: u8,
    /// Octets of cached replies that spilled, for each account. With 0, no
    /// method whose reply is cached may spill it.
    pub spilled_per_account: u32,
    /// Reply objects for the kernel's messages that a handler hasn't
    /// answered.
    pub spare_replies: u8,
    /// Cache cells, and streams, looked at for expiry with each message.
    pub expiry_per_message: u8,
}

/// The most badges a session may have ("Sessions, badges and proxies").
pub const MAX_BADGES_PER_SESSION: u8 = 64;
/// The most methods an interface a server serves may have: the width of a
/// [`MethodSet`](crate::session::MethodSet).
pub const MAX_METHODS: usize = 256;
/// The most action groups it may have: the width of
/// [`Groups::Some`](crate::grants::Groups).
pub const MAX_GROUPS: usize = 64;
/// The most majors of one interface: `version_unsupported` lists them.
pub const MAX_MAJORS: usize = 16;

impl Limits {
    /// A spawned process's: 16 grants, no streams and no sessions made
    /// without a bind.
    pub const DEFAULT: Limits = Limits {
        slots: 128,
        runtime_slots: 32,
        grants: 16,
        issued: 0,
        badges: Bound { floor: 2, max: 8 },
        held: Bound { floor: 1, max: 4 },
        streams: Bound { floor: 0, max: 0 },
        cells: Table {
            total: 128,
            floor: 2,
            max: 32,
        },
        marks: Table {
            total: 128,
            floor: 2,
            max: 32,
        },
        badges_per_session: MAX_BADGES_PER_SESSION,
        cells_per_badge: 16,
        marks_per_badge: 32,
        streams_per_session: 16,
        spilled_per_account: 0,
        spare_replies: 0,
        expiry_per_message: 4,
    };

    /// How many accounts there are, the server's own included.
    pub fn accounts(&self) -> u16 {
        1 + u16::from(self.grants) + u16::from(self.issued)
    }

    /// The slots kept for one account.
    fn floor_slots(&self) -> u32 {
        [self.badges, self.held, self.streams]
            .iter()
            .map(|b| u32::from(b.floor))
            .sum()
    }
}

/// The runtime's times, in counts of the node's virtual timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Counts in a second.
    pub hz: u64,
    /// How long past a request's deadline its answer is kept: the most that
    /// the deadline a network server rebuilds may lie after the client's.
    pub allowance: u64,
    /// How long the answer to a call with no deadline is kept.
    pub window: u64,
    /// How long after its first send a call with no deadline may still
    /// reach the server ([`kernel_deadline`](crate::ids::kernel_deadline)).
    /// The rest of the window is for a kernel timer that is late.
    pub kernel_window: u64,
    /// A stream that nobody pulls for this long ends.
    pub stream_idle: u64,
    /// How long a close may take.
    pub close: u64,
    /// How long a buffer is lent for, however short the body
    /// ([`Timing::loan`]).
    pub lent: u64,
    /// How long the copy of a long body may take, for each MiB of it.
    pub copy: u64,
}

const MIB: u64 = 1 << 20;

impl Timing {
    /// The values ADR 0071 and C18 chose, at this timer frequency.
    pub const fn at(hz: u64) -> Timing {
        Timing {
            hz,
            allowance: hz,
            window: 60 * hz,
            kernel_window: 55 * hz,
            stream_idle: 60 * hz,
            close: hz,
            // 50 ms.
            lent: hz.div_ceil(20),
            copy: hz,
        }
    }

    /// How long a buffer with a body of this many octets is lent for.
    pub fn loan(&self, octets: u32) -> u64 {
        let copy = (u128::from(self.copy) * u128::from(octets)).div_ceil(MIB.into());
        let copy = u64::try_from(copy).unwrap_or(u64::MAX);
        self.lent.saturating_add(copy)
    }

    /// How long the server spends on the copy of a request's body: the time
    /// for each MiB begun, and for one at least.
    pub fn fetch(&self, octets: u64) -> u64 {
        self.copy.saturating_mul(octets.div_ceil(MIB).max(1))
    }

    /// Counts as nanoseconds, rounded up, for an envelope's `retry_after`.
    pub fn nanoseconds(&self, counts: u64) -> u64 {
        let ns = (u128::from(counts) * 1_000_000_000).div_ceil(u128::from(self.hz.max(1)));
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    /// Nanoseconds as counts, rounded up.
    pub fn counts(&self, nanoseconds: u64) -> u64 {
        let c = (u128::from(nanoseconds) * u128::from(self.hz)).div_ceil(1_000_000_000);
        u64::try_from(c).unwrap_or(u64::MAX)
    }
}

/// An interface a server serves, at one major.
#[derive(Debug, Clone, Copy)]
pub struct Served {
    pub meta: &'static InterfaceMeta,
    /// The newest minor the server speaks: at most the metadata's. A
    /// session that no bind made speaks it (ADR 0072, rule 1).
    pub highest_minor: u16,
}

/// What the runtime remembers of a method's requests (ADR 0071, rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caching {
    /// Nothing: running it twice does no harm.
    Nothing,
    /// Its answer, to replay it.
    Answer,
    /// That it was seen. A one-way method has no answer.
    Seen,
}

pub fn caching(m: &MethodMeta) -> Caching {
    if m.idempotent || m.readonly {
        Caching::Nothing
    } else if m.oneway {
        Caching::Seen
    } else {
        Caching::Answer
    }
}

/// The most that keeping a method's answer can take, besides its cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Worst {
    /// Capabilities, a spilled body's memory object included.
    pub held: u8,
    /// A spilled body's octets.
    pub spilled: u32,
}

impl Worst {
    pub fn of(m: &MethodMeta) -> Worst {
        match &m.reply {
            Some(r) if r.may_spill => Worst {
                held: r.caps.saturating_add(1),
                spilled: u32::try_from(r.max).unwrap_or(u32::MAX),
            },
            Some(r) => Worst {
                held: r.caps,
                spilled: 0,
            },
            None => Worst::default(),
        }
    }
}

/// How long the server's tables are. Each is fixed when it is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tables {
    pub grants: usize,
    pub accounts: usize,
    /// Of sessions, and of badges: a session has at least one badge.
    pub badges: usize,
    pub streams: usize,
    pub cells: usize,
    pub marks: usize,
}

impl Tables {
    /// The shortest tables that never fill before the accounts do. None
    /// when the limits don't add up.
    pub fn for_limits(l: &Limits) -> Option<Tables> {
        let s = Shared::of(l).ok()?;
        let n = u32::from(l.accounts());
        let rows = |b: Bound| {
            let all = n * u32::from(b.max);
            all.min(n * u32::from(b.floor) + u32::from(s.slots)) as usize
        };
        Some(Tables {
            grants: usize::from(l.grants),
            accounts: usize::from(l.accounts()),
            badges: rows(l.badges),
            streams: rows(l.streams),
            cells: usize::from(l.cells.total),
            marks: usize::from(l.marks.total),
        })
    }
}

/// What is left once every floor is kept: the pools all accounts draw on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shared {
    /// For badges, held capabilities and streams alike.
    pub slots: u16,
    pub cells: u16,
    pub marks: u16,
}

impl Shared {
    pub(crate) fn of(l: &Limits) -> Result<Shared, StartError> {
        let floor = l.floor_slots();
        let own = u32::from(l.runtime_slots);
        // The server's own account lives in its own slots.
        let need = own.max(floor) + u32::from(l.grants) + (u32::from(l.accounts()) - 1) * floor;
        let slots = rest(l.slots, need).ok_or(StartError::Slots {
            need,
            have: l.slots,
        })?;
        let table = |t: &Table, e: fn(u32, u16) -> StartError| {
            let need = u32::from(l.accounts()) * u32::from(t.floor);
            rest(t.total, need).ok_or(e(need, t.total))
        };
        Ok(Shared {
            slots,
            cells: table(&l.cells, |need, have| StartError::Cells { need, have })?,
            marks: table(&l.marks, |need, have| StartError::Marks { need, have })?,
        })
    }
}

fn rest(have: u16, need: u32) -> Option<u16> {
    u32::from(have)
        .checked_sub(need)
        .and_then(|r| u16::try_from(r).ok())
}

/// Why a server doesn't start. Each is a mistake in what it declares, so
/// none can come from a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartError {
    /// The slots that the limits name are more than there are.
    Slots { need: u32, have: u16 },
    /// The floors of cells are more than there are.
    Cells { need: u32, have: u16 },
    /// The floors of marks are more than there are.
    Marks { need: u32, have: u16 },
    /// A floor above its maximum.
    FloorAboveMaximum,
    /// No badge, or no cell, kept for an account: a bind needs both.
    NoRoomForABind,
    /// A served method needs something that the limits keep none of for an
    /// account.
    NoRoomForAMethod {
        interface: &'static str,
        method: u16,
        needs: Needs,
    },
    /// A cached reply may hold more capabilities, or spill more octets,
    /// than an account may ever keep. So the method could never run.
    ReplyNeverFits {
        interface: &'static str,
        method: u16,
    },
    /// Outside 1 to [`MAX_BADGES_PER_SESSION`].
    BadgesPerSession,
    /// A table could fill while an account is within its bounds.
    TableTooShort { need: Tables },
    /// The kernel would withdraw a resent call no sooner than the server
    /// forgets its answer, or the timer has no frequency.
    Timing,
    /// Two rows for one major of an interface.
    ServedTwice { interface: &'static str },
    /// A minor newer than the metadata's.
    MinorNotKnown { interface: &'static str },
    /// More methods, action groups or majors than the runtime counts, or
    /// more interfaces.
    TooManyToServe { interface: &'static str },
    /// Not an interface that a bind can open: a `[kernel]` one, one that
    /// the kernel calls, or one the runtime serves itself. A grant that
    /// allowed `aspis.bind.grants` would hand out the grant minter.
    NotForSessions { interface: &'static str },
    /// The endpoint capability the server receives on lacks grant, so no
    /// reply could carry a capability, as `session_dup`'s does.
    ReceiveWithoutGrant,
    /// A reply capability without it.
    ReplyWithoutGrant,
    /// The server takes the faults of threads, whose handler may leave them
    /// unanswered, and has no spare reply object to receive with meanwhile.
    FaultsWithoutSpares,
}

/// What [`StartError::NoRoomForAMethod`] says a method needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// A one-way method, to be remembered.
    Mark,
    /// A stream method.
    Stream,
}

/// Checks a server's limits against each other, against its tables and
/// against what it serves. Returns the pools.
pub fn check(
    l: &Limits,
    t: &Timing,
    tables: &Tables,
    served: &[Served],
) -> Result<Shared, StartError> {
    let bounds = [
        l.badges,
        l.held,
        l.streams,
        l.cells.bound(),
        l.marks.bound(),
    ];
    if bounds.iter().any(|b| b.floor > b.max) {
        return Err(StartError::FloorAboveMaximum);
    }
    if l.badges.floor == 0 || l.cells.floor == 0 || l.cells_per_badge == 0 {
        return Err(StartError::NoRoomForABind);
    }
    if !(1..=MAX_BADGES_PER_SESSION).contains(&l.badges_per_session) {
        return Err(StartError::BadgesPerSession);
    }
    if t.hz == 0 || t.kernel_window >= t.window {
        return Err(StartError::Timing);
    }
    let shared = Shared::of(l)?;
    if let Some(need) = Tables::for_limits(l)
        && (tables.grants < need.grants
            || tables.accounts < need.accounts
            || tables.badges < need.badges
            || tables.streams < need.streams
            || tables.cells < need.cells
            || tables.marks < need.marks)
    {
        return Err(StartError::TableTooShort { need });
    }
    for (i, s) in served.iter().enumerate() {
        check_served(l, s, served.iter().take(i))?;
        if i > usize::from(u8::MAX) {
            return Err(StartError::TooManyToServe {
                interface: s.meta.name,
            });
        }
    }
    Ok(shared)
}

fn check_served<'s>(
    l: &Limits,
    s: &Served,
    before: impl Iterator<Item = &'s Served>,
) -> Result<(), StartError> {
    use aspis_interfaces::aspis::bind::{grants, v1 as bind};

    let interface = s.meta.name;
    if s.meta.kernel || s.meta.kernel_called || [bind::ID, grants::v1::ID].contains(&s.meta.id) {
        return Err(StartError::NotForSessions { interface });
    }
    let mut majors = 1;
    for b in before.filter(|b| b.meta.id == s.meta.id) {
        if b.meta.major == s.meta.major {
            return Err(StartError::ServedTwice { interface });
        }
        majors += 1;
    }
    if s.meta.methods.len() > MAX_METHODS || s.meta.groups.len() > MAX_GROUPS || majors > MAX_MAJORS
    {
        return Err(StartError::TooManyToServe { interface });
    }
    if s.highest_minor > s.meta.minor {
        return Err(StartError::MinorNotKnown { interface });
    }
    for m in s.meta.methods_at(s.highest_minor) {
        let method = m.number;
        let no_room = |needs| StartError::NoRoomForAMethod {
            interface,
            method,
            needs,
        };
        if m.stream.is_some() && (l.streams.floor == 0 || l.streams_per_session == 0) {
            return Err(no_room(Needs::Stream));
        }
        match caching(m) {
            Caching::Nothing => {}
            Caching::Seen if l.marks.floor == 0 || l.marks_per_badge == 0 => {
                return Err(no_room(Needs::Mark));
            }
            Caching::Seen => {}
            Caching::Answer => {
                let w = Worst::of(m);
                if w.held > l.held.max || w.spilled > l.spilled_per_account {
                    return Err(StartError::ReplyNeverFits { interface, method });
                }
            }
        }
    }
    Ok(())
}

/// Checks the capabilities a server receives and answers with, and that it
/// can go on receiving when a fault's handler leaves it unanswered.
pub fn check_kernel(
    l: &Limits,
    receive: Rights,
    reply: Rights,
    takes_faults: bool,
) -> Result<(), StartError> {
    if !receive.contains(Rights::GRANT) {
        Err(StartError::ReceiveWithoutGrant)
    } else if !reply.contains(Rights::GRANT) {
        Err(StartError::ReplyWithoutGrant)
    } else if takes_faults && l.spare_replies == 0 {
        Err(StartError::FaultsWithoutSpares)
    } else {
        Ok(())
    }
}
