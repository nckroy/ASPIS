// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The time service, over two sessions: `aspis.time/1` with the group
//! `read`, and `aspis.time.control/1` with the group `network` (ADR 0088).
//!
//! **Both go together,** as the network's do. What the round last said of
//! itself is kept, and said again to a service that has started anew.

use aspis_interfaces::aspis::time::control::v1::types::NetworkState;
use aspis_interfaces::aspis::time::control::v1::{
    self as control,
    errors::Error as Refusal,
    methods::{agreed, trying},
};
use aspis_interfaces::aspis::time::v1::types::State;
use aspis_interfaces::aspis::time::v1::{
    self as time,
    methods::{status, wait_points},
};
use aspis_nts::round::{NotTaken, TimeService};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use aspis_time::Date;
use aspis_time::clock::NotAgreed;
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::meta::InterfaceMeta;
use idl_rt::view::{Str, Unknown};

use crate::again::Again;
use crate::{CALL, LABEL};

const READ: &[Str<'static>] = &[Str::Borrowed("read")];
const NETWORK: &[Str<'static>] = &[Str::Borrowed("network")];

struct Sessions<'a, K: Kernel> {
    read: time::Client<Session<'a, K>>,
    control: control::Client<Session<'a, K>>,
    /// The service's eventcount of its state's changes.
    changed: CSlot,
    /// Its count when it was last looked at.
    seen: Option<u64>,
    /// What this run of the service was told of the round, if that still
    /// holds.
    told: Option<NetworkState>,
}

pub(crate) struct Clock<'a, K: Kernel> {
    caller: Caller<'a, K>,
    /// The bind grants: to read, and for the group `network`.
    grants: [CSlot; 2],
    sessions: Option<Sessions<'a, K>>,
    again: Again,
    changes: u64,
    state: State,
    /// What was last said of the round.
    said: Option<NetworkState>,
    /// When all calls of this turn have to be over, as a count.
    limit: u64,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

impl<'a, K: Kernel> Clock<'a, K> {
    pub(crate) fn new(caller: &Caller<'a, K>, grants: [CSlot; 2]) -> Self {
        Clock {
            caller: caller.clone(),
            grants,
            sessions: None,
            again: Again::new(),
            changes: 0,
            state: State::UNSET,
            said: None,
            limit: 0,
        }
    }

    fn now(&self) -> u64 {
        self.caller.timing.nanoseconds(self.caller.kernel.now())
    }

    pub(crate) fn is_there(&self) -> bool {
        self.sessions.is_some()
    }

    /// Whether the service was told something that still holds.
    pub(crate) fn has_said(&self) -> bool {
        self.said.is_some()
    }

    /// When it is tried again, if it isn't there.
    pub(crate) fn due(&self) -> Option<u64> {
        self.sessions.is_none().then(|| self.again.due())
    }

    fn by(&self) -> u64 {
        let call = self.caller.timing.counts(CALL);
        self.caller
            .kernel
            .now()
            .saturating_add(call)
            .min(self.limit)
    }

    fn options(&self) -> CallOptions {
        CallOptions::new(Until::At(self.by()).deadline())
    }

    pub(crate) fn drop_sessions(&mut self) {
        if let Some(sessions) = self.sessions.take() {
            let caller = &self.caller;
            caller.space.discard(&caller.kernel, sessions.changed);
        }
    }

    fn lose(&mut self) {
        self.drop_sessions();
        let now = self.now();
        self.again.lost(now);
    }

    /// What a turn begins with: binds what is gone, if it is due. The turn's
    /// calls have to be over before the count reaches `limit`.
    pub(crate) fn tend(&mut self, limit: u64) {
        self.limit = limit;
        if self.sessions.is_some() || self.now() < self.again.due() {
            return;
        }
        let Some(sessions) = self.bind() else {
            self.lose();
            return;
        };
        self.sessions = Some(sessions);
        let now = self.now();
        self.again.bound(now);
        // Another run of the service has another count.
        self.changes = self.changes.wrapping_add(1);
        if let Some(what) = self.said {
            self.tell(what);
        }
    }

    fn bind(&self) -> Option<Sessions<'a, K>> {
        let session = |grant, interface: &'static InterfaceMeta, groups| {
            let want = Want {
                groups: Some(groups),
                ..Want::all(interface, LABEL)
            };
            let mut binder = Binder::new(&self.caller, grant);
            binder.bind(&want, Until::At(self.by())).ok()
        };
        let [read, control] = self.grants;
        let mut read = time::Client {
            channel: session(read, &time::META, READ)?,
        };
        let control = control::Client {
            channel: session(control, &control::META, NETWORK)?,
        };
        let request = wait_points::Request {
            unknown_: unknown(),
        };
        let points = read.wait_points(&self.options(), request).ok()?;
        let WithCaps { reply, mut caps } = points;
        let changed = caps.take(reply.changed)?;
        Some(Sessions {
            read,
            control,
            changed,
            seen: None,
            told: None,
        })
    }

    fn tell(&mut self, what: NetworkState) {
        let options = self.options();
        let Some(sessions) = &mut self.sessions else {
            return;
        };
        if sessions.told == Some(what) {
            return;
        }
        sessions.told = Some(what);
        let request = trying::Request {
            what,
            unknown_: unknown(),
        };
        // It refuses what it doesn't know, and nothing hangs on that.
        let gone = match sessions.control.trying(&options, request) {
            Ok(_) => false,
            Err(e) => e.app().is_none(),
        };
        if gone {
            self.lose();
        }
    }

    /// What to wait on for a change of the service's state. `Err`: it may
    /// have changed already.
    pub(crate) fn moves(&self) -> Result<Option<(CSlot, u64)>, ()> {
        match &self.sessions {
            None => Ok(None),
            Some(s) => {
                let seen = s.seen.ok_or(())?;
                Ok(Some((s.changed, seen.saturating_add(1))))
            }
        }
    }
}

/// What a refusal says. None for one that this library doesn't know, or
/// whose date is none.
fn refusal(e: &Refusal<'_>) -> Option<NotAgreed> {
    Some(match e {
        Refusal::Loading(_) => NotAgreed::Loading,
        Refusal::BadMoment(_) => NotAgreed::BadMoment,
        Refusal::TooWide(_) => NotAgreed::TooWide,
        Refusal::ClockMoved(_) => NotAgreed::ClockMoved,
        Refusal::BeforeFloor(d) => {
            NotAgreed::BeforeFloor(Date::new(d.floor.seconds, d.floor.nanos).ok()?)
        }
        Refusal::FarAheadOfFloor(d) => {
            NotAgreed::FarAhead(Date::new(d.floor.seconds, d.floor.nanos).ok()?)
        }
        Refusal::PersonDiffers(_) => NotAgreed::PersonDiffers,
        _ => return None,
    })
}

impl<K: Kernel> TimeService for Clock<'_, K> {
    fn changes(&mut self) -> u64 {
        let Some(sessions) = &mut self.sessions else {
            return self.changes;
        };
        match self.caller.kernel.count(sessions.changed) {
            None => self.lose(),
            count => {
                if sessions.seen.is_some() && sessions.seen != count {
                    self.changes = self.changes.wrapping_add(1);
                }
                sessions.seen = count;
            }
        }
        self.changes
    }

    /// The state that the service last gave, if it can't be asked.
    fn state(&mut self) -> State {
        let options = self.options();
        let Some(sessions) = &mut self.sessions else {
            return self.state;
        };
        let request = status::Request {
            unknown_: unknown(),
        };
        match sessions.read.status(&options, request).map(|r| r.state) {
            Ok(state) => self.state = state,
            Err(_) => self.lose(),
        }
        self.state
    }

    fn trying(&mut self, what: NetworkState) {
        self.said = Some(what);
        self.tell(what);
    }

    /// An answer that didn't come leaves open whether it was taken. The
    /// round then hands the time in again, which does no harm: the service
    /// moves what it is given to the present.
    fn agreed(&mut self, date: Date, uncertainty: u64, at: u64) -> Result<u64, NotTaken> {
        let options = self.options();
        // Of a count that `now` turned into nanoseconds, this is that count.
        let hz = u128::from(self.caller.timing.hz);
        let at = u128::from(at).saturating_mul(hz) / 1_000_000_000;
        let Some(sessions) = &mut self.sessions else {
            return Err(NotTaken::Gone);
        };
        let request = agreed::Request {
            time: date.into(),
            uncertainty,
            at: u64::try_from(at).unwrap_or(u64::MAX),
            unknown_: unknown(),
        };
        let answer = match sessions.control.agreed(&options, request) {
            Ok(answer) => Ok(answer.number),
            Err(e) => Err(e
                .app()
                .map(|refused| refusal(refused).unwrap_or(NotAgreed::BadMoment))),
        };
        match answer {
            Ok(number) => {
                // It now says `agreed` by itself, and not what it was told.
                self.said = None;
                sessions.told = None;
                Ok(number)
            }
            Err(Some(NotAgreed::Loading)) => Err(NotTaken::Refused(NotAgreed::Loading)),
            Err(Some(refused)) => {
                self.said = None;
                sessions.told = None;
                Err(NotTaken::Refused(refused))
            }
            Err(None) => {
                self.lose();
                Err(NotTaken::Gone)
            }
        }
    }
}
