// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Round`], all that one node's client does at the other node's manager.
//! Both nodes do it at the same time.

use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, NotBound, Session, Until, Want};

use crate::client::{BUF, Client, Refused, Times};
use crate::v1::{self, types::Runs};
use crate::{BODY, KEPT};

/// What it needs.
#[derive(Debug)]
pub struct Round<'a, 'r, K: Kernel> {
    pub caller: &'r Caller<'a, K>,
    /// The bind capability of the other node.
    pub node: CSlot,
    /// A session of this node's manager, which the other one gets.
    pub own: CSlot,
    /// Whether this node gives its session away first. **One of the two has
    /// to, and the other waits for it:** a manager that was given one calls
    /// the other node's manager before it answers. Each has one thread, so if
    /// both were given one at once, each would wait for the other.
    pub gives_first: bool,
    pub pace: Pace,
    /// A place for the time of each `[readonly]` call, so also how many
    /// there are.
    pub took: &'r mut [u64],
    /// [`BODY`] octets.
    pub room: &'r mut [u8],
    pub long: Long<'a, K>,
}

/// What came of it. That each answer was the right one is checked already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Went {
    /// The counts until the session was there. The first of them has the
    /// connection's handshake in it.
    pub bind: u64,
    pub refused: Refused,
    pub calls: Times,
}

/// How long the steps of a round may take, and how long it waits between them,
/// in milliseconds. In the boot test it is the default. The host's tests
/// make one side slow.
///
/// **A place for a kept answer is free a second after the deadline of its
/// call,** and no node gives another one's call more than 60 s
/// (`aspis_rpc::deadline`). So on a slow host the places of the bind and of
/// `give` can be free again before the last `add`, and nothing here counts on
/// how many there were.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    /// The bind, with the connection's handshake.
    pub bind: u64,
    /// Each call.
    pub call: u64,
    pub before_give: u64,
    pub before_adds: u64,
}

impl Default for Pace {
    /// Far above what any of it should take on a slow host.
    fn default() -> Self {
        Pace {
            bind: 60_000,
            call: 60_000,
            before_give: 0,
            before_adds: 0,
        }
    }
}

/// How long one node waits until the other one's `give` is done, in
/// milliseconds. The other one may still have its bind before it.
const OTHER: u64 = 170_000;
/// How often it looks.
const LOOK: u64 = 50;

/// The octets of the body that `turn` has beside the ones it turns.
const HEAD: usize = BODY - v1::consts::MAX_OCTETS as usize;

/// What each manager has run at the end, if each client made so many
/// `[readonly]` calls, and the other node's so many `add`s.
pub fn all_runs(calls: u32, adds: u32) -> Runs<'static> {
    Runs {
        peek: calls,
        add: adds,
        give: 1,
        called: 1,
        turn: 1,
        unknown_: idl_rt::view::Unknown::default(),
    }
}

impl<K: Kernel> Round<'_, '_, K> {
    /// Does all of it. A result that isn't right panics. The session is
    /// closed at the end.
    pub fn run(self) -> Went {
        let kernel = self.caller.kernel.clone();
        let counts = |ms: u64| ms * self.caller.timing.hz / 1_000;
        let pause = |ms: u64| {
            if ms > 0 {
                kernel.sleep_until(kernel.now().saturating_add(counts(ms)));
            }
        };
        let start = kernel.now();
        let mut binder = Binder::new(self.caller, self.node);
        let until = Until::At(start.saturating_add(counts(self.pace.bind)));
        let want = Want::all(&v1::META, "trial");
        let mut far = match binder.bind_with::<BUF>(&want, until) {
            Ok(s) => s,
            Err(NotBound::Call(e)) => panic!("the bind: {e:?}"),
            Err(e) => panic!("the bind: {e:?}"),
        };
        let bind = kernel.now().saturating_sub(start);
        far.set_long(Some(self.long));
        let limit = counts(self.pace.call);
        let mut client = Client::new(kernel.clone(), far, limit);
        pause(self.pace.before_give);
        if !self.gives_first {
            let own = Session::<K>::borrowed(self.caller, self.own, v1::MINOR);
            let mut own = Client::new(kernel.clone(), own, limit);
            let end = kernel.now().saturating_add(counts(OTHER));
            while own.seen().give == 0 {
                assert!(kernel.now() < end, "the other node gives nothing");
                pause(LOOK);
            }
        }
        client.give(self.own, 7);
        let octets = self.room.len() - HEAD;
        client.turn(&mut self.room[..octets]);
        let calls = client.peeks(self.took);
        pause(self.pace.before_adds);
        // Last of those whose answer is kept: no other finds a place now.
        let refused = client.adds(limit, KEPT as u32 + 1);
        // The bind and `give` each took one place too, and may have it still.
        let after = refused.after;
        assert!(after + 2 >= KEPT as u32, "{after} found a place");
        client.through(after);
        let seen = client.seen();
        // The other client, which may not be so far, has the other manager
        // call this one: `called` is right at the end only.
        let expected = Runs {
            called: seen.called,
            ..all_runs(self.took.len() as u32, after)
        };
        assert_eq!(seen, expected, "the other manager has run something else");
        Went {
            bind,
            refused,
            calls,
        }
    }
}
