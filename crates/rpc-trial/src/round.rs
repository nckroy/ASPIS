// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Round`], all that one node's client does at the other node's manager.
//! Both nodes do it at the same time.

use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, NotBound, Until, Want};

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

/// Every wait has an end. These are seconds, far above what any of it
/// should take on a slow host.
const BIND: u64 = 60;
const CALL: u64 = 60;
/// The calls that find no place for their answer come within this of the
/// first one, or that one's place is free again.
const KEEP: u64 = 60;

/// The octets of the body that `turn` has beside the ones it turns.
const HEAD: usize = BODY - v1::consts::MAX_OCTETS as usize;

/// What each manager has run at the end, if each client made so many
/// `[readonly]` calls. The bind and `give` each took one place of [`KEPT`].
pub fn all_runs(calls: u32) -> Runs<'static> {
    Runs {
        peek: calls,
        add: KEPT as u32 - 2,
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
        let hz = self.caller.timing.hz;
        let start = kernel.now();
        let mut binder = Binder::new(self.caller, self.node);
        let until = Until::At(start.saturating_add(BIND * hz));
        let want = Want::all(&v1::META, "trial");
        let mut far = match binder.bind_with::<BUF>(&want, until) {
            Ok(s) => s,
            Err(NotBound::Call(e)) => panic!("the bind: {e:?}"),
            Err(e) => panic!("the bind: {e:?}"),
        };
        let bind = kernel.now().saturating_sub(start);
        far.set_long(Some(self.long));
        let mut client = Client::new(kernel, far, CALL * hz);
        client.give(self.own, 7);
        let octets = self.room.len() - HEAD;
        client.turn(&mut self.room[..octets]);
        let calls = client.peeks(self.took);
        // Last of those whose answer is kept: no other finds a place now.
        let refused = client.adds(KEEP * hz, KEPT as u32 + 1);
        let seen = client.seen();
        // The other client, which may not be so far, has the other manager
        // call this one: `called` is right at the end only.
        let expected = Runs {
            called: seen.called,
            ..all_runs(self.took.len() as u32)
        };
        assert_eq!(seen, expected, "the other manager has run something else");
        Went {
            bind,
            refused,
            calls,
        }
    }
}
