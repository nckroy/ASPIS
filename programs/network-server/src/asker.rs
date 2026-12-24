// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The thread that waits for others in the engine's place: for random octets,
//! for the date, and for what [`crate::identity`] says.
//!
//! **Random octets come first,** since the engine can't do anything without
//! them after a restore. Those that it takes are drawn ahead
//! ([`aspis_network_server::store`]).

use aspis_driver::Calls;
use aspis_log::fixed;
use aspis_network_server::store::{BLOCK, Source};
use aspis_random::{DRAW, Mapped, Service};
use aspis_rpc::peers::{Clock, ask};
use aspis_rt::slots::CSlot;
use aspis_rt::window::Area;
use aspis_session::{Kernel, Rt, kernel::WaitError};
use aspis_time::{Now, client::Time};
use idl_rt::cap::Rights;

use crate::identity;
#[cfg(feature = "test-identity")]
use crate::measure;
use crate::record::{LOG, NAME};
use crate::shared::{
    ASKED, ASKER_ARENA, Bells, HEAP, NO_RESTORES, QUESTIONS, RANDOM, RESTORES, count, ring,
};
use crate::threads::{Place, begin};

/// For its two sessions, their eventcounts, and what a new one brings.
pub const SLOTS: u64 = 32;

/// How long one draw may take, a bind included.
const DRAW_MS: u64 = 5_000;
/// How long the question for the date may take.
const DATE_MS: u64 = 2_000;
/// How long until it tries again when the entropy service had nothing, and
/// until it looks again when nobody wakes it.
const PAUSE_MS: u64 = 100;
const LOOK_MS: u64 = 2_000;

pub struct Given {
    /// Where the page with the generation is mapped.
    pub page: Area,
    /// The grants.
    pub entropy: CSlot,
    pub time: CSlot,
    pub bells: Bells,
    /// The slot in which the engine finds the count of restores.
    pub restores: CSlot,
}

pub static GIVEN: Place<Given> = Place::new();

pub extern "C" fn thread(_: u64) -> ! {
    begin(&GIVEN, run)
}

/// The entropy service, as the store has it.
struct Entropy<'c>(Service<'c, Rt, Mapped>);

impl Source for Entropy<'_> {
    fn restores(&mut self) -> Option<u64> {
        if self.0.watch().is_none() {
            let by = self.0.within(DRAW_MS);
            self.0.watch_points(by).ok()?;
        }
        self.0.watch()?.restores()
    }

    fn draw(&mut self, out: &mut [u8; BLOCK]) -> bool {
        let by = self.0.within(DRAW_MS);
        self.0.generate(out, by).is_ok()
    }
}

/// The date. **This is the program's one session with the time service.**
struct Date<'c> {
    time: Time<'c, Rt>,
    caller: &'c Calls<'c>,
}

impl Clock for Date<'_> {
    fn now(&mut self) -> Option<Now> {
        let counts = self.caller.timing.counts(DATE_MS * 1_000_000);
        let by = self.caller.kernel.now().saturating_add(counts);
        self.time.now(by).ok()
    }
}

/// Leaves a copy of the count of restores for the engine. False: there is
/// none to copy.
fn shows_restores(kernel: &Rt, entropy: &Entropy<'_>, to: CSlot) -> bool {
    let Some(watch) = entropy.0.watch() else {
        return false;
    };
    // The engine took the last one away, or it never saw one.
    kernel.delete(to);
    kernel.copy(watch.restore(), to, Rights::READ).is_ok() && RESTORES.put(to).is_ok()
}

fn run(caller: &Calls<'_>, given: Given) {
    let kernel = caller.kernel;
    let bells = given.bells;
    let claimed = HEAP.inner().claim(ASKER_ARENA);
    assert!(claimed, "no heap for the asker");
    let page = Mapped::new(given.page);
    let mut entropy = Entropy(Service::new(caller, given.entropy, DRAW, NAME, page));
    let mut clock = Date {
        time: Time::new(caller, given.time),
        caller,
    };
    let (mut node, mut tree) = (identity::node(), identity::tree(caller));
    let mut filler = RANDOM.filler();
    let mut shown = false;
    let mut had = true;
    ring(&kernel, bells.ready);
    loop {
        let seen = count(&kernel, bells.asker);
        let (put, enough) = filler.fill(&mut entropy);
        if NO_RESTORES.take().is_some() {
            shown = false;
        }
        let mut wakes = put > 0;
        if !shown {
            shown = shows_restores(&kernel, &entropy, given.restores);
            wakes |= shown;
        }
        if enough != had {
            match enough {
                true => fixed!(LOG, NOTICE, "it has random octets again"),
                false => fixed!(LOG, WARNING, "no random octets: it sends nothing"),
            }
            had = enough;
        }
        if wakes {
            ring(&kernel, bells.engine);
        }
        for place in 0..QUESTIONS {
            let Some(q) = ASKED.take(place) else { continue };
            #[cfg(feature = "test-identity")]
            let start = kernel.now();
            let answer = ask::answer(&q.ask, &mut node, &mut tree, &mut clock);
            #[cfg(feature = "test-identity")]
            measure::answered(&q.ask, kernel.now().saturating_sub(start));
            let gone = ASKED.answer(place, (q.number, answer));
            assert!(gone.is_ok(), "the place of a question had an answer");
            ring(&kernel, bells.engine);
        }
        let pause = if enough && shown { LOOK_MS } else { PAUSE_MS };
        let until = kernel
            .now()
            .saturating_add(caller.timing.counts(pause * 1_000_000));
        match kernel.wait_count(bells.asker, seen.saturating_add(1), Some(until)) {
            Ok(_) | Err(WaitError::TimedOut | WaitError::Canceled) => {}
            Err(e) => panic!("the asker's wait: {e:?}"),
        }
    }
}
