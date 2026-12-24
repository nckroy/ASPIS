// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The engine's thread: `aspis-rpc`'s [`Engine`], and what it reaches in this
//! process ([`Out`]).
//!
//! **It calls no other process,** and waits for nothing but its endpoint, to
//! which its [bell](Bells::engine) is bound. There is one exception: with no
//! random octets it can't do anything, and waits for the asker to draw some.
//! That is so at the start, and after a restore of the node.
//!
//! **After a restore nothing leaves that was made before it** (ADR 0076, rule
//! 8). The count of restores is looked at before each datagram goes and before
//! octets are taken. If it moved, the turn ends without another datagram, and
//! then the engine forgets every connection, and says nothing to the peers:
//! another copy of this machine may be the one that they talk to.

use alloc::vec::Vec;
use core::net::SocketAddr;

use aspis_driver::Calls;
use aspis_net::locator::{Location, Locator};
use aspis_network_server::desk::Asker;
use aspis_network_server::reach::Reach;
use aspis_network_server::rings::{Reader, Writer};
use aspis_network_server::serving::WORKERS;
use aspis_object_id::Uuid;
use aspis_rpc::calls::{Job, Served};
use aspis_rpc::peers::limits::SECOND;
use aspis_rpc::peers::{Answer, Outgoing, Peers, Question, Quic, Turn};
use aspis_rpc::threads::{Back, Engine, Outside, Parts, REPLIES};
use aspis_rt::slots::CSlot;
use aspis_rt::window::{Area, Copier, Rw};
use aspis_session::kernel::{RecvError, WaitError};
use aspis_session::{Buffer, Kernel, Rt, Space};

use crate::ANSWERS;
use crate::identity;
#[cfg(feature = "test-identity")]
use crate::measure;
use crate::shared::{
    ASKED, Bells, ENGINE_ARENA, HEAP, JOBS, NO_RESTORES, QUESTIONS, RANDOM, RESTORES, Work, count,
    ring,
};
use crate::threads::{Place, begin};

/// Certificates are checked on it, and signatures over them. It has used
/// 148 KiB.
pub const STACK: u64 = 256 << 10;
/// For every badge of a session of another node's (128), every session that
/// others have (128), each waiting body (32), each bind (32) and each session
/// that waits to be closed (64), with a third more. With one peer it used 14.
pub const SLOTS: u64 = 512;

/// How long it waits for random octets before it looks again.
const LOOK_MS: u64 = 100;

pub struct Given {
    pub endpoint: CSlot,
    /// The eventcount of `wait_points`.
    pub changed: CSlot,
    pub replies: [CSlot; REPLIES],
    pub receive: [CSlot; 3],
    pub answers: [(CSlot, Rw); ANSWERS],
    pub requests: [(CSlot, Rw); WORKERS],
    /// Where it maps a client's memory, a piece at a time.
    pub copier: Area,
    pub to_net: Writer<'static>,
    pub from_net: Reader<'static>,
    pub bells: Bells,
    /// Where another node is, and what other nodes may bind here
    /// ([`identity`]).
    pub place: Option<(Uuid, Location)>,
    pub served: Vec<Served<CSlot>>,
}

pub static GIVEN: Place<Given> = Place::new();

pub extern "C" fn thread(_: u64) -> ! {
    begin(&GIVEN, run)
}

/// What the engine reaches beside its endpoint. None of it waits.
struct Out<'h> {
    kernel: Rt,
    space: &'h Space,
    bells: Bells,
    reach: Reach<'static>,
    /// Its own copy of the count of restores.
    restores: Option<CSlot>,
    questions: Asker<'static, Question, (u64, Answer), QUESTIONS>,
    jobs: Asker<'static, Work, Back<Rw>, WORKERS>,
}

impl Out<'_> {
    /// How often the node was restored. None if nobody can say.
    fn restores(&self) -> Option<u64> {
        self.restores.and_then(|at| self.kernel.count(at))
    }

    /// Whether the engine may go on with what it has.
    fn is_good(&mut self) -> bool {
        let restores = self.restores();
        self.reach.is_good(restores)
    }

    /// Takes the copy of the count that the asker has left, or asks for one.
    fn find_restores(&mut self) {
        if self.restores().is_some() {
            return;
        }
        if let Some(last) = self.restores.take() {
            self.space.discard(&self.kernel, last);
        }
        match RESTORES.take() {
            Some(from) => self.restores = self.space.keep(&self.kernel, from).ok(),
            // It may have been asked already.
            None => drop(NO_RESTORES.put(())),
        }
    }

    /// Waits until there are random octets that were drawn after the last
    /// restore. The engine is to forget everything then.
    fn begins_again(&mut self, look: u64) {
        loop {
            let seen = count(&self.kernel, self.bells.engine);
            self.find_restores();
            let restores = self.restores();
            if self.reach.renew(restores) {
                return;
            }
            ring(&self.kernel, self.bells.asker);
            let until = Some(self.kernel.now().saturating_add(look));
            let target = seen.saturating_add(1);
            match self.kernel.wait_count(self.bells.engine, target, until) {
                Ok(_) | Err(WaitError::TimedOut | WaitError::Canceled) => {}
                Err(e) => panic!("the engine's wait for random octets: {e:?}"),
            }
        }
    }

    /// Wakes the threads for which a turn left something.
    fn wakes(&mut self) {
        if self.reach.wakes_net() {
            ring(&self.kernel, self.bells.net);
        }
        if self.reach.wakes_filler() {
            ring(&self.kernel, self.bells.asker);
        }
    }
}

impl Outside<Rw> for Out<'_> {
    fn random(&mut self, out: &mut [u8]) {
        let restores = self.restores();
        self.reach.random(out, restores);
    }

    fn receive(&mut self, buffer: &mut Vec<u8>) -> Option<SocketAddr> {
        self.reach.receive(buffer)
    }

    fn transmit(&mut self, to: &Outgoing, datagram: &[u8]) {
        let restores = self.restores();
        self.reach.transmit(to.to, to.unproved, datagram, restores);
    }

    /// One that finds no place gets no answer, and the engine asks again in a
    /// while, as it does when nobody answers.
    fn ask(&mut self, question: Question) {
        if self.questions.ask(question).is_ok() {
            ring(&self.kernel, self.bells.asker);
        }
    }

    fn answer(&mut self) -> Option<(u64, Answer)> {
        self.questions.answer().map(|(_, answer)| answer)
    }

    fn assign(&mut self, job: Job<CSlot>, room: Option<Rw>) {
        let at = job.worker;
        #[cfg(feature = "test-identity")]
        measure::assigned(at, &self.kernel);
        let given = self.jobs.ask_at(at, (job, room));
        assert!(given.is_ok(), "worker {at} takes no job");
        ring(&self.kernel, self.bells.workers[at]);
    }

    fn result(&mut self) -> Option<Back<Rw>> {
        self.jobs.answer().map(|(_, back)| back)
    }
}

/// Makes the engine. **This is the one place that does.**
fn make<'a>(
    parts: Parts<'a, Rt>,
    now: u64,
    out: &mut Out<'_>,
    place: Option<(Uuid, Location)>,
    served: Vec<Served<CSlot>>,
) -> Engine<'a, Rt, Quic> {
    // Its clock counts nanoseconds.
    let mut locator = Locator::new(SECOND);
    if let Some((node, at)) = place {
        let known = locator.configure(node, at);
        assert!(known.is_ok(), "no room for the first place");
    }
    let mut turn = Turn {
        now,
        random: &mut |octets: &mut [u8]| out.random(octets),
        locator: &mut locator,
    };
    let mut peers = Peers::new(Quic, &mut turn);
    if peers
        .set_credentials(identity::credentials().as_ref())
        .is_err()
    {
        panic!("this node's own certificates can't be used");
    }
    match Engine::new(parts, peers, locator, served) {
        Some(engine) => engine,
        None => panic!("a part of the engine is missing"),
    }
}

/// After a restore, or without random octets, has the engine begin again with
/// new ones and forget everything. True: that was so.
fn mends(out: &mut Out<'_>, engine: &mut Engine<'_, Rt, Quic>, look: u64) -> bool {
    if out.is_good() {
        return false;
    }
    out.begins_again(look);
    engine.forget(out);
    true
}

fn run(caller: &Calls<'_>, given: Given) {
    let Given {
        endpoint,
        changed,
        replies,
        receive,
        answers,
        requests,
        copier,
        to_net,
        from_net,
        bells,
        place,
        served,
    } = given;
    let (kernel, space) = (caller.kernel, caller.space);
    let claimed = HEAP.inner().claim(ENGINE_ARENA);
    assert!(claimed, "no heap for the engine");
    // Each writes zeros over all of its memory, so every page is there.
    let buffer = |(memory, window)| match Buffer::new(&kernel, space, memory, window) {
        Ok(b) => b,
        Err(e) => panic!("no buffer for a long message: {e:?}"),
    };
    let answers: Vec<_> = answers.into_iter().map(buffer).collect();
    let requests: Vec<_> = requests.into_iter().map(buffer).collect();

    let mut out = Out {
        kernel,
        space,
        bells,
        reach: Reach::new(to_net, from_net, RANDOM.purse()),
        restores: None,
        questions: ASKED.asker(),
        jobs: JOBS.asker(),
    };
    let look = caller.timing.counts(LOOK_MS * 1_000_000);
    out.begins_again(look);
    let parts = Parts {
        kernel,
        space,
        timing: caller.timing,
        endpoint,
        receive,
        replies: replies.to_vec(),
        copier: Copier::new(copier),
        answers,
        requests,
        changed,
    };
    let now = caller.timing.nanoseconds(kernel.now());
    let mut engine = make(parts, now, &mut out, place, served);
    ring(&kernel, bells.ready);

    #[cfg(feature = "test-identity")]
    let mut watch = measure::Watch::new(caller);
    let mut due = Some(kernel.now());
    loop {
        if mends(&mut out, &mut engine, look) {
            // The next turn ends the calls that were under way.
            due = Some(kernel.now());
        }
        let Some((on, reply, slots)) = engine.receives() else {
            panic!("the kernel has kept every reply object");
        };
        let got = match kernel.recv(on, reply, &slots, due) {
            Ok(d) => Some(d),
            Err(RecvError::TimedOut | RecvError::Canceled) => None,
            Err(e) => panic!("the engine's receive: {e:?}"),
        };
        // It spends nearly all of its time in that receive, so a restore of
        // the node is most likely found here, before what came is looked at.
        mends(&mut out, &mut engine, look);
        due = engine.turn(got.as_ref(), &mut out);
        #[cfg(feature = "test-identity")]
        watch.turn(&engine, got.as_ref(), space.available());
        out.wakes();
    }
}
