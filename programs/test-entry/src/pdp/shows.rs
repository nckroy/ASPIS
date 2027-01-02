// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A program that shows tokens with its binds (C39a; ADR 0099), for
//! `p_buys`, `c_buys`, `p_people` and `p_names`. No provider is there in their
//! boots, and no service that has the program's key. So it signs all of them
//! itself, with keys that everybody can read (`programs/test-tree`), which is
//! why no image that ships may have it. The program that logs people in
//! (`crate::login`) shows those of the realm's provider the same way.

use aspis_object_id::ObjectId;
use aspis_rt::window::Copier;
use aspis_session::{
    Buffer, Long, Prover, Rt, Session, TokenBinder, Want,
    shown::{Ask, BODY_LEN, Bound, Lasts, NotShown, Shown},
};
use aspis_test_tree::{
    papers::DOMAIN,
    tokens::{Program, Signer},
};
use aspis_time::client::Time;

use super::{By, CALL_MS, WAIT_MS, now};
use crate::{Process, sleep_ms, until_ms};

/// How long a person's token holds, in seconds: as long as one may.
const LIFE: u64 = 600;

/// What binds one server for the people who use the program.
pub struct Shows<'p> {
    pub binder: TokenBinder<'p, Rt>,
    time: Time<'p, Rt>,
    /// Which program it is, and what its people's tokens let it do.
    program: ObjectId,
    scopes: &'static [&'static str],
}

/// A session, how long it lasts, and how many milliseconds the bind took, of
/// which the program needed so many for its own signature.
pub struct Opened<'p> {
    pub session: Session<'p, Rt>,
    pub lasts: Lasts,
    pub ms: u64,
    pub signed_ms: u64,
}

/// Whoever has tokens, and says in each proof when that was.
pub trait Dated: Prover {
    /// The date of the next proof, in seconds since 1970.
    fn at(&mut self, now: u64);
}

impl Dated for Program {
    fn at(&mut self, now: u64) {
        self.now = now;
    }
}

/// The program, and how long it took to sign.
struct Timed<'t, T>(&'t mut T, u64);

impl<T: Prover> Prover for Timed<'_, T> {
    fn show(&mut self, ask: &Ask<'_>) -> Option<Shown<'_>> {
        let began = now();
        let shown = self.0.show(ask);
        self.1 += since(began);
        shown
    }
}

/// Shows tokens to the manager that this grant is for.
pub fn binder<'p>(p: &mut Process<'p, '_>, grant: &str) -> TokenBinder<'p, Rt> {
    let pages = BODY_LEN.div_ceil(4_096) as u64;
    let object = p.memory(pages);
    let window = p.map(object, pages);
    let out = match Buffer::new(&p.caller.kernel, p.caller.space, object, window) {
        Ok(out) => out,
        Err(e) => panic!("no buffer: {e:?}"),
    };
    // No answer is long.
    let long = Long {
        copier: Copier::new(p.addresses(pages + 1)),
        answer: &mut [],
        out: Some(out),
    };
    TokenBinder::new(p.caller, p.named(grant), long)
}

impl<'p> Shows<'p> {
    /// With this grant.
    pub fn new(
        p: &mut Process<'p, '_>,
        grant: &str,
        program: ObjectId,
        scopes: &'static [&'static str],
    ) -> Self {
        Self {
            binder: binder(p, grant),
            time: Time::new(p.caller, p.named("time")),
            program,
            scopes,
        }
    }

    /// The date, in seconds since 1970.
    pub fn date(&mut self) -> u64 {
        let by = By::ms(CALL_MS);
        match self.time.now(by.0).map(|now| now.time.seconds()) {
            Ok(seconds) => u64::try_from(seconds).unwrap_or(0),
            Err(e) => panic!("no date: {e:?}"),
        }
    }

    /// New tokens for whoever uses the program, or for the program alone.
    /// `n` tells the names of what each signs apart.
    pub fn who(&mut self, person: Option<ObjectId>, n: u64) -> Program {
        let Some(signer) = Signer::committed(DOMAIN) else {
            panic!("no keys");
        };
        let mut signer = signer.with_scopes(self.scopes);
        signer.count_from(n << 32);
        match Program::new(signer, self.program, person, self.date(), LIFE) {
            Ok(program) => program,
            Err(failed) => panic!("it can't make {}", failed.0),
        }
    }

    /// One try with a new proof.
    pub fn once(&mut self, want: &Want<'_>, by: &mut impl Dated) -> Result<Opened<'p>, NotShown> {
        by.at(self.date());
        let mut by = Timed(by, 0);
        let began = now();
        let bound = self.binder.bind(want, &mut by, until_ms(CALL_MS));
        let ms = since(began);
        let Bound { mut session, lasts } = bound?;
        let Some(lasts) = lasts else {
            panic!("a session without an end");
        };
        session.set_auto_retries(0);
        Ok(Opened {
            session,
            lasts,
            ms,
            signed_ms: by.1,
        })
    }

    /// Has a session go on with newer tokens.
    pub fn renews(
        &mut self,
        want: &Want<'_>,
        session: u64,
        by: &mut impl Dated,
    ) -> Result<Lasts, NotShown> {
        by.at(self.date());
        self.binder.renew(want, session, by, until_ms(CALL_MS))
    }

    /// Binds, coming again as long as it is told to.
    pub fn binds(
        &mut self,
        want: &Want<'_>,
        by: &mut impl Dated,
    ) -> Result<Opened<'p>, &'static str> {
        let end = By::ms(WAIT_MS);
        while !end.is_over() {
            match self.once(want, by) {
                Ok(opened) => return Ok(opened),
                Err(NotShown::Call {
                    retry_after: Some(ns),
                    ..
                }) => sleep_ms((ns / 1_000_000).clamp(10, 1_000)),
                Err(NotShown::Call { error, .. }) => return Err(error),
                Err(other) => panic!("no session: {other:?}"),
            }
        }
        panic!("it is never the time for a session");
    }
}

/// The milliseconds since the node had this count.
pub fn since(began: u64) -> u64 {
    match aspis_rt::time::frequency() {
        Ok(hz) => (now() - began) * 1_000 / hz,
        Err(e) => panic!("no clock: {e:?}"),
    }
}
