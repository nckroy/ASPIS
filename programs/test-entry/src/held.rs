// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Holds a grant on the manager `one`, and asks it again and again which run
//! of it answers. When that manager ends, this process goes on if its entry
//! lets it: the old session is refused, and the grant that it held all along
//! gives a session with the manager's next run.

use aspis_session::{Binder, Rt, Session, Want};
use idl_rt::error::{CallError, RpcError};
use idl_rt::view::Unknown;

use crate::interfaces::org::example::counter::v1::{self as counter, errors::Error, methods};
use crate::{Process, limit, opts, sleep_ms};

/// How often it asks.
const EVERY_MS: u64 = 250;
/// How often it tries to bind again. The grant works once the root server has
/// minted it again, which comes after the manager's next run is ready.
const TRIES: u32 = 80;

type Client<'c> = counter::Client<Session<'c, Rt>>;

pub fn run(p: &mut Process<'_, '_>) -> ! {
    p.name = p.text("NAME");
    let p = &*p;
    let me = p.run();
    let mut b = Binder::new(p.caller, p.named("one"));
    let mut one = bind(p, &mut b);
    let mut its = match ask(&mut one) {
        Ok(run) => run,
        Err(e) => panic!("run: {e:?}"),
    };
    p.ready();
    say!(p, "run {me} has a session with run {its}");
    loop {
        sleep_ms(EVERY_MS);
        match ask(&mut one) {
            Ok(run) => {
                assert_eq!(run, its, "another run on an old session");
                continue;
            }
            // A call that the old run had taken, or one that waits for the
            // new one too long, says something else: the next one tells.
            Err(e) if !matches!(e.rpc(), Some(RpcError::SessionEnded(_))) => {
                say!(p, "no answer: {:?}", e.outcome);
                continue;
            }
            Err(_) => {}
        }
        one = bind(p, &mut b);
        its = match ask(&mut one) {
            Ok(run) => run,
            Err(e) => panic!("run, on the new session: {e:?}"),
        };
        say!(p, "run {me} binds again with its grant, to run {its}");
    }
}

/// Which run answers.
fn ask<'s>(one: &'s mut Client<'_>) -> Result<u16, CallError<'s, Error<'s>>> {
    let unknown_ = Unknown::default();
    Ok(one.run(&opts(), methods::run::Request { unknown_ })?.run)
}

/// Binds with the grant, as soon as it works.
fn bind<'c>(p: &Process<'_, '_>, b: &mut Binder<'c, Rt>) -> Client<'c> {
    for _ in 0..TRIES {
        if let Ok(channel) = b.bind(&Want::all(&counter::META, p.name), limit()) {
            return counter::Client { channel };
        }
        sleep_ms(EVERY_MS);
    }
    panic!("the grant doesn't bind");
}
