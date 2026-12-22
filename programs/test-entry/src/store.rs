// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A manager: it announces its grant minter, is ready, and serves two
//! interfaces. Its clients tell it what they did. It answers its first
//! `mint` 2 s late, which the root server's deadline for that allows.

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_call::session::Label;
use aspis_interfaces::aspis::manager::v1::errors::Error;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::error::CallError;
use idl_rt::view::Unknown;

use crate::interfaces::org::example::{counter::v1 as counter, store::v1 as store};
use crate::server::{self, Itself, Known};
use crate::{Process, limit, sleep_ms};

static SERVED: [Served; 2] = [
    Served {
        meta: &store::META,
        highest_minor: store::MINOR,
    },
    Served {
        meta: &counter::META,
        highest_minor: counter::MINOR,
    },
];

/// `org.example.counter`, which `offer` serves too.
pub struct Counter {
    pub count: u64,
    pub run: u16,
}

impl counter::Server for Counter {
    type Cap = CSlot;

    fn next<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: counter::methods::next::Request<'a>,
    ) -> Result<counter::methods::next::Reply<'a>, Fail<'a, counter::errors::Error<'a>>> {
        self.count += 1;
        Ok(counter::methods::next::Reply {
            count: self.count,
            unknown_: Unknown::default(),
        })
    }

    fn run<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: counter::methods::run::Request<'a>,
    ) -> Result<counter::methods::run::Reply<'a>, Fail<'a, counter::errors::Error<'a>>> {
        Ok(counter::methods::run::Reply {
            run: self.run,
            unknown_: Unknown::default(),
        })
    }
}

struct Store<'k> {
    known: &'k Known,
    /// What was done, and by whom: the labels of grants.
    done: [Option<(Label, u32)>; 16],
    counter: Counter,
}

/// One request of `org.example.store`, with who asks.
struct Asked<'t, 'k> {
    store: &'t mut Store<'k>,
    role: u32,
    label: Label,
}

impl store::Server for Asked<'_, '_> {
    type Cap = CSlot;

    fn who<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: store::methods::who::Request<'a>,
    ) -> Result<store::methods::who::Reply<'a>, Fail<'a, store::errors::Error<'a>>> {
        Ok(store::methods::who::Reply {
            role: self.role,
            label: self.label.as_str().into(),
            unknown_: Unknown::default(),
        })
    }

    fn did<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: store::methods::did::Request<'a>,
    ) -> Result<store::methods::did::Reply<'a>, Fail<'a, store::errors::Error<'a>>> {
        match self.store.done.iter_mut().find(|d| d.is_none()) {
            Some(to) => *to = Some((self.label, req.what)),
            None => panic!("more was done than the test does"),
        }
        Ok(store::methods::did::Reply {
            unknown_: Unknown::default(),
        })
    }

    fn has_done<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: store::methods::has_done::Request<'a>,
    ) -> Result<store::methods::has_done::Reply<'a>, Fail<'a, store::errors::Error<'a>>> {
        let is = |(l, what): &(Label, u32)| l.as_str() == &*req.label && *what == req.what;
        Ok(store::methods::has_done::Reply {
            yes: self.store.done.iter().flatten().any(is),
            unknown_: Unknown::default(),
        })
    }

    fn forget<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: store::methods::forget::Request<'a>,
    ) -> Result<store::methods::forget::Reply<'a>, Fail<'a, store::errors::Error<'a>>> {
        panic!("a client may forget everything");
    }
}

server::no_streams!(Store<'_>);

impl Service<CSlot> for Store<'_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served != 0 {
            return counter::dispatch(&mut self.counter, req, resp);
        }
        let given = host.session().label;
        let known = self.known.borrow();
        let of = |(l, role, label): &(Label, u32, Label)| {
            (l.as_str() == given.as_str()).then_some((*role, *label))
        };
        let Some((role, label)) = known.iter().flatten().find_map(of) else {
            panic!("a session that nobody bound");
        };
        drop(known);
        let store = self;
        store::dispatch(&mut Asked { store, role, label }, req, resp);
    }
}

/// Checks that the root server refused what comes at the wrong time.
fn refused(what: &str, r: Result<(), CallError<'_, Error<'_>>>) {
    let name = match &r {
        Ok(()) => None,
        Err(e) => e.rpc().and_then(|e| e.name()),
    };
    assert_eq!(name, Some("method_not_granted"), "{what}: {r:?}");
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    let known = Known::default();
    let mut server = server::start(p, "store", &SERVED, &known);
    // Others hold grants on it, so it can't be ready before this.
    refused("ready", p.manager().ready(limit()));
    server::announce(p, &mut server);
    // One in a run, whatever the second is.
    let second = p.make(Object::Endpoint);
    let mut manager = p.manager();
    refused("announce", manager.announce(CapArg::Move(second), limit()));
    p.ready();
    // The first message is the root server's `mint`, for `client-a`.
    sleep_ms(2_000);
    let run = aspis_boot::env::run(p.environment).unwrap_or(0);
    let mut store = Store {
        known: &known,
        done: [None; 16],
        counter: Counter { count: 0, run },
    };
    server::serve(&mut server, &mut store)
}
