// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Shop`], the manager's service.

use aspis_call::{
    authorize::Objects,
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session};
use idl_rt::{
    cap::CapIn,
    channel::{CallOptions, Ctx, Fail, Request, Responder},
    view::{Bytes, Unknown},
};

use crate::round::all_runs;
use crate::v1::{self, errors::Error, methods, types::Runs};

/// The service (crate docs). The server is one object, which has no ID.
#[derive(Debug)]
pub struct Shop<'a, K> {
    /// What `give` calls with.
    caller: Caller<'a, K>,
    /// Where the longest answer is made.
    room: &'a mut [u8],
    runs: [u32; 5],
    total: u32,
    /// How many `add`s the client says that it had run.
    told: Option<u32>,
}

const PEEK: usize = 0;
const ADD: usize = 1;
const GIVE: usize = 2;
const CALLED: usize = 3;
const TURN: usize = 4;

type Failed<'a> = Fail<'a, Error<'a>>;

fn unknown_() -> Unknown<'static> {
    Unknown::default()
}

impl<'a, K: Kernel> Shop<'a, K> {
    /// `room` is as long as the longest octets that `turn` is to take.
    pub fn new(caller: Caller<'a, K>, room: &'a mut [u8]) -> Self {
        Shop {
            caller,
            room,
            runs: [0; 5],
            total: 0,
            told: None,
        }
    }

    fn ran(&mut self, method: usize) {
        if let Some(n) = self.runs.get_mut(method) {
            *n += 1;
        }
    }

    /// Whether the other node's client is through and everything ran as often
    /// as it asked for it, with so many `[readonly]` calls, and this node's
    /// client gave its session away.
    pub fn is_through(&self, calls: u32) -> bool {
        self.told
            .is_some_and(|adds| self.seen() == all_runs(calls, adds))
    }

    pub fn seen(&self) -> Runs<'static> {
        let [peek, add, give, called, turn] = self.runs;
        Runs {
            peek,
            add,
            give,
            called,
            turn,
            unknown_: unknown_(),
        }
    }
}

impl<K: Kernel> v1::Server for Shop<'_, K> {
    type Cap = CSlot;

    fn peek<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::peek::Request<'a>,
    ) -> Result<methods::peek::Reply<'a>, Failed<'a>> {
        self.ran(PEEK);
        Ok(methods::peek::Reply {
            n: req.n.wrapping_add(1),
            unknown_: unknown_(),
        })
    }

    fn add<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::add::Request<'a>,
    ) -> Result<methods::add::Reply<'a>, Failed<'a>> {
        self.ran(ADD);
        self.total = self.total.wrapping_add(req.n);
        Ok(methods::add::Reply {
            total: self.total,
            unknown_: unknown_(),
        })
    }

    fn give<'a>(
        &'a mut self,
        cx: &Ctx<'a, CSlot>,
        req: methods::give::Request<'a>,
    ) -> Result<methods::give::Reply<'a>, Failed<'a>> {
        self.ran(GIVE);
        let Caller { kernel, space, .. } = &self.caller;
        let Some(CapIn::Slot(from)) = cx.cap(req.to) else {
            panic!("the session that was given is none");
        };
        let to = match space.keep(kernel, *from) {
            Ok(to) => to,
            Err(e) => panic!("can't keep the session: {e:?}"),
        };
        // Its badge is this server's now, and is closed at the end. The call
        // takes the deadline of the request.
        let mut to = v1::Client {
            channel: Session::<K>::new(&self.caller, to, v1::MINOR),
        };
        let ask = methods::called::Request {
            n: req.n,
            unknown_: unknown_(),
        };
        let n = match to.called(&CallOptions::default(), ask) {
            Ok(r) => r.n,
            Err(e) => panic!("the call back: {e:?}"),
        };
        Ok(methods::give::Reply {
            n,
            unknown_: unknown_(),
        })
    }

    fn called<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::called::Request<'a>,
    ) -> Result<methods::called::Reply<'a>, Failed<'a>> {
        self.ran(CALLED);
        Ok(methods::called::Reply {
            n: req.n.wrapping_add(1),
            unknown_: unknown_(),
        })
    }

    fn turn<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::turn::Request<'a>,
    ) -> Result<methods::turn::Reply<'a>, Failed<'a>> {
        self.ran(TURN);
        let octets: &[u8] = &req.octets;
        let Some(room) = self.room.get_mut(..octets.len()) else {
            panic!("no room for {} octets", octets.len());
        };
        for (to, from) in room.iter_mut().zip(octets) {
            *to = !from;
        }
        Ok(methods::turn::Reply {
            octets: Bytes::Borrowed(room),
            unknown_: unknown_(),
        })
    }

    fn through<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: methods::through::Request<'a>,
    ) -> Result<methods::through::Reply<'a>, Failed<'a>> {
        let before = self.told.replace(req.adds);
        assert!(
            before.is_none_or(|n| n == req.adds),
            "it was through before, with {before:?}"
        );
        Ok(methods::through::Reply {
            unknown_: unknown_(),
        })
    }

    fn seen<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: methods::seen::Request<'a>,
    ) -> Result<methods::seen::Reply<'a>, Failed<'a>> {
        Ok(methods::seen::Reply {
            runs: Shop::seen(self),
            unknown_: unknown_(),
        })
    }
}

impl<K> Objects for Shop<'_, K> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl<K: Kernel> Service<CSlot> for Shop<'_, K> {
    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        v1::dispatch(self, req, resp);
    }
}

/// It has no stream.
impl<K> Source for Shop<'_, K> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}
