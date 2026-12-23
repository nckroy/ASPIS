// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The entropy service's place, taken by a server that only looks at what it
//! gets (`aspis.entropy.source`). It wants [`WANTED`] octets, one submission
//! after the other, and then one submission from each new session. After
//! [`SESSIONS`] of those it asks once more, answers `stopped`, and lets
//! nobody submit again.

use aspis_call::authorize::Objects;
use aspis_call::limits::Served;
use aspis_call::server::{Host, Service};
use aspis_driver::rng::OCTETS;
use aspis_driver::server::{self, Itself};
use aspis_driver::{Process, no_streams, say};
use aspis_interfaces::aspis::entropy::source::v1 as source;
use aspis_rt::interfaces::eventcount::v1 as eventcount;
use aspis_rt::kernel::Eventcount;
use aspis_rt::slots::CSlot;
use aspis_rt::untyped::Object;
use idl_rt::cap::CapArg;
use idl_rt::channel::{Ctx, Fail, Request, Responder};
use idl_rt::kernel::Slot;
use idl_rt::view::Unknown;

use crate::passes::Passes;
use source::errors::{Error, detail};
use source::methods::{demand, submit};

/// How many octets the test looks at, and as words of 64 bits.
const WANTED: usize = 4096;
const WORDS: usize = WANTED / 8;
/// The new sessions of the row `devices-pci`, which starts the driver again
/// that often.
const SESSIONS: u32 = 6;

static SERVED: [Served; 1] = [Served {
    meta: &source::META,
    highest_minor: source::MINOR,
}];

struct Entropy<'c, 'p, 's> {
    p: &'c Process<'p, 's>,
    /// The eventcount that says how often it wanted samples, how often that
    /// was, and how often it got some.
    wanted: CSlot,
    asked: u64,
    met: u64,
    /// Whether it goes on for good, [`WANTED`] octets at a time.
    load: Option<Passes>,
    /// What came, up to [`WANTED`].
    octets: [u8; WANTED],
    len: usize,
    /// How many new sessions gave some after that, and whether the source
    /// was told `stopped`.
    sessions: u32,
    stopped: bool,
}

no_streams!(Entropy<'_, '_, '_>);

impl Service<CSlot> for Entropy<'_, '_, '_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        source::dispatch(self, req, resp);
    }
}

impl Entropy<'_, '_, '_> {
    fn ask(&mut self) {
        let count = Eventcount::from(Slot(self.wanted.address));
        match eventcount::Calls::advance(&count) {
            Ok(n) => self.asked = n,
            Err(e) => panic!("can't ask for entropy: {e:?}"),
        }
    }

    /// Whether all that came looks random: it isn't all one octet, and no
    /// word of 64 bits comes twice, which 512 random ones do once in 10^14
    /// runs.
    fn look(&self) {
        let mut words = [0u64; WORDS];
        for (to, from) in words.iter_mut().zip(self.octets.as_chunks::<8>().0) {
            *to = u64::from_le_bytes(*from);
        }
        words.sort_unstable();
        let twice = words.windows(2).any(|w| w[0] == w[1]);
        let first = self.octets[0];
        let equal = self.octets.iter().all(|&o| o == first);
        assert!(!equal, "all octets are {first:#x}");
        assert!(!twice, "a word came twice");
    }
}

impl source::Server for Entropy<'_, '_, '_> {
    type Cap = CSlot;

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: submit::Request<'a>,
    ) -> Result<submit::Reply<'a>, Fail<'a, Error<'a>>> {
        let unknown_ = Unknown::default();
        if self.sessions == SESSIONS {
            assert!(!self.stopped, "a source submitted after `stopped`");
            self.stopped = true;
            return Err(Fail::app(Error::Stopped(detail::Stopped { unknown_ })));
        }
        if self.met == self.asked {
            return Err(Fail::app(Error::NotWanted(detail::NotWanted { unknown_ })));
        }
        self.met = self.asked;
        let samples: &[u8] = &req.samples;
        assert!((1..=OCTETS).contains(&samples.len()), "no samples");
        let zeros = samples.iter().filter(|&&o| o == 0).count();
        assert!(samples.len() < 64 || zeros < samples.len() / 4, "zeros");
        if self.len == WANTED {
            say!(self.p, "a new session gave {} octets", samples.len());
            self.sessions += 1;
            if self.sessions == SESSIONS {
                self.ask();
            }
            return Ok(submit::Reply {
                more: false,
                unknown_,
            });
        }
        let room = &mut self.octets[self.len..];
        let n = samples.len().min(room.len());
        room[..n].copy_from_slice(&samples[..n]);
        self.len += n;
        if self.len == WANTED {
            self.look();
            match &mut self.load {
                None => say!(self.p, "{WANTED} octets came, and no word twice"),
                Some(passes) => {
                    passes.one(self.p, format_args!("{WANTED} octets, and no word twice"));
                    self.len = 0;
                }
            }
        }
        let more = self.len < WANTED;
        if more {
            self.ask();
        }
        Ok(submit::Reply { more, unknown_ })
    }

    fn demand<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: demand::Request<'a>,
    ) -> Result<demand::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
        self.ask();
        Ok(demand::Reply {
            wanted: CapArg::Share(&self.wanted),
            unknown_: Unknown::default(),
        })
    }
}

pub fn run(p: &mut Process<'_, '_>) -> u64 {
    serve(p, None)
}

pub fn serve(p: &mut Process<'_, '_>, load: Option<Passes>) -> u64 {
    let wanted = p.make(Object::Eventcount);
    let mut server = server::start(p, "entropy", &SERVED);
    let mut entropy = Entropy {
        p,
        wanted,
        asked: 0,
        met: 0,
        load,
        octets: [0; WANTED],
        len: 0,
        sessions: 0,
        stopped: false,
    };
    server::serve(&mut server, &mut entropy)
}
