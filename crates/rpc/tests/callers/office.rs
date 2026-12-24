// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Office`], a stand-in for the realm's CA, and the two ends of a node's
//! first call.

use aspis_net::locator::Location;
use aspis_rpc::calls::first::{METHOD, NoFirst};
use aspis_rpc::peers::Three;

use super::nodes::location;
use super::*;

/// Answers each request with octets that follow from it ([`answer_to`]).
#[derive(Default)]
pub struct Office {
    pub takes: u64,
    /// The bodies that came, and until when each had time.
    pub got: Vec<(Vec<u8>, u64)>,
    pub ids: BTreeSet<[u8; 16]>,
    pub canceled: u32,
    /// It says nothing.
    pub silent: bool,
    /// It answers with this error.
    pub refuses: bool,
    /// It answers with so many octets, whatever it is asked.
    pub long: Option<usize>,
    /// It gives a session too, which it may not.
    pub gives: bool,
}

/// More than a first call's answer may have. A body that asks for more, as a
/// fuzzer's does, gets this.
const MOST: u32 = 256 << 10;

/// How many octets the answer to a request has: its first four say it, up to
/// [`MOST`].
pub fn answer_to(body: &[u8]) -> Vec<u8> {
    let long = body.first_chunk().map_or(0, |n| u32::from_be_bytes(*n));
    let long = long.min(MOST);
    let key = aspis_crypto::hash::sha3_256(body);
    let octets = key.iter().cycle().take(long as usize);
    octets
        .enumerate()
        .map(|(i, o)| o ^ (i >> 5) as u8)
        .collect()
}

/// A request that asks for so many octets.
pub fn request_of(rng: &mut Rng, len: usize, asks: u32) -> Vec<u8> {
    let mut body = vec![0; len.max(4)];
    rng.fill(&mut body);
    body[..4].copy_from_slice(&asks.to_be_bytes());
    body
}

impl Manager for Office {
    fn take(
        &mut self,
        _: u64,
        _: NetCap,
        octets: &[u8],
        body: Option<Vec<u8>>,
        caps: Vec<Arg>,
        waits: bool,
    ) -> Option<Reply> {
        let request = match Message::decode(octets).unwrap() {
            Message::Request(r) => r,
            Message::Cancel(c) => {
                assert!(self.ids.contains(&c.id.0), "a cancel for another call");
                self.canceled += 1;
                return None;
            }
            Message::Response(_) => panic!("an answer to the CA"),
        };
        if request.head.method >= 0xFF00 {
            return Some(Reply {
                octets: hub::head_of(request.head.method, None),
                ..Reply::default()
            });
        }
        assert_eq!(request.head.method, METHOD);
        assert!(caps.is_empty(), "a stranger's capability");
        assert!(self.ids.insert(request.head.id.0), "it ran twice");
        let body = body.unwrap_or_else(|| request.body.inline().to_vec());
        let mut out = answer_to(&body);
        if let Some(long) = self.long {
            out.resize(long, 7);
        }
        self.got.push((body, request.head.deadline));
        if self.silent || !waits {
            return None;
        }
        if self.refuses {
            let e = RpcError::NoMemory(detail::NoMemory {
                unknown_: Unknown::default(),
            });
            return Some(Reply {
                octets: error(METHOD, Outcome::Refused, &e),
                ..Reply::default()
            });
        }
        let long = out.len() + ResponseHead::OCTETS > aspis_call::MAX_INLINE;
        let at = SpillRef {
            offset: 0,
            length: out.len() as u64,
        };
        let mut octets = hub::head_of(METHOD, long.then_some(&at));
        if !long {
            octets.extend(&out);
        }
        Some(Reply {
            octets,
            body: long.then_some(out),
            caps: self
                .gives
                .then_some(Arg::Own(NetCap(9)))
                .into_iter()
                .collect(),
            extra: None,
        })
    }
    fn takes(&self) -> u64 {
        self.takes
    }
    fn delete(&mut self, _: NetCap) {}
    fn rights(&self, _: NetCap) -> Option<Rights> {
        Some(SEND)
    }
    fn ran(&self, id: [u8; 16]) -> u32 {
        self.ids.contains(&id).into()
    }
    fn total(&self) -> u32 {
        self.ids.len() as u32
    }
    fn sessions(&self) -> usize {
        0
    }
    fn end_sessions(&mut self) {}
}

impl<S: Sort> Town<S> {
    /// Makes a node the realm's CA: other nodes' first calls go to the
    /// office that it gives. After every other [`Town::serve`].
    pub fn office(&mut self, side: usize) -> Shared<Office> {
        let office = Rc::new(RefCell::new(Office {
            takes: MS,
            ..Office::default()
        }));
        self.takes_first_calls(side, office.clone());
        office
    }

    /// The same with another manager.
    pub fn takes_first_calls(&mut self, side: usize, office: Shared<dyn Manager>) {
        let s = &mut self.sides[side];
        let thing = Thing::Manager(s.managers.len(), NetCap(1));
        s.managers.push(office);
        let session = s.desk.add(thing, None, SEND, false);
        s.began = s.desk.kept();
        s.office = Some(session);
        s.calls.serve_first_calls(s.office);
    }

    /// Where a node is.
    pub fn place(&self, side: usize) -> Location {
        location(self.net.hosts[side].at)
    }

    pub fn first_chain(&mut self, side: usize, grant: u32, to: Location) -> Result<Three, NoFirst> {
        let calls = &mut self.sides[side].calls;
        let got = self.net.with(side, |peers, turn| {
            calls.first_chain(peers, turn, grant, to)
        });
        self.settle(side);
        got
    }

    /// What came of it: whether the call failed, and the answer's body.
    pub fn first_call(
        &mut self,
        side: usize,
        grant: u32,
        body: &[u8],
    ) -> Result<(bool, Vec<u8>), NoFirst> {
        let calls = &mut self.sides[side].calls;
        let got = self.net.with(side, |peers, turn| {
            let got = calls.first_call(peers, turn, grant, || Some(body.to_vec()));
            got.map(|got| (got.failed, got.body.to_vec()))
        });
        self.settle(side);
        got
    }

    /// The client of a first call has ended.
    pub fn end_first(&mut self, side: usize, grant: u32) {
        let calls = &mut self.sides[side].calls;
        self.net
            .with(side, |peers, turn| calls.end_first_of(peers, turn, grant));
        self.settle(side);
    }

    /// Asks for the certificates until there is something else to say than
    /// that it is too early.
    pub fn wait_for_chain(
        &mut self,
        side: usize,
        grant: u32,
        to: Location,
    ) -> Result<Three, NoFirst> {
        let mut got = Err(NoFirst::NotYet);
        self.run_until(100 * SECOND, |t| {
            got = t.first_chain(side, grant, to);
            !matches!(got, Err(NoFirst::NotYet))
        });
        got
    }

    /// The same for the answer.
    pub fn wait_for_answer(
        &mut self,
        side: usize,
        grant: u32,
        body: &[u8],
    ) -> Result<(bool, Vec<u8>), NoFirst> {
        let mut got = Err(NoFirst::NotYet);
        self.run_until(100 * SECOND, |t| {
            got = t.first_call(side, grant, body);
            !matches!(got, Err(NoFirst::NotYet))
        });
        got
    }
}
