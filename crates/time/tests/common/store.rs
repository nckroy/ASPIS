// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A storage server on the fake kernel, small and scripted: one volume, on
//! which the time service has at most one object. What was committed outlives
//! a restart of this server, and what wasn't doesn't. A restart of the time
//! service changes neither.

use std::{
    cell::{RefCell, RefMut},
    collections::{BTreeSet, VecDeque},
    rc::Rc,
};

use aspis_call::{
    header::{Answer, Info, Message, Request, ResponseHead},
    limits::Timing,
    port::ALL_RIGHTS,
};
use aspis_interfaces::aspis::{
    bind::v1::methods::bind,
    store::v1::{
        self as store,
        errors::{Error, detail as own},
        methods as m,
    },
};
use aspis_object_id::{Uuid, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{
    Caller, Kernel, Space,
    testing::{Node, Thread},
};
use aspis_time::{SECOND, stored::ATTRIBUTE};
use idl_rt::{
    cap::{CapArg, Positions, Rights},
    envelope,
    error::{Disposition, ErrorKey, Outcome, RpcError},
    rpc::v1::{errors::detail, types::SessionEnd},
    view::{Bytes, Unknown},
    wire::{DecodeCx, EncodeCx, Mode, Reader, Writer},
};

pub const HZ: u64 = 1_000_000;
/// Counts in a second.
pub const S: u64 = HZ;

pub const NODE: Uuid = Uuid::from_octets(*b"aspis-\x80t\x80est-aut");

const GRANT: u64 = 9;
const ENDPOINT: u64 = 1;
const REPLY: u64 = 2;
const RECEIVE: [u64; 3] = [4, 5, 6];
const OUT: [u64; 2] = [7, 8];
const MEMORY: u64 = 9;
const BADGES: u64 = 20;
const CLOSE_SESSION: u16 = 0xFF04;
/// The badge of the grant, and the first of a session.
const GRANTED: u64 = 7;
const FIRST: u64 = 100;

fn u() -> Unknown<'static> {
    Unknown::default()
}

/// What the time service asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    Bind,
    Read,
    Write,
    Create,
    Close,
    Commit,
}

/// How a call goes, if not well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// It takes so many counts.
    Slow(u64),
    /// `media_error`, `volume_offline`, or an error of the system's.
    Damaged,
    Offline,
    Broken,
    /// The server has started again since the last call.
    Restarted,
}

#[derive(Default)]
pub struct Volume {
    /// The attribute, if there is an object: as it was committed, and now.
    pub kept: Option<Option<Vec<u8>>>,
    pub now: Option<Option<Vec<u8>>>,
    /// The object is open.
    pub open: bool,
    /// What happens to the next calls, one after the other, a bind's too.
    pub next: VecDeque<Option<How>>,
    pub asked: Vec<(u64, Asked)>,
    sessions: BTreeSet<u64>,
    badge: u64,
}

impl Volume {
    /// As a server finds it that starts now.
    fn restart(&mut self) {
        self.sessions.clear();
        self.now = self.kept.clone();
        self.open = false;
    }
}

/// The storage server, and a process with a grant on it.
pub struct Storage {
    k: Thread,
    client: Thread,
    space: &'static Space,
    free: u64,
    volume: Rc<RefCell<Volume>>,
}

impl Storage {
    /// On this node, with an object that has this attribute.
    pub fn new(node: &Node, has: Option<Vec<u8>>) -> Storage {
        let (k, client) = (node.process(), node.process());
        k.endpoint(k.slot(ENDPOINT));
        k.reply_object(k.slot(REPLY));
        k.memory(k.slot(MEMORY), 1);
        let from = (&k, k.slot(ENDPOINT));
        node.give(from, (&client, client.slot(GRANT)), Rights(14), GRANTED);
        let volume = Rc::new(RefCell::new(Volume {
            kept: has.map(Some),
            badge: FIRST,
            ..Volume::default()
        }));
        volume.borrow_mut().restart();
        let space = Box::leak(Box::new(Space::new(&mut client.slots())));
        let (server, of) = (k.clone(), volume.clone());
        node.serve(&k, k.slot(ENDPOINT), move || turn(&server, &of));
        Storage {
            free: space.available(),
            k,
            client,
            space,
            volume,
        }
    }

    pub fn volume(&self) -> RefMut<'_, Volume> {
        self.volume.borrow_mut()
    }

    pub fn grant(&self) -> CSlot {
        self.client.slot(GRANT)
    }

    pub fn caller(&self) -> Caller<'static, Thread> {
        Caller {
            kernel: self.client.clone(),
            space: self.space,
            prefix: || Some(*b"keeper01"),
            timing: Timing::at(HZ),
        }
    }

    /// What was asked since the last time.
    pub fn asked(&self) -> Vec<Asked> {
        let all = std::mem::take(&mut self.volume().asked);
        all.into_iter().map(|(_, a)| a).collect()
    }

    /// The octets on the disk.
    pub fn octets(&self) -> Option<Vec<u8>> {
        self.volume().kept.clone().flatten()
    }

    /// The sessions that the server has.
    pub fn sessions(&self) -> usize {
        self.volume().sessions.len()
    }

    /// The process has as many slots as at first, but for `n`.
    pub fn check(&self, n: u64) {
        assert_eq!(self.space.available() + n, self.free, "a slot is lost");
        assert_eq!(self.client.full().len() as u64, 1 + n);
    }

    pub fn stop(&self, node: &Node) {
        node.stop(&self.k, self.k.slot(ENDPOINT));
    }
}

/// Receives one message and answers it.
fn turn(k: &Thread, volume: &RefCell<Volume>) {
    let receive = RECEIVE.map(|i| k.slot(i));
    let Ok(d) = k.recv(k.slot(ENDPOINT), k.slot(REPLY), &receive, None) else {
        return;
    };
    let message = Message::decode(d.data.as_slice()).expect("a message");
    // A cancel is a one-way message.
    if let Message::Request(r) = message {
        let mut buf = [0; 960];
        let mut w = Writer::new(&mut buf);
        let out = answer(k, volume, d.badge, &r, &mut w);
        let n = w.len();
        // The caller may have given up.
        let _ = k.reply(k.slot(REPLY), &buf[..n], &[out[0], out[1], None]);
        for c in out.into_iter().flatten() {
            assert!(k.delete(c));
        }
    }
    receive.iter().for_each(|c| assert!(k.delete(*c)));
}

/// A new session, whose capability is in `out`.
fn session(k: &Thread, v: &mut Volume, out: CSlot) {
    v.badge += 1;
    let kept = k.slot(BADGES + v.badge - FIRST);
    k.mint(k.slot(ENDPOINT), kept, v.badge).unwrap();
    k.copy(kept, out, Rights(14)).unwrap();
    v.sessions.insert(v.badge);
}

fn answer(
    k: &Thread,
    volume: &RefCell<Volume>,
    from: u64,
    r: &Request<'_>,
    w: &mut Writer<'_>,
) -> [Option<CSlot>; 2] {
    const NOTHING: [Option<CSlot>; 2] = [None; 2];
    let method = r.head.method;
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let mut body = Reader::new(r.body.inline());
    let out = OUT.map(|i| k.slot(i));
    if from != GRANTED && method == CLOSE_SESSION {
        volume.borrow_mut().sessions.remove(&from);
        ok(w, method);
        return NOTHING;
    }
    let asked = match method {
        _ if from == GRANTED => Asked::Bind,
        m::attribute::NUMBER => Asked::Read,
        m::set_attribute::NUMBER => Asked::Write,
        m::create::NUMBER => Asked::Create,
        m::close::NUMBER => Asked::Close,
        m::commit::NUMBER => Asked::Commit,
        _ => panic!("the time service has no use for method {method}"),
    };
    let how = {
        let mut v = volume.borrow_mut();
        v.asked.push((k.now(), asked));
        v.next.pop_front().flatten()
    };
    match how {
        // Nothing is borrowed meanwhile: others may look at the volume.
        Some(How::Slow(counts)) => k.node().pass(counts),
        Some(How::Damaged) => {
            own(
                w,
                method,
                &Error::MediaError(own::MediaError { unknown_: u() }),
            );
            return NOTHING;
        }
        Some(How::Offline) => {
            let e = own::VolumeOffline { unknown_: u() };
            own(w, method, &Error::VolumeOffline(e));
            return NOTHING;
        }
        Some(How::Broken) => {
            rpc(
                w,
                method,
                &RpcError::Internal(detail::Internal { unknown_: u() }),
            );
            return NOTHING;
        }
        Some(How::Restarted) => volume.borrow_mut().restart(),
        None => {}
    }
    let mut v = volume.borrow_mut();
    if asked == Asked::Bind {
        let q = bind::Request::decode(&mut body, &mut cx).expect("a bind");
        assert_eq!((q.interface, q.major), (store::ID, store::MAJOR));
        session(k, &mut v, out[0]);
        ok(w, method);
        let rep = bind::Reply {
            session: CapArg::Move(out[0]),
            minor: 0,
            unknown_: u(),
        };
        rep.encode(w, &EncodeCx::ANY, &mut Positions::new())
            .unwrap();
        return [Some(out[0]), None];
    }
    if !v.sessions.contains(&from) {
        let e = detail::SessionEnded {
            reason: SessionEnd::UNKNOWN,
            unknown_: u(),
        };
        rpc(w, method, &RpcError::SessionEnded(e));
        return NOTHING;
    }
    let is = well_known::clock_record(NODE).unwrap().octets();
    let no_object = Error::NoSuchObject(own::NoSuchObject { unknown_: u() });
    let any = &EncodeCx::ANY;
    match asked {
        Asked::Bind => unreachable!(),
        Asked::Read => {
            let q = m::attribute::Request::decode(&mut body, &mut cx).unwrap();
            assert_eq!((q.object, q.attribute), (is, ATTRIBUTE));
            match &v.now {
                None => own(w, method, &no_object),
                Some(None) => {
                    let e = own::NoSuchAttribute { unknown_: u() };
                    own(w, method, &Error::NoSuchAttribute(e));
                }
                Some(Some(octets)) => {
                    ok(w, method);
                    let value = Bytes::Borrowed(octets);
                    let rep = m::attribute::Reply {
                        value,
                        unknown_: u(),
                    };
                    rep.encode(w, any).unwrap();
                }
            }
        }
        Asked::Write => {
            let q = m::set_attribute::Request::decode(&mut body, &mut cx).unwrap();
            assert_eq!((q.object, q.attribute), (is, ATTRIBUTE));
            match &mut v.now {
                None => own(w, method, &no_object),
                Some(has) => {
                    *has = Some(q.value.to_vec());
                    ok(w, method);
                    m::set_attribute::Reply { unknown_: u() }
                        .encode(w, any)
                        .unwrap();
                }
            }
        }
        Asked::Create => {
            let q = m::create::Request::decode(&mut body, &mut cx).unwrap();
            assert_eq!((q.object, q.size, q.maximum), (is, 0, 0));
            if v.now.is_some() {
                let e = own::ObjectExists { unknown_: u() };
                own(w, method, &Error::ObjectExists(e));
                return NOTHING;
            }
            (v.now, v.open) = (Some(None), true);
            k.copy(k.slot(MEMORY), out[0], ALL_RIGHTS).unwrap();
            session(k, &mut v, out[1]);
            ok(w, method);
            let rep = m::create::Reply {
                memory: CapArg::Move(out[0]),
                errors: CapArg::Move(out[1]),
                unknown_: u(),
            };
            rep.encode(w, any, &mut Positions::new()).unwrap();
            return out.map(Some);
        }
        Asked::Close => {
            let q = m::close::Request::decode(&mut body, &mut cx).unwrap();
            assert_eq!(q.object, is);
            if v.now.is_none() {
                own(w, method, &no_object);
                return NOTHING;
            }
            v.open = false;
            ok(w, method);
            m::close::Reply { unknown_: u() }.encode(w, any).unwrap();
        }
        Asked::Commit => {
            let q = m::commit::Request::decode(&mut body, &mut cx).unwrap();
            assert_eq!(q.objects.iter().collect::<Vec<_>>(), [is]);
            if v.now.is_none() {
                own(w, method, &no_object);
                return NOTHING;
            }
            v.kept = v.now.clone();
            ok(w, method);
            m::commit::Reply { unknown_: u() }.encode(w, any).unwrap();
        }
    }
    NOTHING
}

fn head(w: &mut Writer<'_>, answer: Answer, method: u16) {
    let head = ResponseHead {
        answer,
        info: Info::NONE,
        method,
    };
    head.encode(w, None).unwrap();
}

fn ok(w: &mut Writer<'_>, method: u16) {
    head(w, Answer::Reply { stream: false }, method);
}

fn fields(key: ErrorKey) -> envelope::Fields<'static> {
    envelope::Fields {
        outcome: Outcome::Refused,
        disposition: Disposition::NONE,
        key,
        cause: None,
        retry_after: None,
    }
}

fn rpc(w: &mut Writer<'_>, method: u16, e: &RpcError<'_>) {
    head(w, Answer::Error, method);
    let f = fields(e.key());
    envelope::encode(w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
}

/// One of the interface's own errors.
fn own(w: &mut Writer<'_>, method: u16, e: &Error<'_>) {
    head(w, Answer::Error, method);
    let f = fields(ErrorKey {
        interface: store::ID,
        major: store::MAJOR,
        code: e.code(),
    });
    envelope::encode(w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
}

/// A node's time in nanoseconds, as the keeper has it.
pub fn moment(count: u64) -> u64 {
    count * (SECOND / HZ)
}
