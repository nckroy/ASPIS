// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Generated stubs and dispatchers over an in-memory channel (docs/design/
//! call-language.md, "Back ends", "Refusing what is too new", "Capability
//! types", "Sessions, badges and proxies", "Errors in bindings and text").
//!
//! The channel encodes a request, hands its capabilities over as the
//! kernel would, runs the generated dispatcher, and returns its reply or
//! error envelope. Capabilities are numbers, with what the kernel's
//! identify operation would say of each.

use std::collections::BTreeMap;

use aspis_interfaces::aspis::{
    base::v1 as object_base,
    bind::{grants::v1 as grants, v1 as bind},
    block::v1 as block,
    catalog::v1 as catalog,
    collection::v1 as collection,
    device_authority::v1 as device_authority,
    devices::v1 as devices,
    directory::{record::v1 as record, v1 as directory},
    display::v1 as display,
    entropy::{source::v1 as source, v1 as entropy},
    input::source::v1 as input,
    manager::v1 as manager,
    net::{link::v1 as link, udp::v1 as udp},
    page_error::v1 as page_error,
    pci::v1 as pci,
    sequence::v1 as sequence,
    store::v1 as store,
    watchdog::v1 as watchdog,
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    Error as StoreError,
    testing::{disk::SimDisk, rig::Room},
};
use idl_fixtures::{
    aspis::kernel::pager::v1 as pager,
    org::example::{base::v1 as base, binder::v1 as binder, kinds::v1 as kinds},
};
use idl_rt::{
    cap::{CapArg, CapIn, CapRef, Rights},
    channel::{
        self, CallOptions, CapOps, CapsOut, Channel, Ctx, Deadline, Fail, Outgoing, Received,
        Refusal, Request, Responder, Sent, SessionState, Short, Unanswered,
    },
    envelope,
    error::{CallError, Disposition, ErrorKey, ErrorKind, LocalError, Outcome, RpcError},
    meta::{Identity, InterfaceMeta, Kind},
    rpc::v1::{self as rpc, errors::detail as rpcd},
    view::{Array, Bytes, Seq, Str, Unknown},
    wire::{EncodeCx, EncodeError, Opened, Writer},
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cap(u32);

fn session() -> Identity<'static> {
    Identity {
        kind: Kind::Endpoint,
        rights: Rights::WRITE.union(Rights::GRANT_REPLY),
        immutable: false,
    }
}

fn memory(rights: Rights, immutable: bool) -> Identity<'static> {
    Identity {
        kind: Kind::Object("aspis.kernel.memory"),
        rights,
        immutable,
    }
}

/// The capabilities there are, and what was done with them.
#[derive(Default)]
struct World {
    next: u32,
    ids: BTreeMap<u32, Identity<'static>>,
    /// The badges of those that name the server's own endpoint: the kernel
    /// unwraps them in a request.
    own: BTreeMap<u32, u64>,
    dups: Vec<u32>,
    attenuated: Vec<u32>,
    closed: Vec<u32>,
    deleted: Vec<u32>,
}

impl World {
    fn make(&mut self, id: Identity<'static>) -> Cap {
        self.next += 1;
        self.ids.insert(self.next, id);
        Cap(self.next)
    }

    fn dup(&mut self, c: &Cap) -> Cap {
        let n = self.make(self.ids[&c.0]);
        self.dups.push(n.0);
        n
    }

    /// A copy with at most these rights: attenuating never adds one.
    fn attenuate(&mut self, c: &Cap, r: Rights) -> Cap {
        let mut id = self.ids[&c.0];
        id.rights = Rights(id.rights.0 & r.0);
        let n = self.make(id);
        self.attenuated.push(n.0);
        n
    }
}

impl CapOps for World {
    type Cap = Cap;
    fn dup(&mut self, cap: &Cap, _: Deadline) -> Result<Cap, LocalError> {
        Ok(World::dup(self, cap))
    }
    fn attenuate(&mut self, cap: &Cap, rights: Rights) -> Result<Cap, LocalError> {
        Ok(World::attenuate(self, cap, rights))
    }
    fn close(&mut self, cap: Cap) {
        self.closed.push(cap.0);
    }
    fn delete(&mut self, cap: Cap) {
        self.deleted.push(cap.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// To another method.
    Crossed,
    Reply,
    Error,
}

/// A server's side of one call.
struct Resp<'w> {
    world: &'w mut World,
    received: Vec<CapIn<Cap>>,
    out: Vec<u8>,
    answer: Option<Answer>,
    caps: Vec<Cap>,
}

impl CapOps for Resp<'_> {
    type Cap = Cap;
    fn dup(&mut self, cap: &Cap, _: Deadline) -> Result<Cap, LocalError> {
        Ok(self.world.dup(cap))
    }
    fn attenuate(&mut self, cap: &Cap, rights: Rights) -> Result<Cap, LocalError> {
        Ok(self.world.attenuate(cap, rights))
    }
    fn close(&mut self, cap: Cap) {
        self.world.closed.push(cap.0);
    }
    fn delete(&mut self, cap: Cap) {
        self.world.deleted.push(cap.0);
    }
}

impl Responder for Resp<'_> {
    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        let c = self.received.get(usize::from(index))?;
        let c = c.slot().expect("an unwrapped capability is in no slot");
        self.world.ids.get(&c.0).copied()
    }

    fn reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Cap>,
    ) {
        assert!(self.answer.is_none(), "answered twice");
        let mut buf = vec![0u8; 1 << 16];
        let mut w = Writer::new(&mut buf);
        body(&mut w).unwrap();
        let n = w.len();
        self.out = buf[..n].to_vec();
        self.caps = caps.into_iter().map(|o| o.cap().clone()).collect();
        self.answer = Some(Answer::Reply);
    }

    fn error(
        &mut self,
        fields: &envelope::Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) {
        assert!(self.answer.is_none(), "answered twice");
        let mut buf = [0u8; 768];
        let mut w = Writer::new(&mut buf);
        envelope::encode(&mut w, fields, detail).unwrap();
        let n = w.len();
        self.out = buf[..n].to_vec();
        self.answer = Some(Answer::Error);
    }
}

/// A server, by its generated dispatcher.
trait Serve {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>);
}

/// An in-memory session with a server.
struct Loop<S> {
    server: S,
    world: World,
    session: SessionState,
    reply: Vec<u8>,
    answer: Option<Answer>,
    /// The last reply's capabilities that nobody took.
    reply_caps: Vec<Cap>,
    /// The next call fails in the channel, before delivery.
    fail: Option<LocalError>,
    /// The next call fails in the channel before it stamps a request ID.
    fail_early: Option<LocalError>,
    /// The next call gets this error envelope, without reaching the server.
    canned: Option<Vec<u8>>,
    /// What each delivered call carried.
    sent: Vec<Vec<Cap>>,
    /// The badge each request comes with.
    badge: u64,
    /// The virtual count, which each call moves on.
    now: u64,
    /// The last request ID's counter.
    counter: u8,
    /// The deadline of the request this client serves meanwhile.
    serving: Option<u64>,
    /// The channel sends the next call twice, and the first may have been
    /// delivered.
    resends: bool,
    /// The last request's ID and deadline, as the server got them.
    asked: Option<([u8; 16], Option<u64>)>,
    /// The next call's answer crosses with another's.
    crossed: bool,
    /// The request ID whose capabilities the channel holds, those, and
    /// whether a send of it may have run.
    held: Option<([u8; 16], Vec<Outgoing<Cap>>, bool)>,
}

impl<S: Serve> Loop<S> {
    fn new(server: S, minor: u16) -> Self {
        Loop {
            server,
            world: World::default(),
            session: SessionState {
                minor,
                remote: false,
            },
            reply: Vec::new(),
            answer: None,
            reply_caps: Vec::new(),
            fail: None,
            fail_early: None,
            canned: None,
            sent: Vec::new(),
            badge: 0,
            now: 100,
            counter: 0,
            serving: None,
            resends: false,
            asked: None,
            crossed: false,
            held: None,
        }
    }

    /// The capabilities of a call, as the channel holds them until its ID
    /// is spent or it is given up (`Channel::call`). None for a retry whose
    /// capabilities are gone.
    fn hold(&mut self, sent: &Sent, retry: bool, caps: CapsOut<Cap>) -> Option<Vec<Cap>> {
        if !retry {
            if let Some((_, held, ran)) = self.held.take() {
                for o in held {
                    match o {
                        Outgoing::Dup(c) if !ran => self.close(c),
                        Outgoing::Moved(_) if !ran => {}
                        o => self.delete(o.cap().clone()),
                    }
                }
            }
            self.held = Some((sent.request_id, caps.into_iter().collect(), false));
        } else if caps.is_empty() {
            return Some(Vec::new());
        }
        let (id, held, _) = self.held.as_ref()?;
        (*id == sent.request_id).then(|| held.iter().map(|o| o.cap().clone()).collect())
    }

    /// Takes what came of a send: an answer that spends the ID, or one that
    /// leaves it good.
    fn settle(&mut self, outcome: Option<Outcome>) {
        match outcome {
            Some(Outcome::Refused | Outcome::Unreachable) => {}
            Some(Outcome::Indeterminate) => {
                if let Some((_, _, ran)) = &mut self.held {
                    *ran = true;
                }
            }
            _ => {
                for o in self.held.take().into_iter().flat_map(|h| h.1) {
                    self.delete(o.cap().clone());
                }
            }
        }
    }

    /// A call's request ID and deadline, as C18's runtime picks them.
    fn stamp(&mut self, opts: &CallOptions) -> Sent {
        self.now += 1;
        let mut sent = opts.again.unwrap_or_else(|| {
            self.counter += 1;
            let mut request_id = [7; 16];
            request_id[15] = self.counter;
            Sent {
                request_id,
                deadline: match opts.deadline {
                    Deadline::Inherit => self.serving,
                    Deadline::At(d) => Some(self.serving.map_or(d, |s| s.min(d))),
                    Deadline::Detached(d) => d,
                },
                first_sent: self.now,
                may_have_run: false,
            }
        });
        sent.may_have_run |= std::mem::take(&mut self.resends);
        sent
    }

    /// Delivers a request, as encoded, to the dispatcher.
    fn deliver(&mut self, method: u16, body: &[u8], caps: Vec<Cap>) {
        let received: Vec<CapIn<Cap>> = caps
            .iter()
            .map(|c| match self.world.own.get(&c.0) {
                Some(&badge) => CapIn::Own(badge),
                None => CapIn::Slot(c.clone()),
            })
            .collect();
        self.sent.push(caps);
        let (request_id, deadline) = self.asked.unwrap_or_default();
        let mut resp = Resp {
            world: &mut self.world,
            received: received.clone(),
            out: Vec::new(),
            answer: None,
            caps: Vec::new(),
        };
        let req = Request {
            method,
            body,
            caps: &received,
            session: self.session,
            badge: self.badge,
            request_id,
            deadline,
        };
        self.server.serve(req, &mut resp);
        self.reply = resp.out;
        self.answer = resp.answer;
        self.reply_caps = resp.caps;
    }

    /// The system error a raw request gets.
    fn refusal(&mut self, method: u16, body: &[u8], caps: Vec<Cap>) -> RpcError<'_> {
        self.deliver(method, body, caps);
        assert_eq!(self.answer, Some(Answer::Error));
        let raw = envelope::decode(&self.reply).unwrap();
        assert_eq!(raw.key.interface, rpc::ID);
        assert_eq!(raw.outcome, Outcome::Refused);
        let mut cx = idl_rt::wire::DecodeCx::new(0, idl_rt::wire::Mode::Tolerant, 0);
        rpc::errors::Error::decode(raw.key.code, raw.detail, &mut cx).unwrap()
    }
}

impl<S> CapOps for Loop<S> {
    type Cap = Cap;
    fn dup(&mut self, cap: &Cap, _: Deadline) -> Result<Cap, LocalError> {
        Ok(self.world.dup(cap))
    }
    fn attenuate(&mut self, cap: &Cap, rights: Rights) -> Result<Cap, LocalError> {
        Ok(self.world.attenuate(cap, rights))
    }
    fn close(&mut self, cap: Cap) {
        self.world.closed.push(cap.0);
    }
    fn delete(&mut self, cap: Cap) {
        self.world.deleted.push(cap.0);
    }
}

fn encode_body(body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut buf = vec![0u8; 1 << 16];
    let mut w = Writer::new(&mut buf);
    body(&mut w).unwrap();
    let n = w.len();
    buf.truncate(n);
    buf
}

impl<S: Serve> Channel for Loop<S> {
    fn session_minor(&self) -> u16 {
        self.session.minor
    }

    fn call(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Cap>,
    ) -> Result<Sent, Unanswered> {
        if let Some(error) = self.fail_early.take() {
            return Err(Unanswered { error, sent: None });
        }
        let sent = self.stamp(opts);
        self.asked = Some((sent.request_id, sent.deadline));
        for c in std::mem::take(&mut self.reply_caps) {
            self.close(c);
        }
        let body = encode_body(body);
        let Some(caps) = self.hold(&sent, opts.again.is_some(), caps) else {
            return Err(Unanswered {
                error: gone(),
                sent: Some(sent),
            });
        };
        if let Some(error) = self.fail.take() {
            self.settle(Some(error.outcome));
            return Err(Unanswered {
                error,
                sent: Some(sent),
            });
        }
        if let Some(env) = self.canned.take() {
            // An envelope that doesn't decode spends the ID, and so does an
            // indeterminate one, which came from another node.
            self.settle(match envelope::decode(&env) {
                Ok(e) if e.outcome != Outcome::Indeterminate => Some(e.outcome),
                _ => None,
            });
            self.reply = env;
            self.answer = Some(Answer::Error);
            return Ok(sent);
        }
        if std::mem::take(&mut self.crossed) {
            self.settle(None);
            self.answer = Some(Answer::Crossed);
            return Ok(sent);
        }
        self.deliver(method, &body, caps);
        self.settle(match self.answer {
            Some(Answer::Error) => envelope::decode(&self.reply).ok().map(|e| e.outcome),
            Some(_) => None,
            None => Some(Outcome::Indeterminate),
        });
        if self.answer.is_none() {
            // The server left it unanswered, and the deadline passed.
            return Err(Unanswered {
                error: timed_out(),
                sent: Some(sent),
            });
        }
        Ok(sent)
    }

    fn received(&self) -> Received<'_> {
        match self.answer {
            Some(Answer::Reply) => Received::Reply {
                body: &self.reply,
                caps: self.reply_caps.len() as u8,
            },
            Some(Answer::Crossed) => Received::Unusable,
            _ => Received::Error(&self.reply),
        }
    }

    fn identify(&mut self, index: u8) -> Option<Identity<'static>> {
        let c = self.reply_caps.get(usize::from(index))?;
        self.world.ids.get(&c.0).copied()
    }

    fn take(&mut self) -> [Option<Cap>; 3] {
        let mut caps = std::mem::take(&mut self.reply_caps).into_iter();
        std::array::from_fn(|_| caps.next())
    }

    fn send(
        &mut self,
        method: u16,
        opts: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Cap>,
    ) -> Result<(), Unanswered> {
        if let Some(error) = self.fail_early.take() {
            return Err(Unanswered { error, sent: None });
        }
        let sent = self.stamp(opts);
        self.asked = Some((sent.request_id, sent.deadline));
        let body = encode_body(body);
        let Some(caps) = self.hold(&sent, opts.again.is_some(), caps) else {
            return Err(Unanswered {
                error: gone(),
                sent: Some(sent),
            });
        };
        if let Some(error) = self.fail.take() {
            self.settle(Some(error.outcome));
            return Err(Unanswered {
                error,
                sent: Some(sent),
            });
        }
        self.deliver(method, &body, caps);
        self.settle(None);
        assert_eq!(self.answer, None, "a one-way call was answered");
        Ok(())
    }
}

const OPTS: CallOptions = CallOptions {
    deadline: Deadline::Inherit,
    again: None,
};

fn u<'a>() -> Unknown<'a> {
    Unknown::default()
}

/// The channel no longer has a retry's capabilities.
fn gone() -> LocalError {
    LocalError {
        outcome: Outcome::Refused,
        error: RpcError::Internal(rpcd::Internal { unknown_: u() }),
    }
}

fn unreachable() -> LocalError {
    LocalError {
        outcome: Outcome::Unreachable,
        error: RpcError::Unreachable(rpcd::Unreachable {
            cause: rpc::types::UnreachableCause::CONNECTION_FAILED,
            unknown_: u(),
        }),
    }
}

fn indeterminate() -> LocalError {
    LocalError {
        outcome: Outcome::Indeterminate,
        error: RpcError::Indeterminate(rpcd::Indeterminate {
            cause: rpc::types::IndeterminateCause::CONNECTION_LOST,
            unknown_: u(),
        }),
    }
}

fn timed_out() -> LocalError {
    LocalError {
        outcome: Outcome::Indeterminate,
        error: RpcError::DeadlinePassed(rpcd::DeadlinePassed { unknown_: u() }),
    }
}

// ---- The catalog ------------------------------------------------------------

#[derive(Default)]
struct Catalog {
    ids: Vec<[u8; 32]>,
    calls: u32,
    registered: Vec<(Cap, u32, Option<bool>)>,
}

impl Serve for Catalog {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        catalog::dispatch(self, req, resp)
    }
}

impl catalog::Server for Catalog {
    type Cap = Cap;

    fn list<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: catalog::methods::list::Request<'a>,
    ) -> Result<catalog::methods::list::Reply<'a>, Fail<'a, catalog::errors::Error<'a>>> {
        self.calls += 1;
        if let catalog::types::Selector::ByName(n) = &req.query.select {
            match &**n {
                "everything" => {
                    return Err(Fail::app(catalog::errors::Error::QueryTooBroad(
                        catalog::errors::detail::QueryTooBroad {
                            limit: 16,
                            unknown_: u(),
                        },
                    )));
                }
                "oops" => {
                    return Err(Fail::rpc(RpcError::Internal(rpcd::Internal {
                        unknown_: u(),
                    })));
                }
                _ => {}
            }
        }
        Ok(catalog::methods::list::Reply {
            at: 7,
            entries: Seq::Slice(&self.ids),
            next_page: None,
            unknown_: u(),
        })
    }

    fn watch<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: catalog::methods::watch::Request<'a>,
    ) -> Result<Opened<catalog::methods::watch::Reply<'a>>, Fail<'a, catalog::errors::Error<'a>>>
    {
        self.calls += 1;
        Ok(Opened {
            id: 9,
            start: req.after.unwrap_or(0) + 1,
            reply: catalog::methods::watch::Reply {
                at: 3,
                unknown_: u(),
            },
        })
    }

    fn register<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        req: catalog::methods::register::Request<'a>,
    ) -> Result<catalog::methods::register::Reply<'a>, Fail<'a, catalog::errors::Error<'a>>> {
        self.calls += 1;
        let c = cx.cap(req.definition).unwrap().slot().unwrap().clone();
        assert_eq!(&*req.proof, "signed");
        self.registered.push((c, req.length, req.dry_run));
        Ok(catalog::methods::register::Reply {
            result: 77,
            unknown_: u(),
        })
    }
}

fn query(name: &str) -> catalog::types::Query<'_> {
    catalog::types::Query {
        select: catalog::types::Selector::ByName(Str::Borrowed(name)),
        limit: None,
        unknown_: u(),
    }
}

fn list_req(name: &str) -> catalog::methods::list::Request<'_> {
    catalog::methods::list::Request {
        query: query(name),
        page: None,
        unknown_: u(),
    }
}

#[test]
fn a_call_and_its_reply() {
    let server = Catalog {
        ids: vec![[1; 32], [2; 32]],
        ..Catalog::default()
    };
    let mut c = catalog::Client {
        channel: Loop::new(server, 1),
    };
    let rep = c.list(&OPTS, list_req("x")).unwrap();
    assert_eq!(rep.at, 7);
    assert_eq!(rep.entries.iter().collect::<Vec<_>>(), [[1; 32], [2; 32]]);
    assert_eq!(rep.next_page, None);
}

#[test]
fn errors_decode_by_kind_and_keep_their_octets() {
    let mut c = catalog::Client {
        channel: Loop::new(Catalog::default(), 1),
    };
    // The interface's own.
    let e = c.list(&OPTS, list_req("everything")).unwrap_err();
    assert_eq!(e.outcome, Outcome::Failed);
    assert_eq!(e.disposition, Disposition::NONE);
    match &e.kind {
        ErrorKind::App(catalog::errors::Error::QueryTooBroad(d)) => assert_eq!(d.limit, 16),
        k => panic!("{k:?}"),
    }
    let raw = e.raw.as_ref().unwrap();
    assert_eq!(raw.key.interface, catalog::ID);
    assert_eq!(raw.key.code, 1);
    assert_eq!(envelope::decode(raw.octets).unwrap(), *raw);
    // A system error.
    let e = c.list(&OPTS, list_req("oops")).unwrap_err();
    assert!(matches!(e.kind, ErrorKind::Rpc(RpcError::Internal(_))));
    assert_eq!(e.outcome, Outcome::Failed);
    // Another interface's.
    let mut buf = [0u8; 768];
    let mut w = Writer::new(&mut buf);
    let key = ErrorKey {
        interface: [0x55; 32],
        major: 3,
        code: 17,
    };
    let f = envelope::Fields {
        outcome: Outcome::Refused,
        disposition: Disposition(9),
        key,
        cause: None,
        retry_after: Some(1),
    };
    envelope::encode(&mut w, &f, &mut |w| w.u32(0)).unwrap();
    let n = w.len();
    c.channel.canned = Some(buf[..n].to_vec());
    let e = c.list(&OPTS, list_req("x")).unwrap_err();
    match &e.kind {
        ErrorKind::Foreign(r) => {
            assert_eq!(r.key, key);
            assert_eq!(r.octets, &buf[..n]);
            assert_eq!(r.retry_after, Some(1));
        }
        k => panic!("{k:?}"),
    }
    // An unknown disposition is kept as it came.
    assert_eq!(e.disposition, Disposition(9));
}

#[test]
fn a_stream_opens_and_its_items_decode() {
    let mut c = catalog::Client {
        channel: Loop::new(Catalog::default(), 1),
    };
    let o = c
        .watch(
            &OPTS,
            catalog::methods::watch::Request {
                query: query("x"),
                after: Some(41),
                unknown_: u(),
            },
        )
        .unwrap();
    assert_eq!((o.id, o.start, o.reply.at), (9, 42, 3));
    // An item with 1.1's publisher, read by a 1.0 session and by a 1.1 one.
    let item = catalog::types::Change {
        seq: 5,
        kind: catalog::types::ChangeKind::WITHDRAWN,
        entry: [3; 32],
        publisher: Some([4; 32]),
        unknown_: u(),
    };
    let mut buf = [0u8; 256];
    let mut w = Writer::new(&mut buf);
    item.encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    for minor in [0, 1] {
        let mut cx = idl_rt::wire::DecodeCx::new(minor, idl_rt::wire::Mode::Tolerant, 0);
        let got =
            idl_rt::wire::decode_all(&buf[..n], &mut cx, catalog::methods::watch::Item::decode)
                .unwrap();
        assert_eq!(got.publisher.is_some(), minor == 1);
        assert_eq!(got.unknown_.count(), u32::from(minor == 0));
        let mut again = [0u8; 256];
        let mut w = Writer::new(&mut again);
        got.encode(&mut w, &EncodeCx::ANY).unwrap();
        assert_eq!(w.written(), &buf[..n]);
    }
}

fn register_req<'a>(
    cap: CapArg<'a, Cap>,
    dry_run: Option<bool>,
) -> catalog::methods::register::Request<'a, CapArg<'a, Cap>> {
    catalog::methods::register::Request {
        definition: cap,
        length: 12,
        proof: Str::Borrowed("signed"),
        dry_run,
        unknown_: u(),
    }
}

#[test]
fn kernel_objects_are_attenuated_and_checked() {
    let mut c = catalog::Client {
        channel: Loop::new(Catalog::default(), 1),
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let mem = c.channel.world.make(memory(rw, true));
    assert_eq!(
        c.register(&OPTS, register_req(CapArg::Share(&mem), Some(true)))
            .unwrap()
            .result,
        77
    );
    // The server got a copy with exactly the declared right.
    let (got, length, dry_run) = c.channel.server.registered[0].clone();
    assert_ne!(got, mem);
    assert_eq!(c.channel.world.ids[&got.0].rights, Rights::READ);
    assert_eq!((length, dry_run), (12, Some(true)));
    assert_eq!(c.channel.world.attenuated, [got.0]);
    assert!(c.channel.world.dups.is_empty());

    // A memory object that lacks read, or isn't immutable.
    for id in [memory(Rights::WRITE, true), memory(rw, false), session()] {
        let cap = c.channel.world.make(id);
        let e = c
            .register(&OPTS, register_req(CapArg::Move(cap), None))
            .unwrap_err();
        assert_eq!(e.outcome, Outcome::Refused);
        match e.kind {
            ErrorKind::Rpc(RpcError::CapabilityRights(d)) => {
                assert_eq!((d.position, d.missing), (0, Rights::READ.bits()));
            }
            k => panic!("{k:?}"),
        }
    }
    assert_eq!(c.channel.server.calls, 1);
}

// ---- The interfaces of devices (C20b) ----------------------------------------------

/// A kernel object with these rights.
fn kernel_object(name: &'static str, rights: Rights) -> Identity<'static> {
    Identity {
        kind: Kind::Object(name),
        rights,
        immutable: false,
    }
}

/// A disk whose every write is lost: what the storage server (C22) calls.
#[derive(Default)]
struct Disk {
    buffer: Option<Cap>,
    dirty: bool,
    open: bool,
    /// What the disk says of its serial number. `None`: it doesn't answer.
    serial: Option<&'static [u8]>,
}

impl Serve for Disk {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        block::dispatch(self, req, resp)
    }
}

type BlockFail<'a> = Fail<'a, block::errors::Error<'a>>;

impl block::Server for Disk {
    type Cap = Cap;

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: block::methods::info::Request<'a>,
    ) -> Result<block::methods::info::Reply<'a>, BlockFail<'a>> {
        Ok(block::methods::info::Reply {
            sectors: 1 << 40,
            max_sectors: 512,
            read_only: false,
            open: self.open,
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: block::methods::open::Request<'a>,
    ) -> Result<block::methods::open::Reply<'a, CapArg<'a, Cap>>, BlockFail<'a>> {
        (self.dirty, self.open) = (false, true);
        Ok(block::methods::open::Reply {
            buffer: CapArg::Share(self.buffer.as_ref().unwrap()),
            size: 256 << 10,
            unknown_: u(),
        })
    }

    fn read<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: block::methods::read::Request<'a>,
    ) -> Result<block::methods::read::Reply<'a>, BlockFail<'a>> {
        if !req.offset.is_multiple_of(block::consts::SECTOR_SIZE) {
            return Err(Fail::app(block::errors::Error::OutOfRange(
                block::errors::detail::OutOfRange { unknown_: u() },
            )));
        }
        Ok(block::methods::read::Reply { unknown_: u() })
    }

    fn write<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: block::methods::write::Request<'a>,
    ) -> Result<block::methods::write::Reply<'a>, BlockFail<'a>> {
        self.dirty = true;
        Ok(block::methods::write::Reply { unknown_: u() })
    }

    fn flush<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: block::methods::flush::Request<'a>,
    ) -> Result<block::methods::flush::Reply<'a>, BlockFail<'a>> {
        if std::mem::take(&mut self.dirty) {
            return Err(Fail::app(block::errors::Error::DeviceFailed(
                block::errors::detail::DeviceFailed {
                    all: true,
                    unknown_: u(),
                },
            )));
        }
        Ok(block::methods::flush::Reply { unknown_: u() })
    }

    fn serial<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: block::methods::serial::Request<'a>,
    ) -> Result<block::methods::serial::Reply<'a>, BlockFail<'a>> {
        let serial = self.serial.ok_or_else(|| {
            Fail::app(block::errors::Error::DeviceFailed(
                block::errors::detail::DeviceFailed {
                    all: false,
                    unknown_: u(),
                },
            ))
        })?;
        Ok(block::methods::serial::Reply {
            serial: (!serial.is_empty()).then(|| Bytes::from(serial)),
            unknown_: u(),
        })
    }
}

#[test]
fn a_disks_client_gets_a_buffer_and_learns_what_is_in_doubt() {
    let mut c = block::Client {
        channel: Loop::new(Disk::default(), 0),
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let more = rw.union(Rights::GRANT);
    let buffer = c
        .channel
        .world
        .make(kernel_object("aspis.kernel.memory", more));
    c.channel.server.buffer = Some(buffer);
    let info = || block::methods::info::Request { unknown_: u() };
    let before = c.info(&OPTS, info()).unwrap();
    assert_eq!((before.sectors, before.max_sectors), (1 << 40, 512));
    assert!(!before.open);

    let channel::WithCaps { reply, mut caps } = c
        .open(&OPTS, block::methods::open::Request { unknown_: u() })
        .unwrap();
    assert_eq!(reply.size, 256 << 10);
    let got = caps.take(reply.buffer).unwrap();
    assert_eq!(c.channel.world.ids[&got.0].rights, rw);
    assert!(c.info(&OPTS, info()).unwrap().open);

    let read = |offset| block::methods::read::Request {
        sector: 1,
        sectors: 8,
        offset,
        unknown_: u(),
    };
    c.read(&OPTS, read(512)).unwrap();
    let e = c.read(&OPTS, read(100)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    let write = block::methods::write::Request {
        sector: 1,
        sectors: 8,
        offset: 0,
        unknown_: u(),
    };
    c.write(&OPTS, write).unwrap();
    let flush = || block::methods::flush::Request { unknown_: u() };
    let e = c.flush(&OPTS, flush()).unwrap_err();
    // It doesn't say that nothing ran.
    assert_ne!(e.outcome, Outcome::Refused);
    match e.kind {
        ErrorKind::App(block::errors::Error::DeviceFailed(d)) => assert!(d.all),
        k => panic!("{k:?}"),
    }
    c.flush(&OPTS, flush()).unwrap();
}

/// A serial number that couldn't be read is an error, and never the answer of
/// a disk that has none (C25 gives a node another identity by it).
#[test]
fn an_unread_serial_is_no_absent_one() {
    let mut c = block::Client {
        channel: Loop::new(Disk::default(), 0),
    };
    let ask = || block::methods::serial::Request { unknown_: u() };
    let e = c.serial(&OPTS, ask()).unwrap_err();
    assert!(matches!(
        e.kind,
        ErrorKind::App(block::errors::Error::DeviceFailed(_))
    ));
    c.channel.server.serial = Some(b"");
    assert_eq!(c.serial(&OPTS, ask()).unwrap().serial, None);
    c.channel.server.serial = Some(b"scratch");
    let serial = c.serial(&OPTS, ask()).unwrap().serial;
    assert_eq!(serial, Some(Bytes::from(&b"scratch"[..])));
}

/// The entropy service (C21), as a source sees it. It wants two submissions,
/// and stops a source that gives zeros.
#[derive(Default)]
struct Pool {
    wanted: Option<Cap>,
    got: Vec<Vec<u8>>,
}

impl Serve for Pool {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        source::dispatch(self, req, resp)
    }
}

type SourceFail<'a> = Fail<'a, source::errors::Error<'a>>;

impl source::Server for Pool {
    type Cap = Cap;

    fn submit<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: source::methods::submit::Request<'a>,
    ) -> Result<source::methods::submit::Reply<'a>, SourceFail<'a>> {
        let samples = req.samples.to_vec();
        if samples.iter().all(|&s| s == 0) {
            return Err(Fail::app(source::errors::Error::Stopped(
                source::errors::detail::Stopped { unknown_: u() },
            )));
        }
        if self.got.len() == 2 {
            return Err(Fail::app(source::errors::Error::NotWanted(
                source::errors::detail::NotWanted { unknown_: u() },
            )));
        }
        self.got.push(samples);
        Ok(source::methods::submit::Reply {
            more: self.got.len() < 2,
            unknown_: u(),
        })
    }

    fn demand<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: source::methods::demand::Request<'a>,
    ) -> Result<source::methods::demand::Reply<'a, CapArg<'a, Cap>>, SourceFail<'a>> {
        Ok(source::methods::demand::Reply {
            wanted: CapArg::Share(self.wanted.as_ref().unwrap()),
            unknown_: u(),
        })
    }
}

#[test]
fn a_source_waits_for_demand_and_submits() {
    let mut c = source::Client {
        channel: Loop::new(Pool::default(), 0),
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let wanted = c
        .channel
        .world
        .make(kernel_object("aspis.kernel.eventcount", rw));
    c.channel.server.wanted = Some(wanted);
    let channel::WithCaps { reply, mut caps } = c
        .demand(&OPTS, source::methods::demand::Request { unknown_: u() })
        .unwrap();
    // A source can wait on the eventcount, and can't advance it.
    let got = caps.take(reply.wanted).unwrap();
    assert_eq!(c.channel.world.ids[&got.0].rights, Rights::READ);

    let samples = [0x5a; source::consts::MAX_SAMPLES as usize];
    fn submit(samples: &[u8]) -> source::methods::submit::Request<'_> {
        source::methods::submit::Request {
            samples: Bytes::from(samples),
            unknown_: u(),
        }
    }
    // It goes on while the service wants more.
    assert!(c.submit(&OPTS, submit(&samples)).unwrap().more);
    assert!(!c.submit(&OPTS, submit(&samples[..64])).unwrap().more);
    assert_eq!(c.channel.server.got, [&samples[..], &samples[..64]]);
    let e = c.submit(&OPTS, submit(&samples)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(source::errors::Error::NotWanted(_))
    ));
    let e = c.submit(&OPTS, submit(&[0; 8])).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(source::errors::Error::Stopped(_))
    ));
    // The server caches the answer, so that a repeated call isn't a
    // submission of the same samples.
    let submit = &source::META.methods[0];
    assert_eq!(submit.name, "submit");
    assert!(!submit.idempotent && !submit.readonly);
}

/// The entropy service (C21), as a client sees it: before its gate opens,
/// and after.
#[derive(Default)]
struct Fount {
    open: bool,
    /// What `status` says of the only source.
    sources: Vec<entropy::types::Source<'static>>,
    /// The five eventcounts and the generation's page.
    points: Vec<Cap>,
}

impl Serve for Fount {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        entropy::dispatch(self, req, resp)
    }
}

type FountFail<'a> = Fail<'a, entropy::errors::Error<'a>>;

static OUTPUT: [u8; entropy::consts::MAX_OUTPUT as usize] = [0xc3; 512];

impl Fount {
    fn draw<'a>(&self, length: u32, waits_for: entropy::types::Waits) -> FountResult<'a> {
        if length == 0 || length > entropy::consts::MAX_OUTPUT {
            return Err(Fail::app(entropy::errors::Error::BadLength(
                entropy::errors::detail::BadLength {
                    largest: entropy::consts::MAX_OUTPUT,
                    unknown_: u(),
                },
            )));
        }
        if !self.open {
            return Err(not_yet(waits_for));
        }
        Ok(Bytes::from(&OUTPUT[..length as usize]))
    }
}

type FountResult<'a> = Result<Bytes<'a>, FountFail<'a>>;

fn not_yet<'a>(waits_for: entropy::types::Waits) -> FountFail<'a> {
    Fail::app(entropy::errors::Error::NotYet(
        entropy::errors::detail::NotYet {
            waits_for,
            unknown_: u(),
        },
    ))
}

impl entropy::Server for Fount {
    type Cap = Cap;

    fn generate<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: entropy::methods::generate::Request<'a>,
    ) -> Result<entropy::methods::generate::Reply<'a>, FountFail<'a>> {
        Ok(entropy::methods::generate::Reply {
            octets: self.draw(req.length, entropy::types::Waits::GATE)?,
            unknown_: u(),
        })
    }

    fn generate_pr<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: entropy::methods::generate_pr::Request<'a>,
    ) -> Result<entropy::methods::generate_pr::Reply<'a>, FountFail<'a>> {
        Ok(entropy::methods::generate_pr::Reply {
            octets: self.draw(req.length, entropy::types::Waits::PHYSICAL)?,
            unknown_: u(),
        })
    }

    fn instantiate_child<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: entropy::methods::instantiate_child::Request<'a>,
    ) -> Result<entropy::methods::instantiate_child::Reply<'a>, FountFail<'a>> {
        Ok(entropy::methods::instantiate_child::Reply {
            seed: self.draw(entropy::consts::SEED_LENGTH, entropy::types::Waits::GATE)?,
            generation: 7,
            unknown_: u(),
        })
    }

    fn status<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: entropy::methods::status::Request<'a>,
    ) -> Result<entropy::methods::status::Reply<'a>, FountFail<'a>> {
        self.sources = vec![entropy::types::Source {
            kind: entropy::types::SourceKind::VIRTIO_RNG,
            state: entropy::types::SourceState::HEALTHY,
            alarms: 1,
            credit: 64,
            unknown_: u(),
        }];
        Ok(entropy::methods::status::Reply {
            open: self.open,
            waits_for: (!self.open).then_some(entropy::types::Waits::GATE),
            credit: 64,
            physical: 64,
            sources: Seq::Slice(&self.sources),
            generation: 7,
            resumes: 0,
            new_machines: 0,
            detects_new_machine: false,
            unknown_: u(),
        })
    }

    fn wait_points<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: entropy::methods::wait_points::Request<'a>,
    ) -> Result<entropy::methods::wait_points::Reply<'a, CapArg<'a, Cap>>, FountFail<'a>> {
        Ok(entropy::methods::wait_points::Reply {
            gate: CapArg::Share(&self.points[0]),
            physical: CapArg::Share(&self.points[1]),
            reseeded: CapArg::Share(&self.points[2]),
            unknown_: u(),
        })
    }

    fn watch_points<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: entropy::methods::watch_points::Request<'a>,
    ) -> Result<entropy::methods::watch_points::Reply<'a, CapArg<'a, Cap>>, FountFail<'a>> {
        Ok(entropy::methods::watch_points::Reply {
            restore: CapArg::Share(&self.points[3]),
            generation: CapArg::Share(&self.points[4]),
            unknown_: u(),
        })
    }
}

#[test]
fn a_client_waits_for_the_gate_and_draws() {
    let mut c = entropy::Client {
        channel: Loop::new(Fount::default(), 0),
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let world = &mut c.channel.world;
    c.channel.server.points = [
        "aspis.kernel.eventcount",
        "aspis.kernel.eventcount",
        "aspis.kernel.eventcount",
        "aspis.kernel.eventcount",
        "aspis.kernel.memory",
    ]
    .map(|name| world.make(kernel_object(name, rw)))
    .into();

    // Every point can be read, and none can be advanced or written.
    let ask = entropy::methods::wait_points::Request { unknown_: u() };
    let channel::WithCaps { reply, mut caps } = c.wait_points(&OPTS, ask).unwrap();
    for slot in [reply.gate, reply.physical, reply.reseeded] {
        let got = caps.take(slot).unwrap();
        assert_eq!(c.channel.world.ids[&got.0].rights, Rights::READ);
    }
    let ask = entropy::methods::watch_points::Request { unknown_: u() };
    let channel::WithCaps { reply, mut caps } = c.watch_points(&OPTS, ask).unwrap();
    let got = [
        caps.take(reply.restore).unwrap(),
        caps.take(reply.generation).unwrap(),
    ];
    for got in got {
        assert_eq!(c.channel.world.ids[&got.0].rights, Rights::READ);
    }

    let generate = |length| entropy::methods::generate::Request {
        length,
        unknown_: u(),
    };
    let e = c.generate(&OPTS, generate(32)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    match e.kind {
        ErrorKind::App(entropy::errors::Error::NotYet(d)) => {
            assert_eq!(d.waits_for, entropy::types::Waits::GATE);
        }
        k => panic!("{k:?}"),
    }
    let status = || entropy::methods::status::Request { unknown_: u() };
    let s = c.status(&OPTS, status()).unwrap();
    assert_eq!(s.waits_for, Some(entropy::types::Waits::GATE));

    c.channel.server.open = true;
    let s = c.status(&OPTS, status()).unwrap();
    assert_eq!((s.open, s.waits_for), (true, None));
    let sources: Vec<_> = s.sources.iter().map(|s| (s.kind, s.alarms)).collect();
    assert_eq!(sources, [(entropy::types::SourceKind::VIRTIO_RNG, 1)]);
    for length in [1, entropy::consts::MAX_OUTPUT] {
        let r = c.generate(&OPTS, generate(length)).unwrap();
        assert_eq!(r.octets, Bytes::from(&OUTPUT[..length as usize]));
    }
    for length in [0, entropy::consts::MAX_OUTPUT + 1] {
        let e = c.generate(&OPTS, generate(length)).unwrap_err();
        assert!(matches!(
            e.kind,
            ErrorKind::App(entropy::errors::Error::BadLength(d)) if d.largest == 512
        ));
    }
    let ask = entropy::methods::instantiate_child::Request { unknown_: u() };
    let r = c.instantiate_child(&OPTS, ask).unwrap();
    assert_eq!((r.seed.to_vec().len(), r.generation), (48, 7));

    // No server keeps an answer with a secret in it, and only the clients
    // that make long-lived keys can use up the physical entropy.
    let m = &entropy::META;
    assert!(m.methods.iter().all(|x| x.idempotent));
    let group = |g| -> Vec<&str> { m.group(g, m.minor).unwrap().map(|x| x.name).collect() };
    assert_eq!(group("keys"), ["generate_pr"]);
    assert_eq!(group("draw").len(), 5);
}

/// A display driver on the firmware's framebuffer (C24).
#[derive(Default)]
struct Screen {
    claimed: bool,
    buffers: Vec<(CapIn<Cap>, u32)>,
    damage: Vec<display::types::Rect>,
}

impl Serve for Screen {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        display::dispatch(self, req, resp)
    }
}

type DisplayFail<'a> = Fail<'a, display::errors::Error<'a>>;

fn not_supported<'a>() -> DisplayFail<'a> {
    Fail::app(display::errors::Error::NotSupported(
        display::errors::detail::NotSupported { unknown_: u() },
    ))
}

impl display::Server for Screen {
    type Cap = Cap;

    fn outputs<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: display::methods::outputs::Request<'a>,
    ) -> Result<display::methods::outputs::Reply<'a>, DisplayFail<'a>> {
        Ok(display::methods::outputs::Reply {
            outputs: Seq::Slice(&[]),
            unknown_: u(),
        })
    }

    fn claim<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: display::methods::claim::Request<'a>,
    ) -> Result<display::methods::claim::Reply<'a>, DisplayFail<'a>> {
        let first = !std::mem::replace(&mut self.claimed, true);
        Ok(display::methods::claim::Reply {
            console: first.then(|| display::types::Console {
                position: 4096,
                line: 1,
                rows: 37,
                columns: 100,
                first_row: 7,
                cursor_row: 36,
                cursor_column: 0,
                cell_width: 8,
                cell_height: 16,
                level: 4,
                unknown_: u(),
            }),
            unknown_: u(),
        })
    }

    fn import_buffer<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        req: display::methods::import_buffer::Request<'a>,
    ) -> Result<display::methods::import_buffer::Reply<'a>, DisplayFail<'a>> {
        if !self.claimed {
            return Err(Fail::app(display::errors::Error::NotClaimed(
                display::errors::detail::NotClaimed { unknown_: u() },
            )));
        }
        let memory = cx.cap(req.memory).cloned().unwrap();
        self.buffers.push((memory, req.stride));
        Ok(display::methods::import_buffer::Reply {
            buffer: self.buffers.len() as u32,
            unknown_: u(),
        })
    }

    fn drop_buffer<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: display::methods::drop_buffer::Request<'a>,
    ) -> Result<display::methods::drop_buffer::Reply<'a>, DisplayFail<'a>> {
        Err(not_supported())
    }

    fn present<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: display::methods::present::Request<'a>,
    ) -> Result<display::methods::present::Reply<'a>, DisplayFail<'a>> {
        self.damage = req.damage.iter().collect();
        if req.buffer == 0 || req.buffer as usize > self.buffers.len() {
            return Err(Fail::app(display::errors::Error::BufferLost(
                display::errors::detail::BufferLost { unknown_: u() },
            )));
        }
        Ok(display::methods::present::Reply {
            frame: 1,
            unknown_: u(),
        })
    }

    fn points<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: display::methods::points::Request<'a>,
    ) -> Result<display::methods::points::Reply<'a, CapArg<'a, Cap>>, DisplayFail<'a>> {
        Err(not_supported())
    }

    fn set_mode<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: display::methods::set_mode::Request<'a>,
    ) -> Result<display::methods::set_mode::Reply<'a>, DisplayFail<'a>> {
        Err(not_supported())
    }

    fn flip<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: display::methods::flip::Request<'a>,
    ) -> Result<display::methods::flip::Reply<'a>, DisplayFail<'a>> {
        Err(not_supported())
    }
}

#[test]
fn a_displays_client_claims_imports_and_presents() {
    let mut c = display::Client {
        channel: Loop::new(Screen::default(), 0),
    };
    // The driver gets the memory to read, and never to write (ADR 0080,
    // rule 2).
    let rw = Rights::READ.union(Rights::WRITE);
    let memory = c
        .channel
        .world
        .make(kernel_object("aspis.kernel.memory", rw));
    let import = || display::methods::import_buffer::Request {
        memory: CapArg::Share(&memory),
        format: display::types::PixelFormat::BGRX8888,
        width: 800,
        height: 600,
        stride: 3200,
        unknown_: u(),
    };
    // An import needs a claim.
    let e = c.import_buffer(&OPTS, import()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(display::errors::Error::NotClaimed(_))
    ));

    let claim = || display::methods::claim::Request {
        output: 0,
        unknown_: u(),
    };
    let console = c.claim(&OPTS, claim()).unwrap().console.unwrap();
    assert_eq!((console.position, console.cursor_row), (4096, 36));
    assert_eq!(console.first_row, 7);
    assert_eq!(c.claim(&OPTS, claim()).unwrap().console, None);

    let buffer = c.import_buffer(&OPTS, import()).unwrap().buffer;
    let CapIn::Slot(got) = c.channel.server.buffers[0].0.clone() else {
        panic!("the driver's own");
    };
    assert_eq!(c.channel.world.ids[&got.0].rights, Rights::READ);

    let damage = [display::types::Rect {
        x: 8,
        y: 16,
        width: 80,
        height: 16,
    }];
    let present = |buffer| display::methods::present::Request {
        output: 0,
        buffer,
        damage: Seq::Slice(&damage),
        unknown_: u(),
    };
    assert_eq!(c.present(&OPTS, present(buffer)).unwrap().frame, 1);
    assert_eq!(c.channel.server.damage, damage);
    // A frame that couldn't be read whole may be drawn in part, so it isn't
    // a refusal.
    let e = c.present(&OPTS, present(buffer + 1)).unwrap_err();
    assert_ne!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(display::errors::Error::BufferLost(_))
    ));

    let flip = display::methods::flip::Request {
        output: 0,
        buffer,
        unknown_: u(),
    };
    let e = c.flip(&OPTS, flip).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(display::errors::Error::NotSupported(_))
    ));
}

/// A client that may only read has a group for it, on a disk and on a PCIe
/// function; and every method of these interfaces is in a group.
#[test]
fn device_interfaces_have_a_reading_group() {
    let group = |m: &InterfaceMeta, g: &str| -> Vec<&str> {
        m.group(g, m.minor).unwrap().map(|x| x.name).collect()
    };
    assert_eq!(
        group(&block::META, "read"),
        ["info", "open", "read", "serial"]
    );
    assert_eq!(group(&pci::META, "read"), ["info", "read_config"]);
    for m in [
        &block::META,
        &device_authority::META,
        &devices::META,
        &display::META,
        &entropy::META,
        &link::META,
        &pci::META,
        &source::META,
        &watchdog::META,
    ] {
        assert!(m.local, "{}", m.name);
        for x in m.methods {
            assert!(!x.groups.is_empty(), "{} {}", m.name, x.name);
            // A server that takes no spilled body serves them.
            let spills = x.request.may_spill || x.reply.is_some_and(|r| r.may_spill);
            assert!(!spills, "{} {}", m.name, x.name);
        }
    }
}

// ---- The kinds fixture ------------------------------------------------------------

#[derive(Default)]
struct Kinds {
    calls: u32,
    held: Option<Cap>,
    gave: Vec<Vec<CapIn<Cap>>>,
}

impl Serve for Kinds {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        kinds::dispatch(self, req, resp)
    }
}

fn thing<'a>() -> kinds::types::Thing<'a> {
    kinds::types::Thing {
        key: 1,
        count: 2,
        tags: Seq::Slice(&[]),
        blob: None,
        nested: None,
        pt: None,
        secret: None,
        extra: None,
        more: None,
        unknown_: u(),
    }
}

fn point<'a>() -> kinds::types::Point<'a> {
    kinds::types::Point {
        x: 1,
        y: -1,
        unknown_: u(),
    }
}

type KFail<'a> = Fail<'a, kinds::errors::Error<'a>>;

impl kinds::Server for Kinds {
    type Cap = Cap;

    fn get<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: kinds::methods::get::Request<'a>,
    ) -> Result<kinds::methods::get::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        Ok(kinds::methods::get::Reply {
            result: thing(),
            unknown_: u(),
        })
    }

    fn put<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: kinds::methods::put::Request<'a>,
    ) -> Result<kinds::methods::put::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        Ok(kinds::methods::put::Reply {
            ok: true,
            at: Some(3),
            unknown_: u(),
        })
    }

    fn tail<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: kinds::methods::tail::Request<'a>,
    ) -> Result<Opened<kinds::methods::tail::Reply<'a>>, KFail<'a>> {
        self.calls += 1;
        Ok(Opened {
            id: 1,
            start: 0,
            reply: kinds::methods::tail::Reply { unknown_: u() },
        })
    }

    fn give<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        _: kinds::methods::give::Request<'a>,
    ) -> Result<kinds::methods::give::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        self.gave.push(cx.caps.to_vec());
        Ok(kinds::methods::give::Reply {
            result: cx.caps.len() as u8,
            unknown_: u(),
        })
    }

    fn big<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: kinds::methods::big::Request<'a>,
    ) -> Result<kinds::methods::big::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        Ok(kinds::methods::big::Reply {
            n: req.data.len() as u32,
            unknown_: u(),
        })
    }

    fn notify<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: kinds::methods::notify::Request<'a>,
    ) -> Result<kinds::methods::notify::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        Ok(kinds::methods::notify::Reply { unknown_: u() })
    }

    fn later_op<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: kinds::methods::later_op::Request<'a>,
    ) -> Result<kinds::methods::later_op::Reply<'a, CapArg<'a, Cap>>, KFail<'a>> {
        self.calls += 1;
        Ok(kinds::methods::later_op::Reply {
            result: kinds::types::Later {
                a: req.x.a + 1,
                b: point(),
                r#type: 9,
                c: self.held.as_ref().map(CapArg::Share),
                unknown_: u(),
            },
            unknown_: u(),
        })
    }

    fn newest<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: kinds::methods::newest::Request<'a>,
    ) -> Result<kinds::methods::newest::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        Err(Fail::app(kinds::errors::Error::Busy(
            kinds::errors::detail::Busy { unknown_: u() },
        )))
    }

    /// Answers `total` 0, which no encoder writes, when asked for n = 1.
    fn count<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: kinds::methods::count::Request<'a>,
    ) -> Result<kinds::methods::count::Reply<'a>, KFail<'a>> {
        self.calls += 1;
        let n = u32::from(req.n);
        Ok(kinds::methods::count::Reply {
            ids: kinds::types::Ids {
                first: u64::from(req.c.a),
                more: None,
                unknown_: u(),
            },
            total: Some(if n == 1 { 0 } else { n }),
            unknown_: u(),
        })
    }
}

fn give_req<'a>(
    a: CapArg<'a, Cap>,
    b: Option<CapArg<'a, Cap>>,
    c: CapArg<'a, Cap>,
) -> kinds::methods::give::Request<'a, CapArg<'a, Cap>> {
    kinds::methods::give::Request {
        a,
        b,
        c,
        unknown_: u(),
    }
}

#[test]
fn session_capabilities_are_moved_or_shared() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 2),
    };
    let w = &mut c.channel.world;
    let (s1, s2) = (w.make(session()), w.make(session()));
    let mem = w.make(memory(Rights::READ, true));
    let n = c
        .give(
            &OPTS,
            give_req(
                CapArg::Move(s1.clone()),
                Some(CapArg::Share(&s2)),
                CapArg::Share(&mem),
            ),
        )
        .unwrap()
        .result;
    assert_eq!(n, 3);
    let world = &c.channel.world;
    // One dup, for the shared session; the memory object attenuated.
    assert_eq!(world.dups.len(), 1);
    assert_eq!(world.attenuated.len(), 1);
    // The list is in encoding order: the head's a and c, then the tail's b.
    let got = &c.channel.server.gave[0];
    let slot = |n| CapIn::Slot(Cap(n));
    assert_eq!(got[0], CapIn::Slot(s1.clone()));
    assert_eq!(got[1], slot(world.attenuated[0]));
    assert_eq!(got[2], slot(world.dups[0]));
    // The optional one absent: two in the list.
    let n = c
        .give(
            &OPTS,
            give_req(CapArg::Move(s1.clone()), None, CapArg::Share(&mem)),
        )
        .unwrap()
        .result;
    assert_eq!(n, 2);
    assert!(c.channel.world.closed.is_empty());
}

#[test]
fn a_dupd_badge_is_closed_when_the_call_is_unreachable() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 2),
    };
    let w = &mut c.channel.world;
    let (s1, s2) = (w.make(session()), w.make(session()));
    let mem = w.make(memory(Rights::READ, true));
    c.channel.fail = Some(unreachable());
    let e = c
        .give(
            &OPTS,
            give_req(
                CapArg::Move(s1.clone()),
                Some(CapArg::Share(&s2)),
                CapArg::Share(&mem),
            ),
        )
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Unreachable);
    // A retry may still send it, so it is closed only once the client gives
    // the call up, as another call does.
    assert!(c.channel.world.closed.is_empty());
    let given_up = c.channel.world.dups.clone();
    // Indeterminate: it may have arrived, so it is left until its session
    // ends.
    c.channel.fail = Some(indeterminate());
    let e = c
        .give(
            &OPTS,
            give_req(
                CapArg::Move(s1),
                Some(CapArg::Share(&s2)),
                CapArg::Share(&mem),
            ),
        )
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    assert_eq!(c.channel.world.dups.len(), 2);
    assert_eq!(c.channel.world.closed, given_up);
    assert_eq!(c.channel.server.calls, 0);
    // Refused, and given up: nothing ran, so nobody else has the badge.
    let overloaded = Refusal::Overloaded { retry_after: None };
    c.channel.canned = Some(envelope_of(Outcome::Refused, &overloaded.error()));
    let share = |c: &mut kinds::Client<Loop<Kinds>>| {
        let a = CapArg::Share(&s2);
        let req = give_req(a, None, CapArg::Share(&mem));
        c.give(&OPTS, req).ok().map(|r| r.result)
    };
    assert_eq!(share(&mut c), None);
    assert_eq!(c.channel.world.closed, given_up);
    assert_eq!(share(&mut c), Some(2));
    let world = &c.channel.world;
    assert_eq!(world.dups.len(), 4);
    // The indeterminate one's badge stays, and so does the one that arrived.
    assert_eq!(world.closed, [given_up[0], world.dups[2]]);
}

/// A retry sends what the first send did. The stub makes no second badge,
/// and closes none.
#[test]
fn a_retry_sends_the_first_sends_capabilities() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 2),
    };
    let w = &mut c.channel.world;
    let s = w.make(session());
    let mem = w.make(memory(Rights::READ, true));
    let req = || give_req(CapArg::Share(&s), None, CapArg::Share(&mem));
    c.channel.fail = Some(unreachable());
    let sent = c.give(&OPTS, req()).unwrap_err().sent.unwrap();
    c.channel.fail = Some(unreachable());
    c.give(&CallOptions::again(sent), req()).unwrap_err();
    let n = c.give(&CallOptions::again(sent), req()).unwrap().result;
    assert_eq!(n, 2);
    let world = &c.channel.world;
    assert_eq!((world.dups.len(), world.attenuated.len()), (1, 1));
    assert!(world.closed.is_empty());
    assert_eq!(
        c.channel.sent,
        [[Cap(world.dups[0]), Cap(world.attenuated[0])]]
    );

    // Once another call came between, the channel has them no more, and a
    // retry that names them never leaves.
    c.channel.fail = Some(unreachable());
    let sent = c.give(&OPTS, req()).unwrap_err().sent.unwrap();
    c.give(&OPTS, req()).unwrap();
    let e = c.give(&CallOptions::again(sent), req()).unwrap_err();
    assert_eq!((e.outcome, e.sent), (Outcome::Refused, Some(sent)));
    assert_eq!(c.channel.server.calls, 2);
}

/// An answer to another method, or octets that are no answer: the method
/// may have run, and its ID is never sent again.
#[test]
fn a_crossed_answer_spends_the_id() {
    let mut c = binder();
    for again in [false, true] {
        let mut opts = OPTS;
        if again {
            c.channel.fail = Some(unreachable());
            let e = c.count(&OPTS, count_req()).unwrap_err();
            opts = CallOptions::again(e.sent.unwrap());
        }
        c.channel.crossed = true;
        let e = c.count(&opts, count_req()).unwrap_err();
        assert_eq!((e.outcome, e.sent), (Outcome::Indeterminate, None));
        assert!(matches!(e.rpc(), Some(RpcError::Malformed(_))));
        // The same for a method whose reply may hold a capability.
        c.channel.crossed = true;
        let e = c.open(&OPTS, open_req()).unwrap_err();
        assert_eq!((e.outcome, e.sent), (Outcome::Indeterminate, None));
        assert!(matches!(e.rpc(), Some(RpcError::Malformed(_))));
    }
}

#[test]
fn a_reply_carries_capabilities() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 1),
    };
    let held = c.channel.world.make(session());
    c.channel.server.held = Some(held);
    let x = kinds::types::Later {
        a: 4,
        b: point(),
        r#type: 0,
        c: None,
        unknown_: u(),
    };
    let channel::WithCaps { reply, mut caps } = c
        .later_op(
            &OPTS,
            kinds::methods::later_op::Request { x, unknown_: u() },
        )
        .unwrap();
    assert_eq!(reply.result.a, 5);
    assert_eq!(reply.result.r#type, 9);
    assert_eq!(reply.result.c, Some(CapRef(0)));
    // The caller has it, once.
    let got = caps.take(CapRef(0)).unwrap();
    assert_eq!(caps.take(CapRef(0)), None);
    assert_eq!(caps.take(CapRef(3)), None);
    // The server shared its capability: a dup went in the reply, and the
    // channel keeps nothing of it.
    assert_eq!(c.channel.world.dups, [got.0]);
    assert!(c.channel.reply_caps.is_empty());
}

#[test]
fn the_stub_refuses_what_is_too_new_without_sending() {
    // A method newer than the session.
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 0),
    };
    let x = kinds::types::Later {
        a: 1,
        b: point(),
        r#type: 0,
        c: None,
        unknown_: u(),
    };
    let e = c
        .later_op(
            &OPTS,
            kinds::methods::later_op::Request { x, unknown_: u() },
        )
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(e.raw.is_none());
    match e.kind {
        ErrorKind::Rpc(RpcError::NoSuchMethod(d)) => {
            assert_eq!((d.method, d.session_minor, d.since_minor), (8, 0, Some(1)));
        }
        k => panic!("{k:?}"),
    }
    // A union arm newer than the session.
    let put = kinds::methods::put::Request {
        item: thing(),
        shape: kinds::types::Shape::Circle(3),
        ev: kinds::types::Event::Moved(kinds::types::Pair { a: 1, b: 2 }),
        unknown_: u(),
    };
    let e = c.put(&OPTS, put.clone()).unwrap_err();
    match e.kind {
        ErrorKind::Rpc(RpcError::ValueTooNew(d)) => assert_eq!(d.since_minor, 1),
        k => panic!("{k:?}"),
    }
    // An enum value and a flag bit newer than the session.
    let tail = kinds::methods::tail::Request {
        after: None,
        lvl: Some(kinds::types::Level::TOP),
        unknown_: u(),
    };
    assert!(matches!(
        c.tail(&OPTS, tail).unwrap_err().kind,
        ErrorKind::Rpc(RpcError::ValueTooNew(_))
    ));
    // A field newer than the session.
    let get = kinds::methods::get::Request {
        key: 1,
        secret: None,
        unknown_: u(),
    };
    c.get(&OPTS, get).unwrap();
    let put11 = kinds::methods::put::Request {
        item: kinds::types::Thing {
            extra: Some(5),
            ..thing()
        },
        ev: kinds::types::Event::Deleted([0; 32]),
        ..put
    };
    match c.put(&OPTS, put11.clone()).unwrap_err().kind {
        ErrorKind::Rpc(RpcError::FieldTooNew(d)) => {
            assert_eq!(d.tags.iter().collect::<Vec<_>>(), [8]);
        }
        k => panic!("{k:?}"),
    }
    assert_eq!(c.channel.server.calls, 1);
    assert_eq!(c.channel.sent.len(), 1);
    // At 1.1 it goes.
    c.channel.session.minor = 1;
    assert!(c.put(&OPTS, put11).unwrap().ok);
}

/// A request encoded with no checks, as a client of a newer minor would.
fn raw_body(f: impl Fn(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    encode_body(&mut |w| f(w))
}

#[test]
fn the_dispatcher_refuses_before_dispatch() {
    let mut l = Loop::new(Kinds::default(), 0);
    let ns = |since| rpcd::NoSuchMethod {
        method: 0,
        session_minor: 0,
        since_minor: since,
        unknown_: u(),
    };
    // An unknown method, and one newer than the session.
    match l.refusal(99, &[0, 0, 0, 0], vec![]) {
        RpcError::NoSuchMethod(d) => assert_eq!(
            d,
            rpcd::NoSuchMethod {
                method: 99,
                ..ns(None)
            }
        ),
        e => panic!("{e:?}"),
    }
    match l.refusal(8, &[0, 0, 0, 0], vec![]) {
        RpcError::NoSuchMethod(d) => assert_eq!(
            d,
            rpcd::NoSuchMethod {
                method: 8,
                ..ns(Some(1))
            }
        ),
        e => panic!("{e:?}"),
    }
    // A field newer than the session: thing's extra, tag 8.
    let item = kinds::types::Thing {
        extra: Some(5),
        ..thing()
    };
    let put = |item: kinds::types::Thing<'static>, ev| kinds::methods::put::Request {
        item,
        shape: kinds::types::Shape::Circle(3),
        ev,
        unknown_: u(),
    };
    let body = raw_body(|w| {
        put(item.clone(), kinds::types::Event::Deleted([0; 32])).encode(w, &EncodeCx::ANY)
    });
    match l.refusal(2, &body, vec![]) {
        RpcError::FieldTooNew(d) => assert_eq!(d.tags.iter().collect::<Vec<_>>(), [8]),
        e => panic!("{e:?}"),
    }
    // A union arm newer than the session.
    let moved = kinds::types::Event::Moved(kinds::types::Pair { a: 1, b: 2 });
    let body = raw_body(|w| put(thing(), moved.clone()).encode(w, &EncodeCx::ANY));
    match l.refusal(2, &body, vec![]) {
        RpcError::ValueTooNew(d) => assert_eq!(d.since_minor, 1),
        e => panic!("{e:?}"),
    }
    // A malformed body.
    assert!(matches!(
        l.refusal(1, &[1, 2, 3], vec![]),
        RpcError::Malformed(_)
    ));
    // A local method on a remote session.
    l.session.remote = true;
    assert!(matches!(l.refusal(6, &[], vec![]), RpcError::LocalOnly(_)));
    assert_eq!(l.server.calls, 0);
    // An open type's value that no minor declares isn't refused: it is the
    // implementation's to handle.
    l.session = SessionState {
        minor: 0,
        remote: false,
    };
    let unknown_arm = kinds::types::Event::Unknown_ {
        tag: 40,
        octets: Bytes::Borrowed(&[1, 2]),
    };
    let body = raw_body(|w| put(thing(), unknown_arm.clone()).encode(w, &EncodeCx::ANY));
    l.deliver(2, &body, vec![]);
    assert_eq!(l.answer, Some(Answer::Reply));
    assert_eq!(l.server.calls, 1);
}

#[test]
fn an_application_error_and_its_disposition() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 2),
    };
    let req = kinds::methods::newest::Request {
        m: kinds::types::Mode::Auto,
        f: kinds::types::Perms::READ | kinds::types::Perms::EXEC,
        w: kinds::types::Wide::HIGH,
        unknown_: u(),
    };
    let e = c.newest(&OPTS, req).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert_eq!(e.disposition, Disposition::LATER);
    assert!(matches!(e.app(), Some(kinds::errors::Error::Busy(_))));
}

/// A `[nonzero]` field is never 0 on the wire: the stub refuses to send
/// it, the dispatcher refuses a request that holds it, and a reply that
/// would hold it becomes `internal` (docs/design/call-language.md,
/// "Attributes").
#[test]
fn nonzero_fields_are_never_0() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 2),
    };
    let req = |a: u32, b: Option<i16>, n: u16| kinds::methods::count::Request {
        c: kinds::types::Counts { a, b },
        n,
        unknown_: u(),
    };
    let r = c.count(&OPTS, req(7, Some(-1), 3)).unwrap();
    assert_eq!((r.ids.first, r.total), (7, Some(3)));
    // 0 in a parameter, in a closed struct's field and in its optional
    // field: refused without sending.
    for bad in [req(7, None, 0), req(0, None, 3), req(7, Some(0), 3)] {
        let e = c.count(&OPTS, bad).unwrap_err();
        assert_eq!(e.outcome, Outcome::Refused);
        assert!(e.raw.is_none());
        assert!(
            matches!(e.kind, ErrorKind::Rpc(RpcError::Malformed(_))),
            "{:?}",
            e.kind
        );
    }
    assert_eq!(c.channel.server.calls, 1);
    // A reply that would hold 0: the method ran, and failed.
    let e = c.count(&OPTS, req(7, None, 1)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Failed);
    assert!(
        matches!(e.kind, ErrorKind::Rpc(RpcError::Internal(_))),
        "{:?}",
        e.kind
    );
    assert_eq!(c.channel.server.calls, 2);
    // A request that holds 0, as no stub sends it: counts { a: 1, b: None
    // }, then n = 0, then an empty tail.
    let mut l = Loop::new(Kinds::default(), 2);
    let body = [0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(
        l.refusal(10, &body, vec![]),
        RpcError::Malformed(_)
    ));
    let body = [0, 0, 0, 1, 0, 0, 3, 0, 0, 0, 0];
    l.deliver(10, &body, vec![]);
    assert_eq!(l.answer, Some(Answer::Reply));
    assert_eq!(l.server.calls, 1);
}

// ---- An interface the kernel calls -------------------------------------------------

#[derive(Default)]
struct Pager {
    requests: Vec<(u64, u32, Option<pager::types::Access>, u32)>,
    /// Each unknown request's badge and method.
    unknown: Vec<(u64, u16)>,
}

impl Serve for Pager {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        pager::dispatch(self, req, resp)
    }
}

impl pager::Server for Pager {
    type Cap = Cap;

    fn page_request<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: pager::methods::page_request::Request<'a>,
    ) {
        self.requests
            .push((req.offset, req.length, req.access, req.unknown_.count()));
    }

    fn query<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: pager::methods::query::Request<'a>,
    ) -> Option<pager::methods::query::Reply<'a>> {
        (req.key != 0).then(|| pager::methods::query::Reply {
            result: req.key * 2,
            unknown_: u(),
        })
    }

    fn unknown_(&mut self, cx: &Ctx<'_, Cap>, method: u16, _: &[u8]) {
        self.unknown.push((cx.badge, method));
    }
}

#[test]
fn the_kernels_requests_are_never_refused() {
    let mut c = pager::Client {
        channel: Loop::new(Pager::default(), 0),
    };
    // One-way: delivered, never answered.
    c.page_request(
        &OPTS,
        pager::methods::page_request::Request {
            offset: 4096,
            length: 8192,
            access: Some(pager::types::Access::WRITE),
            unknown_: u(),
        },
    )
    .unwrap();
    assert_eq!(
        c.channel.server.requests,
        [(4096, 8192, Some(pager::types::Access::WRITE), 0)]
    );
    // An enum value no minor declares, and a later minor's field (tag 7):
    // read tolerantly, and handed on.
    let body = raw_body(|w| {
        w.u64(0)?;
        w.u32(1)?;
        // The tail: two fields.
        w.u32(2)?;
        w.u16(3)?;
        w.octets(&[9])?;
        w.u16(7)?;
        w.octets(&[1, 2])
    });
    c.channel.deliver(1, &body, vec![]);
    assert_eq!(c.channel.answer, None);
    assert_eq!(
        c.channel.server.requests[1],
        (0, 1, Some(pager::types::Access(9)), 1)
    );
    // An unknown method, and one that doesn't decode: handed on with the
    // badge, which names the faulting thread or memory object.
    c.channel.badge = 0x7ead;
    c.channel.deliver(40, &[], vec![]);
    c.channel.deliver(2, &[1], vec![]);
    assert_eq!(c.channel.server.unknown, [(0x7ead, 40), (0x7ead, 2)]);
    assert_eq!(c.channel.answer, None);
    // A two-way call is answered, or left unanswered on purpose: no error
    // reply, which would resume a faulting thread.
    let ask = |key| pager::methods::query::Request { key, unknown_: u() };
    assert_eq!(c.query(&OPTS, ask(21)).unwrap().result, 42);
    let e = c.query(&OPTS, ask(0)).unwrap_err();
    assert!(matches!(
        e.kind,
        ErrorKind::Rpc(RpcError::DeadlinePassed(_))
    ));
    assert!(e.raw.is_none());
    assert_eq!(c.channel.answer, None);
}

#[test]
fn metadata_records_locality_rights_and_capabilities() {
    let m = &kinds::META;
    assert!(m.session_rights.contains(Rights::GRANT));
    let give = m.method(4).unwrap();
    assert_eq!(give.request.caps, 3);
    assert!(!give.local);
    let big = m.method(5).unwrap();
    assert!(big.request.may_spill);
    assert_eq!(big.request.caps, 2);
    let notify = m.method(6).unwrap();
    assert!(notify.local);
    let tail = m.method(3).unwrap();
    assert_eq!(tail.stream.unwrap().kind, idl_rt::meta::StreamKind::Lossy);
    assert_eq!(m.method(8).unwrap().since, 1);
    assert!(pager::META.kernel_called);
    // register carries a capability, so sessions need grant.
    assert!(catalog::META.session_rights.contains(Rights::GRANT));
    assert!(!pager::META.session_rights.contains(Rights::GRANT));
    // No request of the binder carries one, but one may spill.
    let open = binder::META.method(1).unwrap();
    assert!(open.request.may_spill);
    assert!(binder::META.methods.iter().all(|m| m.request.caps == 0));
    assert!(binder::META.session_rights.contains(Rights::GRANT));
}

/// What a bind expands its action groups to (ADR 0072, rule 3).
#[test]
fn an_action_group_covers_its_methods_at_the_sessions_minor() {
    let m = &binder::META;
    assert_eq!(m.groups, ["sessions", "notes"]);
    let group =
        |g, minor| -> Option<Vec<u16>> { Some(m.group(g, minor)?.map(|x| x.number).collect()) };
    // One method is in both.
    assert_eq!(group("sessions", 0).unwrap(), [1, 5]);
    assert_eq!(group("notes", 0).unwrap(), [2, 4, 5]);
    assert_eq!(group("note", 0), None);
    // "All" also covers the method in no group.
    let all = m.methods_at(0).map(|x| x.number).collect::<Vec<_>>();
    assert_eq!(all, [1, 2, 3, 4, 5]);
    // A later minor's methods aren't in an older session's.
    assert!(kinds::META.methods_at(0).count() < kinds::META.methods_at(1).count());
    // A declared group with no method at the older minor is empty, not
    // unknown.
    assert_eq!(kinds::META.group("extra", 0).unwrap().count(), 0);
    assert_eq!(kinds::META.group("extra", 1).unwrap().count(), 1);
    assert!(base::META.groups.is_empty());
}

// ---- Sessions named at run time, retries and the runtime's refusals --------

/// Gives out sessions it holds, and remembers what each request said.
#[derive(Default)]
struct Binder {
    held: Option<Cap>,
    seen: Vec<([u8; 16], Option<u64>)>,
    /// The next `count` fails with this cause.
    cause: Option<Vec<u8>>,
}

impl Serve for Binder {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        binder::dispatch(self, req, resp)
    }
}

type BFail<'a> = Fail<'a, binder::errors::Error<'a>>;

impl binder::Server for Binder {
    type Cap = Cap;

    fn open<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        _: binder::methods::open::Request<'a>,
    ) -> Result<binder::methods::open::Reply<'a, CapArg<'a, Cap>>, BFail<'a>> {
        self.seen.push((cx.request_id, cx.deadline));
        Ok(binder::methods::open::Reply {
            session: CapArg::Move(self.held.clone().unwrap()),
            minor: 3,
            unknown_: u(),
        })
    }

    fn count<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        _: binder::methods::count::Request<'a>,
    ) -> Result<binder::methods::count::Reply<'a>, BFail<'a>> {
        self.seen.push((cx.request_id, cx.deadline));
        if self.cause.is_some() {
            return Err(Fail {
                cause: self.cause.as_deref(),
                ..Fail::rpc(RpcError::NoMemory(rpcd::NoMemory { unknown_: u() })).after(5)
            });
        }
        Ok(binder::methods::count::Reply {
            result: self.seen.len() as u32,
            unknown_: u(),
        })
    }

    fn forget<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: binder::methods::forget::Request<'a>,
    ) -> Result<binder::methods::forget::Reply<'a>, BFail<'a>> {
        Ok(binder::methods::forget::Reply { unknown_: u() })
    }

    fn follow<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: binder::methods::follow::Request<'a>,
    ) -> Result<Opened<binder::methods::follow::Reply<'a, CapArg<'a, Cap>>>, BFail<'a>> {
        Ok(Opened {
            id: 4,
            start: 9,
            reply: binder::methods::follow::Reply {
                session: CapArg::Move(self.held.clone().unwrap()),
                unknown_: u(),
            },
        })
    }

    fn last<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: binder::methods::last::Request<'a>,
    ) -> Result<binder::methods::last::Reply<'a, CapArg<'a, Cap>>, BFail<'a>> {
        Ok(binder::methods::last::Reply {
            session: self.held.clone().map(CapArg::Move),
            unknown_: u(),
        })
    }
}

fn binder() -> binder::Client<Loop<Binder>> {
    binder::Client {
        channel: Loop::new(Binder::default(), 0),
    }
}

fn open_req<'a>() -> binder::methods::open::Request<'a> {
    binder::methods::open::Request {
        interface: kinds::ID,
        proof: None,
        unknown_: u(),
    }
}

fn count_req<'a>() -> binder::methods::count::Request<'a> {
    binder::methods::count::Request { unknown_: u() }
}

fn with_rights(rights: Rights) -> Identity<'static> {
    Identity {
        kind: Kind::Endpoint,
        rights,
        immutable: false,
    }
}

#[test]
fn a_session_named_at_run_time_is_checked_by_its_interfaces_metadata() {
    let floor = Rights::WRITE.union(Rights::GRANT_REPLY);
    let full = floor.union(Rights::GRANT);
    // What the held capability is, the interface asked for, and what it
    // then lacks.
    let cases: [(Rights, &InterfaceMeta, Rights); 3] = [
        (full, &kinds::META, Rights::NONE),
        (floor, &kinds::META, Rights::GRANT),
        (floor, &base::META, Rights::NONE),
    ];
    for (rights, meta, missing) in cases {
        let mut c = binder();
        let held = c.channel.world.make(with_rights(rights));
        c.channel.server.held = Some(held.clone());
        let got = c.open(&OPTS, open_req()).unwrap();
        assert_eq!((got.reply.session, got.reply.minor), (CapRef(0), 3));
        let mut caps = got.caps;
        let want = match missing {
            Rights::NONE => Ok(held.clone()),
            missing => Err(Short {
                cap: Some(held.clone()),
                missing,
                below_minimum: None,
            }),
        };
        assert_eq!(caps.take_session(CapRef(0), meta, meta.minor), want);
        // Taken, either way.
        let again = caps.take_session(CapRef(0), meta, meta.minor).unwrap_err();
        assert_eq!((again.cap, again.missing), (None, meta.session_rights));
        assert!(c.channel.world.closed.is_empty());
    }
    // An opening reply's, and an optional one's.
    let mut c = binder();
    let follow = binder::methods::follow::Request {
        after: None,
        unknown_: u(),
    };
    let last = || binder::methods::last::Request { unknown_: u() };
    assert_eq!(
        c.last(&OPTS, last()).unwrap().reply.session,
        None,
        "nothing held"
    );
    let held = c.channel.world.make(with_rights(full));
    c.channel.server.held = Some(held.clone());
    let mut got = c.follow(&OPTS, follow).unwrap();
    assert_eq!((got.reply.id, got.reply.start), (4, 9));
    // A session is never taken without its interface's checks.
    let r = got.reply.reply.session;
    assert_eq!(got.caps.take(r), None);
    let m = kinds::META.minor;
    assert_eq!(got.caps.take_session(r, &kinds::META, m), Ok(held.clone()));
    let mut got = c.last(&OPTS, last()).unwrap();
    let r = got.reply.session.unwrap();
    assert_eq!(got.caps.take(r), None);
    // Nor as a session of a `[kernel]` interface, which has none.
    let short = got
        .caps
        .take_session(r, &aspis_interfaces::aspis::kernel::memory::v1::META, 1)
        .unwrap_err();
    assert_eq!(short.cap, Some(held));
    assert_eq!(short.missing, full);
}

/// A bind's session is refused when its minor is below the one the bind
/// asked for, and is spoken at the lower of the reply's and the client's.
#[test]
fn a_bound_session_is_held_to_the_minimum_minor_asked_for() {
    let floor = Rights::WRITE.union(Rights::GRANT_REPLY);
    let newer = InterfaceMeta {
        grant_since: Some(1),
        minor: 2,
        ..kinds::META
    };
    // What the manager answered, and what the client then has.
    let cases: [(u16, Result<u16, Option<u16>>); 4] =
        [(0, Err(Some(0))), (1, Ok(1)), (2, Ok(2)), (9, Ok(2))];
    for (minor, want) in cases {
        let mut c = binder();
        let held = c
            .channel
            .world
            .make(with_rights(floor.union(Rights::GRANT)));
        c.channel.server.held = Some(held.clone());
        let mut got = c.open(&OPTS, open_req()).unwrap();
        let r = got.reply.session;
        let took = got.caps.take_bound(r, &newer, 1, minor);
        match want {
            Ok(spoken) => assert_eq!(took, Ok((held, spoken)), "{minor}"),
            Err(below) => assert_eq!(
                took,
                Err(Short {
                    cap: Some(held),
                    missing: Rights::NONE,
                    below_minimum: below,
                }),
                "{minor}"
            ),
        }
    }
    // A manager that answers minor 0 with no grant passes `take_session`
    // at 0, so only the minimum catches it.
    let mut c = binder();
    let held = c.channel.world.make(with_rights(floor));
    c.channel.server.held = Some(held.clone());
    let mut got = c.open(&OPTS, open_req()).unwrap();
    let r = got.reply.session;
    assert_eq!(
        got.caps
            .take_bound(r, &newer, 1, 0)
            .unwrap_err()
            .below_minimum,
        Some(0)
    );
}

/// A session is held to the minor the bind returned: an older manager
/// gives no grant where only a newer minor's requests need it.
#[test]
fn a_session_of_an_older_minor_needs_only_that_minors_rights() {
    let floor = Rights::WRITE.union(Rights::GRANT_REPLY);
    assert_eq!(kinds::META.grant_since, Some(0));
    assert_eq!(base::META.grant_since, None);
    assert_eq!(base::META.rights_at(0), floor);
    let newer = InterfaceMeta {
        grant_since: Some(2),
        ..kinds::META
    };
    for (minor, want) in [
        (1, Ok(())),
        (2, Err(Rights::GRANT)),
        (3, Err(Rights::GRANT)),
    ] {
        assert_eq!(
            newer.check_session(Some(with_rights(floor)), minor),
            want,
            "{minor}"
        );
        let full = with_rights(floor.union(Rights::GRANT));
        assert_eq!(newer.check_session(Some(full), minor), Ok(()));
    }
}

#[test]
fn a_client_refuses_a_replys_wrong_capability_and_never_takes_it() {
    let floor = Rights::WRITE.union(Rights::GRANT_REPLY);
    for (id, missing) in [
        (with_rights(Rights::WRITE), Rights::GRANT_REPLY),
        (memory(floor, true), floor),
    ] {
        let mut c = binder();
        let held = c.channel.world.make(id);
        c.channel.server.held = Some(held.clone());
        let e = c.open(&OPTS, open_req()).unwrap_err();
        // The method ran, and no usable answer came.
        assert_eq!(e.outcome, Outcome::Indeterminate);
        assert!(e.sent.is_none() && e.raw.is_none());
        match e.kind {
            ErrorKind::Rpc(RpcError::CapabilityRights(d)) => {
                assert_eq!((d.position, d.missing), (0, missing.bits()));
            }
            k => panic!("{k:?}"),
        }
        // It stays the channel's, which releases it before the next call.
        assert!(c.channel.world.closed.is_empty());
        c.count(&OPTS, count_req()).unwrap();
        assert_eq!(c.channel.world.closed, [held.0]);
    }
}

#[test]
fn an_unwrapped_capability_is_the_servers_own_badge() {
    let mut c = kinds::Client {
        channel: Loop::new(Kinds::default(), 2),
    };
    let w = &mut c.channel.world;
    let (s1, s2) = (w.make(session()), w.make(session()));
    let mem = w.make(memory(Rights::READ, true));
    w.own.insert(s1.0, 0x1234);
    let req = give_req(CapArg::Move(s1.clone()), None, CapArg::Share(&mem));
    assert_eq!(c.give(&OPTS, req).unwrap().result, 2);
    // It keeps its place in the list.
    let got = &c.channel.server.gave[0];
    assert_eq!(got[0], CapIn::Own(0x1234));
    assert_eq!((got[0].own(), got[0].slot()), (Some(0x1234), None));
    assert_eq!((got[1].own(), got[1].slot().is_some()), (None, true));
    // It is a session, and never a kernel object.
    let w = &mut c.channel.world;
    let copy = w.next + 1;
    w.own.insert(copy, 0x99);
    let req = give_req(CapArg::Move(s2), None, CapArg::Share(&s1));
    match c.give(&OPTS, req).unwrap_err().kind {
        ErrorKind::Rpc(RpcError::CapabilityRights(d)) => {
            assert_eq!((d.position, d.missing), (1, Rights::READ.bits()));
        }
        k => panic!("{k:?}"),
    }
    assert_eq!(c.channel.world.attenuated.last(), Some(&copy));
}

#[test]
fn a_call_carries_its_id_and_deadline() {
    let mut c = binder();
    let mut ask = |serving, deadline| {
        c.channel.serving = serving;
        c.count(&CallOptions::new(deadline), count_req()).unwrap();
        c.channel.server.seen.last().unwrap().1
    };
    assert_eq!(ask(None, Deadline::default()), None);
    assert_eq!(ask(Some(500), Deadline::Inherit), Some(500));
    assert_eq!(ask(Some(500), Deadline::At(900)), Some(500));
    assert_eq!(ask(Some(500), Deadline::At(400)), Some(400));
    assert_eq!(ask(Some(500), Deadline::Detached(Some(900))), Some(900));
    assert_eq!(ask(Some(500), Deadline::Detached(None)), None);
    // Every call has an ID of its own.
    let ids: std::collections::BTreeSet<_> =
        c.channel.server.seen.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids.len(), 6);
}

/// A one-way retry whose channel fails before it stamps the ID keeps the
/// retry's ID, and says that an earlier send may have run.
#[test]
fn a_one_way_retry_that_fails_early_keeps_its_id() {
    let mut c = pager::Client {
        channel: Loop::new(Pager::default(), 0),
    };
    let req = || pager::methods::page_request::Request {
        offset: 4096,
        length: 4096,
        access: Some(pager::types::Access::READ),
        unknown_: u(),
    };
    c.channel.fail = Some(unreachable());
    let e = c.page_request(&OPTS, req()).unwrap_err();
    let first = e.sent.unwrap();
    assert!(!first.may_have_run);
    let earlier = Sent {
        may_have_run: true,
        ..first
    };
    c.channel.fail_early = Some(unreachable());
    let e = c
        .page_request(&CallOptions::again(earlier), req())
        .unwrap_err();
    assert_eq!((e.outcome, e.sent), (Outcome::Indeterminate, Some(earlier)));
    assert!(c.channel.server.requests.is_empty());
}

/// Every way a call ends, and whether its ID may be sent again (ADR 0071,
/// rule 5).
#[test]
fn a_retry_keeps_the_id_and_its_outcome_covers_every_send() {
    let refusal = |r: Refusal| envelope_of(Outcome::Refused, &r.error());
    let overloaded = refusal(Refusal::Overloaded {
        retry_after: Some(9),
    });
    let mut c = binder();
    c.channel.serving = Some(500);

    // Never delivered: nothing ran, so far.
    c.channel.fail = Some(unreachable());
    let e = c.count(&OPTS, count_req()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Unreachable);
    let first = e.sent.unwrap();
    assert_eq!((first.deadline, first.may_have_run), (Some(500), false));

    // The retry keeps the ID and the deadline, whatever the client serves
    // by then. It may have arrived.
    c.channel.serving = Some(50);
    c.channel.fail = Some(indeterminate());
    let e = c
        .count(&CallOptions::again(first), count_req())
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    let second = e.sent.unwrap();
    assert_eq!(
        second,
        Sent {
            may_have_run: true,
            ..first
        }
    );

    // From here on no refusal says that nothing ran: not a server's, for a
    // duplicate of a running request,
    c.channel.canned = Some(overloaded.clone());
    let e = c
        .count(&CallOptions::again(second), count_req())
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    assert_eq!(e.disposition, Disposition::LATER);
    assert_eq!(e.raw.as_ref().unwrap().outcome, Outcome::Refused);
    assert_eq!(e.sent, Some(second));
    // nor a send that never left.
    c.channel.fail = Some(unreachable());
    let e = c
        .count(&CallOptions::again(second), count_req())
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    assert_eq!(e.sent, Some(second));
    // nor a channel that failed before it stamped the ID,
    c.channel.fail_early = Some(unreachable());
    let e = c
        .count(&CallOptions::again(second), count_req())
        .unwrap_err();
    assert_eq!((e.outcome, e.sent), (Outcome::Indeterminate, Some(second)));
    // nor the stub's own refusal.
    let long = [0; 1025];
    let too_long = || binder::methods::open::Request {
        proof: Some(idl_rt::view::Bytes::Borrowed(&long)),
        ..open_req()
    };
    let e = c.open(&CallOptions::again(second), too_long()).unwrap_err();
    assert!(e.raw.is_none());
    assert_eq!((e.outcome, e.sent), (Outcome::Indeterminate, Some(second)));

    // The answer comes at last, to the same ID.
    c.count(&CallOptions::again(second), count_req()).unwrap();
    assert_eq!(c.channel.server.seen, [(first.request_id, Some(500))]);

    // A refusal of a first send: nothing ran, and the ID is good.
    c.channel.canned = Some(overloaded.clone());
    let e = c.count(&OPTS, count_req()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(!e.sent.unwrap().may_have_run);
    // The channel sent it twice itself, and the first may have arrived.
    c.channel.canned = Some(overloaded);
    c.channel.resends = true;
    let e = c.count(&OPTS, count_req()).unwrap_err();
    assert_eq!(e.outcome, Outcome::Indeterminate);
    assert!(e.sent.unwrap().may_have_run);

    // Once any other answer came, the ID is spent: a failed error, an
    // indeterminate one from a network server, and what doesn't decode.
    let internal = RpcError::Internal(rpcd::Internal { unknown_: u() });
    for (env, outcome) in [
        (envelope_of(Outcome::Failed, &internal), Outcome::Failed),
        (
            envelope_of(Outcome::Indeterminate, &indeterminate().error),
            Outcome::Indeterminate,
        ),
        (vec![1, 2, 3], Outcome::Indeterminate),
    ] {
        c.channel.canned = Some(env);
        let e = c.count(&OPTS, count_req()).unwrap_err();
        assert_eq!((e.outcome, e.sent), (outcome, None));
    }
    // A stub's refusal of a new call sent nothing.
    let e = c.open(&OPTS, too_long()).unwrap_err();
    assert_eq!((e.outcome, e.sent), (Outcome::Refused, None));
}

/// A system error's envelope, with this outcome.
fn envelope_of(outcome: Outcome, e: &RpcError<'_>) -> Vec<u8> {
    let f = envelope::Fields {
        outcome,
        disposition: e.disposition(),
        key: e.key(),
        cause: None,
        retry_after: None,
    };
    let mut buf = [0u8; 768];
    let mut w = Writer::new(&mut buf);
    envelope::encode(&mut w, &f, &mut |w| e.encode_detail(w, &EncodeCx::ANY)).unwrap();
    w.written().to_vec()
}

#[test]
fn a_servers_error_names_its_cause_and_when_to_retry() {
    let inner = envelope_of(
        Outcome::Failed,
        &RpcError::Internal(rpcd::Internal { unknown_: u() }),
    );
    let mut c = binder();
    for (cause, kept) in [(inner.clone(), Some(&inner[..])), (vec![9; 40], None)] {
        c.channel.server.cause = Some(cause);
        let e = c.count(&OPTS, count_req()).unwrap_err();
        assert!(matches!(e.kind, ErrorKind::Rpc(RpcError::NoMemory(_))));
        let raw = e.raw.unwrap();
        assert_eq!(raw.retry_after, Some(5));
        assert_eq!(raw.cause, kept);
    }
    // From a nested call's error: its envelope, or nothing when the
    // caller's own runtime made it.
    let raw = envelope::decode(&inner).unwrap();
    let mut e: CallError<'_, ()> = CallError::local(raw.outcome, unreachable().error);
    let no_memory =
        || -> BFail<'_> { Fail::rpc(RpcError::NoMemory(rpcd::NoMemory { unknown_: u() })) };
    assert_eq!(no_memory().because(&e).cause, None);
    e.raw = Some(raw);
    assert_eq!(no_memory().because(&e).cause, Some(&inner[..]));
}

/// Each refusal of the runtime's, as a client reads it.
#[test]
fn the_runtimes_refusals() {
    let mut l = Loop::new(Binder::default(), 0);
    let mut sent = |r: Refusal| {
        let mut resp = Resp {
            world: &mut l.world,
            received: Vec::new(),
            out: Vec::new(),
            answer: None,
            caps: Vec::new(),
        };
        resp.refuse(&r);
        let raw = envelope::decode(&resp.out).unwrap();
        assert_eq!(raw.outcome, Outcome::Refused);
        assert_eq!(raw.key.interface, rpc::ID);
        assert_eq!(raw.disposition, r.disposition());
        (raw.key.code, raw.disposition, raw.retry_after)
    };
    let (none, later) = (Disposition::NONE, Disposition::LATER);
    let limit = rpc::types::LimitKind::SESSIONS;
    let maximum = 2;
    for (r, want) in [
        (Refusal::TooLarge { limit: 1 }, (2, none, None)),
        (Refusal::ProtocolUnsupported { highest: 1 }, (3, none, None)),
        (
            Refusal::SessionEnded(rpc::types::SessionEnd::CLOSED),
            (12, Disposition::REBIND, None),
        ),
        (Refusal::MethodNotGranted, (13, none, None)),
        (
            Refusal::Overloaded {
                retry_after: Some(8),
            },
            (18, later, Some(8)),
        ),
        // A request past its deadline: the same error, and no retry.
        (Refusal::Late, (18, none, None)),
        (Refusal::ResourceLimit { limit, maximum }, (20, none, None)),
        (
            Refusal::StreamExpired { oldest: Some(3) },
            (24, Disposition::HIGHER, None),
        ),
        (Refusal::NoSuchStream, (25, none, None)),
        (Refusal::RequestIdConflict, (26, none, None)),
        (Refusal::Malformed, (1, none, None)),
    ] {
        assert_eq!(sent(r), want, "{r:?}");
    }
}

#[test]
fn member_names_never_collide_with_generated_items() {
    // A field `unknown` beside the preserved `unknown_`; an arm `unknown`
    // beside `Unknown_`; errors `unknown` and `error` beside `Unknown_`
    // and the enum `Error`.
    let odd = kinds::types::Odd {
        unknown: 1,
        unknown_tag: Some(2),
        tail: None,
        unknown_: u(),
    };
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    odd.encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    let mut cx = idl_rt::wire::DecodeCx::new(2, idl_rt::wire::Mode::Strict, 0);
    let back = idl_rt::wire::decode_all(&buf[..n], &mut cx, kinds::types::Odd::decode).unwrap();
    assert_eq!(back, odd);
    let arms = [
        kinds::types::Event::Unknown(3),
        kinds::types::Event::Unknown_ {
            tag: 9,
            octets: Bytes::Borrowed(&[1]),
        },
    ];
    assert_ne!(arms[0], arms[1]);
    let errors = [
        kinds::errors::Error::Unknown(kinds::errors::detail::Unknown { unknown_: u() }),
        kinds::errors::Error::Error(kinds::errors::detail::Error {
            unknown: Some(1),
            unknown_: u(),
        }),
        kinds::errors::Error::Unknown_ {
            code: 40,
            detail: Bytes::Borrowed(&[]),
        },
    ];
    let codes: Vec<u16> = errors.iter().map(|e| e.code()).collect();
    assert_eq!(codes, [4, 5, 40]);
    assert_eq!(errors[1].name(), Some("error"));
}

// ---- The bind interface, the grant minter and the manager session ----------

const FLOOR: Rights = Rights::WRITE.union(Rights::GRANT_REPLY);
/// The badge of the minter's session. A grant's is its number and a mark.
const MINTER: u64 = 1;
const GRANT: u64 = 1 << 32;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Allowed {
    interface: [u8; 32],
    major: u16,
    groups: Option<Vec<String>>,
}

struct Grant {
    object: Option<[u8; 32]>,
    allows: Vec<Allowed>,
    role: Option<u32>,
    /// The methods of each session bound through it.
    sessions: Vec<Vec<u16>>,
}

/// A manager that serves `aspis.catalog` 1.1 on one object, with the checks
/// the two interfaces' comments ask for. The runtime's own are
/// `aspis-call`'s.
#[derive(Default)]
struct Manager {
    grants: BTreeMap<u32, Grant>,
    /// The session, or the grant, the next reply gives.
    gives: Option<Cap>,
}

const OBJECT: [u8; 32] = [9; 32];

impl Serve for Manager {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        match req.badge {
            MINTER => grants::dispatch(self, req, resp),
            b if b & GRANT != 0 => bind::dispatch(self, req, resp),
            _ => resp.refuse(&Refusal::SessionEnded(rpc::types::SessionEnd::UNKNOWN)),
        }
    }
}

fn names(s: &Option<Seq<'_, Str<'_>>>) -> Option<Vec<String>> {
    Some(s.as_ref()?.iter().map(|g| g.to_string()).collect())
}

fn not_served<'a, E>() -> Fail<'a, E> {
    static SERVED: [rpc::types::VersionRange; 1] = [rpc::types::VersionRange {
        major: catalog::MAJOR,
        highest_minor: catalog::MINOR,
    }];
    Fail::rpc(RpcError::VersionUnsupported(rpcd::VersionUnsupported {
        served: Seq::Slice(&SERVED),
        unknown_: u(),
    }))
}

impl grants::Server for Manager {
    type Cap = Cap;

    fn mint<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: grants::methods::mint::Request<'a>,
    ) -> Result<
        grants::methods::mint::Reply<'a, CapArg<'a, Cap>>,
        Fail<'a, grants::errors::Error<'a>>,
    > {
        use grants::errors::{Error, detail};
        if self.grants.contains_key(&req.number) {
            return Err(Fail::app(Error::NumberInUse(detail::NumberInUse {
                unknown_: u(),
            })));
        }
        self.grants.insert(
            req.number,
            Grant {
                object: req.object,
                allows: Vec::new(),
                role: req.role,
                sessions: Vec::new(),
            },
        );
        Ok(grants::methods::mint::Reply {
            grant: CapArg::Move(self.gives.take().unwrap()),
            unknown_: u(),
        })
    }

    fn allow<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: grants::methods::allow::Request<'a>,
    ) -> Result<grants::methods::allow::Reply<'a>, Fail<'a, grants::errors::Error<'a>>> {
        use grants::errors::{Error, detail};
        let Some(g) = self.grants.get_mut(&req.number) else {
            return Err(Fail::app(Error::NoSuchGrant(detail::NoSuchGrant {
                unknown_: u(),
            })));
        };
        let a = req.allows;
        if a.interface != catalog::ID {
            return Err(Fail::rpc(RpcError::NoSuchInterface(
                rpcd::NoSuchInterface { unknown_: u() },
            )));
        }
        if a.major != catalog::MAJOR {
            return Err(not_served());
        }
        let groups = names(&a.groups);
        if let Some(g) = &groups
            && g.iter().any(|g| !catalog::META.groups.contains(&&**g))
        {
            return Err(Fail::app(Error::NoSuchGroup(detail::NoSuchGroup {
                unknown_: u(),
            })));
        }
        if g.allows
            .iter()
            .any(|x| x.interface == a.interface && x.major == a.major)
        {
            return Err(Fail::app(Error::AlreadyAllowed(detail::AlreadyAllowed {
                unknown_: u(),
            })));
        }
        let maximum = grants::consts::MAX_INTERFACES;
        if g.allows.len() >= maximum as usize {
            return Err(Fail::app(Error::TooManyInterfaces(
                detail::TooManyInterfaces {
                    maximum,
                    unknown_: u(),
                },
            )));
        }
        g.allows.push(Allowed {
            interface: a.interface,
            major: a.major,
            groups,
        });
        Ok(grants::methods::allow::Reply { unknown_: u() })
    }

    fn end_sessions<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: grants::methods::end_sessions::Request<'a>,
    ) -> Result<grants::methods::end_sessions::Reply<'a>, Fail<'a, grants::errors::Error<'a>>> {
        use grants::errors::{Error, detail};
        let Some(g) = self.grants.get_mut(&req.number) else {
            return Err(Fail::app(Error::NoSuchGrant(detail::NoSuchGrant {
                unknown_: u(),
            })));
        };
        g.sessions.clear();
        Ok(grants::methods::end_sessions::Reply { unknown_: u() })
    }
}

type BindFail<'a> = Fail<'a, bind::errors::Error<'a>>;

/// What a bind outside its grant gets (ADR 0072, rule 4).
fn outside<'a>(g: &Grant) -> BindFail<'a> {
    Fail::rpc(match g.object {
        Some(_) => RpcError::BindRefused(rpcd::BindRefused {
            acr_values: None,
            max_age: None,
            unknown_: u(),
        }),
        None => RpcError::NoSuchObject(rpcd::NoSuchObject { unknown_: u() }),
    })
}

impl bind::Server for Manager {
    type Cap = Cap;

    fn bind<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        req: bind::methods::bind::Request<'a>,
    ) -> Result<bind::methods::bind::Reply<'a, CapArg<'a, Cap>>, BindFail<'a>> {
        let g = self.grants.get_mut(&(cx.badge as u32)).unwrap();
        if req.credentials.is_some() {
            return Err(Fail::rpc(RpcError::TokenRejected(rpcd::TokenRejected {
                reason: rpc::types::TokenProblem::OTHER,
                unknown_: u(),
            })));
        }
        if g.object.or(req.object) != Some(OBJECT) || req.object.is_some_and(|o| o != OBJECT) {
            return Err(Fail::rpc(RpcError::NoSuchObject(rpcd::NoSuchObject {
                unknown_: u(),
            })));
        }
        let of = |a: &&Allowed| a.interface == req.interface;
        let Some(a) = g.allows.iter().find(of) else {
            return Err(outside(g));
        };
        if req.major != a.major || req.minimum_minor > catalog::MINOR {
            return Err(not_served());
        }
        let asked = names(&req.groups);
        let within = match (&asked, &a.groups) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(asked), Some(allowed)) => asked.iter().all(|g| allowed.contains(g)),
        };
        let minor = catalog::MINOR;
        let mut methods: Vec<u16> = Vec::new();
        match &asked {
            None => methods.extend(catalog::META.methods_at(minor).map(|m| m.number)),
            Some(asked) => {
                for name in asked {
                    match catalog::META.group(name, minor) {
                        Some(ms) => methods.extend(ms.map(|m| m.number)),
                        None => return Err(outside(g)),
                    }
                }
            }
        }
        // All it asked for, or nothing; and never a session with no method.
        if !within || methods.is_empty() {
            return Err(outside(g));
        }
        g.sessions.push(methods);
        Ok(bind::methods::bind::Reply {
            session: CapArg::Move(self.gives.clone().unwrap()),
            minor,
            unknown_: u(),
        })
    }
}

fn mint_req<'a>(number: u32, object: Option<[u8; 32]>) -> grants::methods::mint::Request<'a> {
    grants::methods::mint::Request {
        number,
        object,
        role: Some(7),
        label: "client".into(),
        remote: false,
        unknown_: u(),
    }
}

fn allow_req<'a>(
    number: u32,
    allows: grants::types::Allowed<'a>,
) -> grants::methods::allow::Request<'a> {
    grants::methods::allow::Request {
        number,
        allows,
        unknown_: u(),
    }
}

fn allow<'a>(groups: Option<&'a [Str<'a>]>) -> grants::types::Allowed<'a> {
    grants::types::Allowed {
        interface: catalog::ID,
        major: 1,
        groups: groups.map(Seq::Slice),
        unknown_: u(),
    }
}

fn bind_req<'a>(groups: Option<&'a [Str<'a>]>) -> bind::methods::bind::Request<'a> {
    bind::methods::bind::Request {
        object: None,
        interface: catalog::ID,
        major: 1,
        minimum_minor: 0,
        groups: groups.map(Seq::Slice),
        credentials: None,
        label: "client".into(),
        unknown_: u(),
    }
}

/// The root server mints a grant, and its client binds on it (ADR 0072,
/// rules 1, 3, 4 and 5).
#[test]
fn a_client_binds_on_a_minted_grant() {
    let discover = [Str::from("discover")];
    let register = [Str::from("register")];
    let mut l = Loop::new(Manager::default(), 0);
    l.badge = MINTER;
    let mut minter = grants::Client { channel: l };
    for (number, object, groups) in [(4, Some(OBJECT), Some(&discover[..])), (5, None, None)] {
        let grant = minter.channel.world.make(with_rights(FLOOR));
        minter.channel.server.gives = Some(grant.clone());
        let mut got = minter.mint(&OPTS, mint_req(number, object)).unwrap();
        assert_eq!(got.caps.take(got.reply.grant), Some(grant));
        // It allows nothing until its caller allows an interface.
        assert!(minter.channel.server.grants[&number].allows.is_empty());
        minter
            .allow(&OPTS, allow_req(number, allow(groups)))
            .unwrap();
    }
    assert_eq!(minter.channel.server.grants[&4].role, Some(7));
    // Two clients never share a number, and a manifest's mistakes show when
    // the grant is made.
    let name = |e: CallError<'_, grants::errors::Error<'_>>| {
        assert_eq!(e.outcome, Outcome::Refused);
        match e.kind {
            ErrorKind::App(e) => e.name().unwrap().to_string(),
            ErrorKind::Rpc(e) => e.name().unwrap().to_string(),
            k => panic!("{k:?}"),
        }
    };
    let e = minter.mint(&OPTS, mint_req(4, None)).unwrap_err();
    assert_eq!(name(e), "number_in_use");
    let mut refused = |number, allows| {
        let e = minter.allow(&OPTS, allow_req(number, allows)).unwrap_err();
        name(e)
    };
    let typo = [Str::from("discovr")];
    assert_eq!(refused(4, allow(Some(&typo))), "no_such_group");
    let [mut major, mut interface] = [allow(None), allow(None)];
    major.major = 2;
    interface.interface = kinds::ID;
    assert_eq!(refused(4, major), "version_unsupported");
    assert_eq!(refused(4, interface), "no_such_interface");
    assert_eq!(refused(4, allow(None)), "already_allowed");
    assert_eq!(refused(6, allow(None)), "no_such_grant");
    // A grant allows at most four interfaces.
    let other = Allowed {
        interface: [3; 32],
        major: 1,
        groups: None,
    };
    let g = minter.channel.server.grants.get_mut(&5).unwrap();
    let kept = std::mem::replace(&mut g.allows, vec![other; 4]);
    let e = minter.allow(&OPTS, allow_req(5, allow(None))).unwrap_err();
    assert!(matches!(
        e.kind,
        ErrorKind::App(grants::errors::Error::TooManyInterfaces(ref d)) if d.maximum == 4
    ));
    minter.channel.server.grants.get_mut(&5).unwrap().allows = kept;

    let mut l = minter.channel;
    let full = FLOOR.union(Rights::GRANT);
    l.server.gives = Some(l.world.make(with_rights(full)));
    l.badge = GRANT | 4;
    let mut client = bind::Client { channel: l };
    // The grant names its object. The reply's session is checked as one of
    // the interface asked for, at the minor the manager speaks.
    let mut got = client.bind(&OPTS, bind_req(Some(&discover))).unwrap();
    assert_eq!(got.reply.minor, 1);
    let session = got
        .caps
        .take_session(got.reply.session, &catalog::META, got.reply.minor);
    assert!(session.is_ok());
    assert_eq!(client.channel.server.grants[&4].sessions, [[1, 2]]);

    // Outside the grant: another group, every method, an undeclared group
    // and none, which would give a session with no method.
    let refused = |c: &mut bind::Client<Loop<Manager>>, req| {
        let e = c.bind(&OPTS, req).unwrap_err();
        assert_eq!(e.outcome, Outcome::Refused);
        match e.kind {
            ErrorKind::Rpc(e) => e.name().unwrap(),
            k => panic!("{k:?}"),
        }
    };
    for groups in [Some(&register[..]), None, Some(&typo[..]), Some(&[][..])] {
        assert_eq!(refused(&mut client, bind_req(groups)), "bind_refused");
    }
    let other_object = bind::methods::bind::Request {
        object: Some([1; 32]),
        ..bind_req(Some(&discover))
    };
    assert_eq!(refused(&mut client, other_object), "no_such_object");
    for (major, minimum_minor) in [(2, 0), (1, 2)] {
        let req = bind::methods::bind::Request {
            major,
            minimum_minor,
            ..bind_req(Some(&discover))
        };
        assert_eq!(refused(&mut client, req), "version_unsupported");
    }
    // Credentials this manager doesn't know are refused, never ignored.
    let with_token = bind::methods::bind::Request {
        credentials: Some(bind::types::Credentials::Unknown_ {
            tag: 1,
            octets: Bytes::Borrowed(&[1, 2]),
        }),
        ..bind_req(Some(&discover))
    };
    assert_eq!(refused(&mut client, with_token), "token_rejected");

    // A grant that names no object: the bind does. It allows every method,
    // the one in no group too.
    client.channel.badge = GRANT | 5;
    assert_eq!(refused(&mut client, bind_req(None)), "no_such_object");
    let named = bind::methods::bind::Request {
        object: Some(OBJECT),
        ..bind_req(None)
    };
    let got = client.bind(&OPTS, named).unwrap();
    assert_eq!(got.reply.minor, 1);
    assert_eq!(client.channel.server.grants[&5].sessions, [[1, 2, 3]]);

    // The client's process ended: its sessions end, and its grant stays.
    let mut l = client.channel;
    l.badge = MINTER;
    let mut minter = grants::Client { channel: l };
    let end = |number| grants::methods::end_sessions::Request {
        number,
        unknown_: u(),
    };
    minter.end_sessions(&OPTS, end(4)).unwrap();
    assert!(minter.channel.server.grants[&4].sessions.is_empty());
    let e = minter.end_sessions(&OPTS, end(6)).unwrap_err();
    assert!(matches!(
        e.kind,
        ErrorKind::App(grants::errors::Error::NoSuchGrant(_))
    ));
}

/// The bind request at 1.0: it never spills, so a server that takes no
/// spilled body can serve it, and a field of a later minor is refused
/// before anything runs, so a client binds again without it.
#[test]
fn a_bind_fits_one_message_and_refuses_a_newer_field() {
    let m = bind::META.method(1).unwrap();
    assert!(!m.request.may_spill && !m.local);
    assert_eq!(m.request.max, 704);
    assert_eq!(bind::META.session_rights, FLOOR);
    assert!(!bind::META.local && grants::META.local && manager::META.local);
    // Nor does any of the minter's, so a manager that takes no spilled body
    // serves them too, and its session needs no grant.
    for m in grants::META.methods {
        assert!(!m.request.may_spill, "{}", m.name);
    }
    assert_eq!(grants::META.session_rights, FLOOR);

    let long = "g".repeat(63);
    let groups: Vec<Str<'_>> = (0..8).map(|_| Str::from(long.as_str())).collect();
    let label = "x".repeat(64);
    let largest = bind::methods::bind::Request {
        object: Some(OBJECT),
        label: label.as_str().into(),
        ..bind_req(Some(&groups))
    };
    let body = raw_body(|w| largest.encode(w, &EncodeCx::ANY));
    // The smallest credentials, of an arm 1.0 doesn't know, take the rest.
    assert_eq!(body.len(), 704 - 12);

    let mut l = Loop::new(Manager::default(), 0);
    l.badge = GRANT | 4;
    let mut body = raw_body(|w| bind_req(None).encode(w, &EncodeCx::ANY));
    let n = body.len();
    // One tail field, of tag 8.
    body[n - 4..].copy_from_slice(&[0, 0, 0, 1]);
    body.extend_from_slice(&[0, 8, 0, 0, 0, 1, 0]);
    match l.refusal(1, &body, Vec::new()) {
        RpcError::FieldTooNew(d) => assert_eq!(d.tags.iter().collect::<Vec<_>>(), [8]),
        e => panic!("{e:?}"),
    }
}

/// What a process told its manager.
#[derive(Default)]
struct Boss {
    ready: bool,
    minter: Option<CapIn<Cap>>,
    status: Option<(
        manager::types::Status,
        u32,
        Option<manager::types::WaitingFor>,
    )>,
    configured: Option<(CapIn<Cap>, u16, [u64; 4])>,
    offered: Option<(u16, [u8; 32], u16, CapIn<Cap>)>,
}

impl Serve for Boss {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        manager::dispatch(self, req, resp)
    }
}

type MFail<'a> = Fail<'a, manager::errors::Error<'a>>;

impl manager::Server for Boss {
    type Cap = Cap;

    fn ready<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: manager::methods::ready::Request<'a>,
    ) -> Result<manager::methods::ready::Reply<'a>, MFail<'a>> {
        self.ready = true;
        Ok(manager::methods::ready::Reply { unknown_: u() })
    }

    fn announce<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        req: manager::methods::announce::Request<'a>,
    ) -> Result<manager::methods::announce::Reply<'a>, MFail<'a>> {
        self.minter = cx.cap(req.grant_minter).cloned();
        Ok(manager::methods::announce::Reply { unknown_: u() })
    }

    fn report<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: manager::methods::report::Request<'a>,
    ) -> Result<manager::methods::report::Reply<'a>, MFail<'a>> {
        self.status = Some((req.status, req.detail, req.waiting_for));
        Ok(manager::methods::report::Reply { unknown_: u() })
    }

    fn configure<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        req: manager::methods::configure::Request<'a>,
    ) -> Result<manager::methods::configure::Reply<'a>, MFail<'a>> {
        let nums = [req.budget, req.period, req.extra_refills, req.badge];
        if req.budget > req.period {
            return Err(Fail::app(manager::errors::Error::InvalidArgument(
                manager::errors::detail::InvalidArgument { unknown_: u() },
            )));
        }
        self.configured = Some((cx.cap(req.context).cloned().unwrap(), req.core, nums));
        Ok(manager::methods::configure::Reply { unknown_: u() })
    }

    fn offer<'a>(
        &'a mut self,
        cx: &Ctx<'a, Cap>,
        req: manager::methods::offer::Request<'a>,
    ) -> Result<manager::methods::offer::Reply<'a>, MFail<'a>> {
        let session = cx.cap(req.session).cloned().unwrap();
        self.offered = Some((req.number, req.interface, req.major, session));
        Ok(manager::methods::offer::Reply { unknown_: u() })
    }
}

/// The manager session (ADR 0072, rule 5): a manager announces its minter,
/// and a process has a scheduling context of its own configured.
#[test]
fn a_process_talks_to_its_manager() {
    let mut c = manager::Client {
        channel: Loop::new(Boss::default(), manager::MINOR),
    };
    c.ready(&OPTS, manager::methods::ready::Request { unknown_: u() })
        .unwrap();
    assert!(c.channel.server.ready);
    let minter = c.channel.world.make(with_rights(FLOOR));
    let announce = manager::methods::announce::Request {
        grant_minter: CapArg::Move(minter.clone()),
        unknown_: u(),
    };
    c.announce(&OPTS, announce).unwrap();
    assert_eq!(c.channel.server.minter, Some(CapIn::Slot(minter.clone())));
    // A state a newer process knows still arrives.
    use manager::types::{Status, WaitingFor};
    for (status, waiting_for) in [
        (Status::DEGRADED, None),
        (Status::WAITING, Some(WaitingFor::NETWORK)),
        (Status(9), Some(WaitingFor(99))),
    ] {
        let report = manager::methods::report::Request {
            status,
            detail: 5,
            waiting_for,
            unknown_: u(),
        };
        c.report(&OPTS, report).unwrap();
        assert_eq!(c.channel.server.status, Some((status, 5, waiting_for)));
    }

    // A scheduling context carries no rights, so only its kind is checked.
    // The process keeps its own capability, and sends a copy.
    let context = c.channel.world.make(Identity {
        kind: Kind::Object("aspis.kernel.sched_context"),
        rights: Rights::NONE,
        immutable: false,
    });
    let req = |context, budget| manager::methods::configure::Request {
        context,
        core: 1,
        budget,
        period: 10_000,
        extra_refills: 0,
        badge: 77,
        unknown_: u(),
    };
    c.configure(&OPTS, req(CapArg::Share(&context), 500))
        .unwrap();
    let copy = Cap(*c.channel.world.attenuated.last().unwrap());
    assert_eq!(
        c.channel.server.configured,
        Some((CapIn::Slot(copy), 1, [500, 10_000, 0, 77]))
    );
    let e = c
        .configure(&OPTS, req(CapArg::Share(&context), 20_000))
        .unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(manager::errors::Error::InvalidArgument(_))
    ));
    // Any other capability is refused, though it lacks no right.
    let e = c
        .configure(&OPTS, req(CapArg::Share(&minter), 500))
        .unwrap_err();
    match e.kind {
        ErrorKind::Rpc(RpcError::CapabilityRights(d)) => {
            assert_eq!((d.position, d.missing), (0, 0));
        }
        k => panic!("{k:?}"),
    }
    // An offer is of any session, whose interface its caller names. The
    // manager can check no more of the capability than that it is one.
    let offer = |session| manager::methods::offer::Request {
        number: 3,
        interface: catalog::ID,
        major: 1,
        session,
        unknown_: u(),
    };
    let session = c.channel.world.make(with_rights(FLOOR));
    c.offer(&OPTS, offer(CapArg::Move(session.clone())))
        .unwrap();
    assert_eq!(
        c.channel.server.offered,
        Some((3, catalog::ID, 1, CapIn::Slot(session)))
    );
    let e = c.offer(&OPTS, offer(CapArg::Move(context))).unwrap_err();
    assert!(matches!(
        e.kind,
        ErrorKind::Rpc(RpcError::CapabilityRights(_))
    ));
    // A method that takes a kernel object's capability is local, and the
    // session needs grant to send any.
    assert!(manager::META.method(4).unwrap().local);
    assert!(manager::META.session_rights.contains(Rights::GRANT));
}

// ---- The storage server's interfaces ---------------------------------------

type Volume = aspis_store::Store<'static, SimDisk, aspis_store::testing::Seeded>;

/// A storage server of one volume, over the object store itself, for one
/// manager. It does what the interfaces' comments ask for, less the pager's
/// work: a page is written straight into the store.
struct Storage {
    volume: Volume,
    /// The memory object and the page-error session that each open object
    /// has, with the octets its memory is made for.
    open: BTreeMap<[u8; 32], (Cap, Cap, u64)>,
    /// The capabilities that the next objects to be opened get.
    ready: Vec<(Cap, Cap)>,
    /// The object that the page-error session is of.
    faulting: [u8; 32],
    /// Where the manager's search goes on.
    place: Option<ObjectId>,
}

/// The manager's number, which its grant gives the server.
const OWNER: u32 = 7;
const AUTHORITY: [u8; 16] = [0x21; 16];

fn object(n: u64) -> [u8; 32] {
    let authority = Uuid::from_octets(AUTHORITY);
    let random = aspis_object_id::Random::from_octets([5; 5]);
    ObjectId::from_parts(authority, n, 1, aspis_object_id::Class(1), random).octets()
}

impl Storage {
    fn new() -> Self {
        const BLOCKS: u64 = 2048;
        let room: &'static mut Room = Box::leak(Box::new(Room::new(BLOCKS, 64)));
        let mut disk = SimDisk::new(BLOCKS);
        aspis_store::testing::format(&mut disk, room.work(), Uuid::from_octets([1; 16])).unwrap();
        let (volume, _) = aspis_store::testing::mount(disk, room.memory()).unwrap();
        Storage {
            volume,
            open: BTreeMap::new(),
            ready: Vec::new(),
            faulting: object(1),
            place: None,
        }
    }

    fn size(&mut self, id: [u8; 32]) -> Result<u64, StoreError> {
        let stat = self.volume.stat(ObjectId::from_octets(id), OWNER)?;
        Ok(stat.size)
    }

    /// The interface's error for a call on one page.
    fn page_error<'a>(&self, e: StoreError) -> SFail<'a> {
        use store::errors::{Error as E, detail as d};
        Fail::app(match e {
            StoreError::PastEnd => E::PastEnd(d::PastEnd { unknown_: u() }),
            StoreError::Checksum | StoreError::Corrupt => {
                E::DamagedPage(d::DamagedPage { unknown_: u() })
            }
            e => return store_error(&self.volume, e, too_large()),
        })
    }

    /// Whether a page of this object can be had by a call.
    fn closed(&mut self, id: [u8; 32]) -> Result<u64, SFail<'static>> {
        use store::errors::{Error as E, detail as d};
        let size = self.size(id).map_err(|e| self.page_error(e))?;
        if self.open.contains_key(&id) {
            let e = d::ObjectIsOpen { unknown_: u() };
            return Err(Fail::app(E::ObjectIsOpen(e)));
        }
        Ok(size)
    }

    /// Opens an object of this size, if it isn't.
    fn opened(&mut self, id: [u8; 32], size: u64, maximum: u64) -> &(Cap, Cap, u64) {
        let ready = &mut self.ready;
        self.open.entry(id).or_insert_with(|| {
            let (memory, errors) = ready.remove(0);
            (memory, errors, size.max(maximum))
        })
    }
}

/// The interface's error for one of the store's. `Invalid` is the caller's
/// to name.
fn store_error<'a>(volume: &Volume, e: StoreError, invalid: store::errors::Error<'a>) -> SFail<'a> {
    use store::errors::{Error as E, detail as d};
    Fail::app(match e {
        StoreError::Exists => E::ObjectExists(d::ObjectExists { unknown_: u() }),
        StoreError::NoSuchObject => E::NoSuchObject(d::NoSuchObject { unknown_: u() }),
        StoreError::Invalid => invalid,
        StoreError::NoSpace => E::NoSpace(d::NoSpace {
            available: volume.info().available * 4096,
            unknown_: u(),
        }),
        StoreError::Offline => E::VolumeOffline(d::VolumeOffline { unknown_: u() }),
        _ => E::MediaError(d::MediaError { unknown_: u() }),
    })
}

fn too_large<'a>() -> store::errors::Error<'a> {
    store::errors::Error::TooLarge(store::errors::detail::TooLarge {
        largest: LARGEST,
        unknown_: u(),
    })
}

fn invalid_attribute<'a>() -> store::errors::Error<'a> {
    store::errors::Error::InvalidAttribute(store::errors::detail::InvalidAttribute {
        unknown_: u(),
    })
}

fn no_such_attribute<'a>() -> SFail<'a> {
    Fail::app(store::errors::Error::NoSuchAttribute(
        store::errors::detail::NoSuchAttribute { unknown_: u() },
    ))
}

fn over_maximum<'a>(maximum: u64) -> SFail<'a> {
    Fail::app(store::errors::Error::OverMaximum(
        store::errors::detail::OverMaximum {
            maximum,
            unknown_: u(),
        },
    ))
}

type SFail<'a> = Fail<'a, store::errors::Error<'a>>;

const LARGEST: u64 = aspis_store::format::key::MAX_SIZE;

impl store::Server for Storage {
    type Cap = Cap;

    fn create<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::create::Request<'a>,
    ) -> Result<store::methods::create::Reply<'a, CapArg<'a, Cap>>, SFail<'a>> {
        if req.size.max(req.maximum) > LARGEST {
            return Err(Fail::app(too_large()));
        }
        let id = ObjectId::from_octets(req.object);
        if let Err(e) = self.volume.create(id, OWNER, req.size) {
            let invalid = store::errors::detail::InvalidObject { unknown_: u() };
            let invalid = store::errors::Error::InvalidObject(invalid);
            return Err(store_error(&self.volume, e, invalid));
        }
        let (memory, errors, _) = self.opened(req.object, req.size, req.maximum);
        Ok(store::methods::create::Reply {
            memory: CapArg::Share(memory),
            errors: CapArg::Share(errors),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::open::Request<'a>,
    ) -> Result<store::methods::open::Reply<'a, CapArg<'a, Cap>>, SFail<'a>> {
        if req.maximum > LARGEST {
            return Err(Fail::app(too_large()));
        }
        let size = match self.size(req.object) {
            Ok(size) => size,
            Err(e) => return Err(store_error(&self.volume, e, too_large())),
        };
        let (memory, errors, made_for) = self.opened(req.object, size, req.maximum);
        if req.maximum > *made_for {
            return Err(over_maximum(*made_for));
        }
        Ok(store::methods::open::Reply {
            memory: CapArg::Share(memory),
            errors: CapArg::Share(errors),
            size,
            unknown_: u(),
        })
    }

    fn open_read_only<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::open_read_only::Request<'a>,
    ) -> Result<store::methods::open_read_only::Reply<'a, CapArg<'a, Cap>>, SFail<'a>> {
        let size = match self.size(req.object) {
            Ok(size) => size,
            Err(e) => return Err(store_error(&self.volume, e, too_large())),
        };
        let (memory, errors, _) = self.opened(req.object, size, 0);
        Ok(store::methods::open_read_only::Reply {
            memory: CapArg::Share(memory),
            errors: CapArg::Share(errors),
            size,
            unknown_: u(),
        })
    }

    fn resize<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::resize::Request<'a>,
    ) -> Result<store::methods::resize::Reply<'a>, SFail<'a>> {
        if let Some((_, _, maximum)) = self.open.get(&req.object)
            && req.size > *maximum
        {
            return Err(over_maximum(*maximum));
        }
        self.size(req.object)
            .and_then(|_| {
                let id = ObjectId::from_octets(req.object);
                self.volume.resize(id, req.size)
            })
            .map_err(|e| store_error(&self.volume, e, too_large()))?;
        Ok(store::methods::resize::Reply { unknown_: u() })
    }

    fn commit<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::commit::Request<'a>,
    ) -> Result<store::methods::commit::Reply<'a>, SFail<'a>> {
        let ids: Vec<ObjectId> = req.objects.iter().map(ObjectId::from_octets).collect();
        // The store commits whatever it is told, so this asks whose each
        // is, before anything is written.
        let whose = ids.iter().try_for_each(|id| match self.volume.owner(*id)? {
            Some(OWNER) => Ok(()),
            _ => Err(StoreError::NoSuchObject),
        });
        whose.and_then(|()| self.volume.commit(&ids)).map_err(|e| {
            let invalid = store::errors::detail::InvalidSet { unknown_: u() };
            let invalid = store::errors::Error::InvalidSet(invalid);
            store_error(&self.volume, e, invalid)
        })?;
        Ok(store::methods::commit::Reply { unknown_: u() })
    }

    fn delete<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::delete::Request<'a>,
    ) -> Result<store::methods::delete::Reply<'a>, SFail<'a>> {
        self.size(req.object)
            .and_then(|_| self.volume.delete(ObjectId::from_octets(req.object)))
            .map_err(|e| store_error(&self.volume, e, too_large()))?;
        self.open.remove(&req.object);
        Ok(store::methods::delete::Reply { unknown_: u() })
    }

    fn attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::attribute::Request<'a>,
    ) -> Result<store::methods::attribute::Reply<'a>, SFail<'a>> {
        // The reply borrows from the server, so a real one has a buffer.
        let buffer = Box::leak(Box::new([0; 512]));
        let id = ObjectId::from_octets(req.object);
        let found = self
            .size(req.object)
            .and_then(|_| self.volume.attribute(id, req.attribute, buffer));
        match found {
            Ok(Some(value)) => Ok(store::methods::attribute::Reply {
                value: Bytes::Borrowed(value),
                unknown_: u(),
            }),
            Ok(None) => Err(no_such_attribute()),
            Err(e) => Err(store_error(&self.volume, e, invalid_attribute())),
        }
    }

    fn set_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::set_attribute::Request<'a>,
    ) -> Result<store::methods::set_attribute::Reply<'a>, SFail<'a>> {
        let id = ObjectId::from_octets(req.object);
        let value: Vec<u8> = req.value.iter().copied().collect();
        self.size(req.object)
            .and_then(|_| self.volume.set_attribute(id, req.attribute, &value))
            .map_err(|e| store_error(&self.volume, e, invalid_attribute()))?;
        Ok(store::methods::set_attribute::Reply { unknown_: u() })
    }

    fn remove_attribute<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::remove_attribute::Request<'a>,
    ) -> Result<store::methods::remove_attribute::Reply<'a>, SFail<'a>> {
        let id = ObjectId::from_octets(req.object);
        let had = self
            .size(req.object)
            .and_then(|_| self.volume.remove_attribute(id, req.attribute))
            .map_err(|e| store_error(&self.volume, e, invalid_attribute()))?;
        if !had {
            return Err(no_such_attribute());
        }
        Ok(store::methods::remove_attribute::Reply { unknown_: u() })
    }

    fn close<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::close::Request<'a>,
    ) -> Result<store::methods::close::Reply<'a>, SFail<'a>> {
        self.size(req.object)
            .map_err(|e| store_error(&self.volume, e, too_large()))?;
        self.open.remove(&req.object);
        Ok(store::methods::close::Reply { unknown_: u() })
    }

    fn revert<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::revert::Request<'a>,
    ) -> Result<store::methods::revert::Reply<'a>, SFail<'a>> {
        let id = ObjectId::from_octets(req.object);
        // `stat` says nothing of an object whose deletion isn't committed.
        let owner = self.volume.owner(id);
        owner
            .and_then(|o| match o {
                Some(OWNER) => self.volume.revert(id),
                _ => Err(StoreError::NoSuchObject),
            })
            .map_err(|e| store_error(&self.volume, e, too_large()))?;
        self.open.remove(&req.object);
        Ok(store::methods::revert::Reply { unknown_: u() })
    }

    fn info<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: store::methods::info::Request<'a>,
    ) -> Result<store::methods::info::Reply<'a>, SFail<'a>> {
        let info = self.volume.info();
        Ok(store::methods::info::Reply {
            block_size: 4096,
            blocks: info.blocks,
            available: info.available * 4096,
            unknown_: u(),
        })
    }

    fn objects<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::objects::Request<'a>,
    ) -> Result<store::methods::objects::Reply<'a>, SFail<'a>> {
        if req.from_start {
            self.place = None;
        }
        // The reply borrows from the server, so a real one has a buffer.
        let mut listed = Vec::new();
        let (mut done, mut missing) = (false, false);
        while listed.len() < store::consts::MAX_LISTED as usize && !done {
            match self.volume.next_owner(self.place) {
                Ok(Some((id, owner))) => {
                    self.place = Some(id);
                    listed.extend((owner == Some(OWNER)).then(|| id.octets()));
                }
                Ok(None) => done = true,
                Err(StoreError::Checksum | StoreError::Corrupt) => (done, missing) = (true, true),
                Err(e) => return Err(store_error(&self.volume, e, too_large())),
            }
        }
        Ok(store::methods::objects::Reply {
            objects: Seq::Slice(listed.leak()),
            done,
            missing,
            unknown_: u(),
        })
    }

    fn read_page<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::read_page::Request<'a>,
    ) -> Result<store::methods::read_page::Reply<'a>, SFail<'a>> {
        let size = self.closed(req.object)?;
        let page = Box::leak(Box::new(aspis_store::Block::ZERO));
        let id = ObjectId::from_octets(req.object);
        let read = self.volume.read_page(id, req.page, page);
        read.map_err(|e| self.page_error(e))?;
        let end = page.0.iter().rposition(|o| *o != 0).map_or(0, |at| at + 1);
        Ok(store::methods::read_page::Reply {
            data: Bytes::Borrowed(&page.0[..end]),
            size,
            unknown_: u(),
        })
    }

    fn write_page<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: store::methods::write_page::Request<'a>,
    ) -> Result<store::methods::write_page::Reply<'a>, SFail<'a>> {
        self.closed(req.object)?;
        let mut page = Box::new(aspis_store::Block::ZERO);
        page.0[..req.data.len()].copy_from_slice(&req.data);
        let id = ObjectId::from_octets(req.object);
        let written = self.volume.write_page(id, req.page, &page);
        written.map_err(|e| self.page_error(e))?;
        Ok(store::methods::write_page::Reply { unknown_: u() })
    }
}

impl sequence::Server for Storage {
    type Cap = Cap;

    fn reserve<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: sequence::methods::reserve::Request<'a>,
    ) -> Result<sequence::methods::reserve::Reply<'a>, Fail<'a, sequence::errors::Error<'a>>> {
        use sequence::errors::{Error as E, detail as d};
        let authority = Uuid::from_octets(req.authority);
        match self.volume.reserve_block(&authority, req.count) {
            Ok((first, last)) => Ok(sequence::methods::reserve::Reply {
                first,
                last,
                unknown_: u(),
            }),
            Err(e) => Err(Fail::app(match e {
                StoreError::NoAuthority => E::NoSuchAuthority(d::NoSuchAuthority { unknown_: u() }),
                StoreError::Invalid => E::InvalidCount(d::InvalidCount { unknown_: u() }),
                StoreError::Exhausted => E::Exhausted(d::Exhausted { unknown_: u() }),
                _ => E::VolumeOffline(d::VolumeOffline { unknown_: u() }),
            })),
        }
    }
}

impl page_error::Server for Storage {
    type Cap = Cap;

    fn page_error<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: page_error::methods::page_error::Request<'a>,
    ) -> Result<page_error::methods::page_error::Reply<'a>, Fail<'a, page_error::errors::Error<'a>>>
    {
        use page_error::errors::{Error as E, detail as d};
        let id = ObjectId::from_octets(self.faulting);
        let (page, length) = (req.offset / 4096, 4096);
        let offset = page * length;
        let size = self.size(self.faulting).unwrap_or(0);
        match self.volume.check_page(id, page) {
            Ok(()) => Ok(page_error::methods::page_error::Reply {
                offset,
                length,
                unknown_: u(),
            }),
            Err(e) => Err(Fail::app(match e {
                StoreError::Media => E::MediaError(d::MediaError {
                    offset,
                    length,
                    unknown_: u(),
                }),
                StoreError::Checksum => E::ChecksumMismatch(d::ChecksumMismatch {
                    offset,
                    length,
                    unknown_: u(),
                }),
                StoreError::NoSuchObject => E::ObjectDeleted(d::ObjectDeleted { unknown_: u() }),
                StoreError::PastEnd => E::PastEnd(d::PastEnd {
                    size,
                    unknown_: u(),
                }),
                _ => E::VolumeOffline(d::VolumeOffline { unknown_: u() }),
            })),
        }
    }
}

/// The badge says which interface a session is of.
const STORE: u64 = 1;
const SEQUENCE: u64 = 2;
const PAGE_ERROR: u64 = 3;

impl Serve for Storage {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        match req.badge {
            STORE => store::dispatch(self, req, resp),
            SEQUENCE => sequence::dispatch(self, req, resp),
            PAGE_ERROR => page_error::dispatch(self, req, resp),
            b => panic!("{b}"),
        }
    }
}

/// The name of an application's error, with its outcome and whether the
/// call may be tried again.
macro_rules! app_error {
    ($call:expr) => {{
        let e = $call.unwrap_err();
        match e.kind {
            ErrorKind::App(k) => (k.name().unwrap(), e.outcome, e.disposition),
            k => panic!("{k:?}"),
        }
    }};
}

/// A manager keeps an object through `aspis.store/1`, over the store itself
/// (ADR 0077, rules 1, 3 and 6).
#[test]
fn a_manager_keeps_an_object() {
    use store::methods as m;
    let (refused, none) = (Outcome::Refused, Disposition::NONE);
    let mut l = Loop::new(Storage::new(), 0);
    l.badge = STORE;
    for _ in 0..7 {
        let all = Rights(Rights::READ.0 | Rights::WRITE.0);
        let pair = (l.world.make(memory(all, false)), l.world.make(session()));
        l.server.ready.push(pair);
    }
    let mut c = store::Client { channel: l };
    let create = |n, size, maximum| m::create::Request {
        object: object(n),
        size,
        maximum,
        unknown_: u(),
    };
    let one = [object(1)];
    let commit = |ids| m::commit::Request {
        objects: Seq::Slice(ids),
        unknown_: u(),
    };
    let set = |attribute, value| m::set_attribute::Request {
        object: object(1),
        attribute,
        value: Bytes::Borrowed(value),
        unknown_: u(),
    };
    let resize = |size| m::resize::Request {
        object: object(1),
        size,
        unknown_: u(),
    };
    let open = |n, maximum| m::open::Request {
        object: object(n),
        maximum,
        unknown_: u(),
    };

    // The memory comes with its rights, and the page-error session with
    // the checks of its interface.
    let mut got = c.create(&OPTS, create(1, 5000, 100_000)).unwrap();
    assert!(got.caps.take(got.reply.memory).is_some());
    let errors = got
        .caps
        .take_session(got.reply.errors, &page_error::META, 0);
    assert!(errors.is_ok());
    let value = [7; 512];
    c.set_attribute(&OPTS, set(0x100, &value)).unwrap();
    c.commit(&OPTS, commit(&one)).unwrap();

    // What a manager gets wrong is refused, and nothing ran.
    let mut wrong = object(9);
    wrong[..16].fill(0);
    let invalid = m::create::Request {
        object: wrong,
        ..create(1, 0, 0)
    };
    for (req, name) in [
        (create(1, 0, 0), "object_exists"),
        (create(2, LARGEST + 1, 0), "too_large"),
        (create(2, 0, u64::MAX), "too_large"),
        (create(2, 1 << 40, 0), "no_space"),
        (invalid, "invalid_object"),
    ] {
        assert_eq!(app_error!(c.create(&OPTS, req)), (name, refused, none));
    }
    assert_eq!(
        app_error!(c.resize(&OPTS, resize(100_001))).0,
        "over_maximum"
    );
    assert_eq!(
        app_error!(c.open(&OPTS, open(1, 200_000))).0,
        "over_maximum"
    );
    assert_eq!(app_error!(c.open(&OPTS, open(3, 0))).0, "no_such_object");
    let twice = [object(1), object(1)];
    let one_of_two = [object(1), object(3)];
    for set in [&[][..], &twice] {
        assert_eq!(app_error!(c.commit(&OPTS, commit(set))).0, "invalid_set");
    }
    assert_eq!(
        app_error!(c.commit(&OPTS, commit(&one_of_two))).0,
        "no_such_object"
    );
    // Another manager's object is none, and the caller's beside it isn't
    // committed either.
    let theirs = ObjectId::from_octets(object(4));
    let volume = &mut c.channel.server.volume;
    volume.create(theirs, OWNER + 1, 0).unwrap();
    let _ = c.create(&OPTS, create(5, 0, 0)).unwrap();
    let both = [object(5), object(4)];
    for set in [&both[1..], &both] {
        assert_eq!(app_error!(c.commit(&OPTS, commit(set))).0, "no_such_object");
    }
    let volume = &mut c.channel.server.volume;
    for id in [theirs, ObjectId::from_octets(object(5))] {
        // Never committed, so nothing is left of it.
        volume.revert(id).unwrap();
        assert_eq!(volume.owner(id), Ok(None));
    }
    c.channel.server.open.remove(&object(5));
    assert_eq!(
        app_error!(c.set_attribute(&OPTS, set(1, &[]))).0,
        "invalid_attribute"
    );

    // An open object has one memory object, whoever opens it and how. A
    // reader's lacks the right to write.
    c.resize(&OPTS, resize(9000)).unwrap();
    let got = c.open(&OPTS, open(1, 0)).unwrap();
    assert_eq!(got.reply.size, 9000);
    let read = m::open_read_only::Request {
        object: object(1),
        unknown_: u(),
    };
    let mut got = c.open_read_only(&OPTS, read).unwrap();
    assert_eq!(got.reply.size, 9000);
    let reader = got.caps.take(got.reply.memory).unwrap();
    assert_eq!(c.channel.world.ids[&reader.0].rights, Rights::READ);
    assert_eq!(c.channel.server.ready.len(), 5);

    // An attribute of the longest value comes back whole.
    let ask = |attribute| m::attribute::Request {
        object: object(1),
        attribute,
        unknown_: u(),
    };
    let got = c.attribute(&OPTS, ask(0x100)).unwrap();
    assert!(got.value.iter().eq(&value));
    let remove = || m::remove_attribute::Request {
        object: object(1),
        attribute: 0x100,
        unknown_: u(),
    };
    c.remove_attribute(&OPTS, remove()).unwrap();
    assert_eq!(
        app_error!(c.remove_attribute(&OPTS, remove())).0,
        "no_such_attribute"
    );
    assert_eq!(
        app_error!(c.attribute(&OPTS, ask(0x100))).0,
        "no_such_attribute"
    );

    // Closed, it opens again for more octets.
    let close = m::close::Request {
        object: object(1),
        unknown_: u(),
    };
    c.close(&OPTS, close).unwrap();
    let _ = c.open(&OPTS, open(1, 200_000)).unwrap();
    c.resize(&OPTS, resize(200_000)).unwrap();
    let info = || m::info::Request { unknown_: u() };
    let before = c.info(&OPTS, info()).unwrap();
    assert_eq!((before.block_size, before.blocks), (4096, 2048));

    // A revert goes back to the last commit, and closes the object. It
    // undoes a deletion that nobody committed too.
    let revert = |n| m::revert::Request {
        object: object(n),
        unknown_: u(),
    };
    c.revert(&OPTS, revert(1)).unwrap();
    assert!(c.channel.server.open.is_empty());
    let got = c.open(&OPTS, open(1, 0)).unwrap();
    assert_eq!(got.reply.size, 5000);
    assert_eq!(app_error!(c.revert(&OPTS, revert(3))).0, "no_such_object");
    let delete = || m::delete::Request {
        object: object(1),
        unknown_: u(),
    };
    c.delete(&OPTS, delete()).unwrap();
    assert_eq!(app_error!(c.open(&OPTS, open(1, 0))).0, "no_such_object");
    c.revert(&OPTS, revert(1)).unwrap();
    let got = c.open(&OPTS, open(1, 0)).unwrap();
    assert_eq!(got.reply.size, 5000);

    // A deletion counts once it is committed.
    c.delete(&OPTS, delete()).unwrap();
    assert_eq!(app_error!(c.open(&OPTS, open(1, 0))).0, "no_such_object");
    assert_eq!(
        app_error!(c.create(&OPTS, create(1, 0, 0))).0,
        "object_exists"
    );
    c.commit(&OPTS, commit(&one)).unwrap();
    let _ = c.create(&OPTS, create(1, 0, 0)).unwrap();

    // Pages by a call, for an object that isn't open. What a page leaves out
    // is zeros.
    let _ = c.create(&OPTS, create(2, 5000, 0)).unwrap();
    let read = |n, page| m::read_page::Request {
        object: object(n),
        page,
        unknown_: u(),
    };
    let write = |page, data| m::write_page::Request {
        object: object(2),
        page,
        data: Bytes::Borrowed(data),
        unknown_: u(),
    };
    assert_eq!(
        app_error!(c.read_page(&OPTS, read(2, 0))).0,
        "object_is_open"
    );
    assert_eq!(
        app_error!(c.write_page(&OPTS, write(0, &[1]))).0,
        "object_is_open"
    );
    let close = m::close::Request {
        object: object(2),
        unknown_: u(),
    };
    c.close(&OPTS, close).unwrap();
    let full = [7; store::consts::PAGE_SIZE as usize];
    c.write_page(&OPTS, write(0, &full)).unwrap();
    let got = c.read_page(&OPTS, read(2, 0)).unwrap();
    assert!(got.size == 5000 && got.data.iter().eq(&full));
    c.write_page(&OPTS, write(0, &[5, 0, 6, 0])).unwrap();
    let got = c.read_page(&OPTS, read(2, 0)).unwrap();
    assert!(got.data.iter().eq(&[5, 0, 6]));
    assert!(c.read_page(&OPTS, read(2, 1)).unwrap().data.is_empty());
    assert_eq!(app_error!(c.read_page(&OPTS, read(2, 2))).0, "past_end");
    assert_eq!(app_error!(c.write_page(&OPTS, write(2, &[]))).0, "past_end");
    assert_eq!(
        app_error!(c.read_page(&OPTS, read(3, 0))).0,
        "no_such_object"
    );

    // A manager finds what it has.
    let ask = |from_start| m::objects::Request {
        from_start,
        unknown_: u(),
    };
    let found = c.objects(&OPTS, ask(true)).unwrap();
    assert!(found.done && !found.missing);
    assert!(found.objects.iter().eq([object(1), object(2)]));
    let found = c.objects(&OPTS, ask(false)).unwrap();
    assert!(found.done && found.objects.is_empty());

    // A device that fails ends the commit with an error that says nothing
    // of whether it ran, and the next call is refused until a mount.
    let disk = aspis_store::testing::objects::device(&mut c.channel.server.volume);
    disk.fail_flush(0, true);
    assert_eq!(
        app_error!(c.commit(&OPTS, commit(&one))),
        ("media_error", Outcome::Failed, none)
    );
    assert_eq!(
        app_error!(c.commit(&OPTS, commit(&one))),
        ("volume_offline", refused, Disposition::LATER)
    );
}

/// A minting server takes numbers through `aspis.sequence/1` (ADR 0077, rule
/// 4).
#[test]
fn a_minting_server_takes_sequence_blocks() {
    let mut l = Loop::new(Storage::new(), 0);
    let authority = Uuid::from_octets(AUTHORITY);
    l.server.volume.add_authority(&authority).unwrap();
    l.badge = SEQUENCE;
    let mut c = sequence::Client { channel: l };
    let ask = |authority, count| sequence::methods::reserve::Request {
        authority,
        count,
        unknown_: u(),
    };
    assert_eq!(sequence::consts::MAX_BLOCK, aspis_store::MAX_SEQUENCE_BLOCK);
    let mut next = None;
    for count in [1, 100, sequence::consts::MAX_BLOCK] {
        let got = c.reserve(&OPTS, ask(AUTHORITY, count)).unwrap();
        assert_eq!(got.last - got.first + 1, u64::from(count));
        assert!(next.is_none_or(|n| n == got.first));
        next = Some(got.last + 1);
    }
    for (authority, count, name) in [
        ([0x22; 16], 1, "no_such_authority"),
        (AUTHORITY, 0, "invalid_count"),
        (AUTHORITY, sequence::consts::MAX_BLOCK + 1, "invalid_count"),
    ] {
        let e = app_error!(c.reserve(&OPTS, ask(authority, count)));
        assert_eq!(e, (name, Outcome::Refused, Disposition::NONE));
    }
    let disk = aspis_store::testing::objects::device(&mut c.channel.server.volume);
    disk.fail_flush(0, true);
    for _ in 0..2 {
        assert_eq!(
            app_error!(c.reserve(&OPTS, ask(AUTHORITY, 1))),
            ("volume_offline", Outcome::Failed, Disposition::LATER)
        );
    }
}

/// A fault's handler asks `aspis.page_error/1` why a page isn't there (ADR
/// 0077, rule 8).
#[test]
fn a_fault_handler_asks_why_a_page_isnt_there() {
    use page_error::errors::Error as E;
    let mut storage = Storage::new();
    let id = ObjectId::from_octets(object(1));
    let v = &mut storage.volume;
    v.create(id, OWNER, 3 * 4096 - 5).unwrap();
    let mut page = aspis_store::Block::ZERO;
    page.0[9] = 9;
    let before = aspis_store::testing::objects::device(v).events();
    v.write_page(id, 1, &page).unwrap();
    // The write of the page itself, which is all that the call wrote.
    let disk = aspis_store::testing::objects::device(v);
    assert_eq!(disk.events(), before + 1);
    let at = disk.written_by(before).unwrap();
    v.commit(&[id]).unwrap();

    let mut l = Loop::new(storage, 0);
    l.badge = PAGE_ERROR;
    let mut c = page_error::Client { channel: l };
    let ask = |offset| page_error::methods::page_error::Request {
        offset,
        unknown_: u(),
    };
    for offset in [0, 4096, 8191, 3 * 4096 - 1] {
        let got = c.page_error(&OPTS, ask(offset)).unwrap();
        assert_eq!((got.offset, got.length), (offset / 4096 * 4096, 4096));
    }
    let e = c.page_error(&OPTS, ask(3 * 4096)).unwrap_err();
    assert!(matches!(e.kind, ErrorKind::App(E::PastEnd(ref d)) if d.size == 3 * 4096 - 5));
    aspis_store::testing::objects::device(&mut c.channel.server.volume).break_block(at);
    let e = c.page_error(&OPTS, ask(5000)).unwrap_err();
    // The key is what the pager's Fail gives the kernel.
    let key = e.raw.as_ref().unwrap().key;
    assert_eq!((key.interface, key.code), (page_error::ID, 1));
    assert_eq!(e.outcome, Outcome::Failed);
    assert!(matches!(
        e.kind,
        ErrorKind::App(E::MediaError(ref d)) if (d.offset, d.length) == (4096, 4096)
    ));
    let v = &mut c.channel.server.volume;
    let disk = aspis_store::testing::objects::device(v);
    disk.mend();
    assert!(c.page_error(&OPTS, ask(5000)).is_ok());
    c.channel.server.volume.delete(id).unwrap();
    let e = c.page_error(&OPTS, ask(0)).unwrap_err();
    assert!(matches!(e.kind, ErrorKind::App(E::ObjectDeleted(_))));
}

/// No request or reply of the storage server's three interfaces spills but
/// those with a page, for which the server has its buffers from its start. So
/// it allocates nothing for a call, on the path that write-back takes too (ADR
/// 0077, rule 7). The stubs' sizes are the metadata's.
#[test]
fn only_a_page_of_the_storage_servers_spills() {
    for meta in [&store::META, &sequence::META, &page_error::META] {
        for m in meta.methods {
            let of_the_store = meta.name == store::META.name;
            let writes = of_the_store && m.name == "write_page";
            let reads = of_the_store && m.name == "read_page";
            assert_eq!(m.request.may_spill, writes, "{}.{}", meta.name, m.name);
            let reply = m.reply.expect("no one-way method");
            assert_eq!(reply.may_spill, reads, "{}.{}", meta.name, m.name);
            // An answer that is kept for a retry can't be one that spills.
            assert!(!reads || m.readonly);
        }
        // A long request gives a capability to the memory that it is in.
        let gives = meta.name == store::META.name;
        let rights = FLOOR.0 | if gives { Rights::GRANT.0 } else { 0 };
        assert_eq!(meta.session_rights, Rights(rights), "{}", meta.name);
        assert_eq!(meta.grant_since, gives.then_some(0));
    }
    // The largest commit and the longest attribute, which come nearest.
    assert_eq!(
        store::consts::MAX_SET as usize,
        aspis_store::format::log::MAX_SET
    );
    assert_eq!(
        store::consts::MAX_ATTRIBUTE as usize,
        aspis_store::format::record::MAX_ATTRIBUTE
    );
    let ids: Vec<[u8; 32]> = (0..16).map(object).collect();
    let largest = store::methods::commit::Request {
        objects: Seq::Slice(&ids),
        unknown_: u(),
    };
    let body = raw_body(|w| largest.encode(w, &EncodeCx::ANY));
    assert_eq!(body.len(), 520);
    // A manager's own memory never leaves the node, and why a page isn't
    // there does.
    assert!(store::META.local && sequence::META.local && !page_error::META.local);
}

/// No request, reply or stream item of the name service's three interfaces
/// spills, so it starts without buffers for long messages, and could become
/// passive (ADR 0078; ADR 0079). The numbers are the compiler's worst cases,
/// so a field or a bound that grows shows here.
#[test]
fn nothing_the_name_service_says_spills() {
    let mut sizes = Vec::new();
    for meta in [&object_base::META, &collection::META, &directory::META] {
        for m in meta.methods {
            let name = format!("{}.{}", meta.name, m.name);
            let reply = m.reply.expect("no one-way method");
            assert!(!m.request.may_spill && !reply.may_spill, "{name}");
            assert!(m.request.max <= idl::layout::INLINE_REQUEST, "{name}");
            assert!(reply.max <= idl::layout::INLINE_REPLY, "{name}");
            // An item goes in a batch, after the count of its entries.
            let batch = m.stream.map_or(0, |s| 4 + s.entry_max);
            assert!(batch <= idl::layout::INLINE_REPLY, "{name}");
            sizes.push((m.name, m.request.max, reply.max.max(batch)));
        }
        assert_eq!(meta.session_rights, FLOOR, "{}", meta.name);
        assert_eq!(meta.grant_since, None);
        // They cross nodes, as a realm's directories have to.
        assert!(!meta.local, "{}", meta.name);
    }
    // The longest path, name or target of each request, and of each reply.
    assert_eq!(
        sizes,
        [
            ("describe", 4, 858),
            ("supports", 40, 12),
            ("list", 279, 920),
            ("watch", 18, 311),
            ("walk", 520, 421),
            ("open", 556, 436),
            ("open_collection", 522, 436),
            ("link", 295, 4),
            ("link_symbolic", 667, 4),
            ("link_variant", 667, 4),
            ("make_directory", 263, 4),
            ("unlink", 264, 4),
            ("rename", 652, 4),
            ("mount", 295, 4),
        ]
    );
}

/// The bounds of the name service's interfaces, and of what it stores
/// (ADR 0078, rule 11).
#[test]
fn a_directorys_bounds() {
    use collection::types::MemberKind as K;
    assert_eq!(object_base::consts::MAX_INTERFACES, 12);
    assert_eq!(object_base::consts::MAX_ATTRIBUTES, 256);
    assert_eq!(collection::consts::MAX_ROWS, 3);
    let kinds = [K::OBJECT, K::COLLECTION, K::SYMBOLIC_LINK, K::VARIANT_LINK];
    assert_eq!(kinds.map(|k| k.0), [1, 2, 3, 4]);
    // One name fits a directory's entry, its row in a list and its slot.
    use directory::consts as d;
    assert_eq!(d::MAX_NAME, 255);
    assert_eq!(collection::consts::MAX_KEY, d::MAX_NAME);
    assert_eq!(record::consts::MAX_NAME, d::MAX_NAME);
    assert_eq!(record::consts::MAX_TARGET, d::MAX_TARGET);
    assert_eq!((d::MAX_PATH, d::MAX_COMPONENTS), (512, 64));
    assert_eq!((d::MAX_TARGET, d::MAX_RENAME_PATH), (400, 320));
    // `open` never gives a right to change what its caller may only read.
    assert_eq!(
        directory::META.groups,
        ["lookup", "list", "change", "mount"]
    );

    // The largest entry fits a slot of 1 KiB with its length of 2 octets,
    // and the largest header its page.
    let (name, target) = ([0xff; 255], [0xff; 400]);
    let targets = [
        record::types::Target::VariantLink(Bytes::Borrowed(&target)),
        record::types::Target::SymbolicLink(Bytes::Borrowed(&target)),
        record::types::Target::Directory(object(1)),
        record::types::Target::Object(object(1)),
    ];
    let largest = targets.map(|target| {
        let entry = record::types::Entry {
            name: Bytes::Borrowed(&name),
            position: u64::MAX,
            gone: true,
            target,
        };
        let octets = raw_body(|w| entry.encode(w, &EncodeCx::ANY));
        // An empty slot is all zeros, and no entry looks so.
        assert!(octets.iter().any(|b| *b != 0));
        octets.len()
    });
    assert_eq!(largest, [674, 674, 302, 302]);
    assert!(largest.iter().all(|n| *n <= 1024 - 2));
    let header = record::types::Header {
        format: record::consts::FORMAT,
        parent: record::types::Parent::Directory(object(1)),
        highest_position: u64::MAX,
        floor: u64::MAX,
    };
    let octets = raw_body(|w| header.encode(w, &EncodeCx::ANY));
    assert_eq!(octets.len(), 52);
}

// ---- A node's UDP (C75) --------------------------------------------------

/// A server of `aspis.net.udp` whose driver has room for `room` frames, and
/// that echoes what it is given to send.
#[derive(Default)]
struct Net {
    memory: Option<Cap>,
    events: Option<Cap>,
    open: bool,
    room: usize,
    came: Vec<udp::types::Datagram<'static>>,
    results: Vec<udp::types::SendResult>,
}

impl Serve for Net {
    fn serve(&mut self, req: Request<'_, Cap>, resp: &mut Resp<'_>) {
        udp::dispatch(self, req, resp)
    }
}

type UdpFail<'a> = Fail<'a, udp::errors::Error<'a>>;

impl Net {
    fn opened<'a>(&self) -> Result<(), UdpFail<'a>> {
        let why = udp::errors::detail::NotOpen { unknown_: u() };
        match self.open {
            true => Ok(()),
            false => Err(Fail::app(udp::errors::Error::NotOpen(why))),
        }
    }
}

impl udp::Server for Net {
    type Cap = Cap;

    fn state<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: udp::methods::state::Request<'a>,
    ) -> Result<udp::methods::state::Reply<'a>, UdpFail<'a>> {
        const OWN: [udp::types::OwnAddress<'static>; 1] = [udp::types::OwnAddress {
            address: Array(Seq::Slice(&HERE)),
            state: udp::types::AddressState::PREFERRED,
        }];
        Ok(udp::methods::state::Reply {
            generation: 3,
            link_up: true,
            max_payload: 1452,
            addresses: Seq::Slice(&OWN),
            dns: Seq::Slice(&[]),
            unknown_: u(),
        })
    }

    fn open<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: udp::methods::open::Request<'a>,
    ) -> Result<udp::methods::open::Reply<'a, CapArg<'a, Cap>>, UdpFail<'a>> {
        self.open = true;
        Ok(udp::methods::open::Reply {
            datagrams: CapArg::Share(self.memory.as_ref().unwrap()),
            events: CapArg::Share(self.events.as_ref().unwrap()),
            receive_slots: 32,
            send_slots: 32,
            port: 51515,
            unknown_: u(),
        })
    }

    fn receive<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: udp::methods::receive::Request<'a>,
    ) -> Result<udp::methods::receive::Reply<'a>, UdpFail<'a>> {
        self.opened()?;
        Ok(udp::methods::receive::Reply {
            datagrams: Seq::Slice(&self.came),
            unknown_: u(),
        })
    }

    fn send<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        req: udp::methods::send::Request<'a>,
    ) -> Result<udp::methods::send::Reply<'a>, UdpFail<'a>> {
        self.opened()?;
        self.results = req
            .datagrams
            .iter()
            .take(self.room)
            .map(|d| match d.length {
                0..=1452 => udp::types::SendResult::ACCEPTED,
                _ => udp::types::SendResult::TOO_LONG,
            })
            .collect();
        Ok(udp::methods::send::Reply {
            taken: self.results.len() as u16,
            results: Seq::Slice(&self.results),
            unknown_: u(),
        })
    }

    fn sent<'a>(
        &'a mut self,
        _: &Ctx<'a, Cap>,
        _: udp::methods::sent::Request<'a>,
    ) -> Result<udp::methods::sent::Reply<'a>, UdpFail<'a>> {
        self.opened()?;
        Ok(udp::methods::sent::Reply {
            free: Seq::Slice(&[32, 33]),
            unknown_: u(),
        })
    }
}

const HERE: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const THERE: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn datagram(slot: u16, length: u16) -> udp::types::Datagram<'static> {
    udp::types::Datagram {
        slot,
        length,
        remote: Array(Seq::Slice(&THERE)),
        remote_port: 443,
        local: Array(Seq::Slice(&HERE)),
        ecn: 2,
        unproved: true,
    }
}

#[test]
fn a_flows_client_gets_slots_and_passes_full_batches() {
    let full: Vec<_> = (0..16).map(|slot| datagram(slot, 1200)).collect();
    let mut c = udp::Client {
        channel: Loop::new(
            Net {
                room: 16,
                came: full.clone(),
                ..Net::default()
            },
            0,
        ),
    };
    let rw = Rights::READ.union(Rights::WRITE);
    let kernel = |name, rights| Identity {
        kind: Kind::Object(name),
        rights,
        immutable: false,
    };
    let memory = kernel("aspis.kernel.memory", rw.union(Rights::GRANT));
    let events = kernel("aspis.kernel.eventcount", rw.union(Rights::GRANT));
    c.channel.server.memory = Some(c.channel.world.make(memory));
    c.channel.server.events = Some(c.channel.world.make(events));

    let state = c
        .state(&OPTS, udp::methods::state::Request { unknown_: u() })
        .unwrap();
    let own = state.addresses.iter().next().unwrap();
    assert_eq!(
        (own.address, own.state),
        (
            Array(Seq::Slice(&HERE[..])),
            udp::types::AddressState::PREFERRED
        )
    );
    assert_eq!((state.generation, state.max_payload), (3, 1452));

    // Nothing passes before the flow is open.
    let send = |batch| udp::methods::send::Request {
        datagrams: Seq::Slice(batch),
        unknown_: u(),
    };
    let e = c.send(&OPTS, send(&full)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(matches!(
        e.kind,
        ErrorKind::App(udp::errors::Error::NotOpen(_))
    ));

    // The client can't write the eventcount.
    let channel::WithCaps { reply, mut caps } = c
        .open(&OPTS, udp::methods::open::Request { unknown_: u() })
        .unwrap();
    assert_eq!((reply.receive_slots, reply.send_slots), (32, 32));
    let slots = caps.take(reply.datagrams).unwrap();
    let events = caps.take(reply.events).unwrap();
    assert_eq!(c.channel.world.ids[&slots.0].rights, rw);
    assert_eq!(c.channel.world.ids[&events.0].rights, Rights::READ);

    // A full batch each way.
    let give_back: Vec<u16> = (0..16).collect();
    let got = c
        .receive(
            &OPTS,
            udp::methods::receive::Request {
                give_back: Seq::Slice(&give_back),
                unknown_: u(),
            },
        )
        .unwrap();
    assert_eq!(got.datagrams.iter().collect::<Vec<_>>(), full);
    let reply = c.send(&OPTS, send(&full)).unwrap();
    assert_eq!((reply.taken, reply.results.len()), (16, 16));

    // The server looks at the first ones only, and each has its own result.
    c.channel.server.room = 2;
    let mixed = [datagram(32, 0), datagram(33, 1453), datagram(34, 9)];
    let reply = c.send(&OPTS, send(&mixed)).unwrap();
    assert_eq!(reply.taken, 2);
    assert_eq!(
        reply.results.iter().collect::<Vec<_>>(),
        [
            udp::types::SendResult::ACCEPTED,
            udp::types::SendResult::TOO_LONG
        ]
    );

    // A batch of 17 never leaves the client.
    let calls = c.channel.server.results.len();
    let long: Vec<_> = (0..17).map(|slot| datagram(slot, 1)).collect();
    let e = c.send(&OPTS, send(&long)).unwrap_err();
    assert_eq!(e.outcome, Outcome::Refused);
    assert!(e.sent.is_none(), "{e:?}");
    assert_eq!(c.channel.server.results.len(), calls);
}

/// The batch is 16 because a full one fits one message: at its longest, and
/// beside the largest header, no body spills into memory of its own.
#[test]
fn a_full_batch_of_datagrams_fits_one_message() {
    const RECORD: u64 = 40;
    assert_eq!(udp::consts::MAX_BATCH, 16);
    let batch = 4 + 4 + 16 * RECORD;
    let send = udp::META.method(udp::methods::send::NUMBER).unwrap();
    let receive = udp::META.method(udp::methods::receive::NUMBER).unwrap();
    assert_eq!(send.request.max, batch);
    assert_eq!(receive.reply.unwrap().max, batch);
    for method in udp::META.methods {
        assert!(!method.request.may_spill, "{}", method.name);
        assert!(!method.reply.unwrap().may_spill, "{}", method.name);
    }
}

/// An input driver's largest batch goes in one message of the kernel, and one
/// event more is no message at all.
#[test]
fn a_full_batch_of_events_fits_one_message() {
    let submit = input::META.method(2).unwrap();
    assert_eq!(submit.name, "submit");
    assert!(!submit.request.may_spill);
    // The server's reply cache keeps no digest of what was typed. Their number
    // makes these two idempotent, and `describe` has none.
    let methods = input::META.methods.iter();
    assert!(methods.map(|m| m.idempotent).eq([false, true, true]));
    let most = usize::try_from(input::consts::MAX_EVENTS).unwrap();
    let batch = |n: usize| {
        vec![
            input::types::Event {
                page: 0xffff,
                usage: 0xffff,
                value: i32::MIN,
            };
            n
        ]
    };
    let request = |events: &[input::types::Event], w: &mut Writer<'_>| {
        let request = input::methods::submit::Request {
            sequence: u64::MAX,
            at: u64::MAX,
            events: Seq::from(events),
            unknown_: u(),
        };
        request.encode(w, &EncodeCx::ANY)
    };
    let full = batch(most);
    let body = raw_body(|w| request(&full, w));
    // The number, the time, how many, 32 times 8 octets, and an empty tail.
    assert_eq!(body.len(), 8 + 8 + 4 + 256 + 4);
    assert_eq!(body.len(), submit.request.max as usize);
    assert!(body.len() <= 704);
    let mut buf = [0; 704];
    let over = request(&batch(most + 1), &mut Writer::new(&mut buf));
    assert!(over.is_err());
    // Nobody's log shows a key.
    let said = format!("{:?}", full[0]);
    assert!(!said.contains(&i32::MIN.to_string()), "{said}");
    assert_eq!(said.matches("65535").count(), 1, "the page alone: {said}");
}
