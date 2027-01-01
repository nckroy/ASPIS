// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The service's objects in the node's store ([`Store`]), over sessions of the
//! storage server and of the entropy service.
//!
//! **All of it is asked by the thread that checks files,** which answers nobody.
//! So a store that is slow holds up no letter on the screen.
//!
//! **A session that is gone is bound again** by the next call. The storage server
//! of another run has dropped all that wasn't committed, so the change under way
//! fails then, and the library looks what is there.

use alloc::vec::Vec;

use aspis_driver::Process;
use aspis_fonts::library::{Id, Listed, Lost, PAGE, Store};
use aspis_interfaces::aspis::{
    page_error::v1 as page_error,
    sequence::v1 as sequence,
    store::v1::{self as store, errors::Error, methods as m},
};
use aspis_object_id::{Class, ObjectId, Random, Uuid};
use aspis_random::{DRAW, Service};
use aspis_rt::{
    handoff::InPlace,
    kernel::Memory,
    slots::CSlot,
    window::{Area, Copier, Rw},
};
use aspis_session::{Binder, Buffer, Caller, Kernel as _, Long, Rt, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, Disposition, Outcome, RpcError},
    kernel::Slot,
    rpc::v1::types::IndeterminateCause,
    view::{Bytes, Seq, Unknown},
};

/// The grants, by their names in the boot manifest
/// (`tools/boot-manifest/src/entries/fonts.rs`). A node that keeps nothing has
/// neither.
const STORE: &str = "store";
const ENTROPY: &str = "entropy";
/// The variable with the node's authority, in a test build alone. Without it
/// what is stored is read, and nothing new is.
#[cfg(aspis_test_build)]
const TEST_NODE: &str = "test-node";

/// The octets of a long message: a page with what is around it.
const LONG: usize = 2 * PAGE;
const LONG_PAGES: u64 = (LONG / PAGE) as u64;
static ANSWER: InPlace<[u8; LONG]> = InPlace::new([0; LONG]);

const SECOND: u64 = 1_000_000_000;
/// How long one call may take, and all calls of one piece of work.
const CALL: u64 = 20 * SECOND;
const WORK: u64 = 300 * SECOND;
/// How often a call that the server is too busy for is made, and the time
/// between two.
const TRIES: u32 = 50;
const AGAIN: u64 = SECOND / 10;
const LABEL: &str = "fonts";

type Client<'a> = store::Client<Session<'a, Rt, LONG>>;

/// What the other thread gets for this while there is one that can ask the root
/// server.
pub struct Parts {
    store: CSlot,
    entropy: CSlot,
    node: Option<Uuid>,
    /// Memory for a long request, mapped, and addresses for the long answers.
    out: (CSlot, Rw),
    copied: Area,
}

impl Parts {
    /// None on a node that keeps nothing.
    pub fn new(p: &mut Process<'_, '_>) -> Option<Self> {
        p.start.cap(STORE)?;
        let slot = p.slot();
        if let Err(e) = p.start.untyped.make_memory(LONG_PAGES, &slot) {
            panic!("no memory for a long message: {e:?}");
        }
        let memory = Memory::from(Slot(slot.address));
        let window = match Rw::map_in(p.addresses(LONG_PAGES), memory, 0) {
            Ok(w) => w,
            Err((_, e)) => panic!("a long message's memory can't be mapped: {e:?}"),
        };
        Some(Self {
            store: p.named(STORE),
            entropy: p.named(ENTROPY),
            node: node(p),
            out: (slot, window),
            // What is copied may start anywhere in its first page.
            copied: p.addresses(LONG_PAGES + 1),
        })
    }
}

/// The authority under which the node makes IDs. **No production build knows one
/// yet:** the key service does (ADR 0086), and its client takes this place.
#[cfg(aspis_test_build)]
fn node(p: &Process<'_, '_>) -> Option<Uuid> {
    let text = p.text(TEST_NODE);
    (!text.is_empty()).then(|| match text.parse::<Uuid>() {
        Ok(node) if node.is_v8() => node,
        _ => panic!("test-node is no authority"),
    })
}

#[cfg(not(aspis_test_build))]
const fn node(_: &Process<'_, '_>) -> Option<Uuid> {
    None
}

/// The store (module docs).
pub struct Kept<'a> {
    caller: Caller<'a, Rt>,
    grant: CSlot,
    node: Option<Uuid>,
    entropy: Service<'a, Rt, ()>,
    /// The memory of long messages, while no session has it.
    long: Option<Long<'a, Rt>>,
    client: Option<Client<'a>>,
    /// The count at which the work's time is over.
    until: u64,
}

/// What a call came to, when it failed.
enum Ended {
    Lost(Lost),
    NoSuchObject,
    NoSuchAttribute,
    /// It did nothing, and may be made again.
    Busy,
}

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn ended(e: &CallError<'_, Error<'_>>) -> Ended {
    if e.outcome == Outcome::Indeterminate || e.sent.is_some_and(|s| s.may_have_run) {
        return Ended::Lost(Lost::Unsure);
    }
    match e.app() {
        Some(Error::NoSpace(_)) => Ended::Lost(Lost::NoSpace),
        Some(Error::DamagedPage(_) | Error::PastEnd(_)) => Ended::Lost(Lost::Damaged),
        Some(Error::NoSuchObject(_)) => Ended::NoSuchObject,
        Some(Error::NoSuchAttribute(_)) => Ended::NoSuchAttribute,
        Some(Error::TooManyOpen(_) | Error::WriteBackUnfinished(_)) => Ended::Busy,
        // Whether a commit that ends so is on the disk shows later.
        Some(Error::MediaError(_)) => Ended::Lost(Lost::Unsure),
        Some(_) => Ended::Lost(Lost::Away),
        None if e.outcome == Outcome::Refused && e.disposition == Disposition::LATER => Ended::Busy,
        None => Ended::Lost(Lost::Away),
    }
}

/// Whether the session, or the server's run that had it, is gone.
fn is_gone(e: &CallError<'_, Error<'_>>) -> bool {
    match e.rpc() {
        Some(RpcError::SessionEnded(_)) => true,
        Some(RpcError::Indeterminate(d)) => d.cause == IndeterminateCause::SERVER_EXITED,
        _ => false,
    }
}

impl<'a> Kept<'a> {
    pub fn new(caller: &Caller<'a, Rt>, parts: Parts) -> Self {
        let (slot, window) = parts.out;
        let out = match Buffer::new(&caller.kernel, caller.space, slot, window) {
            Ok(b) => b,
            Err(e) => panic!("no buffer for a long message: {e:?}"),
        };
        let Some(answer) = ANSWER.take() else {
            panic!("the memory was taken before");
        };
        let long = Long {
            copier: Copier::new(parts.copied),
            answer,
            out: Some(out),
        };
        Self {
            caller: caller.clone(),
            grant: parts.store,
            node: parts.node,
            entropy: Service::new(caller, parts.entropy, DRAW, LABEL, ()),
            long: Some(long),
            client: None,
            until: 0,
        }
    }

    /// The count at which a call that begins now is late.
    fn by(&self) -> u64 {
        let counts = self.caller.timing.counts(CALL);
        self.caller
            .kernel
            .now()
            .saturating_add(counts)
            .min(self.until)
    }

    /// Its frame is large, and no other call needs it.
    #[inline(never)]
    fn bind(&mut self) -> Result<(), Lost> {
        let mut binder = Binder::new(&self.caller, self.grant);
        let want = Want::all(&store::META, LABEL);
        let bound = binder.bind_with(&want, Until::At(self.by()));
        let mut session = bound.map_err(|_| Lost::Away)?;
        session.set_auto_retries(0);
        drop(session.set_long(self.long.take()));
        self.client = Some(store::Client { channel: session });
        Ok(())
    }

    fn ask<R>(
        &mut self,
        mut call: impl FnMut(&mut Client<'a>, &CallOptions, &Caller<'a, Rt>) -> Result<R, (Ended, bool)>,
    ) -> Result<R, Ended> {
        for _ in 0..TRIES {
            let by = self.by();
            if self.caller.kernel.now() >= by {
                break;
            }
            if self.client.is_none() {
                self.bind().map_err(Ended::Lost)?;
            }
            let Some(client) = &mut self.client else {
                break;
            };
            let options = CallOptions::new(Until::At(by).deadline());
            match call(client, &options, &self.caller) {
                Ok(got) => return Ok(got),
                Err((Ended::Busy, _)) => {
                    let counts = self.caller.timing.counts(AGAIN);
                    let until = self.caller.kernel.now().saturating_add(counts);
                    let _ = self.caller.kernel.sleep_until(until);
                }
                Err((ended, gone)) => {
                    if gone && let Some(mut client) = self.client.take() {
                        self.long = client.channel.set_long(None);
                    }
                    return Err(ended);
                }
            }
        }
        Err(Ended::Lost(Lost::Away))
    }

    /// A new font's ID, whose number nothing else has ever had.
    #[inline(never)]
    fn new_id(&mut self) -> Result<Id, Lost> {
        let node = self.node.ok_or(Lost::Away)?;
        let by = self.by();
        let mut random = [0; Random::LEN];
        let drawn = self.entropy.generate(&mut random, by);
        drawn.map_err(|_| Lost::Away)?;
        // It is rarely needed, so its session isn't kept.
        let mut binder = Binder::new(&self.caller, self.grant);
        let want = Want::all(&sequence::META, LABEL);
        let channel = binder.bind(&want, Until::At(by)).map_err(|_| Lost::Away)?;
        let mut client = sequence::Client { channel };
        let options = CallOptions::new(Until::At(by).deadline());
        let request = sequence::methods::reserve::Request {
            authority: node.octets(),
            count: 1,
            unknown_: u(),
        };
        // A number that is lost on the way is never used, which is allowed.
        let got = client.reserve(&options, request).map_err(|_| Lost::Away)?;
        let random = Random::from_octets(random);
        let id = ObjectId::from_parts(node, got.first, ObjectId::VERSION_1, Class::FONT, random);
        Ok(id.octets())
    }
}

type Failed = (Ended, bool);

fn failed(e: &CallError<'_, Error<'_>>) -> Failed {
    (ended(e), is_gone(e))
}

fn lost(ended: Ended) -> Lost {
    match ended {
        Ended::Lost(why) => why,
        Ended::NoSuchObject | Ended::NoSuchAttribute | Ended::Busy => Lost::Away,
    }
}

/// Gives back what came with an object that the server opened. Nobody maps it
/// or asks why a page isn't there.
fn unused(caller: &Caller<'_, Rt>, mut got: WithCaps<m::create::Reply<'_>, CSlot>) {
    let (memory, errors) = (got.reply.memory, got.reply.errors);
    if let Some(slot) = got.caps.take(memory) {
        caller.space.discard(&caller.kernel, slot);
    }
    if let Some(slot) = got.caps.take(errors) {
        // Its drop closes it.
        drop(Session::<Rt>::new(caller, slot, page_error::MINOR));
    }
}

impl Store for Kept<'_> {
    fn begin(&mut self) {
        let counts = self.caller.timing.counts(WORK);
        self.until = self.caller.kernel.now().saturating_add(counts);
    }

    fn objects(&mut self) -> Result<Listed, Lost> {
        let mut all = Listed::default();
        let mut from_start = true;
        loop {
            let done = self.ask(|client, options, _| {
                let request = m::objects::Request {
                    from_start,
                    unknown_: u(),
                };
                let got = client.objects(options, request).map_err(|e| failed(&e))?;
                all.objects.extend(got.objects.iter());
                all.missing |= got.missing;
                Ok(got.done)
            });
            // What is asked again is told again.
            if done.map_err(lost)? {
                break;
            }
            from_start = false;
        }
        all.objects.sort_unstable();
        all.objects.dedup();
        Ok(all)
    }

    fn create(&mut self, octets: usize) -> Result<Id, Lost> {
        let object = self.new_id()?;
        let made = self.ask(|client, options, caller| {
            let request = m::create::Request {
                object,
                size: octets as u64,
                maximum: 0,
                unknown_: u(),
            };
            let got = client.create(options, request).map_err(|e| failed(&e))?;
            unused(caller, got);
            Ok(())
        });
        made.map_err(lost)?;
        // The pages of an open object can't be written by calls.
        let closed = self.ask(|client, options, _| {
            let request = m::close::Request {
                object,
                unknown_: u(),
            };
            let done = client.close(options, request);
            done.map(drop).map_err(|e| failed(&e))
        });
        // The caller doesn't know the object yet, and looks for it.
        closed.map_err(|_| Lost::Unsure)?;
        Ok(object)
    }

    fn attribute(&mut self, object: &Id, attribute: u32) -> Result<Option<Vec<u8>>, Lost> {
        let got = self.ask(|client, options, _| {
            let request = m::attribute::Request {
                object: *object,
                attribute,
                unknown_: u(),
            };
            let got = client.attribute(options, request);
            got.map(|got| got.value.to_vec()).map_err(|e| failed(&e))
        });
        match got {
            Ok(value) => Ok(Some(value)),
            Err(Ended::NoSuchObject | Ended::NoSuchAttribute) => Ok(None),
            Err(ended) => Err(lost(ended)),
        }
    }

    fn set_attribute(&mut self, object: &Id, attribute: u32, value: &[u8]) -> Result<(), Lost> {
        let done = self.ask(|client, options, _| {
            let request = m::set_attribute::Request {
                object: *object,
                attribute,
                value: Bytes::Borrowed(value),
                unknown_: u(),
            };
            let done = client.set_attribute(options, request);
            done.map(drop).map_err(|e| failed(&e))
        });
        done.map_err(lost)
    }

    fn read_page(&mut self, object: &Id, page: u32, into: &mut Vec<u8>) -> Result<u64, Lost> {
        let size = self.ask(|client, options, _| {
            let request = m::read_page::Request {
                object: *object,
                page: page.into(),
                unknown_: u(),
            };
            let got = client.read_page(options, request).map_err(|e| failed(&e))?;
            let before = u64::from(page) * PAGE as u64;
            let there = got.size.saturating_sub(before).min(PAGE as u64) as usize;
            // What the answer leaves out is zero.
            let end = into.len() + there;
            into.extend(got.data.iter().take(there));
            into.resize(end, 0);
            Ok(got.size)
        });
        match size {
            // Whoever can't read it at all doesn't know that it is damaged.
            Err(Ended::NoSuchObject) => Err(Lost::Damaged),
            size => size.map_err(lost),
        }
    }

    fn write_page(&mut self, object: &Id, page: u32, octets: &[u8]) -> Result<(), Lost> {
        let done = self.ask(|client, options, _| {
            let request = m::write_page::Request {
                object: *object,
                page: page.into(),
                data: Bytes::Borrowed(octets),
                unknown_: u(),
            };
            let done = client.write_page(options, request);
            done.map(drop).map_err(|e| failed(&e))
        });
        done.map_err(lost)
    }

    fn delete(&mut self, object: &Id) -> Result<(), Lost> {
        let done = self.ask(|client, options, _| {
            let request = m::delete::Request {
                object: *object,
                unknown_: u(),
            };
            let done = client.delete(options, request);
            done.map(drop).map_err(|e| failed(&e))
        });
        done.map_err(lost)
    }

    fn revert(&mut self, object: &Id) -> Result<(), Lost> {
        let done = self.ask(|client, options, _| {
            let request = m::revert::Request {
                object: *object,
                unknown_: u(),
            };
            let done = client.revert(options, request);
            done.map(drop).map_err(|e| failed(&e))
        });
        match done {
            Err(Ended::NoSuchObject) => Ok(()),
            done => done.map_err(lost),
        }
    }

    fn commit(&mut self, objects: &[Id]) -> Result<(), Lost> {
        let done = self.ask(|client, options, _| {
            let request = m::commit::Request {
                objects: Seq::Slice(objects),
                unknown_: u(),
            };
            let done = client.commit(options, request);
            done.map(drop).map_err(|e| failed(&e))
        });
        done.map_err(lost)
    }
}
