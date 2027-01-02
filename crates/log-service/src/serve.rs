// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.log/1`, whose methods only read.
//!
//! **What a session may read is in its grant's role,** two bits
//! ([`RECORDS`], [`ENDS`]). Each method looks at them before anything else.
//! Without its bit a call gets `method_not_granted`, whatever it asks for,
//! and is counted with who read.
//!
//! **A reply has at most 8 KiB, and is made in the service's one buffer.** So
//! whoever asks costs no memory, and one call reads 16 pages at most.

use aspis_interfaces::aspis::log::v1::{
    MINOR, Server, consts,
    errors::{Error, detail},
    methods::{changed, crash_text, crashes, info, read, readers, writers},
    types,
};
use aspis_log::Date;
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Bytes, Seq, Str, Unknown},
    wire::{DecodeCx, EncodeCx, EncodeError, Mode, Reader, Writer},
};

use crate::crash::{Kind, Record};
use crate::form::{Key, Rows, WRITERS};
use crate::limits;
use crate::service::{Object, Service, Status};
use crate::view::{self, Cursor};
use crate::who::ENTRIES;
use crate::world::Storage;

/// The bit of a role that may read every server's records.
pub const RECORDS: u32 = 1 << 0;
/// The bit that may read crash and boot records, and who read.
pub const ENDS: u32 = 1 << 1;

/// Whether a grant with this role may bind. Without a bit there is no call.
pub const fn may_bind(role: u32) -> bool {
    role & (RECORDS | ENDS) != 0
}

/// The octets of a list in a reply. The rest of the 8 KiB is for what stands
/// beside it.
pub(crate) const LIST: usize = limits::REPLY - 64;
const PART: usize = consts::MAX_PART as usize;
const _: () = assert!(PART <= LIST);
const _: () = assert!(crate::boots::BOOTS == consts::MAX_BOOTS as usize);
const _: () = assert!(WRITERS <= consts::MAX_WRITERS as usize);

/// One request of a client.
pub struct Session<'s, S, C> {
    pub service: &'s mut Service,
    pub storage: &'s mut S,
    /// The node's count.
    pub now: u64,
    /// The label and the role of its grant.
    pub label: &'s str,
    pub role: u32,
    /// The eventcount that advances at each commit.
    pub changed: &'s C,
}

type Answer<'a, R> = Result<R, Fail<'a, Error<'a>>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn not_now<'a>() -> Fail<'a, Error<'a>> {
    Fail::app(Error::NotNow(detail::NotNow { unknown_: u() }))
}

/// A list in the reply's buffer: a count, and then its items.
struct List<'b> {
    buf: &'b mut [u8; LIST],
    len: usize,
    count: u32,
    most: u32,
}

impl<'b> List<'b> {
    fn new(buf: &'b mut [u8; LIST], most: u32) -> List<'b> {
        List {
            buf,
            len: 4,
            count: 0,
            most,
        }
    }

    /// Adds an item. False if it has no room.
    fn add(&mut self, item: impl FnOnce(&mut Writer<'_>) -> Result<(), EncodeError>) -> bool {
        let Some(rest) = self.buf.get_mut(self.len..) else {
            return false;
        };
        let mut w = Writer::new(rest);
        if self.count == self.most || item(&mut w).is_err() {
            return false;
        }
        self.len += w.len();
        self.count += 1;
        true
    }

    /// Ends the list, and gives its octets.
    fn end(self) -> &'b [u8] {
        if let Some(count) = self.buf.first_chunk_mut::<4>() {
            *count = self.count.to_be_bytes();
        }
        self.buf.get(..self.len).unwrap_or_default()
    }
}

/// The list that [`List`] made, as the reply has it.
macro_rules! seq {
    ($octets:expr, $most:expr, $decode:expr) => {{
        let mut cx = DecodeCx::new(MINOR, Mode::Tolerant, 0);
        Seq::decode(&mut Reader::new($octets), &mut cx, $most, $decode).unwrap_or_default()
    }};
}

impl<S: Storage, C> Session<'_, S, C> {
    /// Refuses a call whose role has none of these bits.
    fn may<'a>(&mut self, bits: u32) -> Result<(), Fail<'a, Error<'a>>> {
        if self.role & bits != 0 {
            return Ok(());
        }
        self.service.bound(self.label, true, self.now);
        Err(Fail::rpc(RpcError::MethodNotGranted(
            rpc::MethodNotGranted { unknown_: u() },
        )))
    }
}

fn crash<'a>(r: &Record<'a>) -> types::Crash<'a> {
    types::Crash {
        number: r.number,
        kind: match r.kind {
            Kind::Boot => types::CrashKind::BOOT,
            Kind::End => types::CrashKind::END,
        },
        name: Str::Borrowed(r.name),
        run: r.run,
        boot: r.boot,
        observed: r.observed,
        sequence: r.sequence,
        summary: Str::Borrowed(r.summary),
        copied: Str::Borrowed(r.copied),
        report: r.report,
        unknown_: u(),
    }
}

impl<S: Storage, C: Clone + 'static> Server for Session<'_, S, C> {
    type Cap = C;

    fn writers<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: writers::Request<'a>,
    ) -> Answer<'a, writers::Reply<'a>> {
        self.may(RECORDS)?;
        self.service.object().ok_or_else(not_now)?;
        let mut list = List::new(&mut self.service.reply, consts::MAX_WRITERS);
        let names = &self.service.names;
        let mut next = None;
        for at in usize::try_from(req.from).unwrap_or(WRITERS)..WRITERS {
            let Some(name) = names.get(at) else { continue };
            let last = self
                .service
                .writers
                .get(at)
                .map_or(Key::default(), |w| w.key);
            let added = list.add(|w| {
                let writer = types::Writer {
                    name: Str::Borrowed(name),
                    boot: last.boot,
                    sequence: last.sequence,
                    observed: last.observed,
                    unknown_: u(),
                };
                writer.encode(w, &EncodeCx::ANY)
            });
            if !added {
                next = Some(at as u32);
                break;
            }
        }
        Ok(writers::Reply {
            writers: seq!(list.end(), consts::MAX_WRITERS, types::Writer::decode),
            next,
            unknown_: u(),
        })
    }

    fn read<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: read::Request<'a>,
    ) -> Answer<'a, read::Reply<'a>> {
        self.may(RECORDS)?;
        let (id, layout) = self.service.object().ok_or_else(not_now)?;
        let service = &mut *self.service;
        let place = (0..WRITERS).find(|w| service.names.get(*w) == Some(&*req.writer));
        let place = place.ok_or_else(|| {
            Fail::app(Error::NoSuchWriter(detail::NoSuchWriter { unknown_: u() }))
        })?;
        let mut cursor = req.after.map_or_else(Cursor::default, |c| Cursor {
            key: Key {
                boot: c.boot,
                sequence: c.sequence,
                observed: c.observed,
            },
            pages: [c.day_page, c.recent_page],
        });
        let [day, recent] = service.writers[place].ends;
        let rows = Rows::both(layout, place, &service.stretches);
        let halves = [(rows[0], day), (rows[1], recent)];
        let mut list = List::new(&mut service.reply, consts::MAX_RECORDS);
        let mut object = Object {
            storage: self.storage,
            id,
        };
        let looks = limits::READ_LOOKS;
        let buffers = &mut service.scratch;
        let more = view::lines(&mut object, halves, &mut cursor, looks, buffers, |line| {
            line.written.level < req.least
                || list.add(|w| {
                    let kept = types::Kept {
                        writer: req.writer.clone(),
                        boot: line.key.boot,
                        sequence: line.key.sequence,
                        observed: line.key.observed,
                        repeated: line.repeated,
                        lost_before: line.lost,
                        record: line.written.clone(),
                        unknown_: u(),
                    };
                    kept.encode(w, &EncodeCx::ANY)
                })
        });
        let more = more.map_err(|_| not_now())?;
        Ok(read::Reply {
            records: seq!(list.end(), consts::MAX_RECORDS, types::Kept::decode),
            next: types::Cursor {
                boot: cursor.key.boot,
                sequence: cursor.key.sequence,
                observed: cursor.key.observed,
                day_page: cursor.pages[0],
                recent_page: cursor.pages[1],
            },
            more,
            unknown_: u(),
        })
    }

    fn crashes<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: crashes::Request<'a>,
    ) -> Answer<'a, crashes::Reply<'a>> {
        self.may(ENDS)?;
        let (id, layout) = self.service.object().ok_or_else(not_now)?;
        let service = &mut *self.service;
        let mut list = List::new(&mut service.reply, consts::MAX_CRASHES);
        let mut object = Object {
            storage: self.storage,
            id,
        };
        let mut from = req.from;
        let mut next = None;
        for _ in &service.slots {
            let slots = service.slots.iter().enumerate();
            let later = slots.filter_map(|(at, s)| Some((s.as_ref()?.number, at)));
            let Some((number, slot)) = later.filter(|(n, _)| *n >= from).min() else {
                break;
            };
            let page = &mut service.scratch[0];
            let record = view::record(&mut object, &layout, slot, page);
            let record = record.map_err(|_| not_now())?;
            // One that waits for its commit isn't there yet.
            if let Some(record) = record.filter(|r| r.number == number)
                && !list.add(|w| crash(&record).encode(w, &EncodeCx::ANY))
            {
                next = Some(number);
                break;
            }
            from = number.saturating_add(1);
        }
        Ok(crashes::Reply {
            crashes: seq!(list.end(), consts::MAX_CRASHES, types::Crash::decode),
            next,
            unknown_: u(),
        })
    }

    fn crash_text<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: crash_text::Request<'a>,
    ) -> Answer<'a, crash_text::Reply<'a>> {
        self.may(ENDS)?;
        let (id, layout) = self.service.object().ok_or_else(not_now)?;
        let none = || Fail::app(Error::NoSuchRecord(detail::NoSuchRecord { unknown_: u() }));
        let service = &mut *self.service;
        let its =
            |s: &Option<crate::crash::Slot>| s.as_ref().is_some_and(|s| s.number == req.number);
        let slot = service.slots.iter().position(its).ok_or_else(none)?;
        let mut object = Object {
            storage: self.storage,
            id,
        };
        let page = &mut service.scratch[0];
        let record = view::record(&mut object, &layout, slot, page);
        let length = record.map_err(|_| not_now())?.map_or(0, |r| r.report);
        let into = service.reply.get_mut(..PART).unwrap_or_default();
        let from = usize::try_from(req.from).unwrap_or(usize::MAX);
        let done = view::report(&mut object, &layout, slot, req.number, from, into, page);
        let done = done.map_err(|_| not_now())?.ok_or_else(none)?;
        Ok(crash_text::Reply {
            part: Bytes::Borrowed(service.reply.get(..done).unwrap_or_default()),
            length,
            unknown_: u(),
        })
    }

    fn readers<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        req: readers::Request<'a>,
    ) -> Answer<'a, readers::Reply<'a>> {
        self.may(ENDS)?;
        self.service.object().ok_or_else(not_now)?;
        let mut list = List::new(&mut self.service.reply, consts::MAX_READERS);
        let mut next = None;
        for at in usize::try_from(req.from).unwrap_or(ENTRIES)..ENTRIES {
            let Some(r) = self.service.who.get(at) else {
                continue;
            };
            let reader = types::Reader {
                label: Str::Borrowed(r.label),
                day: r.day,
                boot: r.boot,
                first: r.first,
                bound: r.bound,
                refused: r.refused,
                unknown_: u(),
            };
            if !list.add(|w| reader.encode(w, &EncodeCx::ANY)) {
                next = Some(at as u32);
                break;
            }
        }
        Ok(readers::Reply {
            readers: seq!(list.end(), consts::MAX_READERS, types::Reader::decode),
            next,
            unknown_: u(),
        })
    }

    fn info<'a>(&'a mut self, _: &Ctx<'a, C>, _: info::Request<'a>) -> Answer<'a, info::Reply<'a>> {
        self.may(RECORDS | ENDS)?;
        let open = self.service.object().is_some();
        let state = match self.service.status() {
            Status::Waiting => types::State::WAITING,
            Status::Running => types::State::RUNNING,
            Status::Degraded => types::State::DEGRADED,
        };
        let keeping = self.service.room().map(|r| types::Keeping {
            days: r.days,
            room: r.room,
            unknown_: u(),
        });
        let mut list = List::new(&mut self.service.reply, consts::MAX_BOOTS);
        let boots = self.service.boots.iter().filter(|_| open);
        for boot in boots.clone() {
            let anchor = boot.anchor.map(|a| types::Anchor {
                at: a.at,
                date: Date {
                    seconds: a.seconds,
                    nanos: 0,
                },
                unknown_: u(),
            });
            let boot = types::Boot {
                number: boot.number,
                start: boot.start,
                last: boot.last,
                frequency: boot.frequency,
                anchor,
                unknown_: u(),
            };
            list.add(|w| boot.encode(w, &EncodeCx::ANY));
        }
        Ok(info::Reply {
            state,
            boot: boots.max_by_key(|b| b.number).map_or(0, |b| b.number),
            now: self.now,
            boots: seq!(list.end(), consts::MAX_BOOTS, types::Boot::decode),
            keeping,
            unknown_: u(),
        })
    }

    fn changed<'a>(
        &'a mut self,
        _: &Ctx<'a, C>,
        _: changed::Request<'a>,
    ) -> Answer<'a, changed::Reply<'a, CapArg<'a, C>>> {
        self.may(RECORDS | ENDS)?;
        Ok(changed::Reply {
            count: CapArg::Share(self.changed),
            unknown_: u(),
        })
    }
}
