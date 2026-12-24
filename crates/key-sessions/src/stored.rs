// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The storage server, as the key service uses it: the genesis slot, the
//! counters, and the key table, which is one stored object.

use aspis_interfaces::aspis::page_error::v1 as page_error;
use aspis_interfaces::aspis::sequence::v1 as sequence;
use aspis_interfaces::aspis::store::genesis::v1 as genesis;
use aspis_interfaces::aspis::store::v1 as store;
use aspis_keys::{
    ROWS,
    row::PAGE,
    world::{Facts, PIECE, Piece, Storage, StoreError, Time},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_rt::slots::CSlot;
use aspis_session::{Caller, Kernel, Session, Until};
use idl_rt::channel::{CallOptions, WithCaps};
use idl_rt::view::{Bytes, Seq, Unknown};
use idl_rt::wire::Id;

use crate::link::{Link, Undone, count};

/// The key table's length in octets.
pub const TABLE_LEN: u64 = (ROWS * PAGE) as u64;

/// Where one page of the key table is mapped at a time. [`crate::Mapped`] is
/// the real one. An access to a page that isn't in memory waits for the
/// storage server for at most `fetch` counts. **Then the thread faults, and
/// the process ends with it,** as it does when the storage server ends
/// meanwhile. So the caller asks first whether the page can be read.
pub trait Page {
    /// Copies a page of the memory object. False if it can't be mapped.
    fn load(&mut self, object: CSlot, page: u64, fetch: u64, to: &mut [u8; PAGE]) -> bool;
    /// Writes a page of it. False if it can't be mapped, and then nothing is
    /// written.
    fn save(&mut self, object: CSlot, page: u64, fetch: u64, from: &[u8; PAGE]) -> bool;
}

/// Clears what a call with a secret left on the stack.
pub type Clear = fn();

/// What the program has of the storage server. All of it stays the program's.
#[derive(Clone, Copy, Debug)]
pub struct Grants {
    /// The bind grant for `aspis.store` and `aspis.store.genesis`.
    pub objects: CSlot,
    /// The session of `aspis.sequence` that the storage server offers. It
    /// can't be bound again, so once it has ended there are no more numbers.
    pub numbers: CSlot,
}

type SlotClient<'a, K> = genesis::Client<Session<'a, K>>;

/// The storage server (module docs).
pub struct Stored<'a, K: Kernel, P> {
    slot: Link<'a, K, SlotClient<'a, K>>,
    objects: Link<'a, K, store::Client<Session<'a, K>>>,
    numbers: Link<'a, K, sequence::Client<Session<'a, K>>>,
    page: P,
    clear: Clear,
    /// The key table's memory may hold a change that wasn't committed. It may
    /// at the start too: this process's last run may have left one.
    unsure: bool,
}

/// It says nothing of what went through it.
impl<K: Kernel, P> core::fmt::Debug for Stored<'_, K, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stored").finish_non_exhaustive()
    }
}

/// The key table while it is open.
struct Open<'a, K: Kernel> {
    memory: CSlot,
    /// Says whether a page of it can be read.
    errors: page_error::Client<Session<'a, K>>,
}

fn unknown<'u>() -> Unknown<'u> {
    Unknown::default()
}

/// What the genesis slot's errors mean. Those of a call that may have changed
/// the slot halfway have the outcome "failed".
fn slot_error(e: &genesis::errors::Error<'_>) -> StoreError {
    use genesis::errors::Error;
    match e {
        // The staging area doesn't have what was put there.
        Error::OutOfOrder(_) | Error::Incomplete(_) => StoreError::Staging,
        Error::HasRow(_) => StoreError::HasRow,
        Error::Full(_) => StoreError::Full,
        Error::UnknownSerial(_) | Error::VolumeOffline(_) => StoreError::Offline,
        // Both say that nothing was changed, and trying again won't help.
        Error::OutOfRange(_) | Error::NoAuthority(_) => StoreError::Offline,
        // `media_error`: the disk failed in the middle. Or it is an error of
        // a later minor.
        _ => StoreError::Unknown,
    }
}

/// What the object store's errors mean, where no other meaning is given.
fn object_error(e: &store::errors::Error<'_>) -> StoreError {
    use store::errors::Error;
    match e {
        Error::NoSuchObject(_) => StoreError::Gone,
        Error::TooLarge(_) | Error::NoSpace(_) => StoreError::Full,
        // All of them are refusals, and nothing was committed.
        Error::ObjectExists(_)
        | Error::InvalidObject(_)
        | Error::OverMaximum(_)
        | Error::InvalidSet(_)
        | Error::NoSuchAttribute(_)
        | Error::InvalidAttribute(_)
        | Error::VolumeOffline(_)
        | Error::TooManyOpen(_)
        | Error::WriteBackUnfinished(_) => StoreError::Offline,
        // `media_error`, or an error of a later minor.
        _ => StoreError::Unknown,
    }
}

fn number_error(e: &sequence::errors::Error<'_>) -> StoreError {
    use sequence::errors::Error;
    match e {
        Error::Exhausted(_) => StoreError::Full,
        // Numbers that the volume may have used up are never given, so
        // whoever asks again gets others.
        Error::NoSuchAuthority(_) | Error::InvalidCount(_) | Error::VolumeOffline(_) => {
            StoreError::Offline
        }
        _ => StoreError::Unknown,
    }
}

/// Why a page can't be read. Only what the disk has is the page's fault.
fn page_unreadable(e: &page_error::errors::Error<'_>) -> StoreError {
    use page_error::errors::Error;
    match e {
        Error::MediaError(_) | Error::ChecksumMismatch(_) | Error::PastEnd(_) => {
            StoreError::Unreadable
        }
        Error::ObjectDeleted(_) => StoreError::Unknown,
        Error::VolumeOffline(_) | Error::NoSpace(_) => StoreError::Offline,
        _ => StoreError::Unknown,
    }
}

impl<'a, K: Kernel, P: Page> Stored<'a, K, P> {
    /// It does nothing yet. `clear` runs after each call that had a piece of
    /// the slot.
    pub fn new(caller: &Caller<'a, K>, grants: Grants, page: P, clear: Clear) -> Self {
        let (objects, numbers) = (grants.objects, grants.numbers);
        Stored {
            slot: Link::new(caller, objects, &genesis::META, |channel| genesis::Client {
                channel,
            }),
            objects: Link::new(caller, objects, &store::META, |channel| store::Client {
                channel,
            }),
            numbers: Link::given(
                caller,
                numbers,
                &sequence::META,
                sequence::MINOR,
                |channel| sequence::Client { channel },
            ),
            page,
            clear,
            unsure: true,
        }
    }

    /// Makes a change of the slot. The runtime doesn't send it again by
    /// itself: the server clears the staging area whatever comes of a change,
    /// so the second answer would be about that, and hide the first.
    fn change(
        &mut self,
        until: Time,
        mut once: impl FnMut(&mut SlotClient<'a, K>, &CallOptions) -> Result<(), Undone>,
    ) -> Result<(), StoreError> {
        self.slot.call(until, |client, opts| {
            client.channel.set_auto_retries(0);
            let done = once(client, opts);
            // As many as there may be, for every other call.
            client.channel.set_auto_retries(u8::MAX);
            done
        })
    }

    // ---- The key table ---------------------------------------------------

    /// What an answer brought. The capabilities are this thread's from here.
    fn opened(
        caller: &Caller<'a, K>,
        memory: Option<CSlot>,
        errors: Option<CSlot>,
    ) -> Result<Open<'a, K>, Undone> {
        let errors = errors.map(|cap| page_error::Client {
            channel: Session::new(caller, cap, page_error::MINOR),
        });
        match (memory, errors) {
            (Some(memory), Some(errors)) => Ok(Open { memory, errors }),
            (memory, _) => {
                if let Some(memory) = memory {
                    caller.space.discard(&caller.kernel, memory);
                }
                Err(Undone::UNUSABLE)
            }
        }
    }

    fn give_up(&self, open: Open<'a, K>) {
        let caller = &self.objects.caller;
        caller.space.discard(&caller.kernel, open.memory);
        // The session is closed with its drop.
    }

    /// Drops what may be written in the key table and isn't committed.
    fn settle(&mut self, table: &ObjectId, until: Time) -> Result<(), StoreError> {
        if !self.unsure {
            return Ok(());
        }
        let object = table.octets();
        self.objects.call(until, |client, opts| {
            let unknown_ = unknown();
            let request = store::methods::revert::Request { object, unknown_ };
            let done = client.revert(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        })?;
        self.unsure = false;
        Ok(())
    }

    /// Opens the key table. If the disk can't read what leads to it, no row
    /// can be read. But the server says the same when the disk's driver
    /// doesn't answer, which passes. So the driver is asked something else.
    fn open(&mut self, table: &ObjectId, until: Time) -> Result<Open<'a, K>, StoreError> {
        let object = table.octets();
        let caller = self.objects.caller.clone();
        let opened = self.objects.call(until, |client, opts| {
            let request = store::methods::open::Request {
                object,
                maximum: TABLE_LEN,
                unknown_: unknown(),
            };
            let answer = client.open(opts, request).map_err(|e| {
                Undone::of(&e, |e| match e {
                    store::errors::Error::MediaError(_) => StoreError::Unreadable,
                    e => object_error(e),
                })
            })?;
            let WithCaps { reply, mut caps } = answer;
            let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
            Self::opened(&caller, memory, errors)
        });
        if matches!(opened, Err(StoreError::Unreadable)) {
            self.facts(until)?;
        }
        opened
    }

    /// Whether the page can be read, so that no access to it faults for what
    /// the disk has.
    fn look(&self, open: &mut Open<'a, K>, page: u64, until: Time) -> Result<(), StoreError> {
        let caller = &self.objects.caller;
        let _apart = caller.kernel.serve(None);
        let opts = CallOptions::new(Until::At(count(caller, until)).deadline());
        let offset = page.saturating_mul(PAGE as u64);
        let unknown_ = unknown();
        let request = page_error::methods::page_error::Request { offset, unknown_ };
        let answer = open.errors.page_error(&opts, request).map(drop);
        answer.map_err(|e| Undone::of(&e, page_unreadable).error)
    }

    /// Opens the table, and has `then` do something with one page that can be
    /// read, in the time that is left.
    fn with_page(
        &mut self,
        table: &ObjectId,
        row: usize,
        until: Time,
        then: impl FnOnce(&mut P, CSlot, u64, u64) -> bool,
    ) -> Result<(), StoreError> {
        let page = u64::try_from(row).ok().filter(|_| row < ROWS);
        let page = page.ok_or(StoreError::Unreadable)?;
        let mut open = self.open(table, until)?;
        let looked = self.look(&mut open, page, until);
        let done = looked.and_then(|()| {
            let caller = &self.objects.caller;
            let left = count(caller, until).saturating_sub(caller.kernel.now());
            // With no time left the first access would fault.
            let there = left > 0 && then(&mut self.page, open.memory, page, left);
            there.then_some(()).ok_or(StoreError::Offline)
        });
        self.give_up(open);
        done
    }

    /// Commits what was done on the same session. If the storage server has
    /// started again since, the change went with its last run, and the new
    /// one would commit nothing and say that it is done.
    fn commit(&mut self, table: &ObjectId, until: Time) -> Result<(), StoreError> {
        let objects: [Id; 1] = [table.octets()];
        self.objects.go_on(until, |client, opts| {
            let request = store::methods::commit::Request {
                objects: Seq::Slice(&objects),
                unknown_: unknown(),
            };
            let done = client.commit(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, object_error))
        })
    }
}

impl<K: Kernel, P: Page> Storage for Stored<'_, K, P> {
    fn facts(&mut self, until: Time) -> Result<Facts, StoreError> {
        self.slot.call(until, |client, opts| {
            let unknown_ = unknown();
            let request = genesis::methods::facts::Request { unknown_ };
            match client.facts(opts, request) {
                Ok(reply) => Ok(Facts {
                    counters: reply.counters,
                    serial: reply.serial.map(|serial| serial.to_vec()),
                }),
                Err(e) => Err(Undone::of(&e, slot_error)),
            }
        })
    }

    fn read(
        &mut self,
        at: usize,
        part: &mut [u8; PIECE],
        until: Time,
    ) -> Result<Piece, StoreError> {
        let at = u16::try_from(at).map_err(|_| StoreError::Offline)?;
        let read = self.slot.call(until, |client, opts| {
            let unknown_ = unknown();
            let request = genesis::methods::read::Request { at, unknown_ };
            let read = match client.read(opts, request) {
                Ok(reply) => match part.get_mut(..reply.part.len()) {
                    Some(to) => {
                        to.copy_from_slice(&reply.part);
                        Ok(Piece {
                            len: reply.part.len(),
                            record: usize::from(reply.length),
                        })
                    }
                    None => Err(Undone::UNUSABLE),
                },
                Err(e) => Err(Undone::of(&e, slot_error)),
            };
            client.channel.clear_messages();
            read
        });
        if read.is_err() {
            part.fill(0);
        }
        (self.clear)();
        read
    }

    fn put(&mut self, at: usize, part: &[u8], until: Time) -> Result<(), StoreError> {
        let at = u16::try_from(at).map_err(|_| StoreError::Offline)?;
        let put = self.slot.call(until, |client, opts| {
            let request = genesis::methods::put::Request {
                at,
                part: Bytes::Borrowed(part),
                unknown_: unknown(),
            };
            let put = client.put(opts, request).map(drop);
            let put = put.map_err(|e| Undone::of(&e, slot_error));
            client.channel.clear_messages();
            put
        });
        (self.clear)();
        put
    }

    fn replace(&mut self, len: usize, until: Time) -> Result<(), StoreError> {
        let length = u16::try_from(len).map_err(|_| StoreError::Offline)?;
        self.change(until, |client, opts| {
            let unknown_ = unknown();
            let request = genesis::methods::replace::Request { length, unknown_ };
            let done = client.replace(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, slot_error))
        })
    }

    fn renew(&mut self, len: usize, authority: Uuid, until: Time) -> Result<(), StoreError> {
        let length = u16::try_from(len).map_err(|_| StoreError::Offline)?;
        self.change(until, |client, opts| {
            let request = genesis::methods::renew::Request {
                length,
                authority: authority.octets(),
                unknown_: unknown(),
            };
            let done = client.renew(opts, request).map(drop);
            done.map_err(|e| Undone::of(&e, slot_error))
        })
    }

    fn reserve(
        &mut self,
        authority: Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), StoreError> {
        self.numbers.call(until, |client, opts| {
            let request = sequence::methods::reserve::Request {
                authority: authority.octets(),
                count,
                unknown_: unknown(),
            };
            match client.reserve(opts, request) {
                Ok(reply) => Ok((reply.first, reply.last)),
                Err(e) => Err(Undone::of(&e, number_error)),
            }
        })
    }

    fn make_table(&mut self, table: &ObjectId, until: Time) -> Result<(), StoreError> {
        let object = table.octets();
        let caller = self.objects.caller.clone();
        let made = self.objects.call(until, |client, opts| {
            let request = store::methods::create::Request {
                object,
                size: TABLE_LEN,
                maximum: TABLE_LEN,
                unknown_: unknown(),
            };
            match client.create(opts, request) {
                Ok(WithCaps { reply, mut caps }) => {
                    let (memory, errors) = (caps.take(reply.memory), caps.take(reply.errors));
                    Self::opened(&caller, memory, errors).map(Some)
                }
                // An earlier try made it, whose answer or commit got lost.
                Err(e) if matches!(e.app(), Some(store::errors::Error::ObjectExists(_))) => {
                    Ok(None)
                }
                Err(e) => Err(Undone::of(&e, object_error)),
            }
        })?;
        if let Some(open) = made {
            self.give_up(open);
        }
        self.commit(table, until)
    }

    fn read_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &mut [u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError> {
        let read = self.settle(table, until).and_then(|()| {
            self.with_page(table, row, until, |to, memory, n, fetch| {
                to.load(memory, n, fetch, page)
            })
        });
        if read.is_err() {
            page.fill(0);
        }
        read
    }

    /// The page is read before it is written, by the storage server at least:
    /// a page that the disk can't read any more can't be written either, as
    /// long as a write goes through a mapping.
    fn write_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &[u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError> {
        self.settle(table, until)?;
        // From here on until the commit is known, the next use of the table
        // begins with what was last committed.
        self.unsure = true;
        self.with_page(table, row, until, |to, memory, n, fetch| {
            to.save(memory, n, fetch, page)
        })?;
        self.commit(table, until)?;
        self.unsure = false;
        Ok(())
    }
}
