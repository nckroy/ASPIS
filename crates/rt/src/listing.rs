// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The paged listings, followed to their end (kernel specification K41).
//!
//! A listing is a method that returns a page of entries, as many as one
//! message holds, and the cursor to pass for the next page, 0 at the end:
//! `address_space/list`, `job/list_threads`, `job/list_children`, and
//! `list_pieces` on a job or job memory. [`Pages`] calls it from cursor 0
//! until the cursor comes back 0, one page an item. Each page is the
//! method's generated `Results`, with its entries a `Bounded` and, where
//! the listing yields a capability (K42), its status a plain field.
//!
//! The listing isn't a snapshot: what changes between pages may be listed
//! twice, or missed, as the kernel's cursors define. Every kernel cursor
//! is a position, "from here on": an address, a base or a join number, so
//! each page's next cursor is past the one it was called with. A page
//! whose next cursor isn't, the same or behind it, could repeat forever,
//! so [`Pages`] yields that page and then ends with the runtime's
//! `Local::Malformed`, an `internal` error.

use core::marker::PhantomData;

use aspis_interfaces::aspis::kernel::{
    address_space::v1 as space, job::v1 as job, job_memory::v1 as job_memory,
};
use idl_rt::error::CallError;

use crate::kernel::{AddressSpace, Job, JobMemory, Local, local};

/// The pages of one listing (module docs): an iterator of each page, or
/// of the error that ended it.
pub struct Pages<R, E, F> {
    cursor: Option<u64>,
    call: F,
    next: fn(&R) -> u64,
    /// Set when the last page's cursor wasn't past the one passed (module
    /// docs).
    stuck: bool,
    _e: PhantomData<E>,
}

impl<R, E, F> Pages<R, E, F>
where
    F: FnMut(u64) -> Result<R, E>,
{
    /// The pages `call` returns from cursor 0, each giving the next
    /// cursor with `next`.
    pub fn new(call: F, next: fn(&R) -> u64) -> Self {
        Pages {
            cursor: Some(0),
            call,
            next,
            stuck: false,
            _e: PhantomData,
        }
    }
}

impl<R, X, F> Iterator for Pages<R, CallError<'static, X>, F>
where
    F: FnMut(u64) -> Result<R, CallError<'static, X>>,
{
    type Item = Result<R, CallError<'static, X>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.stuck {
            self.stuck = false;
            return Some(Err(local(Local::Malformed)));
        }
        let cursor = self.cursor?;
        match (self.call)(cursor) {
            Ok(page) => {
                let n = (self.next)(&page);
                self.stuck = n != 0 && n <= cursor;
                self.cursor = (n != 0 && n > cursor).then_some(n);
                Some(Ok(page))
            }
            Err(e) => {
                self.cursor = None;
                Some(Err(e))
            }
        }
    }
}

type SpaceError = CallError<'static, space::errors::Error<'static>>;
type JobError = CallError<'static, job::errors::Error<'static>>;
type JobMemoryError = CallError<'static, job_memory::errors::Error<'static>>;

/// The mappings of `space`. With `destination` an empty slot (0 for none)
/// and the write right, each page yields its first mapping's object
/// there, so a caller that wants them all empties it between pages.
pub fn mappings(
    space_: AddressSpace,
    destination: u64,
) -> Pages<
    space::methods::list::Results,
    SpaceError,
    impl FnMut(u64) -> Result<space::methods::list::Results, SpaceError>,
> {
    Pages::new(
        move |c| space::Calls::list(&space_, c, destination),
        |r| r.next,
    )
}

/// The threads of `job` and, along `path`, of its descendants (ADR 0058,
/// rule 9), yielding the first listed into `threads` and its space into
/// `spaces` when those are empty slots.
pub fn threads<'p>(
    job_: Job,
    threads: u64,
    spaces: u64,
    path: &'p [u64],
) -> Pages<
    job::methods::list_threads::Results,
    JobError,
    impl FnMut(u64) -> Result<job::methods::list_threads::Results, JobError> + 'p,
> {
    Pages::new(
        move |c| job::Calls::list_threads(&job_, c, threads, spaces, path),
        |r| r.next,
    )
}

/// The children of `job`, or along `path`, of a descendant, yielding the
/// first listed into `children` when it is an empty slot.
pub fn children<'p>(
    job_: Job,
    children: u64,
    path: &'p [u64],
) -> Pages<
    job::methods::list_children::Results,
    JobError,
    impl FnMut(u64) -> Result<job::methods::list_children::Results, JobError> + 'p,
> {
    Pages::new(
        move |c| job::Calls::list_children(&job_, c, children, path),
        |r| r.next,
    )
}

/// The pieces of `job`'s memory.
pub fn pieces(
    job_: Job,
) -> Pages<
    job::methods::list_pieces::Results,
    JobError,
    impl FnMut(u64) -> Result<job::methods::list_pieces::Results, JobError>,
> {
    Pages::new(move |c| job::Calls::list_pieces(&job_, c), |r| r.next)
}

/// The pieces of the job whose memory `memory` names.
pub fn memory_pieces(
    memory: JobMemory,
) -> Pages<
    job_memory::methods::list_pieces::Results,
    JobMemoryError,
    impl FnMut(u64) -> Result<job_memory::methods::list_pieces::Results, JobMemoryError>,
> {
    Pages::new(
        move |c| job_memory::Calls::list_pieces(&memory, c),
        |r| r.next,
    )
}
