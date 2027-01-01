// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.status/1` for the programs: what `pst` shows of them. The root server
//! serves the same for the entries of the boot manifest.
//!
//! The place in a page is the room's number, so a program that ends while somebody
//! goes through the pages moves none of the others.

use aspis_interfaces::aspis::status::v1::{
    consts::MAX_PAGE,
    types::{Entry, ServerKind, ServerState},
};
use idl_rt::view::{Str, Unknown};

use crate::{
    machine::{Row, State},
    shares::SHELL,
};

/// The entries of one answer.
#[derive(Debug)]
pub struct Page {
    entries: [Entry<'static>; MAX_PAGE as usize],
    len: usize,
    /// The place to go on from.
    pub next: Option<u16>,
}

impl Page {
    pub fn empty() -> Page {
        Page {
            entries: core::array::from_fn(|_| nobody()),
            len: 0,
            next: None,
        }
    }

    /// The programs from the place `from` on. `count` turns a time in milliseconds
    /// into a count of the node's timer.
    pub fn new(programs: impl Iterator<Item = Row>, from: u16, count: impl Fn(u64) -> u64) -> Page {
        let mut page = Page::empty();
        for row in programs.filter(|row| row.room >= from.into()) {
            let Some(to) = page.entries.get_mut(page.len) else {
                page.next = row.room.try_into().ok();
                break;
            };
            *to = entry(&row, &count);
            page.len += 1;
        }
        page
    }

    pub fn entries(&self) -> &[Entry<'static>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }
}

/// What a place has that no answer shows.
fn nobody() -> Entry<'static> {
    Entry {
        name: Str::Borrowed(""),
        kind: ServerKind::PROGRAM,
        state: ServerState::NOT_STARTED,
        since: None,
        note: None,
        run: 0,
        restarts: 0,
        ended: None,
        unknown_: Unknown::default(),
    }
}

fn entry(row: &Row, count: impl Fn(u64) -> u64) -> Entry<'static> {
    let (state, note) = match row.state {
        State::Starts => (ServerState::STARTING, None),
        State::Runs => (ServerState::RUNNING, None),
        State::Silent => (ServerState::RUNNING, Some("gives no answer")),
    };
    Entry {
        name: Str::Borrowed(SHELL),
        state,
        since: Some(count(row.since)),
        note: note.map(Str::Borrowed),
        // The number counts all programs, and nobody reads it past 65,535. Each
        // start is another program, so none is started again.
        run: u16::try_from(row.run).unwrap_or(u16::MAX),
        ..nobody()
    }
}
