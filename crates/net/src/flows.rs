// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which session has each flow now.

use core::net::Ipv6Addr;

use crate::policy::{ROWS, Row};

/// The flows of [`ROWS`], each with the session that opened it last. `S` is
/// the server's name for a session. The server never uses one name for two
/// sessions without [`close`](Self::close) between them.
#[derive(Clone, Debug)]
pub struct Flows<S> {
    holders: [Option<S>; ROWS.len()],
}

/// What [`Flows::open`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Opened<S> {
    /// The flow.
    pub row: &'static Row,
    /// The session that had it until now. What an earlier `open` gave ends,
    /// also when this is the same session.
    pub before: Option<S>,
}

impl<S: Copy + PartialEq> Default for Flows<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Copy + PartialEq> Flows<S> {
    /// Every flow, with no session.
    pub const fn new() -> Self {
        Self {
            holders: [None; ROWS.len()],
        }
    }

    /// Opens the flow of a session's role. The latest session to open a flow
    /// has it: a client that was started again takes it from its earlier
    /// run. None, and nothing changes, for a session with no role or with
    /// one that has no row.
    pub fn open(&mut self, role: Option<u32>, session: S) -> Option<Opened<S>> {
        let role = role?;
        let (row, holder) = Self::rows()
            .zip(&mut self.holders)
            .find(|(row, _)| row.role == role)?;
        Some(Opened {
            row,
            before: holder.replace(session),
        })
    }

    /// The flow that a session has. None before it opened one, and once
    /// another session took it.
    pub fn of(&self, session: S) -> Option<&'static Row> {
        self.held()
            .find(|(_, holder)| *holder == session)
            .map(|(row, _)| row)
    }

    /// Whose a datagram is that came from `remote` to our port `port`. None
    /// when no session has that flow, or when the flow may not talk to
    /// `remote`: then nobody hears of it.
    pub fn receiver(&self, port: u16, remote: &Ipv6Addr, remote_port: u16) -> Option<S> {
        self.held()
            .find(|(row, _)| row.port == port && row.allows(remote, remote_port))
            .map(|(_, holder)| holder)
    }

    /// Takes a session's flow away, once the session has ended, and gives
    /// it. None if it had none.
    pub fn close(&mut self, session: S) -> Option<&'static Row> {
        let (row, holder) = Self::rows()
            .zip(&mut self.holders)
            .find(|(_, holder)| **holder == Some(session))?;
        *holder = None;
        Some(row)
    }

    /// The flows that are open, each with its session.
    pub fn held(&self) -> impl Iterator<Item = (&'static Row, S)> {
        Self::rows()
            .zip(self.holders)
            .filter_map(|(row, holder)| Some((row, holder?)))
    }

    fn rows() -> core::slice::Iter<'static, Row> {
        const { &ROWS }.iter()
    }
}
