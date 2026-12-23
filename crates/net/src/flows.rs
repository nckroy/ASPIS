// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Which session has each flow now.

use core::net::Ipv6Addr;

use crate::{
    policy::{Kind, RANDOM_PORTS, ROWS, Row},
    time::Random,
};

/// The flows of [`ROWS`], each with the session that opened it last. `S` is
/// the server's name for a session. The server never uses one name for two
/// sessions without [`close`](Self::close) between them.
#[derive(Clone, Debug)]
pub struct Flows<S> {
    holders: [Option<S>; ROWS.len()],
    /// The local port of each flow that is open.
    ports: [u16; ROWS.len()],
}

/// What [`Flows::open`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Opened<S> {
    /// The flow.
    pub row: &'static Row,
    /// Its local port.
    pub port: u16,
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
            ports: [0; ROWS.len()],
        }
    }

    /// Opens the flow of a session's role. The latest session to open a flow
    /// has it: a client that was started again takes it from its earlier
    /// run. None, and nothing changes, for a session with no role or with
    /// one that has no row, and for a flow that needs
    /// [`open_random`](Self::open_random).
    pub fn open(&mut self, role: Option<u32>, session: S) -> Option<Opened<S>> {
        let row = Self::rows().find(|row| Some(row.role) == role)?;
        if row.is_random() {
            return None;
        }
        self.give(row, row.port, session)
    }

    /// The same for a flow with a random port, and for no other. `random` is
    /// 32 octets that nobody can guess and that no other call had.
    ///
    /// The port is one of [`RANDOM_PORTS`], each as likely as any other: never
    /// one that a row has for itself, nor one of a flow that is open. That
    /// includes this one's until now, so that nothing of an earlier
    /// connection comes to a new one.
    pub fn open_random(
        &mut self,
        role: Option<u32>,
        session: S,
        random: &[u8; 32],
    ) -> Option<Opened<S>> {
        let row = Self::rows().find(|row| Some(row.role) == role)?;
        if !row.is_random() {
            return None;
        }
        let mut taken = [None; ROWS.len()];
        let ports = self.holders.iter().zip(self.ports);
        for ((place, row), (holder, open)) in taken.iter_mut().zip(Self::rows()).zip(ports) {
            let port = if row.is_random() { open } else { row.port };
            let is = !row.is_random() || holder.is_some();
            *place = Some(port).filter(|port| is && RANDOM_PORTS.contains(port));
        }
        taken.sort_unstable();
        let taken = taken.iter().flatten();
        let most = RANDOM_PORTS.end() - RANDOM_PORTS.start();
        let most = usize::from(most).checked_sub(taken.clone().count())?;
        // Each port that isn't free moves those from it on up by one.
        let n = Random::new(random).up_to(most as u64);
        let first = RANDOM_PORTS.start() + u16::try_from(n).ok()?;
        let port = taken.fold(first, |port, taken| port + u16::from(*taken <= port));
        self.give(row, port, session)
    }

    fn give(&mut self, row: &'static Row, port: u16, session: S) -> Option<Opened<S>> {
        let at = Self::rows().position(|r| r.role == row.role)?;
        *self.ports.get_mut(at)? = port;
        Some(Opened {
            row,
            port,
            before: self.holders.get_mut(at)?.replace(session),
        })
    }

    /// The flow that a session has. None before it opened one, and once
    /// another session took it.
    pub fn of(&self, session: S) -> Option<&'static Row> {
        self.held()
            .find(|(_, holder)| *holder == session)
            .map(|(row, _)| row)
    }

    /// The local port of the flow that a session has.
    pub fn port(&self, session: S) -> Option<u16> {
        let mut all = self.holders.iter().zip(self.ports);
        all.find(|(holder, _)| **holder == Some(session))
            .map(|(_, port)| port)
    }

    /// Whose a datagram is that came from `remote` to our port `port`. None
    /// when no session has that flow, or when the flow may not talk to
    /// `remote`: then nobody hears of it.
    pub fn receiver(&self, port: u16, remote: &Ipv6Addr, remote_port: u16) -> Option<S> {
        self.receiver_of(Kind::Datagrams, port, remote, remote_port)
    }

    /// The same for either kind. UDP's ports aren't TCP's.
    pub fn receiver_of(
        &self,
        kind: Kind,
        port: u16,
        remote: &Ipv6Addr,
        remote_port: u16,
    ) -> Option<S> {
        self.held()
            .zip(self.held_ports())
            .find(|((row, _), open)| {
                row.kind == kind && *open == port && row.allows(remote, remote_port)
            })
            .map(|((_, holder), _)| holder)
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

    /// The local ports of the flows that are open, in the same order.
    fn held_ports(&self) -> impl Iterator<Item = u16> {
        let all = self.holders.iter().zip(self.ports);
        all.filter(|(holder, _)| holder.is_some())
            .map(|(_, port)| port)
    }

    fn rows() -> core::slice::Iter<'static, Row> {
        const { &ROWS }.iter()
    }
}
