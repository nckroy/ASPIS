// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Reach`]: the network and the random octets, as the engine's thread has
//! them. `aspis_rpc::threads::Outside` is over it.
//!
//! **What was made with old octets never leaves.** Each datagram goes only if
//! the node wasn't restored since the engine's octets were drawn, and if
//! there were enough of them. Otherwise the reach is *broken*: nothing goes
//! or comes until the engine has forgotten all that it had, and
//! [`Reach::renew`] says that there are new octets.
//!
//! `restores` is always the count of restores of this moment. To read it
//! takes one kernel call.

extern crate alloc;

use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use crate::rings::{OCTETS, Reader, Remote, Writer};
use crate::store::Purse;

/// See the module docs.
#[derive(Debug)]
pub struct Reach<'r> {
    to_net: Writer<'r>,
    from_net: Reader<'r>,
    purse: Purse<'r>,
    /// The thread at the other end of the rings has something to do.
    net: bool,
}

impl<'r> Reach<'r> {
    /// It is broken at first, since no octet was drawn for it.
    pub const fn new(to_net: Writer<'r>, from_net: Reader<'r>, purse: Purse<'r>) -> Self {
        Reach {
            to_net,
            from_net,
            purse,
            net: false,
        }
    }

    /// Whether the engine may go on with what it has.
    pub fn is_good(&mut self, restores: Option<u64>) -> bool {
        self.purse.is_good(restores)
    }

    /// Begins again, once the engine is about to forget everything. False:
    /// there are no octets for that yet, and the thread that draws them has
    /// to be woken.
    pub fn renew(&mut self, restores: Option<u64>) -> bool {
        self.purse.renew(restores)
    }

    pub fn random(&mut self, out: &mut [u8], restores: Option<u64>) {
        // Whoever sends asks whether there was enough.
        self.purse.take(out, restores);
    }

    /// The next datagram that came, in the place of what `buffer` holds.
    pub fn receive(&mut self, buffer: &mut Vec<u8>) -> Option<SocketAddr> {
        buffer.resize(OCTETS, 0);
        let to: &mut [u8; OCTETS] = buffer.as_mut_slice().try_into().ok()?;
        let (from, len) = self.from_net.take(to)?;
        self.net = true;
        buffer.truncate(len);
        Some(SocketAddr::from((from.address, from.port)))
    }

    /// Sends a datagram. One that finds no place, or that mustn't go, is lost.
    pub fn transmit(
        &mut self,
        to: SocketAddr,
        unproved: bool,
        datagram: &[u8],
        restores: Option<u64>,
    ) {
        // The nodes speak IPv6 alone.
        let IpAddr::V6(address) = to.ip() else { return };
        if !self.is_good(restores) {
            return;
        }
        let remote = Remote {
            address,
            port: to.port(),
            unproved,
        };
        self.net |= self.to_net.put_or_drop(&remote, datagram);
    }

    /// Whether the thread that calls the IP server is to be woken, for what
    /// happened since this was last asked.
    pub fn wakes_net(&mut self) -> bool {
        core::mem::take(&mut self.net)
    }

    /// The same for the thread that draws random octets.
    pub fn wakes_filler(&mut self) -> bool {
        self.purse.has_emptied()
    }
}
