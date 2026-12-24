// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The peer's UDP socket, and its time.
//!
//! The kernel that the peer runs on (`aspis_session::testing::Node`) lets
//! time pass only when something waits, and jumps to whatever comes next. So
//! something comes every millisecond, one count of that kernel's: it waits
//! until the millisecond is there, or a datagram. With it the count is real
//! time, and a call that waits hears from the network.
//!
//! **The socket is on `::1`,** where only this machine reaches it. QEMU's user
//! network brings there what a guest sends to `fec0::2`. No node can have that
//! address (`aspis_net::addr::is_node`), so the engine has another one for it,
//! [`HOST`].

use std::cell::{Cell, RefCell};
use std::io::ErrorKind;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::rc::Rc;
use std::time::{Duration, Instant};

use aspis_session::testing::Node;

/// What the engine has in the place of `::1`: an address for documentation.
pub const HOST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// The most datagrams that come and go. A test has a few thousand.
const MOST: u32 = 50_000;

/// The counts of a second.
pub const HZ: u64 = 1_000;

pub struct Net {
    socket: UdpSocket,
    node: Node,
    /// When the count was this.
    start: (Instant, u64),
    pub sent: Cell<u32>,
    pub came: Cell<u32>,
    /// How many counts later than it came a datagram is there.
    far: u64,
    /// Who takes what comes.
    to: RefCell<Option<Box<Take>>>,
}

type Take = dyn Fn(SocketAddr, Vec<u8>);

/// The address that stands for `::1`, and back.
fn stands_for(at: SocketAddr, was: Ipv6Addr, is: Ipv6Addr) -> Option<SocketAddr> {
    match at {
        SocketAddr::V6(v6) if *v6.ip() == was => {
            Some(SocketAddrV6::new(is, v6.port(), 0, 0).into())
        }
        _ => None,
    }
}

impl Net {
    /// A socket on a port that the system picks. Time runs from here on.
    pub fn new(node: &Node, far: u64) -> Rc<Net> {
        let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("a socket on ::1");
        let net = Rc::new(Net {
            socket,
            node: node.clone(),
            start: (Instant::now(), node.now()),
            sent: Cell::new(0),
            came: Cell::new(0),
            far,
            to: RefCell::new(None),
        });
        net.clone().next();
        net
    }

    pub fn port(&self) -> u16 {
        self.socket.local_addr().expect("the socket's port").port()
    }

    pub fn gives(&self, to: impl Fn(SocketAddr, Vec<u8>) + 'static) {
        *self.to.borrow_mut() = Some(Box::new(to));
    }

    /// Sends a datagram. As on any network, it may be lost.
    pub fn send(&self, to: SocketAddr, datagram: &[u8]) {
        self.count(&self.sent);
        if let Some(to) = stands_for(to, HOST, Ipv6Addr::LOCALHOST) {
            let _ = self.socket.send_to(datagram, to);
        }
    }

    fn count(&self, of: &Cell<u32>) {
        of.set(of.get() + 1);
        assert!(of.get() < MOST, "more than {MOST} datagrams");
    }

    /// Has the next millisecond come. It is there before anything else
    /// happens, since that may wait in its turn.
    fn next(self: Rc<Self>) {
        let node = self.node.clone();
        let at = node.now() + 1;
        node.at(at, move || {
            self.clone().next();
            let came = self.waits(at);
            if self.far == 0 {
                return self.takes(came);
            }
            let (node, at) = (self.node.clone(), self.node.now() + self.far);
            node.at(at, move || self.takes(came));
        });
    }

    /// Waits until this count, or until something has come.
    fn waits(&self, count: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let (start, from) = self.start;
        let until = start + Duration::from_millis((count - from) * 1_000 / HZ);
        let mut came = Vec::new();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            // Once one is there, those behind it are taken too.
            let is_over = left.is_zero() || !came.is_empty();
            self.socket.set_nonblocking(is_over).expect("the socket");
            if !is_over {
                // No less than a system may count.
                let left = left.max(Duration::from_micros(100));
                self.socket.set_read_timeout(Some(left)).expect("a timeout");
            }
            let mut octets = [0; 2_048];
            match self.socket.recv_from(&mut octets) {
                Ok((n, from)) => {
                    self.count(&self.came);
                    let from = stands_for(from, Ipv6Addr::LOCALHOST, HOST);
                    came.extend(from.map(|f| (f, octets[..n].to_vec())));
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if is_over || until <= Instant::now() {
                        break;
                    }
                }
                // Nobody was there for one that was sent.
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => panic!("the socket: {e}"),
            }
        }
        came
    }

    fn takes(&self, came: Vec<(SocketAddr, Vec<u8>)>) {
        for (from, octets) in came {
            if let Some(to) = &*self.to.borrow() {
                to(from, octets);
            }
        }
    }
}
