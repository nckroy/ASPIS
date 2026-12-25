// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A UDP echo on the host, for a guest on QEMU's user network (C75): what a
//! guest sends to `fec0::2` comes to `::1` here. It listens on that address
//! alone, on a port that the system chooses, and sends every datagram back.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// How often the thread looks whether it is still needed.
const LOOK: Duration = Duration::from_millis(100);

/// The echo, which ends when this is dropped.
pub struct Echo {
    pub port: u16,
    over: Arc<AtomicBool>,
    sent: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl Echo {
    pub fn start() -> io::Result<Echo> {
        let socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(LOOK))?;
        let port = socket.local_addr()?.port();
        let (over, sent) = (Arc::default(), Arc::default());
        let (stop, count) = (Arc::clone(&over), Arc::clone(&sent));
        let thread = thread::spawn(move || serve(&socket, &stop, &count));
        Ok(Echo {
            port,
            over,
            sent,
            thread: Some(thread),
        })
    }

    /// How many datagrams went back so far.
    pub fn sent(&self) -> usize {
        self.sent.load(Ordering::Acquire)
    }
}

fn serve(socket: &UdpSocket, over: &AtomicBool, sent: &AtomicUsize) {
    let mut data = [0; 2048];
    while !over.load(Ordering::Relaxed) {
        // Nothing came in time, or an answer found nobody: the next may.
        let Ok((n, from)) = socket.recv_from(&mut data) else {
            continue;
        };
        if !is_local(&from) {
            continue;
        }
        // It counts before it goes: whoever has the answer finds it counted.
        sent.fetch_add(1, Ordering::Release);
        if socket.send_to(&data[..n], from).is_err() {
            sent.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Only this machine reaches the socket. An answer goes nowhere else.
fn is_local(from: &SocketAddr) -> bool {
    from.ip().is_loopback()
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.over.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_sent_comes_back() {
        let echo = Echo::start().unwrap();
        let client = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        for n in [0, 1, 1200] {
            let sent = vec![7; n];
            client
                .send_to(&sent, (Ipv6Addr::LOCALHOST, echo.port))
                .unwrap();
            let mut got = [0; 2048];
            let (len, from) = client.recv_from(&mut got).unwrap();
            assert_eq!((&got[..len], from.port()), (&sent[..], echo.port));
        }
        assert_eq!(echo.sent(), 3);
    }
}
