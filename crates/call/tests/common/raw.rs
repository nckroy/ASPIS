// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client that writes its messages by hand, so that a test can send what
//! no stub would, and read each answer whole.

// Each test binary uses a part of it.
#![allow(dead_code, unused_imports)]

use std::cell::RefMut;

use aspis_call::{
    header::RequestId,
    limits::Limits,
    port::Port,
    testing::{
        fixtures::{Ask, ask},
        net::{Came, Desk, Net, request},
        port::Cap,
    },
};

pub use aspis_call::testing::net::{Error, Got};

/// A server, and the capabilities of clients that send by hand.
pub struct Raw {
    pub desk: Desk,
    ids: u64,
    /// Whether the kernel tells the server that a caller has its answer.
    pub confirms: bool,
}

pub const NONE: u64 = 0;

impl Raw {
    pub fn new(limits: Limits) -> Raw {
        Raw {
            desk: Desk::new(limits),
            ids: 0,
            confirms: false,
        }
    }

    pub fn net(&self) -> RefMut<'_, Net> {
        self.desk.net.borrow_mut()
    }

    /// A new request ID.
    pub fn id(&mut self) -> RequestId {
        self.ids += 1;
        let mut id = [0x77; 16];
        id[8..].copy_from_slice(&self.ids.to_be_bytes());
        RequestId(id)
    }

    pub fn now(&self) -> u64 {
        self.desk.port.now()
    }

    pub fn pass(&self, counts: u64) {
        self.desk.port.pass(counts);
    }

    /// Sends octets as they are, and reads the answer there must be.
    pub fn octets(&mut self, on: Cap, octets: &[u8], caps: &[Cap]) -> Got {
        let came = self.net().deliver(on, octets, caps);
        self.read(came)
    }

    /// The same on a badge, when the client's capability is gone.
    pub fn on_badge(&mut self, badge: u64, octets: &[u8]) -> Got {
        let came = self.net().deliver_raw(badge, octets, &[]);
        self.read(came)
    }

    pub fn read(&mut self, came: Came) -> Got {
        let Came::Answer {
            octets,
            caps,
            confirm,
        } = came
        else {
            panic!("a client's message is always answered: {came:?}");
        };
        let confirm = confirm.filter(|_| self.confirms);
        let caps = self.net().hand_over(&caps, confirm);
        let body = caps.last().and_then(|c| self.desk.port.body(*c));
        Got::read(&octets, caps, body)
    }

    pub fn send(
        &mut self,
        on: Cap,
        method: u16,
        id: RequestId,
        deadline: u64,
        ask: Ask,
        caps: &[Cap],
    ) -> Got {
        self.octets(on, &request(method, id, deadline, &ask.octets()), caps)
    }

    /// A new call, with no deadline and no capabilities.
    pub fn ask(&mut self, on: Cap, method: u16, how: u8, n: u32) -> Got {
        let id = self.id();
        self.send(on, method, id, NONE, ask(how, n), &[])
    }

    /// A grant, and a session bound through it.
    pub fn session(&mut self, number: u32) -> (Cap, Cap) {
        let grant = self.desk.grant(number, None);
        let s = self.bind(grant).unwrap();
        (grant, s)
    }

    /// Binds on a grant, as a process of its own.
    pub fn bind(&mut self, grant: Cap) -> Result<Cap, &'static str> {
        self.ids += 1;
        let ids = aspis_call::testing::net::Ids::new(0x80);
        ids.0.borrow_mut().1 = aspis_call::ids::IdSource::at(self.ids);
        let mut p = self.desk.process(&ids, grant);
        aspis_call::testing::net::bind_on(&mut p, 1)
    }

    pub fn total(&self) -> u32 {
        self.net().shop.total
    }
}
