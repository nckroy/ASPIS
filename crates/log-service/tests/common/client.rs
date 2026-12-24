// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A client in the process: the generated client's calls are encoded, go
//! through the generated dispatcher, and come back as octets.

use aspis_interfaces::aspis::log::v1 as log;
use aspis_log_service::{Service, serve::Session};
use idl_rt::{
    cap::{CapIn, Rights},
    channel::{
        CallOptions, CapOps, CapsOut, Channel, Deadline, Received, Request, Responder, Sent,
        SessionState, Unanswered,
    },
    envelope,
    error::LocalError,
    meta::{Identity, Kind},
    wire::{EncodeError, Writer},
};

use super::{Rig, Told};

/// A capability, by a number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cap(pub u32);

/// What every capability here is.
const EVENTS: Identity<'static> = Identity {
    kind: Kind::Object("aspis.kernel.eventcount"),
    rights: Rights::READ,
    immutable: false,
};

/// A session with the log service, whose grant has this label and role.
pub struct Direct<'r, S> {
    pub service: &'r mut Service,
    pub storage: &'r mut S,
    pub now: u64,
    pub label: &'r str,
    pub role: u32,
    /// The longest reply that came.
    pub longest: usize,
    reply: Vec<u8>,
    caps: Vec<Cap>,
    failed: bool,
}

pub type Client<'r, S> = log::Client<Direct<'r, S>>;

/// A client of this rig's log service.
pub fn client<'r, S: Told>(rig: &'r mut Rig<S>, label: &'r str, role: u32) -> Client<'r, S> {
    log::Client {
        channel: Direct {
            service: &mut rig.service,
            storage: &mut rig.storage,
            now: rig.node.now,
            label,
            role,
            longest: 0,
            reply: Vec::new(),
            caps: Vec::new(),
            failed: false,
        },
    }
}

/// The server's side of one call.
#[derive(Default)]
struct Resp {
    out: Vec<u8>,
    caps: Vec<Cap>,
    failed: bool,
    answered: bool,
}

macro_rules! ops {
    () => {
        type Cap = Cap;
        fn dup(&mut self, cap: &Cap, _: Deadline) -> Result<Cap, LocalError> {
            Ok(cap.clone())
        }
        fn attenuate(&mut self, cap: &Cap, _: Rights) -> Result<Cap, LocalError> {
            Ok(cap.clone())
        }
        fn close(&mut self, _: Cap) {}
        fn delete(&mut self, _: Cap) {}
    };
}

impl CapOps for Resp {
    ops!();
}

impl<S> CapOps for Direct<'_, S> {
    ops!();
}

fn encoded(body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>) -> Vec<u8> {
    let mut buf = vec![0; 1 << 16];
    let mut w = Writer::new(&mut buf);
    body(&mut w).unwrap();
    let n = w.len();
    buf.truncate(n);
    buf
}

impl Responder for Resp {
    fn identify(&mut self, _: u8) -> Option<Identity<'static>> {
        None
    }

    fn reply(
        &mut self,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Cap>,
    ) {
        assert!(!std::mem::replace(&mut self.answered, true));
        self.out = encoded(body);
        self.caps = caps.into_iter().map(|o| o.cap().clone()).collect();
    }

    fn error(
        &mut self,
        fields: &envelope::Fields<'_>,
        detail: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
    ) {
        assert!(!std::mem::replace(&mut self.answered, true));
        let mut buf = [0; 768];
        let mut w = Writer::new(&mut buf);
        envelope::encode(&mut w, fields, detail).unwrap();
        let n = w.len();
        self.out = buf[..n].to_vec();
        self.failed = true;
    }
}

impl<S: aspis_log_service::Storage> Channel for Direct<'_, S> {
    fn session_minor(&self) -> u16 {
        log::MINOR
    }

    fn call(
        &mut self,
        method: u16,
        _: &CallOptions,
        body: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        caps: CapsOut<Cap>,
    ) -> Result<Sent, Unanswered> {
        assert!(caps.is_empty());
        let body = encoded(body);
        let caps: [CapIn<Cap>; 0] = [];
        let request = Request {
            method,
            body: &body,
            caps: &caps,
            session: SessionState {
                minor: log::MINOR,
                remote: false,
            },
            badge: 1,
            request_id: [7; 16],
            deadline: None,
        };
        let mut resp = Resp::default();
        let mut session = Session {
            service: self.service,
            storage: self.storage,
            now: self.now,
            label: self.label,
            role: self.role,
            changed: &Cap(41),
        };
        log::dispatch(&mut session, request, &mut resp);
        assert!(resp.answered);
        self.longest = self.longest.max(resp.out.len());
        (self.reply, self.caps, self.failed) = (resp.out, resp.caps, resp.failed);
        Ok(Sent {
            request_id: [7; 16],
            deadline: None,
            first_sent: 0,
            may_have_run: false,
        })
    }

    fn received(&self) -> Received<'_> {
        if self.failed {
            return Received::Error(&self.reply);
        }
        Received::Reply {
            body: &self.reply,
            caps: self.caps.len() as u8,
        }
    }

    fn identify(&mut self, _: u8) -> Option<Identity<'static>> {
        Some(EVENTS)
    }

    fn take(&mut self) -> [Option<Cap>; 3] {
        let mut caps = std::mem::take(&mut self.caps).into_iter();
        std::array::from_fn(|_| caps.next())
    }

    fn send(
        &mut self,
        _: u16,
        _: &CallOptions,
        _: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        _: CapsOut<Cap>,
    ) -> Result<(), Unanswered> {
        panic!("the interface has no method without an answer");
    }
}
