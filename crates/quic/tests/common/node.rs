// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! One end of a connection in a model network: a quinn endpoint, a TLS
//! identity, somebody who answers its questions late, and an application
//! that sends a message or echoes one.
//!
//! This file is written against `super::quinn` and `super::glue`, so that
//! the fuzz workspace can include it a second time for unmodified quinn.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::glue;
use super::quinn::{
    Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, Event, ReadError, ReadableError,
    StreamId, TransportConfig, WriteError,
};
use crate::common::net::{End, Log, Peer, Plan, Reply};
use aspis_quic::{Answer, Ask, Question};

pub struct Node {
    endpoint: Endpoint,
    /// The connection, once there is one.
    pub connection: Option<(ConnectionHandle, Connection)>,
    me: Arc<Peer>,
    them: Arc<Peer>,
    plan: Plan,
    transport: Arc<TransportConfig>,
    keys: glue::ServerKeys,
    /// The number of seeds drawn, which makes each one another.
    seeds: u64,
    label: &'static str,
    /// The answer that is being made, and when it is there.
    waiting: Option<(Duration, Option<Answer>)>,
    log: Log,
    /// What to send. A server sends back what comes.
    outgoing: Vec<u8>,
    sent: usize,
    incoming: Vec<u8>,
    all_in: bool,
    finished: bool,
    updated: bool,
    stream: Option<StreamId>,
}

impl Node {
    pub fn new(
        label: &'static str,
        me: &Arc<Peer>,
        them: &Arc<Peer>,
        plan: Plan,
        windows: impl FnOnce(&mut TransportConfig),
    ) -> Self {
        let mut transport = glue::transport();
        windows(&mut transport);
        let transport = Arc::new(transport);
        let mut seeds = 0;
        let mut seed = || {
            seeds += 1;
            Peer::seed(label, seeds)
        };
        let (keys, endpoint) = glue::endpoint(me, plan.serves, &transport, &mut seed);
        Self {
            endpoint,
            connection: None,
            me: me.clone(),
            them: them.clone(),
            outgoing: plan.message(),
            plan,
            transport,
            keys,
            seeds,
            label,
            waiting: None,
            log: Log::default(),
            sent: 0,
            incoming: Vec::new(),
            all_in: false,
            finished: false,
            updated: false,
            stream: None,
        }
    }

    fn seed(&mut self) -> [u8; 32] {
        self.seeds += 1;
        Peer::seed(self.label, self.seeds)
    }

    /// Sees to a question: at once if the plan says so, and later otherwise.
    fn ask(&mut self, now: Duration, question: Question) {
        let reply = match question.ask {
            Ask::Signature { .. } => self.plan.sign,
            Ask::Verdict { .. } => self.plan.verdict,
        };
        self.log.questions.push((now, question.clone()));
        let answer = match reply {
            Reply::Never => None,
            Reply::Refuse => Some((
                now,
                Answer::Refused {
                    question: question.id,
                },
            )),
            Reply::After(delay) => Some((now + delay, self.me.answer(&question, &self.them))),
        };
        self.waiting = answer.map(|(at, answer)| (at, Some(answer)));
    }

    fn events(&mut self, now: Duration) {
        while let Some((_, connection)) = &mut self.connection {
            match connection.poll() {
                None => break,
                Some(Event::Connected) => self.log.connected = Some(now),
                Some(Event::HandshakeDataReady) => {
                    // The event comes for other news too, so a question may
                    // be seen twice.
                    let known = self.log.questions.last().map(|(_, q)| q.id);
                    if let Some(question) = glue::question(connection)
                        && known != Some(question.id)
                    {
                        self.ask(now, question);
                    }
                }
                Some(Event::ConnectionLost { reason }) => self.log.lost = Some(reason.to_string()),
                Some(_) => {}
            }
        }
    }

    fn application(&mut self) -> Result<(), String> {
        let Some((_, connection)) = &mut self.connection else {
            return Ok(());
        };
        if self.log.connected.is_none() || self.log.lost.is_some() || connection.is_closed() {
            return Ok(());
        }
        if self.stream.is_none() {
            self.stream = if self.plan.serves {
                connection.streams().accept(Dir::Bi)
            } else if self.outgoing.is_empty() {
                None
            } else {
                connection.streams().open(Dir::Bi)
            };
        }
        let Some(id) = self.stream else { return Ok(()) };
        if !self.all_in {
            let mut stream = connection.recv_stream(id);
            let mut chunks = match stream.read(true) {
                Ok(chunks) => chunks,
                Err(ReadableError::ClosedStream) => return Err("the stream is closed".into()),
                Err(e) => return Err(e.to_string()),
            };
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => self.incoming.extend_from_slice(&chunk.bytes),
                    Ok(None) => {
                        self.all_in = true;
                        break;
                    }
                    Err(ReadError::Blocked) => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
            let _ = chunks.finalize();
        }
        if self.plan.serves {
            self.outgoing.clone_from(&self.incoming);
        }
        while self.sent < self.outgoing.len() {
            match connection
                .send_stream(id)
                .write(&self.outgoing[self.sent..])
            {
                Ok(n) => self.sent += n,
                Err(WriteError::Blocked) => break,
                Err(e) => return Err(e.to_string()),
            }
        }
        let all_out = self.sent == self.outgoing.len() && (self.all_in || !self.plan.serves);
        if all_out && !self.finished {
            self.finished = true;
            let finish = connection.send_stream(id).finish();
            finish.map_err(|e| e.to_string())?;
        }
        // Not before the handshake is confirmed at both ends, which an octet
        // of the other's shows (RFC 9001, section 6.1).
        let may_update = self.finished && !self.incoming.is_empty();
        if self.plan.key_update && may_update && !self.updated {
            self.updated = true;
            connection.force_key_update();
        }
        if self.all_in && self.finished && !self.plan.serves {
            self.log.echoed = self.incoming == self.outgoing;
        }
        Ok(())
    }

    fn transmit(&mut self, now: Duration) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let Some((handle, connection)) = &mut self.connection else {
            return out;
        };
        // A bound, so that a fault can't fill the memory.
        while out.len() < 4096 {
            while let Some(event) = connection.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(*handle, event) {
                    connection.handle_event(event);
                }
            }
            let mut packet = Vec::new();
            match connection.poll_transmit(glue::instant(now), 1, &mut packet) {
                Some(transmit) => {
                    packet.truncate(transmit.size);
                    out.push(packet);
                }
                None => break,
            }
        }
        out
    }
}

impl End for Node {
    fn connect(&mut self, now: Duration, to: SocketAddr) {
        let seed = self.seed();
        let config = glue::client(&self.me, &self.them, seed, &self.transport);
        let connection = self
            .endpoint
            .connect(glue::instant(now), config, to, "node.invalid");
        self.connection = Some(connection.expect("a connection"));
    }

    fn receive(&mut self, now: Duration, from: SocketAddr, packet: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let at = glue::instant(now);
        match self
            .endpoint
            .handle(at, from, None, None, packet.into(), &mut out)
        {
            None => return Vec::new(),
            Some(DatagramEvent::Response(transmit)) => {
                out.truncate(transmit.size);
                return vec![out];
            }
            Some(DatagramEvent::ConnectionEvent(_, event)) => {
                if let Some((_, connection)) = &mut self.connection {
                    connection.handle_event(event);
                }
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                if self.plan.retry && !incoming.remote_address_validated() {
                    let transmit = self.endpoint.retry(incoming, &mut out);
                    out.truncate(transmit.map_err(|_| "no retry").unwrap().size);
                    self.log.retried = true;
                    return vec![out];
                }
                let seed = self.seed();
                let config = glue::accept(&self.me, &self.them, seed, &self.keys, &self.transport);
                match self.endpoint.accept(incoming, at, &mut out, Some(config)) {
                    Ok(connection) => self.connection = Some(connection),
                    Err(e) => {
                        self.log.lost = Some(e.cause.to_string());
                        if let Some(transmit) = e.response {
                            out.truncate(transmit.size);
                            return vec![out];
                        }
                    }
                }
            }
        }
        Vec::new()
    }

    fn turn(&mut self, now: Duration) -> Result<Vec<Vec<u8>>, String> {
        if let Some((_, connection)) = &mut self.connection {
            let due = connection.poll_timeout();
            if due.is_some_and(|due| due <= glue::instant(now)) {
                connection.handle_timeout(glue::instant(now));
            }
        }
        self.events(now);
        // Answers, one after the other, since one may bring a new question.
        for _ in 0..8 {
            let Some((at, answer)) = &mut self.waiting else {
                break;
            };
            if *at > now {
                break;
            }
            let answer = answer.take();
            self.waiting = None;
            if let (Some(answer), Some((_, connection))) = (answer, &mut self.connection) {
                let questions = self.log.questions.len();
                glue::answer(connection, now, answer);
                self.events(now);
                self.application()?;
                let packets = self.transmit(now);
                let moved = !packets.is_empty()
                    || self.log.connected == Some(now)
                    || self.log.questions.len() > questions;
                self.log.answers.push((now, moved));
                if !packets.is_empty() {
                    return Ok(packets);
                }
            }
        }
        self.application()?;
        let mut packets = self.transmit(now);
        // Sending may have changed what an event says.
        self.events(now);
        self.application()?;
        packets.extend(self.transmit(now));
        Ok(packets)
    }

    fn wake(&mut self) -> Option<Duration> {
        let timer = match &mut self.connection {
            Some((_, connection)) => connection.poll_timeout().map(glue::duration),
            None => None,
        };
        let answer = self.waiting.as_ref().map(|(at, _)| *at);
        [timer, answer].into_iter().flatten().min()
    }

    fn close(&mut self, now: Duration) {
        if let Some((_, connection)) = &mut self.connection {
            connection.close(glue::instant(now), 0u32.into(), bytes::Bytes::new());
        }
    }

    fn drained(&self) -> bool {
        self.connection.as_ref().is_none_or(|(_, c)| c.is_drained())
    }

    fn log(&self) -> &Log {
        &self.log
    }

    fn export(&self) -> Option<[u8; 32]> {
        let mut out = [0; 32];
        let (_, connection) = self.connection.as_ref()?;
        let session = connection.crypto_session();
        session
            .export_keying_material(&mut out, b"EXPORTER-test", b"context")
            .ok()?;
        Some(out)
    }
}
