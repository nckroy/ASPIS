// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The client's side of one TLS connection to a time server, over octets.
//! rustls does TLS. The crate's documentation says what is offered.

use alloc::sync::Arc;
use alloc::{borrow::ToOwned, vec, vec::Vec};
use core::fmt;
use core::time::Duration;

use aspis_nts::ke::{ALPN, LABEL};
use aspis_nts::round::{Broken, Tls};
use aspis_nts::tcp::MAX_RECEIVED;
use aspis_public_cert::Span;
use aspis_public_cert::servers::Server;
use aspis_tls::seed::{self, Claim};
use rustls::client::{AlpnPolicy, PostQuantumAndClassical, Resumption};
use rustls::enums::ApplicationProtocol;
use rustls::pki_types::{ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{
    ClientConfig, ClientSide, Connection as Rustls, Error, KeyingMaterialExporter, SliceInput, Tcp,
};
use zeroize::Zeroizing;

use crate::guard::Hello;
use crate::provider::provider;
use crate::verifier::{Found, Verifier, why};

/// The length of a connection's seed in octets.
pub const SEED_LEN: usize = seed::LEN;

/// rustls wants the time for a check of certificates, and [`Verifier`] never
/// looks at it. So it gets the start of 1970, which nobody takes for now.
#[derive(Debug)]
struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
    }
}

/// How the client connects to `server`, which is all this configuration is
/// good for. What the certificates give goes into `found`.
fn config(server: &Server<'_>, found: Arc<Found>) -> Result<ClientConfig, Error> {
    let verifier = Verifier {
        name: server.name.to_owned(),
        root: server.root.certificate().to_vec(),
        found,
    };
    let builder = ClientConfig::builder_with_details(Arc::new(provider()), Arc::new(NoClock));
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth()?;
    config.alpn_protocols = vec![ApplicationProtocol::from(ALPN).to_owned()];
    // The server must choose it, as RFC 8915, section 4 asks.
    config.alpn_policy = AlpnPolicy::Strict;
    config.resumption = Resumption::disabled();
    config.send_ticket_request = None;
    config.enable_early_data = false;
    config.enable_sni = true;
    // A share for each of the two groups.
    config.kx_selector = &PostQuantumAndClassical;
    config.cert_decompressors = Vec::new();
    Ok(config)
}

/// The randomness of the handshake.
struct Seeded {
    seed: Zeroizing<[u8; SEED_LEN]>,
    /// How many draws were made of it.
    draws: u64,
}

impl Seeded {
    /// Does something of the handshake, whose draws go on where they were.
    fn run<T>(&mut self, act: impl FnOnce() -> Result<T, Broken>) -> Result<T, Broken> {
        // Only one handshake runs at a time in a process.
        let claim = Claim::take(&self.seed, self.draws).ok_or(Broken::Protocol)?;
        let done = act();
        self.draws = claim.end();
        done
    }
}

/// One connection to one server.
pub struct Connection {
    tls: Rustls<ClientSide, Tcp>,
    found: Arc<Found>,
    /// None once the handshake is over.
    seeded: Option<Seeded>,
    /// There from then on.
    exporter: Option<KeyingMaterialExporter>,
    hello: Hello,
    /// What came and isn't whole yet.
    input: Vec<u8>,
    /// How much may still come.
    room: usize,
    /// What is still to be sent.
    output: Vec<u8>,
    /// What the server said inside, and nobody has read yet.
    plain: Vec<u8>,
    /// Why it is over.
    broken: Option<Broken>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

fn broken(error: &Error) -> Broken {
    why(error).map_or(Broken::Protocol, Broken::Certificate)
}

/// Takes up to `out.len()` octets from the front of `from`.
fn take(from: &mut Vec<u8>, out: &mut [u8]) -> usize {
    let length = from.len().min(out.len());
    for (to, octet) in out.iter_mut().zip(from.drain(..length)) {
        *to = octet;
    }
    length
}

impl Connection {
    /// A new connection, with its first message ready to be sent.
    ///
    /// `seed` must be drawn for this connection alone, from the entropy
    /// service or a generator that it seeded for this round (ADR 0069, rule
    /// 3). None if the server's name is no DNS name, or
    /// if another handshake of this process is in the middle of a call.
    pub fn new(server: &Server<'_>, seed: Zeroizing<[u8; SEED_LEN]>) -> Option<Self> {
        let name = ServerName::try_from(server.name).ok()?.to_owned();
        let found = Found::new();
        let config = Arc::new(config(server, found.clone()).ok()?);
        let mut seeded = Seeded { seed, draws: 0 };
        let mut output = Vec::new();
        let tls = seeded.run(|| {
            let tls = config.connect(name).build(&mut output);
            tls.map_err(|e| broken(&e))
        });
        Some(Connection {
            tls: tls.ok()?,
            found,
            seeded: Some(seeded),
            exporter: None,
            hello: Hello::default(),
            input: Vec::new(),
            room: MAX_RECEIVED,
            output,
            plain: Vec::new(),
            broken: None,
        })
    }

    /// Hands rustls what came.
    fn read_input(&mut self) -> Result<(), Broken> {
        let Connection {
            tls,
            input,
            output,
            plain,
            seeded,
            ..
        } = self;
        let mut used = 0;
        let mut act = || {
            let mut slice = SliceInput::new(input);
            let done = tls.read_tls(&mut slice, output).handle_all(plain);
            used = slice.into_used();
            done.map(drop).map_err(|e| broken(&e))
        };
        let done = match seeded {
            Some(seeded) => seeded.run(act),
            None => act(),
        };
        input.drain(..used.min(input.len()));
        done
    }

    fn receive_all(&mut self, octets: &[u8]) -> Result<(), Broken> {
        // TCP takes no more than this either.
        self.room = self
            .room
            .checked_sub(octets.len())
            .ok_or(Broken::Protocol)?;
        self.hello.look(octets).map_err(|e| broken(&e))?;
        self.input.extend_from_slice(octets);
        self.read_input()?;
        if self.exporter.is_none() && !self.tls.is_handshaking() {
            let exporter = self.tls.exporter().map_err(|_| Broken::Protocol)?;
            self.exporter = Some(exporter);
            self.seeded = None;
        }
        Ok(())
    }

    /// Whether nothing went wrong so far.
    fn whole(&self) -> Result<(), Broken> {
        self.broken.map_or(Ok(()), Err)
    }
}

/// An error ends the connection, and each later call gives it again. What
/// [`Tls::send`] then has is the alert that tells the server.
impl Tls for Connection {
    fn receive(&mut self, octets: &[u8]) -> Result<(), Broken> {
        self.whole()?;
        let done = self.receive_all(octets);
        self.broken = done.err();
        done
    }

    fn send(&mut self, out: &mut [u8]) -> usize {
        take(&mut self.output, out)
    }

    fn span(&self) -> Option<Span> {
        self.exporter.as_ref()?;
        self.found.span()
    }

    fn export(&mut self, context: &[u8; 5], key: &mut [u8]) -> Result<(), Broken> {
        self.whole()?;
        let exporter = self.exporter.as_ref().ok_or(Broken::Protocol)?;
        exporter
            .derive(LABEL, Some(context), key)
            .map(drop)
            .map_err(|_| Broken::Protocol)
    }

    fn write(&mut self, octets: &[u8]) -> Result<(), Broken> {
        self.whole()?;
        let done = self.tls.write(octets.into(), &mut self.output);
        done.map_err(|_| Broken::Protocol)
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, Broken> {
        self.whole()?;
        Ok(take(&mut self.plain, out))
    }

    fn close(&mut self) {
        if self.broken.is_none() {
            // It has no way to say that this failed, and nothing to do then.
            let _ = self.tls.send_close_notify(&mut self.output);
        }
    }
}
