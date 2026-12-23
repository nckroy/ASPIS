// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's side of a TLS connection, over octets: rustls's own, with
//! `aspis-tls`'s parts under it and a signature by the crate `rsa`.
//!
//! [`Settings`] says what it does, and has the ways to be wrong that a
//! server's configuration can bring about.

use std::borrow::Cow;
use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aspis_crypto::outside::x25519::{KEY_LEN, SoleX25519Key};
use aspis_tls::provider::{Draws, NeverVerifies, NoKeys, NoTickets, X25519MlKem768, draw};
use aspis_tls::records::TLS13_CHACHA20_POLY1305_SHA256;
use aspis_tls::seed::{self, Claim};
use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::sha2::Sha256;
use rsa::signature::{RandomizedSigner, SignatureEncoding, Signer as _};
use rustls::crypto::kx::{
    ActiveKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup,
};
use rustls::crypto::{
    Credentials, CryptoProvider, Identity, SelectedCredential, SignatureScheme, Signer, SigningKey,
    WebPkiSupportedAlgorithms,
};
use rustls::enums::ApplicationProtocol;
use rustls::error::PeerMisbehaved;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::{ClientHello, ServerCredentialResolver, ServerSide};
use rustls::time_provider::TimeProvider;
use rustls::{
    Connection, Error, KeyingMaterialExporter, ServerConfig, SliceInput, Tcp, Tls13CipherSuite,
};
use zeroize::Zeroizing;

/// `aspis-tls` keeps the seed of the handshake that runs in a static, so the
/// tests of one process take turns. Each holds this as long as it runs.
pub fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- What rustls may use ---------------------------------------------------

/// X25519 as a group of its own, which every server of the list has.
#[derive(Debug)]
pub struct SoleX25519;

struct Active {
    key: SoleX25519Key,
    share: [u8; KEY_LEN],
}

impl SupportedKxGroup for SoleX25519 {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        let key = SoleX25519Key::from_seed(&*draw::<KEY_LEN>()?);
        let share = key.public_key();
        Ok(StartedKeyExchange::Single(Box::new(Active { key, share })))
    }
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let bad = |_| Error::from(PeerMisbehaved::InvalidKeyShare);
        let secret = self.key.agree(peer).map_err(bad)?;
        Ok(SharedSecret::from(&secret.as_bytes()[..]))
    }
    fn pub_key(&self) -> &[u8] {
        &self.share
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

static HYBRID: X25519MlKem768 = X25519MlKem768;
static SUITES: &[&Tls13CipherSuite] = &[&TLS13_CHACHA20_POLY1305_SHA256];

/// Either group, or one of them alone.
pub static BOTH_GROUPS: &[&dyn SupportedKxGroup] = &[&SoleX25519, &HYBRID];
pub static X25519_ALONE: &[&dyn SupportedKxGroup] = &[&SoleX25519];
pub static HYBRID_ALONE: &[&dyn SupportedKxGroup] = &[&HYBRID];

/// Only rustls's own check of certificates would read it.
const UNUSED_WEBPKI: WebPkiSupportedAlgorithms = match WebPkiSupportedAlgorithms::new(
    &[],
    &[(SignatureScheme::RSA_PSS_SHA256, &[&NeverVerifies])],
) {
    Ok(algorithms) => algorithms,
    Err(_) => panic!("rustls changed what it takes"),
};

// ---- The signature ---------------------------------------------------------

/// How the server signs the handshake: the scheme that it names, and the
/// signature.
pub type Signs = fn(&rsa::PrivateKey, &[u8]) -> (SignatureScheme, Vec<u8>);

/// As it should be.
pub fn pss(key: &rsa::PrivateKey, message: &[u8]) -> (SignatureScheme, Vec<u8>) {
    pss_with_salt(key, message, 32)
}

/// PSS with a salt of this length. TLS asks for 32 octets.
pub fn pss_with_salt(
    key: &rsa::PrivateKey,
    message: &[u8],
    salt: usize,
) -> (SignatureScheme, Vec<u8>) {
    let key = rsa::pss::SigningKey::<Sha256>::new_with_salt_len(key.clone(), salt);
    let signature = key.sign_with_rng(&mut Salt, message).to_vec();
    (SignatureScheme::RSA_PSS_SHA256, signature)
}

/// With PKCS #1 v1.5, which TLS 1.3 allows in certificates alone.
pub fn pkcs1(key: &rsa::PrivateKey, message: &[u8]) -> (SignatureScheme, Vec<u8>) {
    let key = rsa::pkcs1v15::SigningKey::<Sha256>::new(key.clone());
    (
        SignatureScheme::RSA_PKCS1_SHA256,
        key.sign(message).to_vec(),
    )
}

/// The handshake's own draws, as the generator that `rsa` wants.
struct Salt;

impl TryRng for Salt {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut out = [0; 4];
        self.try_fill_bytes(&mut out)?;
        Ok(u32::from_le_bytes(out))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut out = [0; 8];
        self.try_fill_bytes(&mut out)?;
        Ok(u64::from_le_bytes(out))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        seed::draw(out).expect("a handshake runs");
        Ok(())
    }
}

impl TryCryptoRng for Salt {}

/// The certificates that the server sends, and what signs for them.
#[derive(Clone)]
struct Shows {
    identity: Arc<Identity<'static>>,
    key: rsa::PrivateKey,
    signs: Signs,
    scheme: SignatureScheme,
}

impl fmt::Debug for Shows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shows { .. }")
    }
}

impl ServerCredentialResolver for Shows {
    /// The same for every client, whatever it asks for.
    fn resolve(&self, client: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        let all = Credentials::new_unchecked(self.identity.clone(), Box::new(self.clone()));
        let one = all.signer(client.signature_schemes());
        Ok(one.expect("it takes any list"))
    }
}

impl SigningKey for Shows {
    fn choose_scheme(&self, _: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(self.clone()))
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        None
    }
}

impl Signer for Shows {
    fn sign(self: Box<Self>, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok((self.signs)(&self.key, message).1)
    }
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

// ---- The connection --------------------------------------------------------

/// What a server is and does.
pub struct Settings {
    /// Its certificates in DER, its own first.
    pub chain: Vec<Vec<u8>>,
    pub key: rsa::PrivateKey,
    /// The scheme that it names in the handshake, and how it signs there.
    pub scheme: SignatureScheme,
    pub signs: Signs,
    /// The application protocols that it has.
    pub alpn: Vec<&'static [u8]>,
    pub groups: &'static [&'static dyn SupportedKxGroup],
    pub suites: &'static [&'static Tls13CipherSuite],
}

impl Settings {
    /// A good server with this chain.
    pub fn good(chain: Vec<Vec<u8>>) -> Settings {
        Settings {
            chain,
            key: crate::data::key(),
            scheme: SignatureScheme::RSA_PSS_SHA256,
            signs: pss,
            alpn: vec![b"ntske/1"],
            groups: BOTH_GROUPS,
            suites: SUITES,
        }
    }

    fn config(self) -> ServerConfig {
        let provider = CryptoProvider {
            tls12_cipher_suites: Cow::Borrowed(&[]),
            tls13_cipher_suites: Cow::Borrowed(self.suites),
            kx_groups: Cow::Borrowed(self.groups),
            signature_verification_algorithms: UNUSED_WEBPKI,
            secure_random: &Draws,
            key_provider: &NoKeys,
            ticketer_factory: &NoTickets,
        };
        let chain = self.chain.into_iter().map(CertificateDer::from).collect();
        let shows = Shows {
            identity: Arc::new(Identity::from_cert_chain(chain).expect("a certificate")),
            key: self.key,
            signs: self.signs,
            scheme: self.scheme,
        };
        let builder = ServerConfig::builder_with_details(Arc::new(provider), Arc::new(NoClock));
        let mut config = builder
            .with_no_client_auth()
            .with_server_credential_resolver(Arc::new(shows))
            .expect("a configuration");
        let protocol = |name: &&'static [u8]| ApplicationProtocol::from(*name);
        config.alpn_protocols = self.alpn.iter().map(protocol).collect();
        config
    }
}

/// The server gives no tickets, so the time is nothing to it.
#[derive(Debug)]
struct NoClock;

impl TimeProvider for NoClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::ZERO))
    }
}

/// The server's side of one connection.
pub struct Server {
    tls: Connection<ServerSide, Tcp>,
    seed: Zeroizing<[u8; seed::LEN]>,
    draws: u64,
    input: Vec<u8>,
    output: Vec<u8>,
    plain: Vec<u8>,
    exporter: Option<KeyingMaterialExporter>,
}

impl Server {
    /// `seed` makes each connection another one, and the same seed the same.
    pub fn new(settings: Settings, seed: u8) -> Server {
        let config = Arc::new(settings.config());
        Server {
            tls: Connection::<ServerSide, Tcp>::new(config).expect("a server"),
            seed: Zeroizing::new([seed; seed::LEN]),
            draws: 0,
            input: Vec::new(),
            output: Vec::new(),
            plain: Vec::new(),
            exporter: None,
        }
    }

    /// Takes what the client sent, in order. An error's alert is still sent.
    pub fn receive(&mut self, octets: &[u8]) -> Result<(), Error> {
        self.input.extend_from_slice(octets);
        let claim = Claim::take(&self.seed, self.draws).expect("the client's call is over");
        let mut slice = SliceInput::new(&mut self.input);
        let handler = self.tls.read_tls(&mut slice, &mut self.output);
        let done = handler.handle_all(&mut self.plain);
        let used = slice.into_used();
        self.draws = claim.end();
        self.input.drain(..used);
        done?;
        if self.exporter.is_none() && !self.tls.is_handshaking() {
            self.exporter = Some(self.tls.exporter()?);
        }
        Ok(())
    }

    /// What is to be sent to the client.
    pub fn send(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    /// Whether the handshake is over.
    pub fn is_open(&self) -> bool {
        self.exporter.is_some()
    }

    /// Sends octets inside the connection.
    pub fn write(&mut self, octets: &[u8]) {
        let done = self.tls.write(octets.into(), &mut self.output);
        done.expect("an open connection");
    }

    /// What the client said inside.
    pub fn read(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.plain)
    }

    /// TLS's exporter, once the handshake is over.
    pub fn export(&self, label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
        let exporter = self.exporter.as_ref().expect("an open connection");
        let done = exporter.derive(label, Some(context), vec![0; length]);
        done.expect("a key")
    }

    /// Says that no more comes.
    pub fn close(&mut self) {
        let done = self.tls.send_close_notify(&mut self.output);
        done.expect("an open connection");
    }
}
