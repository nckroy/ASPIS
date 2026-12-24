// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A node that asks for certificates, as `aspis.ca/1` has it: what its key
//! service signs, and nothing else. The real `aspis-node-identity` meets this
//! realm in that crate's own tests.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

use aspis_crypto::{
    composite::{CompositeSignature, CompositeSigningKey, RANDOMNESS_LEN, prehash},
    hash::sha3_256,
};
use aspis_interfaces::aspis::ca::v1::{MINOR, types};
use aspis_keys::{Asking, Succession, asking, succession};
use aspis_object_id::{Uuid, authority};
use aspis_registry::ca::{From, Refusal, Ticket, Way};
use aspis_x509::{
    Certificate, Serial, Validity,
    issue::{GenesisSpec, Signable, Unsigned},
    request::KeyRequestSpec,
    time::life,
};
use idl_rt::{
    view::{Array, Bytes, Seq},
    wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all},
};

use super::{
    DAY, MADE, SECOND, World, at,
    common::{self, key},
    model::Bound,
};

fn opened(name: &str) -> &'static CompositeSigningKey {
    static OPEN: LazyLock<Mutex<HashMap<String, &'static CompositeSigningKey>>> =
        LazyLock::new(Mutex::default);
    let mut open = OPEN.lock().unwrap();
    open.entry(name.to_string())
        .or_insert_with(|| Box::leak(Box::new(key(name).open())))
}

type Signed = LazyLock<Mutex<HashMap<(String, Vec<u8>, Vec<u8>), Vec<u8>>>>;

/// Each signature is made once in a test's process.
fn signature(by: &str, digest: &[u8; 64], context: &[u8]) -> Vec<u8> {
    static MADE: Signed = LazyLock::new(Mutex::default);
    let id = (by.to_string(), digest.to_vec(), context.to_vec());
    if let Some(made) = MADE.lock().unwrap().get(&id) {
        return made.clone();
    }
    let made = opened(by).sign_prehashed(digest, context, &[7; RANDOMNESS_LEN]);
    let made = made.unwrap().to_bytes().to_vec();
    MADE.lock().unwrap().insert(id, made.clone());
    made
}

fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &str) -> T {
    let signature = signature(by, &unsigned.prehash(), b"");
    let signature = CompositeSignature::from_bytes(&signature).unwrap();
    unsigned.finish(&signature).unwrap()
}

fn public(name: &str) -> Vec<u8> {
    key(name).public().to_bytes().to_vec()
}

/// The name of a key in the registry.
pub fn hash_of(name: &str) -> [u8; 32] {
    sha3_256(&public(name))
}

/// The node of a genesis key.
pub fn node_of(genesis: &str) -> Uuid {
    authority::node(&key(genesis).public().to_bytes())
}

/// A node, by the names of its keys.
#[derive(Clone, Debug)]
pub struct Applicant {
    pub genesis: String,
    /// The operational key that it has.
    pub key: Option<String>,
    /// The identity that it had before, whose key it has still.
    pub former: Option<Uuid>,
    pub boots: u64,
    /// The last part of its address.
    pub address: u8,
}

impl Applicant {
    pub fn new(genesis: &str) -> Self {
        Self {
            genesis: genesis.into(),
            key: None,
            former: None,
            boots: 1,
            address: 7,
        }
    }

    /// The founding node, whose first certificate is the ceremony's.
    pub fn founder() -> Self {
        Self {
            key: Some("node".into()),
            ..Self::new("genesis")
        }
    }

    pub fn uuid(&self) -> Uuid {
        node_of(&self.genesis)
    }

    /// A request for the key `new`.
    pub fn request(&self, new: &str, date: i64) -> Vec<u8> {
        let spec = GenesisSpec {
            realm: &MADE.domain,
            genesis_key: &key(&self.genesis).public(),
            key: &key(new).public(),
            validity: Validity::issued(at(date), life::NODE).unwrap(),
        };
        let unsigned = spec.unsigned(Serial::from_random(&[5; 16]).unwrap());
        let genesis_certificate = sign(&unsigned.unwrap(), &self.genesis);
        let new_key = key(new).public();
        let unsigned = KeyRequestSpec { key: &new_key }.unsigned();
        let signing_request = sign(&unsigned.unwrap(), new);
        let said = Asking::new(common::node(), self.uuid(), &public(new));
        let said = prehash(&said.encode().unwrap());
        let asking = signature(new, &said, asking::CONTEXT);
        let earlier = self.key.as_ref().map(|earlier| {
            let was = self.former.unwrap_or(self.uuid());
            let domain = MADE.domain.clone();
            let statement = Succession::new(domain, was, self.uuid(), &public(new));
            let statement = statement.encode().unwrap();
            let signed = signature(earlier, &prehash(&statement), succession::CONTEXT);
            (statement, public(earlier), signed)
        });
        let mut ip = [0; 16];
        (ip[0], ip[15]) = (0xfd, self.address);
        let addresses = [types::Address {
            ip: Array(Seq::Slice(&ip)),
            port: 853,
        }];
        let request = types::Request {
            genesis_key: Bytes::Borrowed(&public(&self.genesis)),
            genesis_certificate: Bytes::Borrowed(genesis_certificate.as_der()),
            signing_request: Bytes::Borrowed(signing_request.as_der()),
            asking: Bytes::Borrowed(&asking),
            boots: self.boots,
            counted: true,
            addresses: Seq::Slice(&addresses),
            earlier: earlier
                .as_ref()
                .map(|(statement, public_key, signature)| types::EarlierKey {
                    statement: Bytes::Borrowed(statement),
                    public_key: Bytes::Borrowed(public_key),
                    signature: Bytes::Borrowed(signature),
                }),
            unknown_: Default::default(),
        };
        let cx = EncodeCx {
            minor: MINOR,
            ..EncodeCx::ANY
        };
        let mut measure = Writer::measure();
        request.encode(&mut measure, &cx).unwrap();
        let mut out = vec![0; measure.len()];
        request.encode(&mut Writer::new(&mut out), &cx).unwrap();
        out
    }
}

/// An answer's certificate.
pub fn certificate_in(answer: &[u8]) -> Certificate {
    let mut cx = DecodeCx::new(MINOR, Mode::Strict, 0);
    let answer = decode_all(answer, &mut cx, types::Answer::decode).unwrap();
    Certificate::decode(&answer.certificate).unwrap()
}

/// How a request ended.
pub type Ended = Result<Certificate, Refusal>;

impl World {
    /// The registry works until it has answered. None if its program ended
    /// before.
    pub fn answer(&mut self, ticket: Ticket) -> Option<Result<Vec<u8>, Refusal>> {
        let (began, crashes) = (self.now(), self.crashes);
        let mut bound = Bound::new(500, 60);
        loop {
            bound.step();
            self.freshen();
            self.work();
            if self.crashes != crashes {
                return None;
            }
            if let Some((of, answer)) = self.registry.take() {
                assert_eq!(of, ticket, "another's answer");
                let took = self.now() - began;
                // The last call of all may have begun just before the end.
                assert!(took <= 80 * SECOND, "{took} ns");
                return Some(answer);
            }
        }
    }

    /// One request, from the beginning to its answer.
    pub fn ask(&mut self, way: Way, from: From, octets: &[u8]) -> Option<Ended> {
        self.freshen();
        let asked = self.with(|r| r.ask(way, from, octets.to_vec()))?;
        let answer = match asked {
            Ok(ticket) => self.answer(ticket)?,
            Err(refusal) => Err(refusal),
        };
        Some(answer.map(|octets| certificate_in(&octets)))
    }

    /// The node asks for a certificate for its key `new`, as it would now.
    pub fn asks(&mut self, node: &Applicant, new: &str) -> Option<Ended> {
        let octets = node.request(new, self.today());
        let is_founder = node.uuid() == common::node();
        let (way, from) = match &node.key {
            _ if is_founder => (Way::Enroll, From::Here),
            Some(_) if node.former.is_none() => (Way::Renew, From::Node(node.uuid())),
            _ => (Way::Enroll, From::Stranger),
        };
        self.ask(way, from, &octets)
    }

    /// Why the node gets none.
    #[track_caller]
    pub fn refuses(&mut self, node: &Applicant, new: &str) -> Refusal {
        let ended = self.asks(node, new).expect("no crash");
        ended.map(|_| "a certificate").unwrap_err()
    }

    /// The node gets a certificate for the key, which is its own from now on.
    #[track_caller]
    pub fn gets(&mut self, node: &mut Applicant, new: &str) -> Certificate {
        // Nobody gets two in one breath.
        self.pass(31);
        let ended = self.asks(node, new).expect("no crash");
        let certificate = ended.unwrap_or_else(|e| panic!("{new}: {e:?}"));
        assert_eq!(
            certificate.public_key_octets()[..],
            public(new)[..],
            "another key's certificate"
        );
        node.key = Some(new.into());
        node.former = None;
        certificate
    }

    /// The founding node has a certificate of the CA. Without it nobody else
    /// gets one.
    pub fn with_founder(seed: u64) -> (Self, Applicant) {
        let mut world = Self::new(seed);
        let mut founder = Applicant::founder();
        world.gets(&mut founder, "more-1");
        (world, founder)
    }

    /// The administrator approves the node.
    pub fn admits(&mut self, node: Uuid, name: &str) {
        self.freshen();
        let admin = MADE.ids.administrator;
        let done = self.with(|r| r.admit(admin, node, name, 7)).unwrap();
        done.unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }

    /// A node that was approved and has its first certificate, for the key
    /// `first`.
    pub fn member(&mut self, genesis: &str, first: &str) -> Applicant {
        let mut node = Applicant::new(genesis);
        self.admits(node.uuid(), &format!("node-{genesis}"));
        self.gets(&mut node, first);
        node
    }

    /// Days in which the founding node renews every three.
    pub fn days(&mut self, days: u64, founder: &mut Applicant, next: &mut usize) {
        for day in 0..days {
            self.pass(DAY as u64);
            if day % 3 == 2 {
                *next += 1;
                let name = common::more(1 + *next % 9);
                self.gets(founder, &name);
            }
        }
    }
}
