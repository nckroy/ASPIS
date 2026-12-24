// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a request for a certificate proves, with the committed TEST keys.

use std::sync::LazyLock;

use aspis_crypto::{
    composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN, SIGNATURE_LEN},
    hash::sha3_256,
};
use aspis_interfaces::aspis::ca::v1::{MINOR, types};
use aspis_keys::{Asking, Succession, asking, succession::CONTEXT};
use aspis_object_id::{Uuid, authority};
use aspis_registry::{
    history::Asked,
    request::{Address, Earlier, MAX_REQUEST, Proven, Refusal, read},
};
use aspis_x509::{
    RealmDomain, Serial, UnixTime, Validity,
    issue::{GenesisSpec, Signable, Unsigned},
    request::KeyRequestSpec,
    time::life,
};
use idl_rt::{
    view::{Array, Bytes, Seq},
    wire::{EncodeCx, Writer},
};

/// 2027-01-01, midnight.
const NOW: i64 = 1_798_761_600;
const DAY: i64 = 86_400;

fn realm() -> RealmDomain {
    RealmDomain::parse("realm.example").unwrap()
}

fn time(seconds: i64) -> UnixTime {
    UnixTime::new(seconds).unwrap()
}

/// The test keys of aspis-x509 that these tests need, by name. They protect
/// nothing.
static KEYS: LazyLock<Vec<(String, CompositeSigningKey)>> = LazyLock::new(|| {
    let text = include_str!("../../x509/tests/data/keys.json");
    let field = |name: &str| -> Vec<&str> {
        let label = format!("\"{name}\": \"");
        let parts = text.split(&label).skip(1);
        parts.map(|rest| rest.split('"').next().unwrap()).collect()
    };
    let hex = |s: &str| -> Vec<u8> {
        let octet = |i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        (0..s.len() / 2).map(octet).collect()
    };
    let (names, private, public) = (field("name"), field("private"), field("public"));
    names
        .iter()
        .zip(private.iter().zip(public))
        .map(|(name, (private, public))| {
            let public = CompositeVerifyingKey::from_bytes(&hex(public)).unwrap();
            let key = CompositeSigningKey::from_bytes(&hex(private), &public).unwrap();
            (name.to_string(), key)
        })
        .collect()
});

fn key(name: &str) -> &'static CompositeSigningKey {
    &KEYS.iter().find(|(n, _)| n == name).expect(name).1
}

fn public(name: &str) -> Vec<u8> {
    key(name).verifying_key().to_bytes().to_vec()
}

fn node_of(name: &str) -> Uuid {
    authority::node(&key(name).verifying_key().to_bytes())
}

fn sign<T: Signable>(unsigned: &Unsigned<T>, by: &str) -> T {
    let signature = key(by)
        .sign_prehashed(&unsigned.prehash(), b"", &[7; RANDOMNESS_LEN])
        .unwrap();
    unsigned.finish(&signature).unwrap()
}

/// The genesis key `genesis`'s certificate for `new`.
fn vouch(genesis: &str, new: &str, realm: &RealmDomain, at: i64) -> Vec<u8> {
    let spec = GenesisSpec {
        realm,
        genesis_key: key(genesis).verifying_key(),
        key: key(new).verifying_key(),
        validity: Validity::issued(time(at), life::NODE).unwrap(),
    };
    let unsigned = spec.unsigned(Serial::from_random(&[5; 16]).unwrap());
    sign(&unsigned.unwrap(), genesis).as_der().to_vec()
}

fn ask(new: &str) -> Vec<u8> {
    let spec = KeyRequestSpec {
        key: key(new).verifying_key(),
    };
    sign(&spec.unsigned().unwrap(), new).as_der().to_vec()
}

/// The node whose CA reads the requests.
fn ca() -> Uuid {
    node_of("server")
}

/// What `by` signs so that a request of the node `genesis` for the key `new`
/// counts at the CA on the node `ca`.
fn asking(ca: Uuid, genesis: &str, new: &str, by: &str, context: &[u8]) -> Vec<u8> {
    let said = Asking::new(ca, node_of(genesis), &public(new));
    let signature = key(by).sign(&said.encode().unwrap(), context, &[7; RANDOMNESS_LEN]);
    signature.unwrap().to_bytes().to_vec()
}

/// What a statement says, and who signs it with which context.
#[derive(Clone)]
struct Said {
    realm: RealmDomain,
    earlier: Uuid,
    present: Uuid,
    key: Vec<u8>,
    by: &'static str,
    shows: &'static str,
    context: &'static [u8],
}

/// A statement, a public key and a signature.
type Shown = (Vec<u8>, Vec<u8>, Vec<u8>);

/// The parts of a request.
#[derive(Clone)]
struct Parts {
    genesis_key: Vec<u8>,
    genesis_certificate: Vec<u8>,
    signing_request: Vec<u8>,
    asking: Vec<u8>,
    addresses: Vec<([u8; 16], u16)>,
    earlier: Option<Shown>,
}

impl Parts {
    /// The node `genesis` asks for its next key, "spare", and had the key
    /// "node".
    fn good() -> Self {
        let mut parts = Self {
            genesis_key: public("genesis"),
            genesis_certificate: vouch("genesis", "spare", &realm(), NOW),
            signing_request: ask("spare"),
            asking: asking(ca(), "genesis", "spare", "spare", asking::CONTEXT),
            addresses: vec![([0xfd; 16], 853)],
            earlier: None,
        };
        parts.say(&Said::good());
        parts
    }

    fn say(&mut self, said: &Said) {
        let statement = Succession::new(said.realm.clone(), said.earlier, said.present, &said.key)
            .encode()
            .unwrap();
        let signature = key(said.by)
            .sign(&statement, said.context, &[7; RANDOMNESS_LEN])
            .unwrap();
        let signature = signature.to_bytes().to_vec();
        self.earlier = Some((statement, public(said.shows), signature));
    }

    fn encode(&self) -> Vec<u8> {
        let addresses: Vec<_> = self
            .addresses
            .iter()
            .map(|(ip, port)| types::Address {
                ip: Array(Seq::Slice(ip)),
                port: *port,
            })
            .collect();
        let earlier = self.earlier.as_ref();
        let request = types::Request {
            genesis_key: Bytes::Borrowed(&self.genesis_key),
            genesis_certificate: Bytes::Borrowed(&self.genesis_certificate),
            signing_request: Bytes::Borrowed(&self.signing_request),
            asking: Bytes::Borrowed(&self.asking),
            boots: 7,
            counted: true,
            addresses: Seq::Slice(&addresses),
            earlier: earlier.map(|(statement, public_key, signature)| types::EarlierKey {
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

    fn read(&self) -> Result<Proven, Refusal> {
        read(&self.encode(), &realm(), ca(), Some(time(NOW)))
    }
}

impl Said {
    fn good() -> Self {
        Self {
            realm: realm(),
            earlier: node_of("genesis"),
            present: node_of("genesis"),
            key: public("spare"),
            by: "node",
            shows: "node",
            context: CONTEXT,
        }
    }
}

#[test]
fn a_good_request() {
    let parts = Parts::good();
    let octets = parts.encode();
    println!("a request with a statement: {} octets", octets.len());
    assert!(octets.len() <= MAX_REQUEST);
    let proven = read(&octets, &realm(), ca(), Some(time(NOW))).unwrap();
    assert_eq!(proven.node, node_of("genesis"));
    assert_eq!(proven.genesis_key, *key("genesis").verifying_key());
    assert_eq!(proven.genesis_certificate, parts.genesis_certificate);
    assert_eq!(proven.key, *key("spare").verifying_key());
    let earlier = Earlier {
        node: node_of("genesis"),
        key: sha3_256(&public("node")),
    };
    assert_eq!(proven.earlier, Some(earlier));
    assert_eq!((proven.boots, proven.counted), (7, true));
    let address = Address {
        ip: [0xfd; 16],
        port: 853,
    };
    assert_eq!(proven.addresses, [address]);
}

#[test]
fn a_first_request_has_no_earlier_key() {
    let mut parts = Parts::good();
    parts.earlier = None;
    parts.addresses.clear();
    let proven = parts.read().unwrap();
    assert_eq!(proven.earlier, None);
    assert!(proven.addresses.is_empty());
}

/// A node that took a new identity says which one it was.
#[test]
fn a_former_node() {
    let mut parts = Parts::good();
    parts.say(&Said {
        earlier: node_of("workload"),
        ..Said::good()
    });
    let earlier = parts.read().unwrap().earlier.unwrap();
    assert_eq!(earlier.node, node_of("workload"));
}

/// Without a date nothing is looked at, not even whether it is a request.
/// What the history of a node's keys hears of a request. The key of the node
/// that this one was before isn't one of this node's.
#[test]
fn what_the_history_hears() {
    let now = time(NOW + 5);
    let proven = Parts::good().read().unwrap();
    let asked = Asked::new(&proven, now, true, false);
    let want = Asked {
        new: sha3_256(&proven.key.to_bytes()),
        proved: Some(proven.earlier.unwrap().key),
        boots: proven.boots,
        address: Some(proven.addresses[0]),
        now,
        in_force: true,
        known: false,
    };
    assert_eq!(asked, want);

    let mut parts = Parts::good();
    parts.say(&Said {
        earlier: node_of("workload"),
        ..Said::good()
    });
    let mut proven = parts.read().unwrap();
    assert!(proven.earlier.is_some());
    proven.addresses.clear();
    let asked = Asked::new(&proven, now, false, true);
    assert_eq!((asked.proved, asked.address), (None, None));
    assert_eq!((asked.in_force, asked.known), (false, true));
}

#[test]
fn without_a_date() {
    for octets in [Parts::good().encode(), vec![1; MAX_REQUEST + 1]] {
        assert_eq!(
            read(&octets, &realm(), ca(), None).unwrap_err(),
            Refusal::NoDate
        );
    }
}

#[test]
fn what_is_no_request() {
    let octets = Parts::good().encode();
    let is_bad = |octets: &[u8]| {
        let found = read(octets, &realm(), ca(), Some(time(NOW)));
        assert_eq!(found.unwrap_err(), Refusal::Malformed);
    };
    is_bad(&[]);
    is_bad(&octets[..octets.len() - 1]);
    is_bad(&[&octets[..], &[0]].concat());
    is_bad(&[&octets[..], &vec![0; MAX_REQUEST][..]].concat());
    let mut parts = Parts::good();
    parts.addresses[0].1 = 0;
    is_bad(&parts.encode());
}

#[test]
fn the_genesis_key_has_to_vouch_for_the_new_one() {
    let refused = |what: &str, change: &dyn Fn(&mut Parts)| {
        let mut parts = Parts::good();
        change(&mut parts);
        assert_eq!(parts.read().unwrap_err(), Refusal::Genesis, "{what}");
    };
    let other = RealmDomain::parse("other.example").unwrap();
    refused("another node's key", &|p| {
        p.genesis_key = public("workload")
    });
    refused("a key that is none", &|p| p.genesis_key = vec![0xff; 2350]);
    refused("no certificate", &|p| p.genesis_certificate = vec![0x30, 0]);
    refused("another realm", &|p| {
        p.genesis_certificate = vouch("genesis", "spare", &other, NOW);
    });
    refused("a certificate that has ended", &|p| {
        p.genesis_certificate = vouch("genesis", "spare", &realm(), NOW - 8 * DAY);
    });
    refused("one that doesn't hold yet", &|p| {
        p.genesis_certificate = vouch("genesis", "spare", &realm(), NOW + DAY);
    });
    refused("a signature that doesn't hold", &|p| {
        *p.genesis_certificate.last_mut().unwrap() ^= 1;
    });
    refused("the certificate of another node", &|p| {
        p.genesis_certificate = vouch("workload", "spare", &realm(), NOW);
    });
}

#[test]
fn who_asks_must_have_the_new_key() {
    let refused = |what: &str, request: Vec<u8>| {
        let mut parts = Parts::good();
        parts.signing_request = request;
        assert_eq!(parts.read().unwrap_err(), Refusal::SigningRequest, "{what}");
    };
    refused("another key", ask("workload"));
    refused("the genesis key", ask("genesis"));
    // Whoever saw the new key's public half, but doesn't have it.
    let mut claimed = ask("spare");
    let other = ask("workload");
    let from = claimed.len() - SIGNATURE_LEN;
    claimed[from..].copy_from_slice(&other[other.len() - SIGNATURE_LEN..]);
    refused("signed by another key", claimed);
    refused("no request", vec![0x30, 0]);
    let mut bad = ask("spare");
    *bad.last_mut().unwrap() ^= 1;
    refused("a signature that doesn't hold", bad);
}

/// Whoever posed as the CA was sent a request too. It is for the node whose
/// certificate they showed, and for no other.
#[test]
fn a_request_for_another_ca() {
    let refused = |what: &str, asking: Vec<u8>| {
        let mut parts = Parts::good();
        parts.asking = asking;
        assert_eq!(parts.read().unwrap_err(), Refusal::OtherCa, "{what}");
    };
    let context = asking::CONTEXT;
    let elsewhere = asking(node_of("bad-node"), "genesis", "spare", "spare", context);
    refused("for another node's CA", elsewhere);
    refused(
        "of another node",
        asking(ca(), "workload", "spare", "spare", context),
    );
    refused(
        "about another key",
        asking(ca(), "genesis", "node", "spare", context),
    );
    refused(
        "by another key",
        asking(ca(), "genesis", "spare", "node", context),
    );
    refused(
        "without the context",
        asking(ca(), "genesis", "spare", "spare", b""),
    );
    refused(
        "with a statement's context",
        asking(ca(), "genesis", "spare", "spare", CONTEXT),
    );
    refused("nothing", Vec::new());
}

#[test]
fn the_statement_of_the_earlier_key() {
    let refused = |what: &str, said: Said| {
        let mut parts = Parts::good();
        parts.say(&said);
        assert_eq!(parts.read().unwrap_err(), Refusal::Statement, "{what}");
    };
    let good = Said::good;
    refused(
        "another realm",
        Said {
            realm: RealmDomain::parse("other.example").unwrap(),
            ..good()
        },
    );
    refused(
        "about another node",
        Said {
            present: node_of("workload"),
            ..good()
        },
    );
    refused(
        "about another key",
        Said {
            key: public("workload"),
            ..good()
        },
    );
    // Whoever claims a key that they don't have.
    refused(
        "by another key",
        Said {
            by: "spare",
            ..good()
        },
    );
    refused(
        "with a key that didn't sign",
        Said {
            shows: "workload",
            ..good()
        },
    );
    // A signature that the key gave for anything else is no statement.
    refused(
        "without the context",
        Said {
            context: b"",
            ..good()
        },
    );
    refused(
        "of the new key about itself",
        Said {
            by: "spare",
            shows: "spare",
            ..good()
        },
    );

    let changed = |change: &dyn Fn(&mut Shown)| {
        let mut parts = Parts::good();
        change(parts.earlier.as_mut().unwrap());
        assert_eq!(parts.read().unwrap_err(), Refusal::Statement);
    };
    changed(&|earlier| earlier.0.clear());
    changed(&|earlier| *earlier.0.last_mut().unwrap() ^= 1);
    changed(&|earlier| earlier.0.push(0));
    changed(&|earlier| earlier.1 = vec![0xff; 2350]);
    changed(&|earlier| *earlier.2.last_mut().unwrap() ^= 1);
}

/// Every octet of a request counts: whichever changes, the request is refused
/// or says the same of who asks.
#[test]
fn no_octet_can_be_changed() {
    let octets = Parts::good().encode();
    let good = read(&octets, &realm(), ca(), Some(time(NOW))).unwrap();
    let mut accepted = 0;
    for at in (0..octets.len()).step_by(41) {
        let mut changed = octets.clone();
        changed[at] ^= 4;
        if let Ok(found) = read(&changed, &realm(), ca(), Some(time(NOW))) {
            accepted += 1;
            assert_eq!(found.node, good.node, "octet {at}");
            assert_eq!(found.key, good.key, "octet {at}");
            assert_eq!(found.earlier, good.earlier, "octet {at}");
        }
    }
    println!("{accepted} changes were in what nobody proves");
    assert!(accepted <= 2, "{accepted}");
}
