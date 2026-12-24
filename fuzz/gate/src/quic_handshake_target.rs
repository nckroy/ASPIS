// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! C29's target `quic-handshake`: `aspis-quic`'s TLS handshake at both ends,
//! with somebody between them, and with answers that come late, twice,
//! wrong or never (ADR 0003, rule 5; ADR 0068, rules 2, 4 and 5).
//!
//! **Both ends are real,** with fixed seeds and real keys, so what they say
//! is nearly the same in each run, and an input changes it on its way. TLS's
//! messages are in the clear here: in QUIC, packets hide them, and
//! `quic-datagram` tests those. A "certificate" is a public key and some
//! octets, because what a certificate says isn't `aspis-quic`'s business.
//!
//! **An input** is a setting ([`setting`]) and then steps, each an octet for
//! its kind ([`step`]), a length of two octets and that many octets. The
//! first of those says which end, except in [`step::REST`]. After the last
//! step, what is still under way arrives, and every question gets its right
//! answer. So whatever was changed has all the chances to go unnoticed.
//!
//! **What is checked,** besides panics, overflow, debug assertions and the
//! memory bound ([`World::check`]): an end that is complete has read exactly
//! what the other wrote, the other had read its first message as it was, and
//! the key that it was told to be the peer's is the one that the peer
//! signs with. Two ends that are complete have the same secret, the same
//! protocol and each other's transport parameters. After a fault an end asks
//! nothing, takes nothing and never completes. In the protocol of a node's
//! first call (C36; ADR 0095) the server alone shows its certificates: it
//! completes without a question about the client, and says that the client
//! has none.
//!
//! A run is slow, since it makes keys and two signatures, and the seed of a
//! handshake is in a static of `aspis-quic`'s. So runs take turns
//! ([`TURN`]).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use aspis_crypto::composite::{CompositeSigningKey, CompositeVerifyingKey, RANDOMNESS_LEN};
use aspis_quic::{Answer, Ask, Fault, Handshake, Identity, Question};
use zeroize::Zeroizing;

use crate::KIB;
use crate::x509_targets::common::pki;

/// The longest input. It holds a chain of three certificates.
pub const INPUT_MAX: usize = 8 * KIB;

const ALPN: &[u8] = b"aspis-rpc/1";
/// The protocol in which only the server shows certificates.
const ENROLL: &[u8] = b"aspis-enroll/1";
/// More steps change nothing.
const STEPS: usize = 256;

/// The bits of an input's first octet.
pub mod setting {
    /// The client has a chain of four certificates.
    pub const LONG_CLIENT: u8 = 1;
    /// And the server.
    pub const LONG_SERVER: u8 = 2;
    /// The client signs with the server's key.
    pub const FALSE_CLIENT: u8 = 4;
    /// The server signs with the client's key.
    pub const FALSE_SERVER: u8 = 8;
    /// Every question gets its right answer at once.
    pub const AT_ONCE: u8 = 16;
    /// The two ends talk different protocols.
    pub const TWO_PROTOCOLS: u8 = 32;
    /// The client makes a first call and has no certificate. With
    /// [`LONG_CLIENT`] it has them, though nobody asks for them, and with
    /// [`TWO_PROTOCOLS`] it has none, and talks the ordinary protocol.
    pub const FIRST_CLIENT: u8 = 64;
    /// The server takes first calls too.
    pub const FIRST_SERVER: u8 = 128;
}

/// The kinds of steps. In all but the last, the first octet's lowest bit
/// says which end: 0 the server, 1 the client. In those that change what is
/// under way, it is the end that this goes to.
pub mod step {
    /// The next flight arrives, or as much of it as the next two octets
    /// say.
    pub const PASS: u8 = 0;
    /// These octets arrive.
    pub const FEED: u8 = 1;
    /// A message with this type and body arrives.
    pub const MESSAGE: u8 = 2;
    /// An octet of the next flight is changed: where, in two octets, and by
    /// what.
    pub const CHANGE: u8 = 3;
    /// A part of the next flight is replaced: where, how long, and by what.
    pub const REPLACE: u8 = 4;
    /// The next flight is lost.
    pub const LOSE: u8 = 5;
    /// The question is answered, as [`answer`](super::answer) says.
    pub const ANSWER: u8 = 6;
    /// The next octet arrives as often as the two after it say.
    pub const FILL: u8 = 7;
    /// All arrives, and every question gets its right answer.
    pub const REST: u8 = 8;
}

/// How [`step::ANSWER`] answers.
pub mod answer {
    /// As it should be.
    pub const RIGHT: u8 = 0;
    /// The peer is refused.
    pub const REFUSED: u8 = 1;
    /// With these octets as the signature.
    pub const SIGNATURE: u8 = 2;
    /// The peer is approved, with this node's own key.
    pub const OTHER_KEY: u8 = 3;
    /// The last answer comes once more.
    pub const AGAIN: u8 = 4;
    /// For a question that nobody asked.
    pub const NOBODY: u8 = 5;
    /// The answer to the other kind of question.
    pub const OTHER_KIND: u8 = 6;
}

static TURN: Mutex<()> = Mutex::new(());

const SERVER: usize = 0;
const CLIENT: usize = 1;

fn key(end: usize) -> &'static CompositeSigningKey {
    pki::key(["node", "peer"][end])
}

/// A signature with an end's key. Most inputs change something late or
/// nothing, so the last few are remembered: a new one takes longer than all
/// the rest of a run.
fn sign(end: usize, digest: &[u8; 64]) -> Vec<u8> {
    type Made = BTreeMap<(usize, [u8; 64]), Vec<u8>>;
    static MADE: Mutex<Made> = Mutex::new(BTreeMap::new());
    let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
    if made.len() > 32 {
        made.clear();
    }
    let new = || {
        let signature = key(end).sign_prehashed(digest, b"", &[7; RANDOMNESS_LEN]);
        signature.expect("a signature").to_bytes().to_vec()
    };
    made.entry((end, *digest)).or_insert_with(new).clone()
}

/// The identities of both ends, with a short chain and a long one, and the
/// client's with another protocol.
static IDENTITIES: LazyLock<Vec<Arc<Identity>>> = LazyLock::new(|| {
    let own = |end: usize, more: usize, alpn| {
        let mut chain = vec![key(end).verifying_key().to_bytes().to_vec()];
        chain.resize(1 + more, vec![end as u8; 300]);
        Identity::new(chain, alpn).expect("an identity")
    };
    let identity = |end, more, alpn| Arc::new(own(end, more, alpn));
    let serves = |more: usize| {
        let mut chain = vec![key(SERVER).verifying_key().to_bytes().to_vec()];
        chain.resize(3, vec![2; 300]);
        let both = own(SERVER, more, ALPN).with_server_alone(chain, ENROLL);
        Arc::new(both.expect("an identity"))
    };
    vec![
        identity(SERVER, 1, ALPN),
        identity(CLIENT, 1, ALPN),
        identity(SERVER, 3, ALPN),
        identity(CLIENT, 3, ALPN),
        identity(CLIENT, 1, b"another"),
        serves(1),
        serves(3),
        Arc::new(Identity::none(ENROLL)),
        identity(CLIENT, 3, ENROLL),
        Arc::new(Identity::none(ALPN)),
    ]
});

fn parameters(end: usize) -> Vec<u8> {
    vec![end as u8 + 1; 60]
}

/// One end of the handshake, and what the harness knows of it.
struct End {
    tls: Handshake,
    /// Whose key it signs with.
    signs: usize,
    /// What it wrote, and how long the first of its flights was.
    wrote: Vec<u8>,
    first: usize,
    /// What it took before it was complete.
    read: Vec<u8>,
    failed: bool,
    /// The key that it was told to be its peer's, and the chain's name.
    told: Option<(Vec<u8>, [u8; 32])>,
    last: Option<Answer>,
}

struct World {
    ends: [End; 2],
    /// What goes to each end. A flight ends where the keys change.
    wire: [VecDeque<Vec<u8>>; 2],
    at_once: bool,
    kinds: Vec<&'static str>,
}

impl World {
    fn new(setting: u8) -> Self {
        let has = |bit| setting & bit != 0;
        let of_server = match (has(setting::FIRST_SERVER), has(setting::LONG_SERVER)) {
            (false, long) => usize::from(long) * 2,
            (true, long) => 5 + usize::from(long),
        };
        let other = (has(setting::TWO_PROTOCOLS), has(setting::LONG_CLIENT));
        let of_client = match (has(setting::FIRST_CLIENT), other) {
            (false, (true, _)) => 4,
            (false, (_, true)) => 3,
            (false, _) => 1,
            (true, (true, _)) => 9,
            (true, (_, true)) => 8,
            (true, _) => 7,
        };
        let seed = |end: u8| Zeroizing::new([end; 32]);
        let server = Handshake::server(IDENTITIES[of_server].clone(), seed(1), parameters(SERVER));
        let client = Handshake::client(IDENTITIES[of_client].clone(), seed(2), parameters(CLIENT));
        let end = |tls: Result<Handshake, Fault>, own: usize, other: bool| End {
            tls: tls.expect("nothing has come yet"),
            signs: if other { 1 - own } else { own },
            wrote: Vec::new(),
            first: 0,
            read: Vec::new(),
            failed: false,
            told: None,
            last: None,
        };
        let mut world = Self {
            ends: [
                end(server, SERVER, has(setting::FALSE_SERVER)),
                end(client, CLIENT, has(setting::FALSE_CLIENT)),
            ],
            wire: Default::default(),
            at_once: has(setting::AT_ONCE),
            kinds: Vec::new(),
        };
        world.settle(CLIENT);
        world
    }

    fn reach(&mut self, kind: &'static str) {
        if !self.kinds.contains(&kind) {
            self.kinds.push(kind);
        }
    }

    fn step(&mut self, kind: u8, octets: &[u8]) {
        if kind == step::REST {
            return self.rest();
        }
        let Some((&to, rest)) = octets.split_first() else {
            return;
        };
        let to = usize::from(to & 1);
        let number = |at: usize| match rest.get(at..at + 2) {
            Some(n) => usize::from(u16::from_be_bytes([n[0], n[1]])),
            None => usize::MAX,
        };
        match kind {
            step::PASS => self.pass(to, number(0)),
            step::FEED => self.read(to, rest),
            step::MESSAGE => {
                let Some((kind, body)) = rest.split_first() else {
                    return;
                };
                let length = (body.len() as u32).to_be_bytes();
                self.read(to, &[&[*kind], &length[1..], body].concat());
            }
            step::CHANGE => {
                let (at, by) = (number(0), rest.get(2).copied().unwrap_or(1));
                let flight = self.wire[to].front_mut();
                if let Some(octet) = flight.and_then(|f| f.get_mut(at)) {
                    *octet ^= by;
                }
            }
            step::REPLACE => {
                let (at, length) = (number(0), number(2));
                if let (Some(flight), Some(new)) = (self.wire[to].front_mut(), rest.get(4..)) {
                    let at = at.min(flight.len());
                    let end = at.saturating_add(length).min(flight.len());
                    flight.splice(at..end, new.iter().copied());
                }
            }
            step::LOSE => {
                self.wire[to].pop_front();
            }
            step::ANSWER => self.answer(to, rest),
            step::FILL => {
                if let [octet, a, b] = *rest {
                    self.read(to, &vec![octet; u16::from_be_bytes([a, b]).into()]);
                }
            }
            _ => {}
        }
    }

    /// The next flight, or its first `length` octets.
    fn pass(&mut self, to: usize, length: usize) {
        let Some(flight) = self.wire[to].front_mut() else {
            return;
        };
        let rest = flight.split_off(length.min(flight.len()));
        let now = std::mem::replace(flight, rest);
        if self.wire[to].front().is_some_and(Vec::is_empty) {
            self.wire[to].pop_front();
        }
        self.read(to, &now);
    }

    fn read(&mut self, to: usize, octets: &[u8]) {
        if octets.is_empty() {
            return;
        }
        let end = &mut self.ends[to];
        let was = (end.failed, !end.tls.is_handshaking());
        match end.tls.read(octets) {
            Ok(_) => {
                assert_eq!(was, (false, false), "it reads after its end");
                end.read.extend(octets);
            }
            // The connection is over then. That it was complete stays true.
            Err(_) if was.1 => self.reach("after-the-end"),
            Err(fault) => self.fault(to, &fault),
        }
        self.settle(to);
    }

    fn fault(&mut self, of: usize, fault: &Fault) {
        self.ends[of].failed = true;
        let kind = name(fault);
        self.reach(kind);
    }

    fn answer(&mut self, of: usize, how: &[u8]) {
        let (how, data) = how.split_first().unwrap_or((&answer::RIGHT, &[]));
        let end = &self.ends[of];
        let question = end.tls.status().question;
        let (id, digest) = match &question {
            Some(Question { id, ask }) => match ask {
                Ask::Signature { digest } => (*id, Some(*digest)),
                Ask::Verdict { .. } => (*id, None),
            },
            None => ([0; 32], None),
        };
        let own = key(of).verifying_key();
        let approved = |key: &CompositeVerifyingKey| Answer::Approved {
            question: id,
            key: key.clone(),
        };
        let signature = |signature: Vec<u8>| Answer::Signature {
            question: id,
            signature,
        };
        let given = match *how {
            answer::REFUSED => Answer::Refused { question: id },
            answer::SIGNATURE => signature(data.to_vec()),
            answer::OTHER_KEY => approved(own),
            answer::AGAIN => match end.last.clone() {
                Some(last) => last,
                None => return,
            },
            answer::NOBODY => Answer::Refused { question: [9; 32] },
            answer::OTHER_KIND if digest.is_some() => approved(own),
            answer::OTHER_KIND => signature(vec![1; 40]),
            _ => match &question {
                Some(question) => right(question, end.signs),
                None => return,
            },
        };
        self.give(of, given);
    }

    fn give(&mut self, of: usize, given: Answer) {
        let end = &mut self.ends[of];
        let question = end.tls.status().question;
        let fits = question.is_some_and(|q| q.id == *given.question());
        let refused = matches!(given, Answer::Refused { .. });
        if let (true, Answer::Approved { question, key }) = (fits, &given) {
            end.told = Some((key.to_bytes().to_vec(), *question));
        }
        end.last = Some(given.clone());
        let result = end.tls.answer(given);
        match result {
            Ok(_) if fits => self.reach("answered"),
            Ok(news) => {
                assert!(!news, "an answer to nothing has done something");
                self.reach("answer-to-nothing");
            }
            Err(fault) => {
                assert!(fits, "an answer to nothing has ended it: {fault:?}");
                if refused {
                    self.reach("refused");
                }
                self.fault(of, &fault);
            }
        }
        self.settle(of);
    }

    /// Takes what an end has written, and looks at how it is.
    fn settle(&mut self, of: usize) {
        loop {
            let mut octets = Vec::new();
            let end = &mut self.ends[of];
            let keys = end.tls.write(&mut octets);
            if !octets.is_empty() {
                if end.wrote.is_empty() {
                    end.first = octets.len();
                }
                end.wrote.extend(&octets);
                self.wire[1 - of].push_back(octets);
            }
            if keys.is_none() {
                break;
            }
        }
        self.check(of);
        let question = self.ends[of].tls.status().question;
        match question.as_ref().map(|q| &q.ask) {
            Some(Ask::Signature { .. }) => self.reach("asks-for-a-signature"),
            Some(Ask::Verdict { .. }) => self.reach("asks-for-a-verdict"),
            None => return,
        }
        if self.at_once {
            self.answer(of, &[answer::RIGHT]);
        }
    }

    /// What must be true of an end at every moment, and of both when both
    /// are complete.
    fn check(&mut self, of: usize) {
        let (end, peer) = (&self.ends[of], &self.ends[1 - of]);
        let status = end.tls.status();
        assert!(end.wrote.len() < 32 * KIB, "it writes without end");
        if end.failed {
            assert!(end.tls.is_handshaking(), "complete after a fault");
            assert!(status.question.is_none(), "it asks after a fault");
            return;
        }
        if end.tls.is_handshaking() {
            assert!(end.tls.export(&mut [0; 32], b"x", b"").is_none());
            return;
        }
        assert!(status.question.is_none(), "complete, with a question");
        let is_first = status.alpn.as_deref() == Some(ENROLL);
        if is_first && of == SERVER {
            assert!(end.told.is_none(), "it asked about nobody");
            assert_eq!(end.tls.peer(), None);
        } else {
            let (told, chain) = end.told.as_ref().expect("nobody has approved its peer");
            let signer = key(peer.signs).verifying_key().to_bytes();
            assert_eq!(told[..], signer[..], "another key has signed");
            assert_eq!(end.tls.peer(), Some(*chain));
        }
        assert!(peer.wrote.starts_with(&end.read), "it read something else");
        let first = &end.wrote[..end.first];
        assert!(peer.read.starts_with(first), "the peer read something else");
        if of == CLIENT {
            self.reach("client-complete");
            return;
        }
        // The server is complete only after the client.
        assert_eq!(peer.read, end.wrote);
        assert_eq!(end.read, peer.wrote);
        let secret = |end: &End| {
            let mut secret = [0; 32];
            let given = end.tls.export(&mut secret, b"ASPIS fuzz", b"context");
            given.expect("a secret");
            secret
        };
        // Whatever came after the end took the connection with it.
        if !peer.tls.is_handshaking() {
            assert_eq!(secret(end), secret(peer));
            let alpn = if is_first { ENROLL } else { ALPN };
            assert_eq!(status.alpn.as_deref(), Some(alpn));
            assert_eq!(peer.tls.status().alpn.as_deref(), Some(alpn));
            if let Some(given) = end.tls.peer_parameters() {
                assert_eq!(given, parameters(CLIENT));
            }
            if let Some(given) = peer.tls.peer_parameters() {
                assert_eq!(given, parameters(SERVER));
            }
            self.reach(if is_first { "first-call" } else { "complete" });
        }
    }

    /// Everything that is under way arrives, and each question gets its
    /// right answer.
    fn rest(&mut self) {
        // A handshake is over in fewer.
        for _ in 0..16 {
            for of in [SERVER, CLIENT] {
                while !self.wire[of].is_empty() {
                    self.pass(of, usize::MAX);
                }
                if self.ends[of].tls.status().question.is_some() {
                    self.answer(of, &[answer::RIGHT]);
                }
            }
        }
        for of in [SERVER, CLIENT] {
            assert!(self.wire[of].is_empty(), "it goes on without end");
            assert!(self.ends[of].tls.status().question.is_none());
        }
    }
}

/// The right answer, from an end that signs with this key: whoever has the
/// key that the first certificate names is approved.
fn right(question: &Question, signs: usize) -> Answer {
    let id = question.id;
    match &question.ask {
        Ask::Signature { digest } => Answer::Signature {
            question: id,
            signature: sign(signs, digest),
        },
        Ask::Verdict { chain } => {
            let key = chain
                .first()
                .map(|leaf| CompositeVerifyingKey::from_bytes(leaf));
            match key {
                Some(Ok(key)) => Answer::Approved { question: id, key },
                _ => Answer::Refused { question: id },
            }
        }
    }
}

/// The name of what ended a handshake.
fn name(fault: &Fault) -> &'static str {
    match fault {
        Fault::TooLong => "too-long",
        Fault::Protocol(_) => "protocol",
        Fault::Alert(number, _) => match number {
            10 => "unexpected-message",
            40 => "handshake-failure",
            42 => "bad-certificate",
            47 => "illegal-parameter",
            49 => "access-denied",
            50 => "decode-error",
            51 => "decrypt-error",
            70 => "protocol-version",
            80 => "internal-error",
            109 => "missing-extension",
            110 => "unsupported-extension",
            116 => "certificate-required",
            120 => "no-application-protocol",
            _ => "another-alert",
        },
    }
}

// ---- The target -----------------------------------------------------------------

/// How a handshake went. `protocol`, `bad-certificate` and `another-alert`
/// aren't here: no input is known that causes one.
pub const KINDS: &[&str] = &[
    "nothing",
    "asks-for-a-signature",
    "asks-for-a-verdict",
    "answered",
    "answer-to-nothing",
    "refused",
    "client-complete",
    "complete",
    "first-call",
    "after-the-end",
    "too-long",
    "unexpected-message",
    "handshake-failure",
    "illegal-parameter",
    "access-denied",
    "decode-error",
    "decrypt-error",
    "protocol-version",
    "internal-error",
    "missing-extension",
    "unsupported-extension",
    "certificate-required",
    "no-application-protocol",
];

fn play(data: &[u8]) -> Vec<&'static str> {
    let Some((&setting, mut rest)) = data.split_first() else {
        return vec!["nothing"];
    };
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let mut world = World::new(setting);
    for _ in 0..STEPS {
        let [kind, a, b, after @ ..] = rest else {
            break;
        };
        let length = usize::from(u16::from_be_bytes([*a, *b])).min(after.len());
        let (octets, after) = after.split_at(length);
        world.step(*kind, octets);
        rest = after;
    }
    world.rest();
    world.kinds
}

/// `quic-handshake`'s entry.
pub fn handshake(data: &[u8]) {
    let _ = play(data);
}

/// The kinds that an input reaches.
pub fn handshake_kinds(data: &[u8]) -> Vec<&'static str> {
    play(data)
}

/// An input: a setting and steps.
pub fn input(setting: u8, steps: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = vec![setting];
    for (kind, octets) in steps {
        out.push(*kind);
        out.extend((octets.len() as u16).to_be_bytes());
        out.extend(*octets);
    }
    out
}

/// Each sort of step, at each end and at different times, and the tests'
/// own cases of a peer that isn't as it should be.
pub fn handshake_seeds() -> Vec<(String, Vec<u8>)> {
    use answer::*;
    use setting::*;
    use step::*;
    const S: u8 = 0;
    const C: u8 = 1;
    let one = |setting, steps: &[(u8, &[u8])]| input(setting, steps);
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, octets: Vec<u8>| seeds.push((name.to_owned(), octets));
    add("empty", Vec::new());
    add("honest", one(0, &[]));
    add("honest-at-once", one(AT_ONCE, &[]));
    add("honest-long", one(AT_ONCE | LONG_CLIENT | LONG_SERVER, &[]));
    add("false-client", one(AT_ONCE | FALSE_CLIENT, &[]));
    add("false-server", one(AT_ONCE | FALSE_SERVER, &[]));
    add("two-protocols", one(AT_ONCE | TWO_PROTOCOLS, &[]));
    add(
        "after-the-end",
        one(0, &[(REST, &[]), (MESSAGE, &[C, 4, 0, 0])]),
    );
    add(
        "both-after-the-end",
        one(0, &[(REST, &[]), (FEED, &[S, 20]), (FEED, &[C, 20])]),
    );
    // First calls: one that is as it should be, one at a server that takes
    // none, a client that shows certificates for which nobody asks, one that
    // has none for the ordinary protocol, and two ordinary ends of which one
    // takes first calls.
    for (name, set) in [
        ("", FIRST_CLIENT | FIRST_SERVER),
        ("-nowhere", FIRST_CLIENT),
        (
            "-with-certificates",
            FIRST_CLIENT | FIRST_SERVER | LONG_CLIENT,
        ),
        ("-as-a-peer", FIRST_CLIENT | FIRST_SERVER | TWO_PROTOCOLS),
        ("-not", FIRST_SERVER | LONG_SERVER | LONG_CLIENT),
        ("-false", FIRST_CLIENT | FIRST_SERVER | FALSE_SERVER),
    ] {
        add(&format!("first{name}"), one(AT_ONCE | set, &[]));
    }
    // The client's certificate after all, the hello in two parts, and the
    // client's other questions and answers.
    let first = AT_ONCE | FIRST_CLIENT | FIRST_SERVER;
    let certificate = [&[S, 11, 0, 0, 0, 7][..], &[0, 0, 1, b'x', 0, 0, 0]].concat();
    for (name, setting, steps) in [
        (
            "shows-one",
            first,
            &[(PASS, &[S][..]), (MESSAGE, &certificate)][..],
        ),
        ("in-parts", first, &[(PASS, &[S, 0, 200]), (PASS, &[S])]),
        (
            "refused",
            first & !AT_ONCE,
            &[
                (PASS, &[S]),
                (ANSWER, &[S, RIGHT]),
                (PASS, &[C]),
                (PASS, &[C]),
                (ANSWER, &[C, REFUSED]),
            ],
        ),
    ] {
        add(&format!("first-{name}"), one(setting, steps));
    }
    // The answers. The server asks first, for its signature.
    let hello: (u8, &[u8]) = (PASS, &[S]);
    let of_server: (u8, &[u8]) = (PASS, &[C]);
    for (name, how) in [
        ("refused", &[REFUSED][..]),
        ("own-key", &[OTHER_KEY]),
        ("no-signature", &[SIGNATURE]),
        ("short-signature", &[SIGNATURE, 1, 2, 3]),
        ("nobody", &[NOBODY]),
        ("other-kind", &[OTHER_KIND]),
        ("again", &[AGAIN]),
    ] {
        let to = |end: u8| [&[end], how].concat();
        let (server, client) = (to(S), to(C));
        add(
            &format!("server-signs-{name}"),
            one(0, &[hello, (ANSWER, &server)]),
        );
        let right: (u8, &[u8]) = (ANSWER, &[S, RIGHT]);
        let flights = [hello, right, of_server, of_server];
        let and = |more: &[(u8, &[u8])]| one(0, &[&flights[..], more].concat());
        add(&format!("client-judges-{name}"), and(&[(ANSWER, &client)]));
        let judged: (u8, &[u8]) = (ANSWER, &[C, RIGHT]);
        add(
            &format!("client-signs-{name}"),
            and(&[judged, (ANSWER, &client)]),
        );
        let signed = [judged, judged, hello];
        let judges = [&signed[..], &[(ANSWER, &server)]].concat();
        add(&format!("server-judges-{name}"), and(&judges));
    }
    // More comes while a question stands.
    add("early-octets", one(0, &[hello, (FEED, &[S, 11, 0, 0, 9])]));
    // Each flight in two parts, and changed in several places.
    for (name, to, before) in [
        ("client-hello", S, 0),
        ("server-hello", C, 0),
        ("server-flight", C, 1),
        ("client-flight", S, 1),
    ] {
        let mut steps: Vec<(u8, &[u8])> = Vec::new();
        if name != "client-hello" {
            steps.push(hello);
        }
        if name == "client-flight" {
            steps.extend([of_server, of_server]);
        } else if before == 1 {
            steps.push(of_server);
        }
        let with = |more: &[(u8, &[u8])]| one(AT_ONCE, &[&steps[..], more].concat());
        add(
            &format!("{name}-in-parts"),
            with(&[(PASS, &[to, 0, 9]), (PASS, &[to, 0, 1])]),
        );
        add(&format!("{name}-lost"), with(&[(LOSE, &[to])]));
        add(
            &format!("{name}-cut"),
            with(&[(REPLACE, &[to, 0, 40, 0xff, 0xff])]),
        );
        add(
            &format!("{name}-longer"),
            with(&[(REPLACE, &[to, 0, 6, 0, 0, 1, 2, 3])]),
        );
        for at in [0_u16, 1, 4, 5, 38, 39, 44, 80, 200] {
            let [a, b] = at.to_be_bytes();
            add(
                &format!("{name}-changed-{at}"),
                with(&[(CHANGE, &[to, a, b, 1])]),
            );
        }
    }
    // Messages that nobody expects there.
    for (name, kind) in [
        ("client-hello", 1),
        ("ticket", 4),
        ("extensions", 8),
        ("certificate", 11),
        ("request", 13),
        ("verify", 15),
        ("finished", 20),
        ("key-update", 24),
    ] {
        let body = [&[0], &[0; 40][..]].concat();
        for to in [S, C] {
            let message = [&[to, kind][..], &body].concat();
            let steps = [hello, (MESSAGE, &message[..])];
            add(&format!("{name}-to-{to}"), one(AT_ONCE, &steps));
        }
    }
    // No certificate at all, and more of them than are taken.
    let flights = [hello, of_server, of_server, (LOSE, &[S][..])];
    let certificates = |count: usize| {
        let list = [0, 0, 1, b'x', 0, 0].repeat(count);
        let length = (list.len() as u32).to_be_bytes();
        [&[S, 11, 0], &length[1..], &list].concat()
    };
    for count in [0, 1, 9, 10, 1000] {
        let message = certificates(count);
        let steps = [&flights[..], &[(MESSAGE, &message[..])]].concat();
        add(
            &format!("client-with-{count}-certificates"),
            one(AT_ONCE, &steps),
        );
    }
    let fill: (u8, &[u8]) = (FILL, &[S, 0, 0x60, 0]);
    let steps = [hello, (FEED, &[S, 11, 0, 0x7f, 0xf0]), fill, fill];
    add("a-message-that-never-ends", one(AT_ONCE, &steps));
    // Each extension of a hello is one that nobody knows, says something
    // else, or is empty.
    for (name, to, before) in [("client", S, &[][..]), ("server", C, &[hello])] {
        let mut world = World::new(AT_ONCE);
        before
            .iter()
            .for_each(|(kind, octets)| world.step(*kind, octets));
        let flight = world.wire[usize::from(to)].front().expect("a hello");
        for (at, length) in extensions(flight) {
            let number = u16::from_be_bytes([flight[at], flight[at + 1]]);
            let with = |step: u8, at: usize, more: &[u8]| {
                let [a, b] = (at as u16).to_be_bytes();
                let octets = [&[to, a, b], more].concat();
                one(AT_ONCE, &[before, &[(step, &octets[..])]].concat())
            };
            let name = format!("{name}-extension-{number}");
            add(&format!("{name}-unknown"), with(CHANGE, at, &[0x5a]));
            for (part, at) in [("first", at + 4), ("last", at + 3 + length)] {
                if length > 0 {
                    add(&format!("{name}-{part}"), with(CHANGE, at, &[1]));
                }
            }
            add(&format!("{name}-again"), {
                let whole = &flight[at..at + 4 + length.min(40)];
                with(REPLACE, at, &[&[0, 0], whole].concat())
            });
        }
    }
    seeds
}

/// Where the extensions of a ClientHello or ServerHello begin, and how long
/// each is.
fn extensions(hello: &[u8]) -> Vec<(usize, usize)> {
    let two = |at: usize| usize::from(hello[at]) << 8 | usize::from(hello[at + 1]);
    // The header, the version, 32 random octets and the session's ID.
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(hello[at]);
    if hello[0] == 1 {
        at += 2 + two(at);
        at += 1 + usize::from(hello[at]);
    } else {
        at += 3;
    }
    let end = at + 2 + two(at);
    at += 2;
    let mut found = Vec::new();
    while at < end {
        found.push((at, two(at + 2)));
        at += 4 + two(at + 2);
    }
    found
}

/// Names that TLS knows by a number, and the types of the messages.
pub fn handshake_dict() -> Vec<Vec<u8>> {
    let numbers: [u16; 16] = [
        // Suites, the group, the signature and extensions.
        0x1301, 0x1303, 0x1302, 0x11ec, 0x001d, 0xfe10, 0x0403, 0x0304, 0x0010, 0x0033, 0x002b,
        0x000d, 0x000a, 0x0039, 0x002a, 0x0029,
    ];
    let mut words: Vec<Vec<u8>> = numbers.iter().map(|n| n.to_be_bytes().to_vec()).collect();
    for name in [ALPN, ENROLL] {
        words.push([&[name.len() as u8], name].concat());
    }
    words.extend([1_u8, 2, 4, 8, 11, 13, 15, 20, 24].map(|kind| vec![kind, 0, 0]));
    words
}
