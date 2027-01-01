// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Three targets of the call protocol's runtime and its bindings (C18; ADR
//! 0068, rules 4 and 5). The scripts of its two ends are
//! [`crate::call_server_target`] and [`crate::call_client_target`].
//!
//! - **`call-envelope`** reads an error reply as a stub does (ADR 0065):
//!   the envelope, with its causes, then its detail through the errors of
//!   the interface that was called. Octet 0 picks the interface
//!   ([`TABLES`]), and octets 1 and 2 the session's minor.
//! - **`call-text`** writes a call's canonical text (ADR 0063, rule 9) from
//!   the octets of a request, a reply or an error reply. Octet 0 picks the
//!   method ([`METHODS`]), octet 1 which of the three, its target, whether
//!   its values are asked for and how many capabilities it has, and octets
//!   2 and 3 the minor.
//! - **`idl-bind`** decodes a bind's request and decides it (ADR 0072):
//!   octet 0 picks the server's objects and the one the grant names, octet
//!   1 what the grant allows ([`ALLOWS`]), and octet 2 how many sessions it
//!   has already.

use aspis_call::{
    MAX_INLINE,
    badge::Badge,
    header::{REQUEST_WORDS, RequestId, ResponseHead},
    session::Lookup,
    testing::{
        fixtures::COUNTER,
        net::{Came, Desk, Got, LIMITS, request},
    },
};
use aspis_interfaces::aspis::{
    audit::v1 as audit,
    authz::v1 as authz,
    bind::v1::{self as bind, methods::bind as bound},
    catalog::v1 as catalog,
    time::{control::v1 as time_control, v1 as time},
    tree::v1 as tree,
};
use aspis_object_id::ObjectId;
use idl::{ast::MemberKind, conformance::Judged, schema::Schema, schema::Top, value};
use idl_fixtures::org::example::{binder::v1 as binder, kinds::v1 as kinds};
use idl_rt::{
    cap::{CapRef, MAX_CAPS, Rights},
    channel::{
        self, CallOptions, CapOps, CapsOut, Channel, Deadline, Errors, Received, Sent, Unanswered,
    },
    envelope::{self, MAX_ENVELOPE},
    error::{CallError, Disposition, ErrorKey, ErrorKind, LocalError, Outcome},
    json::{JsonWriter, Overflow},
    meta::{Identity, MethodInfo},
    rpc::v1 as rpc,
    rules::Module,
    text::{self, ErrorName, Target},
    view::{Seq, Str, Unknown},
    wire::{DecodeCx, DecodeError, EncodeCx, EncodeError, Mode, Reader, Writer, decode_all},
};

use crate::{
    call_targets,
    idl_repo::{self, Interface},
    idl_targets, oracle, seeds,
};

type Seeds = Vec<(String, Vec<u8>)>;

/// The value a JSON writer made, or None when it ran out of room.
fn json(room: usize, f: impl FnOnce(&mut JsonWriter<'_>)) -> Option<String> {
    let mut buf = vec![0; room];
    let mut j = JsonWriter::new(&mut buf);
    f(&mut j);
    let text = j.finish().ok()?;
    Some(String::from_utf8(text.to_vec()).expect("JSON is UTF-8"))
}

// ---- call-envelope -----------------------------------------------------

/// `call-envelope`'s longest input: the selectors, an envelope and 1 KiB.
pub const ENVELOPE_INPUT_MAX: usize = 3 + MAX_ENVELOPE + 1024;

/// The most JSON that a detail of an envelope takes: each octet of it in a
/// string may take six, and each unknown field a key.
const DETAIL_JSON: usize = 32 * MAX_ENVELOPE + 1024;

/// What a stub's caller sees of an error reply.
#[derive(Debug, PartialEq)]
pub struct Read {
    pub outcome: Outcome,
    pub disposition: Disposition,
    pub kind: Kind,
    /// The envelope was kept, whole.
    pub raw: bool,
    /// The call may be sent again.
    pub again: bool,
}

/// Whose error it is.
#[derive(Debug, PartialEq)]
pub enum Kind {
    App(Typed),
    Rpc(Typed),
    Foreign,
}

/// A typed error: its code, its name if the binding knows it, and its
/// detail's JSON.
#[derive(Debug, PartialEq)]
pub struct Typed {
    pub code: u16,
    pub name: Option<&'static str>,
    pub json: Option<String>,
}

/// The errors of one binding.
pub struct Table {
    pub module: &'static Module,
    /// The interface's ID.
    pub id: [u8; 32],
    pub read: fn(&[u8], u16) -> Read,
}

macro_rules! tables {
    ($($($at:ident)::+),+ $(,)?) => {
        /// The errors a stub may read: `aspis.rpc`'s own binding, then
        /// every generated module of an interface with messages. A
        /// `[kernel]` interface has none (`tests/targets.rs` checks the
        /// list). An input picks a row by its number, so new rows go last.
        pub const TABLES: &[Table] = &[$(Table {
            module: &$($at)::+::MODULE,
            id: $($at)::+::ID,
            read: |env, minor| {
                use $($at)::+ as m;
                let errors = Errors {
                    interface: &m::ID,
                    major: m::MAJOR,
                    decode: m::errors::Error::decode,
                };
                let mut chan = Answered { env, minor };
                read(&mut chan, minor, &errors, |e, minor| Typed {
                    code: e.code(),
                    name: e.name(),
                    json: json(DETAIL_JSON, |j| e.to_json(j, minor)),
                })
            },
        }),+];
    };
}

tables![
    idl_rt::rpc::v1,
    aspis_interfaces::aspis::bind::v1,
    aspis_interfaces::aspis::bind::grants::v1,
    aspis_interfaces::aspis::boot::manifest::v1,
    aspis_interfaces::aspis::catalog::v1,
    aspis_interfaces::aspis::kernel::fault::v1,
    aspis_interfaces::aspis::kernel::memory_request::v1,
    aspis_interfaces::aspis::kernel::pager::v1,
    aspis_interfaces::aspis::manager::v1,
    aspis_interfaces::aspis::page_error::v1,
    aspis_interfaces::aspis::sequence::v1,
    aspis_interfaces::aspis::store::v1,
    idl_fixtures::org::example::base::v1,
    idl_fixtures::org::example::base::v1_0,
    idl_fixtures::org::example::binder::v1,
    idl_fixtures::org::example::kinds::v1,
    idl_fixtures::org::example::kinds::v1_0,
    idl_fixtures::org::example::kinds::v1_1,
    aspis_interfaces::aspis::block::v1,
    aspis_interfaces::aspis::device_authority::v1,
    aspis_interfaces::aspis::devices::v1,
    aspis_interfaces::aspis::display::v1,
    aspis_interfaces::aspis::entropy::source::v1,
    aspis_interfaces::aspis::net::link::v1,
    aspis_interfaces::aspis::pci::v1,
    aspis_interfaces::aspis::watchdog::v1,
    // New rows go last: an input names its row by its place.
    aspis_interfaces::aspis::lifecycle::v1,
    aspis_interfaces::aspis::root::v1,
    aspis_interfaces::aspis::memory::v1,
    aspis_interfaces::aspis::memory::manage::v1,
    aspis_interfaces::aspis::memory::pager::v1,
    aspis_interfaces::aspis::memory::reclaim::v1,
    aspis_interfaces::aspis::base::v1,
    aspis_interfaces::aspis::collection::v1,
    aspis_interfaces::aspis::directory::v1,
    aspis_interfaces::aspis::directory::record::v1,
    aspis_interfaces::aspis::entropy::v1,
    idl_fixtures::org::example::shelf::v1,
    aspis_interfaces::aspis::pdp::v1,
    aspis_interfaces::aspis::time::v1,
    aspis_interfaces::aspis::time::control::v1,
    // C25's, last, so that an input's octet 0 keeps its table, and C75's
    // after them, for the same reason, and then C35's root key.
    aspis_interfaces::aspis::keys::v1,
    aspis_interfaces::aspis::keys::manage::v1,
    aspis_interfaces::aspis::store::genesis::v1,
    aspis_interfaces::aspis::net::udp::v1,
    aspis_interfaces::aspis::keys::root::v1,
    // And C30a's after them.
    aspis_interfaces::aspis::authz::v1,
    aspis_interfaces::aspis::tree::v1,
    aspis_interfaces::aspis::audit::v1,
    // And C29's.
    aspis_interfaces::aspis::rpc::node::v1,
    aspis_interfaces::aspis::rpc::peers::v1,
    // And C74a's.
    aspis_interfaces::aspis::log::v1,
    // And C36's.
    aspis_interfaces::aspis::ca::v1,
    aspis_interfaces::aspis::identity::v1,
    // And C33's.
    aspis_interfaces::aspis::policy::v1,
    // And C36's registry.
    aspis_interfaces::aspis::registry::v1,
    // And C38's, the login and the people.
    aspis_interfaces::aspis::login::v1,
    aspis_interfaces::aspis::people::v1,
    // And C45a's.
    aspis_interfaces::aspis::surface::v1,
    aspis_interfaces::aspis::screen::v1,
    // And C86's.
    aspis_interfaces::aspis::input::source::v1,
    // And C46a's.
    aspis_interfaces::aspis::pad::v1,
    aspis_interfaces::aspis::pad::programs::v1,
    // And C39a's.
    aspis_interfaces::aspis::status::v1,
    aspis_interfaces::aspis::node::v1,
    // And C44a's.
    aspis_interfaces::aspis::font::v1,
    // And that of a realm's settings.
    aspis_interfaces::aspis::settings::v1,
];

/// A channel whose every call an error reply answers.
struct Answered<'e> {
    env: &'e [u8],
    minor: u16,
}

const SENT: Sent = Sent {
    request_id: [7; 16],
    deadline: None,
    first_sent: 9,
    may_have_run: false,
};

impl CapOps for Answered<'_> {
    type Cap = u32;

    fn dup(&mut self, _: &u32, _: Deadline) -> Result<u32, LocalError> {
        unreachable!("the call has no capability")
    }

    fn attenuate(&mut self, _: &u32, _: Rights) -> Result<u32, LocalError> {
        unreachable!("the call has no capability")
    }

    fn close(&mut self, _: u32) {}

    fn delete(&mut self, _: u32) {}
}

impl Channel for Answered<'_> {
    fn session_minor(&self) -> u16 {
        self.minor
    }

    fn call(
        &mut self,
        _: u16,
        _: &CallOptions,
        _: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        _: CapsOut<u32>,
    ) -> Result<Sent, Unanswered> {
        Ok(SENT)
    }

    fn received(&self) -> Received<'_> {
        Received::Error(self.env)
    }

    fn identify(&mut self, _: u8) -> Option<Identity<'static>> {
        None
    }

    fn take(&mut self) -> [Option<u32>; MAX_CAPS as usize] {
        [None; 3]
    }

    fn send(
        &mut self,
        _: u16,
        _: &CallOptions,
        _: &mut dyn FnMut(&mut Writer<'_>) -> Result<(), EncodeError>,
        _: CapsOut<u32>,
    ) -> Result<(), Unanswered> {
        unreachable!("the method has a reply")
    }
}

/// Makes the call, and says what its caller sees.
fn read<'r, E>(
    chan: &'r mut Answered<'_>,
    minor: u16,
    errors: &Errors<'r, E>,
    typed: impl Fn(&E, u16) -> Typed,
) -> Read {
    let info = MethodInfo {
        number: 1,
        since: 0,
        local: false,
    };
    let opts = CallOptions::default();
    let got: Result<(), CallError<'r, E>> =
        channel::call(chan, &info, &opts, &|_, _, _| Ok(()), |_, _| Ok(()), errors);
    let e = got.expect_err("an error reply answered it");
    if let Some(s) = e.sent {
        assert_eq!(s, SENT, "a retry is of this call");
    }
    Read {
        outcome: e.outcome,
        disposition: e.disposition,
        kind: match &e.kind {
            ErrorKind::App(a) => Kind::App(typed(a, minor)),
            ErrorKind::Rpc(r) => Kind::Rpc(Typed {
                code: r.code(),
                name: r.name(),
                json: json(DETAIL_JSON, |j| r.to_json(j, rpc::MINOR)),
            }),
            ErrorKind::Foreign(raw) => {
                assert_eq!(Some(raw), e.raw.as_ref());
                Kind::Foreign
            }
        },
        raw: e.raw.is_some(),
        again: e.sent.is_some(),
    }
}

/// The interface of a table's binding.
fn interface(m: &Module) -> &'static Interface {
    idl_repo::interface(m.name, m.major).expect("tests/targets.rs checks the table")
}

/// What the dynamic codec makes of an error's detail: the error's name and
/// the detail's JSON; no name for a code that the interface doesn't have at
/// this minor; or None for a detail that it refuses.
fn dynamic(i: &'static Interface, minor: u16, code: u16, detail: &[u8]) -> Option<Typed> {
    let s = Schema::new(&i.checked, minor);
    let unit = i.checked.unit();
    let of = |t: Top| match t {
        Top::Error(at) => match &unit.members()[at].kind {
            MemberKind::Error { name, code: c, .. } if c.value == Some(code.into()) => {
                Some((t, &name.name))
            }
            _ => None,
        },
        _ => None,
    };
    let Some((top, name)) = s.tops().into_iter().find_map(of) else {
        return Some(Typed {
            code,
            name: None,
            json: Some("null".into()),
        });
    };
    let v = value::decode(&s, top, detail, 0).ok()?;
    Some(Typed {
        code,
        name: Some(name),
        json: json(DETAIL_JSON, |j| value::to_json(&s, top, &v.value, j)),
    })
}

/// The kinds of `call-envelope`: how the envelope reads, whose error it is,
/// and what it carries.
pub const ENVELOPE_KINDS: &[&str] = &[
    "short",
    "malformed",
    "cause-invalid",
    "app",
    "app-unknown",
    "rpc",
    "rpc-unknown",
    "foreign",
    "foreign-undecodable",
    "again",
    "cause",
    "retry-after",
    "later-field",
    "forwarded-whole",
    "forwarded-shorter",
];

fn run_envelope(data: &[u8]) -> Vec<&'static str> {
    let Some((&[which, a, b], env)) = data.split_first_chunk::<3>() else {
        return vec!["short"];
    };
    let t = &TABLES[usize::from(which) % TABLES.len()];
    envelope_with(t, u16::from_be_bytes([a, b]), env)
}

/// `call-envelope`'s checks of one table, which `tests/oracles.rs` also
/// gives wrong ones.
pub fn envelope_with(t: &Table, minor: u16, env: &[u8]) -> Vec<&'static str> {
    let minor = minor % (t.module.minor + 1);
    let got = (t.read)(env, minor);
    assert_eq!(got, (t.read)(env, minor), "deterministic");
    let decoded = envelope::decode(env);
    let mut kinds = Vec::new();
    match oracle::envelope_verdict(env) {
        Ok(()) => assert!(decoded.is_ok(), "the grammar accepts the envelope"),
        Err(why) => {
            assert!(decoded.is_err(), "{why}, and it decodes");
            // An answer that nobody can use: the method may have run.
            assert_eq!(got.outcome, Outcome::Indeterminate);
            assert!(!got.raw && !got.again);
            let Kind::Rpc(e) = got.kind else {
                panic!("{:?} for an envelope that can't be read", got.kind);
            };
            assert_eq!(e.name, Some("malformed"));
            return vec![why];
        }
    }
    let raw = decoded.expect("checked");
    assert!(got.raw);
    assert_eq!((got.outcome as u8, got.disposition.0), (env[0], env[1]));
    let safe = matches!(got.outcome, Outcome::Refused | Outcome::Unreachable);
    assert_eq!(got.again, safe, "a retry is for what didn't run");
    if safe {
        kinds.push("again");
    }

    // Whose error it is, by its key, and its detail by the dynamic codec.
    let key = raw.key;
    let own = key.interface == t.id && key.major == t.module.major;
    let system = key.interface == rpc::ID && key.major == rpc::MAJOR;
    let want = match (own, system) {
        (true, _) => Some((interface(t.module), minor)),
        (false, true) => Some((interface(&rpc::MODULE), rpc::MINOR)),
        _ => None,
    };
    let want = want.map(|(i, minor)| dynamic(i, minor, key.code, raw.detail));
    kinds.push(match (&got.kind, want) {
        (Kind::Foreign, None) => "foreign",
        (Kind::Foreign, Some(None)) => "foreign-undecodable",
        (Kind::App(e), Some(Some(w))) if own => {
            assert_eq!(*e, w, "the binding's error, and the dynamic codec's");
            if e.name.is_some() {
                "app"
            } else {
                "app-unknown"
            }
        }
        (Kind::Rpc(e), Some(Some(w))) if !own => {
            assert_eq!(*e, w, "the binding's error, and the dynamic codec's");
            if e.name.is_some() {
                "rpc"
            } else {
                "rpc-unknown"
            }
        }
        (k, w) => panic!("{k:?} for {key:?}, whose detail reads as {w:?}"),
    });

    // It writes back, unless a later minor's fields are in it.
    let fields = envelope::Fields {
        outcome: raw.outcome,
        disposition: raw.disposition,
        key,
        cause: raw.cause,
        retry_after: raw.retry_after,
    };
    if raw.cause.is_some() {
        kinds.push("cause");
    }
    if raw.retry_after.is_some() {
        kinds.push("retry-after");
    }
    let write = |f: &envelope::Fields<'_>, detail: &[u8]| {
        let mut buf = [0xA5; MAX_ENVELOPE];
        let mut w = Writer::new(&mut buf);
        envelope::encode(&mut w, f, &mut |w| w.put(detail))?;
        let n = w.len();
        Ok::<_, EncodeError>(buf[..n].to_vec())
    };
    if raw.unknown.is_empty() {
        assert_eq!(write(&fields, raw.detail).as_deref(), Ok(env));
    } else {
        kinds.push("later-field");
    }
    // A server forwards it as the cause of its own, as much as fits.
    let outer = envelope::Fields {
        outcome: Outcome::Failed,
        disposition: Disposition::NONE,
        key: ErrorKey {
            interface: COUNTER.id,
            major: 1,
            code: 1,
        },
        cause: Some(env),
        retry_after: None,
    };
    let again = write(&outer, &[0; 4]).expect("causes give way");
    assert_eq!(oracle::envelope_verdict(&again), Ok(()));
    let again = envelope::decode(&again).expect("the grammar took it");
    let kept = again.cause.map(|c| envelope::decode(c).expect("a cause"));
    kinds.push(if again.cause == Some(env) {
        "forwarded-whole"
    } else {
        if let Some(c) = kept {
            assert_eq!((c.key, c.detail), (raw.key, raw.detail));
            assert_eq!(c.outcome, raw.outcome);
        }
        "forwarded-shorter"
    });
    kinds
}

/// `call-envelope`: an error reply, as a stub reads it (module docs).
pub fn envelope(data: &[u8]) {
    run_envelope(data);
}

/// The kinds an input reaches in `call-envelope`.
pub fn envelope_kinds(data: &[u8]) -> Vec<&'static str> {
    run_envelope(data)
}

/// An envelope for the seeds, whose tail's fields are `fields`.
fn envelope_of(
    outcome: u8,
    key: ([u8; 32], u16, u16),
    detail: &[u8],
    fields: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut e = vec![outcome, 1];
    e.extend(key.0);
    e.extend(key.1.to_be_bytes());
    e.extend(key.2.to_be_bytes());
    e.extend((detail.len() as u32).to_be_bytes());
    e.extend_from_slice(detail);
    e.extend((fields.len() as u32).to_be_bytes());
    for (tag, v) in fields {
        e.extend(tag.to_be_bytes());
        e.extend((v.len() as u32).to_be_bytes());
        e.extend_from_slice(v);
    }
    e
}

/// `call-envelope`'s generated seeds: every `error` line of
/// `grammars/call-header.vectors`, through two tables; for each table, an
/// envelope for each error's vectors, and for a code it doesn't have; each
/// tail field; and causes at and past their limits.
pub fn envelope_seeds() -> Seeds {
    let mut out = Seeds::new();
    for (name, rule, _, octets) in call_targets::vectors() {
        if rule == "error" {
            for t in [0, 3] {
                out.push((format!("{name}-{t}"), [&[t, 0, 0][..], &octets].concat()));
            }
        }
    }
    for (at, t) in TABLES.iter().enumerate() {
        let i = interface(t.module);
        let id = t.id;
        let minor = t.module.minor;
        let head = [&[at as u8][..], &minor.to_be_bytes()].concat();
        let stem = format!("{}-{minor}", t.module.name.replace('_', "-"));
        let s = Schema::new(&i.checked, minor);
        let empty = [0; 4];
        let system = t.id == rpc::ID;
        let mut add = |name: String, e: Vec<u8>| {
            // The system's errors come from every interface.
            if system {
                let d = [&[1, 0, 0][..], &e].concat();
                out.push((format!("bind-{name}"), d));
            }
            out.push((format!("{stem}-{name}"), [&head[..], &e].concat()));
        };
        add(
            "no-code".into(),
            envelope_of(3, (id, t.module.major, 999), &empty, &[]),
        );
        add(
            "other-major".into(),
            envelope_of(3, (id, 9, 1), &empty, &[]),
        );
        for top in s.tops() {
            let Top::Error(member) = top else { continue };
            let MemberKind::Error { code, .. } = &i.checked.unit().members()[member].kind else {
                continue;
            };
            let code = code.value.expect("checked") as u16;
            let rule = s.top_rule(top);
            for w in i
                .repo
                .wire
                .iter()
                .take(usize::from(minor) + 1)
                .skip(minor.into())
            {
                for v in seeds::wire_vectors(w)
                    .into_iter()
                    .filter(|v| v.rule == rule)
                {
                    let e = envelope_of(
                        1 + code as u8 % 4,
                        (id, t.module.major, code),
                        &v.octets,
                        &[],
                    );
                    add(format!("{rule}-{}", v.line), e);
                }
            }
        }
    }
    out.push(("short".into(), vec![0, 0]));
    let foreign = ([9; 32], 1, 7);
    let mut add = |name: &str, e: Vec<u8>| out.push((name.into(), [&[0, 0, 0][..], &e].concat()));
    let plain = envelope_of(2, foreign, &[0; 4], &[]);
    add("foreign", plain.clone());
    add(
        "retry-after",
        envelope_of(1, foreign, &[0; 4], &[(8, &5u64.to_be_bytes())]),
    );
    add(
        "later-field",
        envelope_of(1, foreign, &[0; 4], &[(9, b"new")]),
    );
    add("cause", envelope_of(1, foreign, &[0; 4], &[(7, &plain)]));
    add(
        "cause-invalid",
        envelope_of(1, foreign, &[0; 4], &[(7, &plain[1..])]),
    );
    let nested = |n: usize, detail: usize| {
        (0..n).fold(plain.clone(), |e, _| {
            envelope_of(3, foreign, &vec![0; detail], &[(7, &e)])
        })
    };
    for n in 2..=4 {
        add(&format!("causes-{n}"), nested(n, 4));
    }
    add("causes-long", nested(3, 160));
    let empty = envelope_of(2, foreign, &[], &[]).len();
    for n in [MAX_ENVELOPE, MAX_ENVELOPE + 1] {
        add(
            &format!("long-{n}"),
            envelope_of(2, foreign, &vec![0; n - empty], &[]),
        );
    }
    let mut max = plain.clone();
    max.resize(ENVELOPE_INPUT_MAX - 3, 0);
    add("max-len", max);
    out
}

// ---- call-text ---------------------------------------------------------

/// `call-text`'s longest input: the selectors, an inline body and 1 KiB.
pub const TEXT_MAX: usize = 4 + (MAX_INLINE - ResponseHead::OCTETS) + 1024;
/// The room a text gets: less than the longest one that an inline body
/// makes.
const TEXT_ROOM: usize = 3 << 10;

type Written = Option<Result<usize, Overflow>>;

/// What a text is written from.
pub struct Asked<'a> {
    body: &'a [u8],
    minor: u16,
    caps: u8,
    target: Target<'a>,
    /// The arguments or the results are asked for.
    values: bool,
}

/// A method's text writers: each decodes the body first, and gives None
/// when that fails.
pub struct Method {
    pub module: &'static Module,
    /// The method's name in the IDL.
    pub name: &'static str,
    pub since: u16,
    pub call: fn(&Asked<'_>, &mut [u8]) -> Written,
    pub reply: fn(&Asked<'_>, &mut [u8]) -> Written,
    /// Keys whose values are `[sensitive]` wherever the texts have them.
    pub hidden: &'static [&'static str],
}

macro_rules! methods {
    ($($at:ident { $($m:ident [$($hide:literal),*]),+ $(,)? })+) => {
        /// The methods whose texts are written: every method of
        /// `aspis.bind`, `aspis.catalog`, the two fixtures that have one of
        /// every shape, the time service's two (C34a), and the authorization
        /// service's three (C30a).
        pub const METHODS: &[Method] = &[$($(Method {
            module: &$at::MODULE,
            name: stringify!($m),
            since: $at::methods::$m::SINCE,
            call: |a, buf| {
                use $at::methods::$m as m;
                let mut cx = DecodeCx::new(a.minor, Mode::Strict, a.caps);
                let q = decode_all(a.body, &mut cx, m::Request::decode).ok()?;
                Some(m::call_text(buf, a.target, a.values.then_some(&q), a.minor))
            },
            reply: |a, buf| {
                use $at::methods::$m as m;
                let mut cx = DecodeCx::new(a.minor, Mode::Tolerant, a.caps);
                let q = decode_all(a.body, &mut cx, m::Reply::decode).ok()?;
                Some(m::reply_text(buf, a.values.then_some(&q), a.minor))
            },
            hidden: &[$($hide),*],
        },)+)+];
    };
}

methods! {
    bind { bind ["credentials"] }
    catalog { list [], watch [], register ["proof"] }
    binder {
        open [], count [], forget [], follow [], last [],
    }
    kinds {
        get ["secret"], put ["secret"], tail [], give [], big [], notify [],
        later_op [], newest [], count ["more"],
    }
    time { now [], status [], wait_points [] }
    time_control { submit [], clock [], confirm [], agreed [], trying [], realm_says [] }
    authz {
        status [], wait_points [], submit [], found [], replace_key [],
        set_crl [], settle [],
    }
    tree {
        newest [], wait_points [], changes [], list [], record [], prove [],
        trust [], file [],
    }
    audit { info [], links [], entry [] }
    // 1.1's.
    bind { word [], renew ["credentials"] }
}

/// The kinds of `call-text`.
pub const TEXT_KINDS: &[&str] = &[
    "short",
    "not-at-minor",
    "undecoded",
    "call-text",
    "reply-ok",
    "reply-error",
    "error-named",
    "error-by-number",
    "json",
    "kernel-target",
    "overflow",
    "sensitive-elided",
];

/// Writes a text twice, and into less room than it needs. Returns it, or
/// None when it doesn't fit [`TEXT_ROOM`].
fn written(write: impl Fn(&mut [u8]) -> Result<usize, Overflow>) -> Option<String> {
    let mut buf = vec![0xA5; TEXT_ROOM];
    let n = write(&mut buf).ok()?;
    assert!(
        buf[n..].iter().all(|b| *b == 0xA5),
        "it wrote past its text"
    );
    let mut exact = vec![0; n];
    assert_eq!(write(&mut exact), Ok(n), "a text in just its own room");
    assert_eq!(exact, buf[..n], "deterministic");
    for short in [n - 1, n / 2, 0] {
        assert_eq!(write(&mut vec![0; short]), Err(Overflow), "a cut text");
    }
    Some(String::from_utf8(exact).expect("a text is UTF-8"))
}

/// The words and the reference of an error reply's text, made apart.
fn error_text(outcome: Outcome, key: &ErrorKey, name: Option<(&str, &str)>) -> String {
    let word = match outcome {
        Outcome::Refused => "refused",
        Outcome::Failed => "failed",
        Outcome::Unreachable => "unreachable",
        Outcome::Indeterminate => "indeterminate",
    };
    match name {
        Some((interface, error)) => format!("{word} {interface}/{}!{error}", key.major),
        None => {
            let id = ObjectId::from_octets(key.interface).to_text();
            let id = std::str::from_utf8(&id).expect("a text form");
            format!("{word} {id}/{}!#{}", key.major, key.code)
        }
    }
}

fn run_text(data: &[u8]) -> Vec<&'static str> {
    let Some((&[which, form, a, b], body)) = data.split_first_chunk::<4>() else {
        return vec!["short"];
    };
    let m = &METHODS[usize::from(which) % METHODS.len()];
    text_with(m, form, u16::from_be_bytes([a, b]), body)
}

/// `call-text`'s checks of one method, which `tests/oracles.rs` also gives
/// wrong ones.
pub fn text_with(m: &Method, form: u8, minor: u16, body: &[u8]) -> Vec<&'static str> {
    let minor = minor % (m.module.minor + 1);
    if form & 3 == 2 {
        return run_error_text(m, minor, body);
    }
    if m.since > minor {
        return vec!["not-at-minor"];
    }
    let object = [form; 32];
    let asked = Asked {
        body,
        minor,
        caps: form >> 4 & 3,
        target: match form & 4 {
            0 => Target::Object(&object),
            _ => Target::Kernel,
        },
        values: form & 8 != 0,
    };
    let reply = form & 1 != 0;
    let write = if reply { m.reply } else { m.call };
    if write(&asked, &mut [0; TEXT_ROOM]).is_none() {
        return vec!["undecoded"];
    }
    let mut kinds = Vec::new();
    let i = interface(m.module);
    // The JSON, from the dynamic codec's reading of the same octets.
    let values = asked.values.then(|| {
        let s = Schema::new(&i.checked, minor);
        let at = i.checked.unit().members().iter().enumerate();
        let mut at = at.filter(|(at, x)| {
            matches!(x.kind, MemberKind::Method(_)) && s.member_name(*at) == m.name
        });
        let at = at.next().expect("tests/targets.rs checks the list").0;
        let top = if reply {
            Top::Reply(at)
        } else {
            Top::Request(at)
        };
        let v = value::decode(&s, top, body, asked.caps)
            .unwrap_or_else(|e| panic!("{}: the dynamic codec refuses it: {e:?}", m.name));
        json(TEXT_ROOM, |j| value::to_json(&s, top, &v.value, j))
    });
    let head = match (reply, asked.target) {
        (true, _) => "ok".to_string(),
        (false, target) => {
            let to = match target {
                Target::Kernel => "-".into(),
                Target::Object(id) => {
                    let id = ObjectId::from_octets(*id).to_text();
                    String::from_utf8(id.to_vec()).expect("a text form")
                }
            };
            format!("{}/{}/{} {to}", m.module.name, m.module.major, m.name)
        }
    };
    // What it must be, or None when it needs more than the room.
    let want = match values {
        None => Some(head),
        Some(None) => None,
        Some(Some(json)) => Some(format!("{head} {json}")).filter(|t| t.len() <= TEXT_ROOM),
    };
    let text = written(|buf| write(&asked, buf).expect("it decoded"));
    assert_eq!(text, want, "the binding's text, and the dynamic codec's");
    let Some(text) = text else {
        return vec!["overflow"];
    };
    let rule = if reply { "reply-text" } else { "call-text" };
    assert_eq!(
        oracle::names_grammar_accepts("names", rule, text.as_bytes()),
        Some(true),
        "{text}"
    );
    kinds.push(if reply { "reply-ok" } else { "call-text" });
    if !reply && matches!(asked.target, Target::Kernel) {
        kinds.push("kernel-target");
    }
    if asked.values {
        kinds.push("json");
        for key in m.hidden {
            // Inside a string its quotes would be escaped, so this is a key.
            for (at, k) in text.match_indices(&format!("\"{key}\":")) {
                let value = &text[at + k.len()..];
                assert!(value.starts_with("null"), "{key} is in {text}");
                kinds.push("sensitive-elided");
            }
        }
    }
    kinds
}

/// An error reply's text, from its envelope.
fn run_error_text(m: &Method, minor: u16, env: &[u8]) -> Vec<&'static str> {
    let Ok(raw) = envelope::decode(env) else {
        return vec!["undecoded"];
    };
    let t = TABLES
        .iter()
        .find(|t| std::ptr::eq(t.module, m.module))
        .expect("every method's interface has a table");
    let name = match (t.read)(env, minor).kind {
        Kind::App(e) => e.name.map(|n| (m.module.name, n)),
        Kind::Rpc(e) => e.name.map(|n| (rpc::NAME, n)),
        Kind::Foreign => None,
    };
    let given = name.map(|(interface, error)| ErrorName { interface, error });
    let text = written(|buf| text::reply_error(buf, raw.outcome, &raw.key, given))
        .expect("an error's text is short");
    assert_eq!(text, error_text(raw.outcome, &raw.key, name));
    assert_eq!(
        oracle::names_grammar_accepts("names", "reply-text", text.as_bytes()),
        Some(true),
        "{text}"
    );
    let by = if name.is_some() {
        "error-named"
    } else {
        "error-by-number"
    };
    vec!["reply-error", by]
}

/// `call-text`: a call's canonical text, from its octets (module docs).
pub fn text(data: &[u8]) {
    run_text(data);
}

/// The kinds an input reaches in `call-text`.
pub fn text_kinds(data: &[u8]) -> Vec<&'static str> {
    run_text(data)
}

/// `call-text`'s generated seeds: every vector of each method's request and
/// reply at each minor that is short enough, with its values asked for and
/// without; the envelopes of `call-envelope`'s seeds; and a text that needs
/// more than its room.
pub fn text_seeds() -> Seeds {
    let mut out = Seeds::new();
    let errors = envelope_seeds();
    for (at, m) in METHODS.iter().enumerate() {
        let i = interface(m.module);
        for (minor, w) in i.repo.wire.iter().enumerate() {
            let kebab = m.name.replace('_', "-");
            for v in seeds::wire_vectors(w) {
                let form = match v.rule.strip_prefix(&format!("m-{kebab}--")) {
                    Some("req") => 0,
                    Some("rep") => 1,
                    _ => continue,
                };
                if v.octets.len() + 4 > TEXT_MAX || v.caps > 3 {
                    continue;
                }
                let form = form | v.caps << 4;
                let stem = format!("{}-{minor}-{}", m.module.name, v.line);
                for (n, form) in [("", form | 8), ("-plain", form), ("-kernel", form | 12)] {
                    let head = [at as u8, form, 0, minor as u8];
                    out.push((format!("{stem}{n}"), [&head[..], &v.octets].concat()));
                }
            }
        }
        // Its interface's errors, once for each interface.
        if METHODS[..at].iter().all(|x| x.module.name != m.module.name) {
            for (name, e) in &errors {
                if name.starts_with(&format!("{}-", m.module.name)) {
                    let head = [at as u8, 2, 0, e[2]];
                    out.push((format!("error-{name}"), [&head[..], &e[3..]].concat()));
                }
            }
        }
    }
    // A label of control characters takes six octets for each.
    let label = "\u{1}".repeat(64);
    let name = "\u{1}".repeat(63);
    let names = vec![Str::from(name.as_str()); 8];
    let b = bind_body(None, 1, 0, Some(&names), &label);
    out.push(("overflow".into(), [&[0, 8, 0, 0][..], &b].concat()));
    let b = bind_body(None, 1, 0, None, &label);
    out.push(("escapes".into(), [&[0, 8, 0, 0][..], &b].concat()));
    // A method that came with minor 1, on a session of 1.0.
    let later = METHODS.iter().position(|m| m.since > 0);
    let later = later.expect("the fixture has one") as u8;
    out.push(("not-at-minor".into(), vec![later, 0, 0, 0]));
    out.push(("short".into(), vec![0, 0, 0]));
    let mut max = vec![0, 8, 0, 0];
    max.resize(TEXT_MAX, 0);
    out.push(("max-len".into(), max));
    out
}

// ---- idl-bind ----------------------------------------------------------

/// `idl-bind`'s longest input: the selectors, the longest bind that 1.0's
/// server takes, and 1 KiB.
pub const BIND_MAX: usize = 3 + 704 + 1024;

/// The IDs of the server's objects, and one that it doesn't have.
const HERE: [[u8; 32]; 2] = [[0xAA; 32], [0xBB; 32]];
const ELSEWHERE: [u8; 32] = [0xCC; 32];

/// The server's objects, by the first octet: whether they have IDs, and the
/// one that the grant names.
const OBJECTS: [(bool, Option<[u8; 32]>); 5] = [
    (false, None),
    (true, None),
    (true, Some(HERE[0])),
    (true, Some(ELSEWHERE)),
    (false, Some(HERE[0])),
];

/// A major that a grant allows, whole or in some of its groups.
pub type Allowed = (u16, Option<&'static [&'static str]>);

/// What a grant allows, by the second octet: majors of the counter.
pub const ALLOWS: [&[Allowed]; 7] = [
    &[(1, None), (2, None)],
    &[(1, None)],
    &[(1, Some(&["all"]))],
    &[(1, Some(&["rare"])), (2, Some(&["all"]))],
    &[(2, Some(&["all", "rare"]))],
    &[(2, None)],
    &[],
];

/// The kinds of `idl-bind`.
pub const BIND_KINDS: &[&str] = &[
    "short",
    "malformed",
    "field_too_new",
    "value_too_new",
    "token_rejected",
    "no_such_object",
    "bind_refused",
    "version_unsupported",
    "resource_limit",
    "granted-all",
    "granted-groups",
    "granted-major-2",
];

/// A bind's request.
fn bind_body(
    object: Option<[u8; 32]>,
    major: u16,
    minimum: u16,
    groups: Option<&[Str<'_>]>,
    label: &str,
) -> Vec<u8> {
    let req = bound::Request {
        object,
        interface: COUNTER.id,
        major,
        minimum_minor: minimum,
        groups: groups.map(Seq::Slice),
        credentials: None,
        label: label.into(),
        unknown_: Unknown::default(),
    };
    let mut buf = vec![0; 1024];
    let mut w = Writer::new(&mut buf);
    req.encode(&mut w, &EncodeCx::ANY).expect("it fits");
    let n = w.len();
    buf.truncate(n);
    buf
}

/// The counter's methods that a session at this minor has, by number: all,
/// or those of these groups. Written apart from the runtime: `rare` is the
/// one method of its group, and `later` came with minor 1.
fn methods_of(minor: u16, groups: Option<&[&str]>) -> Vec<u16> {
    (1..=11)
        .filter(|n| *n != 10 || minor >= 1)
        .filter(|n| {
            let group = if *n == 11 { "rare" } else { "all" };
            groups.is_none_or(|g| g.contains(&group))
        })
        .collect()
}

/// What a bind gets: its session's major, minor and methods, or its
/// refusal's name.
pub type Decision = Result<(u16, u16, Vec<u16>), &'static str>;

/// A grant's majors, each whole or in some of its groups.
pub type Allows<'a> = &'a [(u16, Option<&'a [&'a str]>)];

/// What a bind gets: its session's major, minor and methods, or the first
/// refusal that applies (docs/design/call-language.md, "Binding").
pub fn decide(
    named: bool,
    grant: Option<[u8; 32]>,
    allows: Allows<'_>,
    q: &bound::Request<'_>,
) -> Decision {
    if q.credentials.is_some() {
        return Err("token_rejected");
    }
    let object = match (grant, q.object) {
        (Some(g), Some(o)) if g != o => return Err("no_such_object"),
        (g, o) => g.or(o),
    };
    let there = match object {
        None => !named,
        Some(o) => named && HERE.contains(&o),
    };
    if !there {
        return Err("no_such_object");
    }
    // Only a grant that names its object says that the rest is refused.
    let outside = if grant.is_some() {
        "bind_refused"
    } else {
        "no_such_object"
    };
    if q.interface != COUNTER.id || allows.is_empty() {
        return Err(outside);
    }
    let minor = match q.major {
        1 => 1,
        2 => 0,
        _ => return Err("version_unsupported"),
    };
    let allowed = allows.iter().find(|a| a.0 == q.major).ok_or(outside)?.1;
    if q.minimum_minor > minor {
        return Err("version_unsupported");
    }
    let groups: Option<Vec<String>> = q
        .groups
        .as_ref()
        .map(|g| g.iter().map(|g| g.to_string()).collect());
    let asked: Option<Vec<&str>> = groups
        .as_ref()
        .map(|g| g.iter().map(String::as_str).collect());
    if let Some(a) = &asked
        && a.iter().any(|g| !["all", "rare"].contains(g))
    {
        return Err(outside);
    }
    let within = match (&asked, allowed) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(a), Some(g)) => a.iter().all(|x| g.contains(x)),
    };
    let methods = methods_of(minor, asked.as_deref());
    if !within || methods.is_empty() {
        return Err(outside);
    }
    Ok((q.major, minor, methods))
}

/// [`decide`], or a wrong one.
pub type Decide = fn(bool, Option<[u8; 32]>, Allows<'_>, &bound::Request<'_>) -> Decision;

/// `idl-bind`'s checks, against a reference that `tests/oracles.rs` also
/// gives wrong.
pub fn bind_with(data: &[u8], decide: Decide) -> Vec<&'static str> {
    let Some((&[objects, allows, held], body)) = data.split_first_chunk::<3>() else {
        return vec!["short"];
    };
    // The generated decoder, the generated grammar and the dynamic codec, at
    // the minor of a server that takes tokens and then at this one's, 1.0.
    let module = &bind::MODULE;
    let i = interface(module);
    let [_, judged] = [bind::MINOR, 0].map(|minor| {
        let s = Schema::new(&i.checked, minor);
        let grammar = i.wire_grammar(minor);
        let judged = idl_targets::differential_of(module, &s, grammar, "m-bind--req", 0, body);
        assert_ne!(judged, Judged::Unjudged, "a verdict for every request");
        judged
    });
    let mut cx = DecodeCx::new(0, Mode::Strict, 0);
    let q = decode_all(body, &mut cx, |r: &mut Reader<'_>, cx: &mut DecodeCx| {
        bound::Request::decode(r, cx)
    });

    // The runtime, whose client may write any body.
    let (named, grant) = OBJECTS[usize::from(objects) % OBJECTS.len()];
    let allows = ALLOWS[usize::from(allows) % ALLOWS.len()];
    let mut desk = Desk::new(LIMITS);
    let port = desk.port.clone();
    if named {
        port.name_objects(&HERE);
    }
    let lists: Vec<(u16, Option<Vec<Str<'_>>>)> = allows
        .iter()
        .map(|(m, g)| (*m, g.map(|g| g.iter().map(|s| Str::from(*s)).collect())))
        .collect();
    let given: Vec<(u16, Option<&[Str<'_>]>)> =
        lists.iter().map(|(m, g)| (*m, g.as_deref())).collect();
    let cap = desk.grant_of(0, grant, &given);
    let badge = desk.badge(cap).0;
    let mut n = 0u8;
    let mut ask = |body: &[u8]| {
        n += 1;
        let octets = request(1, RequestId([n; 16]), 0, body);
        let mut net = desk.net.borrow_mut();
        let Came::Answer {
            octets,
            caps,
            confirm,
        } = net.deliver_raw(badge, &octets, &[])
        else {
            panic!("a bind without an answer");
        };
        let caps = net.hand_over(&caps, confirm);
        Got::read(&octets, caps, None)
    };
    // The sessions it has already.
    let most = usize::from(LIMITS.badges.max);
    let mut have = 0;
    if let Some((major, groups)) = given.first() {
        let object = if named { Some(HERE[0]) } else { None };
        let b = bind_body(object, *major, 0, *groups, "before");
        for _ in 0..usize::from(held) % (most + 1) {
            if ask(&b).error.is_some() {
                break;
            }
            have += 1;
        }
    }
    // A message has room for less than the target's longest input.
    let room = MAX_INLINE - usize::from(REQUEST_WORDS) * 8;
    if body.len() > room {
        assert_eq!(judged, Judged::Refused, "a bind longer than 704 octets");
        return vec!["malformed"];
    }
    let got = ask(body);
    let want = match &q {
        Err(DecodeError::Malformed) => Err("malformed"),
        Err(DecodeError::FieldTooNew(_)) => Err("field_too_new"),
        Ok(_) if cx.value_too_new().is_some() => Err("value_too_new"),
        Ok(q) => decide(named, grant, allows, q),
    };
    let want = match want {
        Ok(_) if have == most => Err("resource_limit"),
        w => w,
    };
    let net = desk.net.borrow();
    let reg = net.core.registry();
    match want {
        Err(name) => {
            assert_eq!(
                got.error.as_ref().map(|_| got.no()),
                Some((name, Outcome::Refused))
            );
            vec![name]
        }
        Ok((major, minor, methods)) => {
            assert!(got.is_reply(), "refused with {:?}", got.error);
            let mut cx = DecodeCx::new(bind::MINOR, Mode::Tolerant, 1);
            let r = decode_all(&got.body, &mut cx, bound::Reply::<CapRef>::decode);
            assert_eq!(r.map(|r| r.minor), Ok(minor), "the session's minor");
            let cap = got.caps[0];
            let rights = port.rights(cap).expect("just given");
            assert!(!rights.contains(Rights::READ), "the right to receive");
            let b: Badge = port.badge(cap).expect("a session of the server's");
            let Lookup::Session(id) = reg.lookup(b) else {
                panic!("the badge is no session's");
            };
            let s = reg.session(id).expect("it lives");
            assert_eq!(s.minor, minor);
            assert_eq!(s.badges, 1);
            let of = reg.meta(s.of).expect("what it speaks");
            assert_eq!((of.id, of.major), (COUNTER.id, major));
            let place = |n: u16| usize::from(n) - 1;
            let has: Vec<u16> = (1..=11).filter(|n| s.granted.contains(place(*n))).collect();
            assert_eq!(has, methods, "the methods it may call");
            let groups = q.as_ref().is_ok_and(|q| q.groups.is_some());
            let mut kinds = vec![if groups {
                "granted-groups"
            } else {
                "granted-all"
            }];
            if major == 2 {
                kinds.push("granted-major-2");
            }
            kinds
        }
    }
}

/// `idl-bind`: a bind's request, decoded and decided (module docs).
pub fn bind(data: &[u8]) {
    bind_with(data, decide);
}

/// The kinds an input reaches in `idl-bind`.
pub fn bind_kinds(data: &[u8]) -> Vec<&'static str> {
    bind_with(data, decide)
}

/// `idl-bind`'s generated seeds: every `m-bind--req` vector; a bind for
/// each of the server's objects, each thing a grant allows, each major and
/// each list of groups; and one past the sessions a grant may have.
pub fn bind_seeds() -> Seeds {
    let mut out = Seeds::new();
    for (minor, w) in interface(&bind::MODULE).repo.wire.iter().enumerate() {
        for v in seeds::wire_vectors(w) {
            if v.rule == "m-bind--req" {
                let d = [&[0, 0, 0][..], &v.octets].concat();
                out.push((format!("vectors-{minor}-{}", v.line), d));
            }
        }
    }
    let lists: [Option<&[&str]>; 6] = [
        None,
        Some(&["all"]),
        Some(&["rare"]),
        Some(&["all", "rare"]),
        Some(&["none"]),
        Some(&[]),
    ];
    for allows in 0..ALLOWS.len() as u8 {
        for major in 1..=3 {
            for (l, groups) in lists.iter().enumerate() {
                let names = groups.map(|g| g.iter().map(|s| Str::from(*s)).collect::<Vec<_>>());
                let b = bind_body(None, major, 0, names.as_deref(), "client");
                let head = [0, allows, 0];
                let name = format!("allows-{allows}-major-{major}-groups-{l}");
                out.push((name, [&head[..], &b].concat()));
            }
        }
    }
    let asked = [None, Some(HERE[0]), Some(HERE[1]), Some(ELSEWHERE)];
    for objects in 0..OBJECTS.len() as u8 {
        for (o, object) in asked.into_iter().enumerate() {
            for allows in [0, 2] {
                let b = bind_body(object, 1, 1, None, "client");
                let head = [objects, allows, 0];
                let name = format!("objects-{objects}-asked-{o}-allows-{allows}");
                out.push((name, [&head[..], &b].concat()));
            }
        }
    }
    let b = bind_body(None, 1, 0, None, "client");
    for held in [7, 8] {
        out.push((format!("held-{held}"), [&[0, 0, held][..], &b].concat()));
    }
    let newer = bind_body(None, 1, 2, None, "client");
    out.push(("newer-minor".into(), [&[0, 0, 0][..], &newer].concat()));
    let mut other = b.clone();
    other[0] ^= 1;
    out.push(("other-interface".into(), [&[2, 0, 0][..], &other].concat()));
    let mut token = b.clone();
    let at = token.len() - 1;
    token[at] = 1;
    let mut tokens = token.clone();
    // An arm that no minor has, and the tokens of 1.1.
    token.extend([0, 6, 0, 0, 0, 6, 0, 9, 0, 0, 0, 0]);
    out.push(("credentials".into(), [&[0, 0, 0][..], &token].concat()));
    tokens.extend([0, 6, 0, 0, 0, 15, 0, 1, 0, 0, 0, 9]);
    tokens.extend([0; 9]);
    out.push(("tokens".into(), [&[0, 0, 0][..], &tokens].concat()));
    out.push(("short".into(), vec![0, 0]));
    let mut max = vec![0, 0, 0];
    max.resize(BIND_MAX, 0);
    out.push(("max-len".into(), max));
    out
}
