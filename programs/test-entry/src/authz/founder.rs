// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Whoever founds the realm of the boot test `chain`, and changes it when a
//! client asks (`org.example.founder`). The policy decision point has its tree
//! from the authorization service, as on a real node.
//!
//! 1. **In the first boot of a disk it founds the realm** ([`again::found`]).
//!    The first tree is the ceremony's own, so nothing of a test's is in it but
//!    the key for tokens, with which `c-buys` signs in the provider's place.
//! 2. It adds what the test needs, each as the one who may write it: the policy
//!    service the schema of the test's things and the template of a right, the
//!    provider the people, and the registry the program that they use
//!    ([`Cast`]).
//! 3. In a later boot the realm is there, and it founds and adds nothing.
//! 4. The node has no hardware clock, so **in each boot a person confirms the
//!    date.** Without it the decision point takes no certificate, and nobody
//!    takes a token.
//!
//! In the boot test `login` it does what a realm where people log in needs
//! besides (`crate::login::founding`): the key for tokens is the key service's,
//! and Ann is the administrator. The genesis has her, and the program too.
//!
//! Then it is ready, and serves. It holds no grant on the decision point or on
//! its clients, so that it starts on a node that is too small for them.

use core::num::NonZeroU8;

use super::alloc::{vec, vec::Vec};

use aspis_call::{
    authorize::Objects,
    limits::Served,
    server::{Host, Service},
};
use aspis_ceremony::genesis::FRAGMENTS;
use aspis_interfaces::aspis::{
    authz::v1::{methods::status, types::Phase},
    keys::manage::v1::{self as manage, methods as managing},
};
use aspis_object_id::{ObjectId, well_known};
use aspis_rt::slots::CSlot;
use aspis_session::{Rt, Session};
use aspis_test_tree::{
    MARKER,
    checked::{DISCOVER, below},
    tokens::discoverable,
    who::{CASE_TYPE, READ},
};
use aspis_tree::{
    Key, Path, hash,
    key::{Levels, ObjectKey},
    record::{
        Entry, Grant, ObjectHead, PrincipalKind, PrincipalRecord, PrincipalState, SchemaFragment,
        Template,
    },
};
use idl_fixtures::org::example::shelf::v1 as shelf;
use idl_rt::{
    channel::{CallOptions, Ctx, Fail, Request, Responder},
    error::{ErrorKind, RpcError},
    view::{Array, Seq, Str},
};

use super::{
    Client, SET, again, bound, client,
    founding::MANAGES,
    realm::{confirm, now_ms, today},
    sets::{self, Change, encoded, submit},
    u, until,
};
use crate::{
    Process,
    chain::{Cast, GIVE, TAKE, newcomer},
    interfaces::org::example::founder::v1::{
        self as founder,
        errors::Error,
        methods::{change, has_ended, realm},
        types::Server,
    },
    server::{self, Itself, Known},
    timed::Reader,
    until_ms,
};
#[cfg(feature = "login")]
use crate::{chain::SUSPEND, login::founding};

/// The schema of the manager's things, the IDL compiler's fixture.
const SHELF: &str =
    include_str!("../../../../crates/idl/tests/data/interfaces/org/example/shelf/v1.cedarschema");
/// The interface whose fragment lists the types that somebody may be told of.
const LISTS: &str = "aspis.pdp";

static SERVED: [Served; 1] = [Served {
    meta: &founder::META,
    highest_minor: founder::MINOR,
}];

// ---- Records ----------------------------------------------------------------

fn fragment(interface: ObjectId, major: u16, minor: u16, text: &str) -> (Path, Vec<u8>) {
    let record = encoded(&Entry::Schema(SchemaFragment {
        interface: interface.octets(),
        major,
        minor,
        text: text.into(),
        unknown_: u(),
    }));
    (Key::schema(&interface, major).path(), record)
}

/// The schema of the test's things, and in the realm's own fragment that
/// somebody may be told of them. A tree of the ceremony's says so of no type of
/// a test's.
fn schema() -> [Change; 2] {
    let id = ObjectId::from_octets(shelf::META.id);
    let (path, record) = fragment(id, shelf::META.major, shelf::MINOR, SHELF);
    let new = Change::Put(path, record);

    let is = FRAGMENTS.iter().find(|f| f.interface == LISTS);
    let id = well_known::number_of(LISTS).and_then(well_known::reserved);
    let (Some(is), Some(id)) = (is, id) else {
        panic!("the first tree has no fragment of {LISTS}");
    };
    let (path, before) = fragment(id, is.major, is.minor, is.text);
    let with = discoverable(is.text);
    assert_ne!(with, is.text, "the list isn't where it was");
    let (_, after) = fragment(id, is.major, is.minor, &with);
    let was = hash::record(&before).octets();
    [new, Change::Replace(path, after, was)]
}

/// The template of a right on a box and all that is in it, and its hash.
fn right() -> (Change, [u8; 32]) {
    let actions = [DISCOVER.into(), READ.into()];
    let record = encoded(&Entry::Template(Template {
        name: "reader".into(),
        actions: Seq::Slice(&actions),
        text: Str::Owned(below()),
        narrows: None,
        unknown_: u(),
    }));
    let of = hash::record(&record);
    (Change::Put(Key::template(&of).path(), record), of.octets())
}

/// The key with which `c-buys` signs in the provider's place. The first tree
/// has it.
#[cfg(not(feature = "login"))]
pub fn token_key() -> Vec<u8> {
    use aspis_test_tree::{papers::DOMAIN, tokens::Signer};
    match Signer::committed(DOMAIN) {
        Some(signer) => signer.provider_key(),
        None => panic!("no keys"),
    }
}

/// The program is a service, which the registry alone may add.
fn program(id: &ObjectId) -> Change {
    let record = encoded(&Entry::Principal(PrincipalRecord {
        principal: id.octets(),
        kind: PrincipalKind::SERVICE,
        state: PrincipalState::ACTIVE,
        groups: Seq::default(),
        issuer: None,
        genesis_key: None,
        genesis_proof: None,
        name: None,
        expires: None,
        lock_s: None,
        unknown_: u(),
    }));
    Change::Put(Key::Principal(*id).path(), record)
}

/// The place of the outer box's grant with this number.
fn place(far: &ObjectId, number: u32) -> Path {
    let Some(levels) = Levels::new(number, 0, 0) else {
        panic!("no grant {number}");
    };
    let key = Key::Grant {
        object: ObjectKey::of(far),
        generation: NonZeroU8::MIN,
        levels,
    };
    key.path()
}

/// The numbers of both grants.
const ANNS: u32 = 1;
const BOBS: u32 = 2;

/// The outer box, on which Ann and Bob each get a right, as this epoch.
fn give(cast: &Cast, epoch: u64) -> Vec<Change> {
    let head = encoded(&Entry::Object(ObjectHead {
        object: cast.far.octets(),
        object_type: CASE_TYPE.octets(),
        generation: NonZeroU8::MIN.get(),
        highest_grant: BOBS,
        unknown_: u(),
    }));
    let (_, template) = right();
    let grant = |number, to: &ObjectId| {
        let record = encoded(&Entry::Grant(Grant {
            object: cast.far.octets(),
            grantee: to.octets(),
            template: Array(Seq::Slice(&template)),
            issuer: cast.bob.octets(),
            epoch,
            may_pass_on: 0,
            highest_child: 0,
            expires: None,
            unknown_: u(),
        }));
        Change::Put(place(&cast.far, number), record)
    };
    vec![
        Change::Put(Key::Head(ObjectKey::of(&cast.far)).path(), head),
        grant(ANNS, &cast.ann),
        grant(BOBS, &cast.bob),
    ]
}

/// The end of Ann's right alone, for good: of the branch with her grant and
/// whatever she passed on.
fn take(cast: &Cast) -> Vec<Change> {
    /// The octets of a branch at the first level.
    const FIRST_LEVEL: usize = 29;
    let path = place(&cast.far, ANNS).octets();
    vec![Change::Revoke(path.into_iter().take(FIRST_LEVEL).collect())]
}

// ---- The server -------------------------------------------------------------

/// How long a server has to answer whether it is still the same run.
const LOOK_MS: u64 = 2_000;

/// Whether an error is the word of a run that doesn't know the session.
fn is_another_run<E>(e: &ErrorKind<'_, E>) -> bool {
    !matches!(
        e,
        ErrorKind::Rpc(RpcError::DeadlinePassed(_) | RpcError::Indeterminate(_))
    )
}

type Manages<'p> = manage::Client<Session<'p, Rt>>;

fn manages<'p>(p: &mut Process<'p, '_>) -> Manages<'p> {
    let groups = MANAGES.map(Str::Borrowed);
    let channel = bound(p, "keys", &manage::META, Some(&groups));
    manage::Client { channel }
}

struct Desk<'d, 'p, 's> {
    p: &'d mut Process<'p, 's>,
    realm: ObjectId,
    cast: Cast,
    again: bool,
    epoch: u64,
    /// The last change's number.
    last: Option<u32>,
    /// Ann's record, if this boot founded the realm.
    #[cfg(feature = "login")]
    administrator: Vec<u8>,
    /// A session with each server's run, until that has ended. The next change
    /// makes another.
    registry: Option<Client<'p, SET>>,
    keys: Option<Manages<'p>>,
}

impl Desk<'_, '_, '_> {
    fn changes(&mut self, number: u32) -> u64 {
        if self.last == Some(number) {
            return self.epoch;
        }
        let next = self.epoch + 1;
        let (began, cast) = (now_ms(self.p), self.cast);
        self.keys.get_or_insert_with(|| manages(self.p));
        let registry = (self.registry).get_or_insert_with(|| client(self.p, "registry"));
        let done = match number {
            GIVE | TAKE => {
                let mut policy = client::<SET>(self.p, "policy");
                if number == GIVE {
                    submit(&mut policy, give(&cast, next), Some(next))
                } else {
                    submit(&mut policy, take(&cast), None)
                }
            }
            #[cfg(feature = "login")]
            SUSPEND => {
                let mut provider = client::<SET>(self.p, "provider");
                let changes = founding::suspend(&self.realm, &self.administrator);
                submit(&mut provider, changes, None)
            }
            _ => {
                let new = newcomer(&self.realm, number);
                submit(registry, vec![sets::principal(&new, None)], None)
            }
        };
        assert_eq!(done, Ok(next), "the change {number}");
        let took = now_ms(self.p) - began;
        say!(self.p, "the change {number} made epoch {next} in {took} ms");
        (self.epoch, self.last) = (next, Some(number));
        next
    }

    /// Asks the run that it has a session with. **No answer in time says
    /// nothing:** the run may be slow, or there may be none now.
    fn has_ended(&mut self, which: Server) -> bool {
        let options = CallOptions::new(until_ms(LOOK_MS).deadline());
        match which {
            Server::AUTHZ => {
                (self.registry).take_if(|session| {
                    let request = status::Request { unknown_: u() };
                    let answer = session.status(&options, request);
                    answer.is_err_and(|e| is_another_run(&e.kind))
                });
                self.registry.is_none()
            }
            Server::KEYS => {
                self.keys.take_if(|session| {
                    let request = managing::status::Request { unknown_: u() };
                    let answer = session.status(&options, request);
                    answer.is_err_and(|e| is_another_run(&e.kind))
                });
                self.keys.is_none()
            }
            other => panic!("nobody calls {other:?}"),
        }
    }
}

type No<'a> = Fail<'a, Error<'a>>;

impl founder::Server for Desk<'_, '_, '_> {
    type Cap = CSlot;

    fn realm<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        _: realm::Request<'a>,
    ) -> Result<realm::Reply<'a>, No<'a>> {
        Ok(realm::Reply {
            id: self.realm.octets(),
            again: self.again,
            epoch: self.epoch,
            unknown_: u(),
        })
    }

    fn change<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: change::Request<'a>,
    ) -> Result<change::Reply<'a>, No<'a>> {
        let epoch = self.changes(req.number);
        let unknown_ = u();
        Ok(change::Reply { epoch, unknown_ })
    }

    fn has_ended<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: has_ended::Request<'a>,
    ) -> Result<has_ended::Reply<'a>, No<'a>> {
        let yes = Desk::has_ended(self, req.which);
        let unknown_ = u();
        Ok(has_ended::Reply { yes, unknown_ })
    }
}

server::no_streams!(Desk<'_, '_, '_>);

impl Service<CSlot> for Desk<'_, '_, '_> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        _: &mut dyn Host<CSlot>,
        _: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        founder::dispatch(self, req, resp);
    }
}

// ---- The process ------------------------------------------------------------

/// Whether nobody is to confirm the date here: the client does that.
fn is_undated(p: &Process<'_, '_>) -> bool {
    p.text("undated") == "1"
}

/// Founds the realm and adds what the test needs.
#[inline(never)]
fn founds(p: &mut Process<'_, '_>, registry: &mut Client<'_, SET>) -> again::New {
    let began = now_ms(p);
    let made = if is_undated(p) {
        again::found_undated(p).0
    } else {
        again::found(p)
    };
    let realm = made.ids.realm;
    say!(p, "founded a realm in {} ms", now_ms(p) - began);
    let cast = Cast::of(&realm);
    let (template, _) = right();
    let new = schema().into_iter().chain([template]).collect();
    let mut policy = client::<SET>(p, "policy");
    assert_eq!(submit(&mut policy, new, None), Ok(2));
    let mut provider = client::<SET>(p, "provider");
    let people = [cast.ann, cast.bob];
    // The genesis has Ann there.
    let is_new = |id: &ObjectId| *id != made.ids.administrator;
    let people = people.into_iter().filter(is_new);
    let people = people.map(|id| sets::principal(&id, None)).collect();
    assert_eq!(submit(&mut provider, people, None), Ok(3));
    // And the program that people log in through.
    if !cfg!(feature = "login") {
        assert_eq!(submit(registry, vec![program(&cast.program)], None), Ok(4));
    }
    say!(p, "each writer added its part of the realm");
    #[cfg(feature = "login")]
    {
        founding::says_the_key(p, &made.token_key);
        founding::store_first_contents(p, &realm);
    }
    made
}

pub fn run(p: &mut Process<'_, '_>) -> ! {
    core::hint::black_box(&MARKER);
    let known = Known::default();
    let mut server = server::start(p, "founder", &SERVED, &known);
    server::announce(p, &mut server);

    let mut registry = client(p, "registry");
    let s = until(&mut registry, "started", |s| s.phase != Phase::STARTING);
    let again = match s.phase {
        Phase::NO_REALM => false,
        Phase::SERVING => true,
        // The disk is in another machine. People hear that at the pad.
        Phase::RESTORED if cfg!(feature = "login") => true,
        _ => panic!("another phase: {s:?}"),
    };
    let made = (!again).then(|| founds(p, &mut registry));
    let realm = match &made {
        Some(made) => made.ids.realm,
        None => again::realm(&s),
    };
    // The founding confirms the date itself.
    if again && !is_undated(p) {
        let (day, _) = today(&mut Reader::new(p));
        confirm(p, day);
    }
    let epoch = super::status(&mut registry).epoch;
    let what = if again { "was there" } else { "is new" };
    say!(p, "the realm {what}, and has epoch {epoch}");
    say!(p, "the realm's ID is {}", again::hex(realm.as_octets()));
    p.ready();

    let keys = Some(manages(p));
    let mut desk = Desk {
        p,
        realm,
        cast: Cast::of(&realm),
        again,
        epoch,
        last: None,
        #[cfg(feature = "login")]
        administrator: made.map(|made| made.administrator).unwrap_or_default(),
        registry: Some(registry),
        keys,
    };
    server::serve(&mut server, &mut desk)
}
