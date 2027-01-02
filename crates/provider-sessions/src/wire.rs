// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What clients call: `aspis.login/1` and `aspis.people/1`, over
//! [`Provider`]. And what the root server calls, on a session that the program
//! offers it: `aspis.lifecycle/1`. [`Gate`](crate::Gate) says who gets which.
//!
//! **What somebody typed is nowhere after its turn.** No request with such a
//! text is longer than a message, so none goes through the room for long
//! ones. The handlers copy none of it. The program calls [`Serve::end_turn`]
//! after each turn, which clears where the messages were.
//!
//! **A token's text goes through a buffer for long answers.** The runtime
//! writes zeros over a buffer before it uses it again, and the client has read
//! the text by then. A token is of no use without the client's key.
//!
//! **Kept for a repeat are only answers without a secret.** Those with a token
//! are of methods that may run twice.

use alloc::vec::Vec;
use core::hint::black_box;

use aspis_call::{
    MAX_INLINE,
    authorize::Objects,
    header::ResponseHead,
    limits::{Bound, Limits, Served, Table},
    server::{Host, Service},
    session::Object,
    stream::{BatchWriter, EndReason},
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    lifecycle::v1 as lifecycle, login::v1 as login, people::v1 as people,
};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_provider::{
    Caller, Outside, Program, Provider,
    issue::Token,
    login::{NewCode, Opened, Refused},
    outside::{Clock, Date, NoAnswer},
    people::{Account, Group, NotShown, OpenLogin},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Turn, lifecycle::Idle, shown};
use aspis_tree_replica::Time;
use idl_rt::{
    channel::{Ctx, Fail, Request, Responder},
    error::RpcError,
    rpc::v1::errors::detail as rpc,
    view::{Seq, Str, Unknown},
};

use crate::gate::Open;

/// The interfaces, by their places in [`SERVED`].
pub const LOGIN: u8 = 0;
const PEOPLE: u8 = 1;
/// The place of `aspis.lifecycle/1`, which the program offers.
pub const LIFECYCLE: u8 = 2;

/// What the provider serves.
pub static SERVED: [Served; 3] = [
    Served {
        meta: &login::META,
        highest_minor: login::MINOR,
    },
    Served {
        meta: &people::META,
        highest_minor: people::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];

/// Its limits, for eight grants and the session that it offers.
pub const LIMITS: Limits = Limits {
    slots: 160,
    runtime_slots: 48,
    grants: 8,
    issued: 1,
    // A program has a session for each login.
    badges: Bound { floor: 2, max: 16 },
    held: Bound { floor: 1, max: 4 },
    streams: Bound { floor: 0, max: 0 },
    cells: Table {
        total: 64,
        floor: 4,
        max: 16,
    },
    // No method is one-way.
    marks: Table {
        total: 0,
        floor: 0,
        max: 0,
    },
    badges_per_session: 4,
    cells_per_badge: 8,
    marks_per_badge: 0,
    streams_per_session: 0,
    // No answer that is kept is longer than a message.
    spilled_per_account: 0,
    spare_replies: 0,
    expiry_per_message: 4,
};

/// The call runtime's server, with the tables that [`LIMITS`] needs.
pub type Sessions<'s, U, K = aspis_session::Rt> =
    aspis_session::Server<'s, K, U, 8, 10, 97, 1, 64, 0>;

/// The buffers for long answers: how many there are, how many each client
/// keeps, and the most that one may have. The clients keep two each, and share
/// two more.
pub const SHARES: Table = Table {
    total: 20,
    floor: 2,
    max: 4,
};
// More clients take more buffers. Otherwise they keep the shared ones too, and
// nobody ever has `max`.
const _: () = {
    let clients = LIMITS.grants as usize + LIMITS.issued as usize;
    let (floor, max) = (SHARES.floor as usize, SHARES.max as usize);
    assert!(SHARES.total as usize >= clients * floor + (max - floor));
};
/// The octets of each buffer: a token is the longest answer.
pub const BUFFER: usize = 12_288;
/// The octets of the room for a request that is too long for a message: a bind
/// with its tokens is the longest.
pub const REQUEST: usize = shown::BODY_LEN;

/// The octets of the longest answer, or of the longest request, without the
/// header.
const fn longest(served: &[Served], answers: bool) -> u64 {
    let mut most = 0;
    let mut i = 0;
    while i < served.len() {
        let methods = served[i].meta.methods;
        let mut m = 0;
        while m < methods.len() {
            let body = if answers {
                methods[m].reply
            } else {
                Some(methods[m].request)
            };
            if let Some(body) = body
                && body.max > most
            {
                most = body.max;
            }
            m += 1;
        }
        i += 1;
    }
    most
}

// Every method's longest answer has room in a buffer, and every request in the
// room for one, whatever is added to the interfaces later.
const _: () = assert!(longest(&SERVED, true) <= BUFFER as u64);
const _: () = assert!(longest(&SERVED, false) <= REQUEST as u64);
// Nobody clears that room. Of the interface whose requests have secrets, only
// those with a public key may use it.
const _: () = {
    let methods = login::META.methods;
    let mut m = 0;
    while m < methods.len() {
        let number = methods[m].number;
        let has_key = number == login::methods::renew::NUMBER
            || number == login::methods::renew_program::NUMBER;
        assert!(has_key || !methods[m].request.may_spill);
        m += 1;
    }
};

/// The octets in which the server's thread writes an answer.
pub const ANSWER: usize = BUFFER + ResponseHead::OCTETS;
const _: () = assert!(ANSWER >= MAX_INLINE);

/// The roles of the programs: whom the enforcer lets in without tokens.
pub fn roles(programs: &[Program]) -> Vec<u32> {
    programs.iter().map(|program| program.role).collect()
}

/// What the server needs of the node besides what the provider does.
pub trait Node: Outside {
    /// Does one thing of what is due by itself, such as reading a newer tree,
    /// and says when it wants to be called again.
    fn step(&mut self) -> Time;

    /// A count of the node's virtual counter, such as a request's deadline, as a
    /// time of [`Outside::now`]'s.
    fn time_of(&self, count: u64) -> Time;

    /// The node's authority.
    fn node(&mut self) -> Result<Uuid, NoAnswer>;
}

/// Clears what lies in the thread's message buffer and below the caller on its
/// stack.
pub type Clear = fn();

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn malformed() -> RpcError<'static> {
    RpcError::Malformed(rpc::Malformed { unknown_: u() })
}

fn late() -> RpcError<'static> {
    RpcError::DeadlinePassed(rpc::DeadlinePassed { unknown_: u() })
}

fn overloaded() -> RpcError<'static> {
    RpcError::Overloaded(rpc::Overloaded { unknown_: u() })
}

fn not_granted() -> RpcError<'static> {
    RpcError::MethodNotGranted(rpc::MethodNotGranted { unknown_: u() })
}

// ---- The service ----------------------------------------------------------

/// The service, as the call runtime calls it.
pub struct Serve<'c, O> {
    provider: Provider<O>,
    /// The programs' roles.
    roles: Vec<u32>,
    open: &'c Open,
    clear: Clear,
}

impl<O> core::fmt::Debug for Serve<'_, O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Serve").finish_non_exhaustive()
    }
}

impl<'c, O: Node> Serve<'c, O> {
    /// `roles` are the programs' ([`roles`]). `clear` runs after each turn that
    /// had a message, and after each of the provider's own.
    pub const fn new(provider: Provider<O>, roles: Vec<u32>, open: &'c Open, clear: Clear) -> Self {
        Serve {
            provider,
            roles,
            open,
            clear,
        }
    }

    /// The provider, for a program's log and for tests.
    pub const fn provider(&mut self) -> &mut Provider<O> {
        &mut self.provider
    }

    /// The logins of a session end with it. No method hears of that.
    fn hear_ends(&mut self) {
        for number in self.open.ended() {
            self.provider.gone(number);
        }
    }

    /// What is left to do once a turn is over. **After each turn, whatever it
    /// was.** If it was a message, it clears `buf`, where the turn's answer was
    /// written, and what `clear` clears. Any may have had a passphrase in it,
    /// whichever method took it: the call runtime refuses some before a method
    /// hears of them, and a client may send one on the wrong session.
    ///
    /// The answer went through the message buffer after the method had returned,
    /// and the request lay on the stack above it. **So the turn has to be over
    /// in a frame below the one that calls this,** or `clear` doesn't reach it.
    pub fn end_turn(&mut self, turn: &Turn, buf: &mut [u8]) {
        self.hear_ends();
        if matches!(turn, Turn::Message) {
            buf.fill(0);
            black_box(buf);
            (self.clear)();
        }
    }

    /// The provider's own work, which the program has it do after each turn. It
    /// says when it wants to be called again. A time that is past already means
    /// at once.
    pub fn work(&mut self) -> Time {
        self.hear_ends();
        let tree = self.provider.outside_mut().step();
        let next = self.provider.work();
        // It signs, and stores rows with hashes.
        (self.clear)();
        tree.min(next)
    }
}

/// The service itself, which a bind names by naming nothing, and the realm's
/// object for its people.
impl<O> Objects for Serve<'_, O> {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        match object {
            None => Some(Object::Unnamed),
            Some(id) => (*id == well_known::people_type().octets()).then_some(Object::Id(*id)),
        }
    }
}

/// No interface here has a stream.
impl<O> Source for Serve<'_, O> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::End(EndReason::CLOSED)
    }

    fn ended(&mut self, _: u64) {}
}

impl<O: Node> Service<CSlot> for Serve<'_, O> {
    /// The desktop manager lends a person's sessions to programs.
    fn copies_are_loans(&self) -> bool {
        true
    }

    fn objects(&self) -> &dyn Objects {
        self
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        self.hear_ends();
        let session = host.session();
        match served {
            LOGIN => {
                let may = session.object == Object::Unnamed
                    && session.role.is_some_and(|role| self.roles.contains(&role));
                let caller = Caller {
                    client: session.number,
                    role: session.role,
                    until: req.deadline.map(|at| self.provider.outside().time_of(at)),
                };
                let mut at = AtPad {
                    provider: &mut self.provider,
                    caller: may.then_some(caller),
                    opened: None,
                    token: None,
                };
                login::dispatch(&mut at, req, resp);
            }
            PEOPLE => {
                let is_people = self.resolve_is(session.object);
                let whose = self.open.whose().filter(|_| is_people);
                let mut about = About {
                    provider: &mut self.provider,
                    who: whose.map(|whose| whose.subject),
                    logins: Vec::new(),
                    accounts: Vec::new(),
                    own: Vec::new(),
                    groups: Vec::new(),
                };
                people::dispatch(&mut about, req, resp);
            }
            _ => lifecycle::dispatch(&mut Idle, req, resp),
        }
    }
}

impl<O> Serve<'_, O> {
    fn resolve_is(&self, object: Object) -> bool {
        object == Object::Id(well_known::people_type().octets())
    }
}

// ---- Logging in -----------------------------------------------------------

type Pad<'a, R> = Result<R, Fail<'a, login::errors::Error<'a>>>;
use login::{methods as asked, types as shows};

fn date(date: Date) -> shows::u1::Date {
    shows::u1::Date {
        seconds: date.seconds,
        nanos: date.nanos,
    }
}

fn seconds(seconds: i64) -> Date {
    Date { seconds, nanos: 0 }
}

fn clock(clock: Clock) -> shows::Clock {
    shows::Clock {
        time: clock.time.map(date),
        at: clock.at,
    }
}

/// Each goes by its own name on the wire. The last is the call protocol's.
fn says(why: Refused) -> Result<login::errors::Error<'static>, RpcError<'static>> {
    use login::errors::{Error, detail as own};
    Ok(match why {
        Refused::NotNow(waits_for) => Error::NotNow(own::NotNow {
            waits_for,
            unknown_: u(),
        }),
        Refused::Unfinished => Error::Unfinished(own::Unfinished { unknown_: u() }),
        Refused::Wrong(wait_s) => Error::Wrong(own::Wrong {
            wait_s,
            unknown_: u(),
        }),
        Refused::Wait(wait_s) => Error::Wait(own::Wait {
            wait_s,
            unknown_: u(),
        }),
        Refused::Suspended => Error::Suspended(own::Suspended { unknown_: u() }),
        Refused::Restored => Error::Restored(own::Restored { unknown_: u() }),
        Refused::BadPassphrase(why) => {
            Error::BadPassphrase(own::BadPassphrase { why, unknown_: u() })
        }
        Refused::CodeUsed => Error::CodeUsed(own::CodeUsed { unknown_: u() }),
        Refused::CodeEnded => Error::CodeEnded(own::CodeEnded { unknown_: u() }),
        Refused::Ended(why) => Error::Ended(own::Ended { why, unknown_: u() }),
        Refused::NoDate => Error::NoDate(own::NoDate { unknown_: u() }),
        Refused::NotAdministrator => {
            Error::NotAdministrator(own::NotAdministrator { unknown_: u() })
        }
        Refused::BeforeBuild(build) => Error::BeforeBuild(own::BeforeBuild {
            build: date(build),
            unknown_: u(),
        }),
        Refused::BeforeFloor(floor) => Error::BeforeFloor(own::BeforeFloor {
            floor: date(floor),
            unknown_: u(),
        }),
        Refused::ClockMoved(now) => Error::ClockMoved(own::ClockMoved {
            clock: clock(now),
            unknown_: u(),
        }),
        Refused::BadScopes => Error::BadScopes(own::BadScopes { unknown_: u() }),
        Refused::BadKey => Error::BadKey(own::BadKey { unknown_: u() }),
        Refused::NotAProgram => Error::NotAProgram(own::NotAProgram { unknown_: u() }),
        Refused::Late => return Err(late()),
    })
}

fn refuse<'a>(why: Refused) -> Fail<'a, login::errors::Error<'a>> {
    match says(why) {
        Ok(own) => Fail::app(own),
        Err(protocols) => Fail::rpc(protocols),
    }
}

fn show_code(code: &NewCode) -> shows::NewCode<'_> {
    shows::NewCode {
        by: code.by.map(|by| by.octets()),
        name: code.name.as_deref().map(Str::Borrowed),
        made: code.made.map(|made| date(seconds(made))),
        unknown_: u(),
    }
}

fn show_opened(opened: &Opened) -> shows::Opened<'_> {
    shows::Opened {
        login: opened.login,
        person: opened.person.octets(),
        name: Str::Borrowed(&opened.name),
        wrong_tries: opened.wrong_tries,
        new_code: opened.new_code.as_ref().map(show_code),
        no_date: opened.no_date,
        ask: opened.ask.map(clock),
        unknown_: u(),
    }
}

fn show_token(token: &Token) -> shows::Token<'_> {
    shows::Token {
        text: Str::Borrowed(&token.text),
        ends: date(seconds(token.ends)),
    }
}

/// One request at the login pad.
struct AtPad<'v, O> {
    provider: &'v mut Provider<O>,
    /// Which program, on which session. None if it has no business here.
    caller: Option<Caller>,
    // What an answer gives, while it is sent.
    opened: Option<Opened>,
    token: Option<Token>,
}

impl<O> AtPad<'_, O> {
    fn caller<'a>(&self) -> Pad<'a, Caller> {
        self.caller.ok_or_else(|| Fail::rpc(not_granted()))
    }
}

impl<O: Outside> login::Server for AtPad<'_, O> {
    type Cap = CSlot;

    fn log_in<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::log_in::Request<'a>,
    ) -> Pad<'a, asked::log_in::Reply<'a>> {
        let caller = self.caller()?;
        let shows::Method::Passphrase(typed) = &req.method else {
            // Another way to log in, which a later minor adds.
            return Err(Fail::rpc(malformed()));
        };
        let opened = self.provider.log_in(&caller, &req.name, &typed.text);
        let opened = self.opened.insert(opened.map_err(refuse)?);
        Ok(asked::log_in::Reply {
            opened: show_opened(opened),
            unknown_: u(),
        })
    }

    fn first_passphrase<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::first_passphrase::Request<'a>,
    ) -> Pad<'a, asked::first_passphrase::Reply<'a>> {
        let caller = self.caller()?;
        let provider = &mut *self.provider;
        let opened = provider.first_passphrase(&caller, &req.name, &req.code, &req.passphrase);
        let opened = self.opened.insert(opened.map_err(refuse)?);
        Ok(asked::first_passphrase::Reply {
            opened: show_opened(opened),
            unknown_: u(),
        })
    }

    fn change_passphrase<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::change_passphrase::Request<'a>,
    ) -> Pad<'a, asked::change_passphrase::Reply<'a>> {
        let caller = self.caller()?;
        let provider = &mut *self.provider;
        let done = provider.change_passphrase(&caller, req.login, &req.old, &req.new);
        done.map_err(refuse)?;
        Ok(asked::change_passphrase::Reply { unknown_: u() })
    }

    fn confirm_time<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::confirm_time::Request<'a>,
    ) -> Pad<'a, asked::confirm_time::Reply<'a>> {
        let caller = self.caller()?;
        let time = Date {
            seconds: req.time.seconds,
            nanos: req.time.nanos,
        };
        let provider = &mut *self.provider;
        let done = provider.confirm_time(&caller, req.login, time, req.at, req.go_back);
        done.map_err(refuse)?;
        Ok(asked::confirm_time::Reply { unknown_: u() })
    }

    fn renew<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::renew::Request<'a>,
    ) -> Pad<'a, asked::renew::Reply<'a>> {
        let caller = self.caller()?;
        let provider = &mut *self.provider;
        let token = provider.renew(&caller, req.login, &req.key, &req.scopes);
        let token = self.token.insert(token.map_err(refuse)?);
        Ok(asked::renew::Reply {
            token: show_token(token),
            unknown_: u(),
        })
    }

    fn renew_program<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::renew_program::Request<'a>,
    ) -> Pad<'a, asked::renew_program::Reply<'a>> {
        let caller = self.caller()?;
        let provider = &mut *self.provider;
        let token = provider.renew_program(&caller, req.login, &req.key);
        let token = self.token.insert(token.map_err(refuse)?);
        Ok(asked::renew_program::Reply {
            token: show_token(token),
            unknown_: u(),
        })
    }

    fn log_out<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asked::log_out::Request<'a>,
    ) -> Pad<'a, asked::log_out::Reply<'a>> {
        let caller = self.caller()?;
        self.provider.log_out(&caller, req.login);
        Ok(asked::log_out::Reply { unknown_: u() })
    }
}

// ---- People ---------------------------------------------------------------

type Told<'a, R> = Result<R, Fail<'a, people::errors::Error<'a>>>;
use people::{methods as asks, types as rows};

fn hide<'a>(why: NotShown) -> Fail<'a, people::errors::Error<'a>> {
    use people::errors::{Error, detail as own};
    let waits_for = match why {
        NotShown::Start => rows::WaitsFor::START,
        NotShown::Tree => rows::WaitsFor::TREE,
        NotShown::NotAPerson => {
            return Fail::app(Error::NotAPerson(own::NotAPerson { unknown_: u() }));
        }
        // Policy may have changed since the bind.
        NotShown::Denied => return Fail::rpc(not_granted()),
        NotShown::NoDecision => return Fail::rpc(overloaded()),
    };
    Fail::app(Error::NotNow(own::NotNow {
        waits_for,
        unknown_: u(),
    }))
}

fn since(at: Option<i64>) -> Option<rows::u1::Date> {
    at.map(|seconds| rows::u1::Date { seconds, nanos: 0 })
}

fn name(name: Option<alloc::string::String>) -> Option<Str<'static>> {
    name.map(Str::Owned)
}

fn show_login(login: OpenLogin, node: Uuid) -> rows::OpenLogin<'static> {
    rows::OpenLogin {
        person: login.person.octets(),
        name: name(login.name),
        node: node.octets(),
        since: since(login.since),
        unknown_: u(),
    }
}

fn show_account(account: Account) -> rows::Account<'static> {
    rows::Account {
        person: account.person.octets(),
        name: name(account.name),
        state: account.state,
        unknown_: u(),
    }
}

fn show_group(group: Group) -> rows::Group<'static> {
    rows::Group {
        group: group.group.octets(),
        name: Str::Owned(group.name),
        unknown_: u(),
    }
}

/// One request about people.
struct About<'v, O> {
    provider: &'v mut Provider<O>,
    /// Who asks, by the tokens of their session.
    who: Option<ObjectId>,
    // What an answer gives, while it is sent.
    logins: Vec<rows::OpenLogin<'static>>,
    accounts: Vec<rows::Account<'static>>,
    own: Vec<rows::OwnLogin<'static>>,
    groups: Vec<rows::Group<'static>>,
}

impl<O: Node> About<'_, O> {
    fn who<'a>(&self) -> Told<'a, ObjectId> {
        self.who.ok_or_else(|| Fail::rpc(not_granted()))
    }

    /// The node that all logins here are on.
    fn node<'a>(&mut self) -> Told<'a, Uuid> {
        let node = self.provider.outside_mut().node();
        node.map_err(|NoAnswer| Fail::rpc(overloaded()))
    }
}

impl<O: Node> people::Server for About<'_, O> {
    type Cap = CSlot;

    fn logins<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asks::logins::Request<'a>,
    ) -> Told<'a, asks::logins::Reply<'a>> {
        let who = self.who()?;
        let (logins, more) = self.provider.logins(&who, req.after).map_err(hide)?;
        let node = self.node()?;
        let logins = logins.into_iter().map(|login| show_login(login, node));
        self.logins = logins.collect();
        Ok(asks::logins::Reply {
            logins: Seq::Slice(&self.logins),
            more,
            unknown_: u(),
        })
    }

    fn accounts<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asks::accounts::Request<'a>,
    ) -> Told<'a, asks::accounts::Reply<'a>> {
        let who = self.who()?;
        let after = req.after.map(ObjectId::from_octets);
        let shown = self.provider.accounts(&who, after.as_ref());
        let (accounts, more) = shown.map_err(hide)?;
        self.accounts = accounts.into_iter().map(show_account).collect();
        Ok(asks::accounts::Reply {
            accounts: Seq::Slice(&self.accounts),
            more,
            unknown_: u(),
        })
    }

    fn me<'a>(
        &'a mut self,
        _: &Ctx<'a, CSlot>,
        req: asks::me::Request<'a>,
    ) -> Told<'a, asks::me::Reply<'a>> {
        let who = self.who()?;
        let after = req.after.map(ObjectId::from_octets);
        let me = self.provider.me(&who, after.as_ref()).map_err(hide)?;
        let node = self.node()?.octets();
        let own = me.logins.into_iter().map(|at| rows::OwnLogin {
            node,
            since: since(at),
            unknown_: u(),
        });
        self.own = own.collect();
        self.groups = me.groups.into_iter().map(show_group).collect();
        Ok(asks::me::Reply {
            person: me.person.octets(),
            name: name(me.name),
            logins: Seq::Slice(&self.own),
            groups: Seq::Slice(&self.groups),
            more: me.more,
            unknown_: u(),
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use aspis_interfaces::aspis::login::v1::types::{Ending, WaitsFor, Weakness};

    use super::*;

    /// The part before the first field.
    fn name(text: &str) -> &str {
        text.split(['(', ' ']).next().unwrap()
    }

    #[test]
    fn a_refusal_goes_by_its_own_name() {
        let clock = Clock { time: None, at: 7 };
        let all = [
            Refused::NotNow(WaitsFor::TREE),
            Refused::Unfinished,
            Refused::Wrong(3),
            Refused::Wait(4),
            Refused::Suspended,
            Refused::Restored,
            Refused::BadPassphrase(Weakness::LISTED),
            Refused::CodeUsed,
            Refused::CodeEnded,
            Refused::Ended(Ending::REPLACED),
            Refused::NoDate,
            Refused::NotAdministrator,
            Refused::BeforeBuild(seconds(5)),
            Refused::BeforeFloor(seconds(6)),
            Refused::ClockMoved(clock),
            Refused::BadScopes,
            Refused::BadKey,
            Refused::NotAProgram,
        ];
        for why in all {
            let own = format!("{why:?}");
            let shown = format!("{:?}", says(why).unwrap());
            assert_eq!(name(&own), name(&shown));
        }
        let late = says(Refused::Late).unwrap_err();
        assert_eq!(late.name(), Some("deadline_passed"));
    }
}
