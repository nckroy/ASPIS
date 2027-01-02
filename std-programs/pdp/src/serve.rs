// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server of `aspis.pdp/1` (ADR 0092, rules 2, 3, 5 and 12).
//!
//! One thread answers everybody. [`Pdp::round`] takes one message, answers it
//! in full, and then does **one step of the server's own work, also when the
//! next message waits already**: it reads one text of new policies, asks for
//! the date, or has the node's copy of the tree take a step. The three take
//! turns, so none of them can hold up another. So the longest that anybody
//! waits, if it comes next, is one call and one step.
//!
//! **A call is refused in this order,** and the first three refusals come
//! before anything of the request is read:
//!
//! 1. Its caller used up its part of the time: `overloaded`. **A caller is a
//!    bind grant,** with all of its sessions ([`ACCOUNT`](crate::cost::ACCOUNT),
//!    [`SHARE`](crate::cost::SHARE)).
//! 2. The policies are being read: `overloaded`, for a moment ([`READING`]).
//!    As soon as the tree's static policies or schema are others than those
//!    that the server has, the old ones are gone.
//! 3. The tree is too old to decide from: `tree_too_stale`.
//! 4. The request itself: `bad_request`, or `tree_too_stale` if its caller has
//!    seen a newer tree.
//!
//! The groups `follow` and `place` decide nothing, so they don't wait for the
//! policies, and only what reads the tree needs one that is new enough. All of
//! them count in their caller's time.
//!
//! **The eventcount of `wait_points` advances in the step that brings another
//! tree,** or that follows the word that a directory was moved. The policies of
//! that tree may still have to be read then, so a manager that asks again at
//! once can hear `overloaded` for a moment.
//!
//! **An answer is looked at once more before it goes out.** If the tree got too
//! old while it was made, or something that it permits by ended, there is none.
//!
//! A policy or a schema that can't be read denies everything, until the tree
//! has others ([`State::Stopped`]).
//!
//! **The root server's questions are answered between two rounds,** as every
//! other message is, on a session of `aspis.lifecycle/1` that the program offers
//! it: whether the server still takes calls, and that it is to finish. Neither
//! is a caller's: no account pays for it, and it is refused neither without a
//! tree nor while the policies are read. The server has nothing that its end
//! would lose, so `stop` is answered at once. It goes on serving until its
//! process ends, as `aspis.lifecycle` has it.
//!
//! # What a program brings
//!
//! - The kernel, through [`aspis_session::Kernel`], and a server of
//!   `aspis-session`'s that serves [`SERVED`], with an authorizer [`ByRole`].
//! - [`Trees`]: the node's copy of the tree. [`Replica`] is one.
//! - [`Node`]: the date, from the time service.
//! - [`Machine`] and a [`Life`] on it, which ends with a restore.
//! - The table of [`Roles`]. What ships is [`aspis_policy::roles::SHIPPED`].
//! - [`Points`]: an eventcount.
//!
//! It calls [`Pdp::run`], or [`Pdp::round`] again and again, until there is an
//! [`Ended`]. **After [`Ended::Restored`] and [`Ended::Damaged`] its process has
//! to end.** An eventcount of the policy service's that is bound to the thread
//! has the replica look for a new root at once.
//!
//! [`Pdp::counts`] and [`Pdp::state`] are for its log and its status. Neither
//! says anything of a request or an answer.

use core::{num::NonZeroU64, time::Duration};

use aspis_call::{
    authorize::{Authorizer, Bootstrap, Decision, Denied, Objects},
    grants::Grant,
    limits::{Served, Timing},
    server::{Host, Service},
    session::Object,
    stream::BatchWriter,
    streams::{Pulled, Source},
};
use aspis_interfaces::aspis::{
    bind::v1::methods::bind,
    lifecycle::v1 as lifecycle,
    pdp::v1::{
        self as pdp,
        errors::{
            Error,
            detail::{BadRequest, NotPlaced as Unplaced},
        },
        methods::{
            begin_again, done, evaluate, evaluations, fates, newest, place, realm, remove,
            search_action, search_subject, wait_points,
        },
        types,
    },
};
use aspis_object_id::ObjectId;
use aspis_policy::{
    Records,
    grants::Moment,
    parents::{Directory, NotPlaced, Table, Told},
    request::Fault,
    roles::{Role, Roles},
};
use aspis_policy_load::{
    Schemas,
    tree::{Building, Sources, Statics, Step, Stopped},
};
use aspis_rt::slots::CSlot;
use aspis_session::{Kernel, Server, Stop, Turn, lifecycle::Idle};
use aspis_tree::{Hash, Path};
use aspis_tree_replica::{History, Next, Replica, Stale, Time, World};
use idl_rt::{
    cap::CapArg,
    channel::{Ctx, Fail, Request, Responder, fail},
    error::RpcError,
    rpc::v1::errors::detail,
    view::{Array, Seq, Str, Unknown},
};

use crate::{
    accounts::Accounts,
    call::{Method, deny},
    cost::{DATE, DATE_AGAIN, DATE_KEPT, DRIFT, QUESTION, READING},
    decide::{At, End},
    follow::{Realm, Teller, fate},
    life::{Life, Machine, Restored},
    look::{Look, Piece},
    newer::Newer,
    rules::{Decisions, Rules},
};

pub use crate::follow::Points;

/// What it serves, for [`aspis_session::Parts::served`].
pub static SERVED: [Served; 2] = [
    Served {
        meta: &pdp::META,
        highest_minor: pdp::MINOR,
    },
    Served {
        meta: &lifecycle::META,
        highest_minor: lifecycle::MINOR,
    },
];

/// The place in [`SERVED`] of what the root server asks. No bind opens it: the
/// program offers a session of it.
pub const LIFECYCLE: u8 = 1;

/// The group of the two searches, in the interface.
const SEARCH: &str = "search";
/// The group in which managers follow what becomes of their permits.
const FOLLOW: &str = "follow";
/// The group in which managers say where their directories are.
const PLACE: &str = "place";

// ---- What a program brings ------------------------------------------------

/// A tree that may be decided from now.
#[derive(Clone, Copy)]
pub struct Newest<'t> {
    pub records: &'t dyn Records,
    pub epoch: NonZeroU64,
    /// The hash of its signed root. **It says which tree this is.** After a
    /// fork, two trees can have one epoch.
    pub root: Hash,
    /// When it was last confirmed that no epoch is newer: the time from before
    /// that was asked for.
    pub confirmed: Time,
    /// For how many seconds after that the realm lets a node decide from it.
    pub staleness_s: u32,
    /// What changed until this tree.
    pub history: &'t History,
}

/// The node's copy of the realm's tree.
pub trait Trees {
    /// The tree to decide from, or that nothing may be decided now.
    fn newest(&self, now: Time) -> Result<Newest<'_>, Stale>;
    /// There may be a newer one, so the next step looks for it.
    fn changed(&mut self);
    /// When the next step is due.
    fn next(&self, now: Time) -> Next;
    /// Does what is due, with at most one call, of at most a second.
    fn step(&mut self, now: Time);
}

impl<W: World> Trees for Replica<W> {
    fn newest(&self, now: Time) -> Result<Newest<'_>, Stale> {
        let tree = self.decide_on(now)?;
        Ok(Newest {
            records: tree,
            epoch: tree.root().body().epoch(),
            root: *tree.root().hash(),
            // One that never was isn't given out.
            confirmed: tree.confirmed().unwrap_or(Time(0)),
            staleness_s: tree.staleness_s(),
            history: self.history(),
        })
    }

    fn changed(&mut self) {
        Replica::changed(self);
    }

    fn next(&self, now: Time) -> Next {
        Replica::next(self, now)
    }

    fn step(&mut self, now: Time) {
        Replica::step(self, now);
    }
}

/// A step of the server's own work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Task {
    /// The schema, or one text of the static policies.
    Read,
    /// The date.
    Date,
    /// The tree.
    Tree,
}

/// The tasks in the order in which they take turns.
const TASKS: [Task; 3] = [Task::Read, Task::Date, Task::Tree];

/// The rest of what the server needs of its node.
pub trait Node {
    /// **The latest that it can be** at the end of this call, which takes at most
    /// a second. None if nobody knows.
    fn date(&mut self) -> Option<Moment>;

    /// A piece of a call begins. For whoever counts them.
    fn begins(&self, _: Piece) {}

    /// A step of the server's own work begins.
    fn works(&self, _: Task) {}
}

// ---- Who may bind ---------------------------------------------------------

/// Decides binds of `aspis.pdp/1` by the grant's role. A grant without one, or
/// with one that the table doesn't have, opens nothing. One whose row has no
/// searches opens no session with a search, and one that may not say where
/// directories are opens none that could.
#[derive(Clone, Copy, Debug)]
pub struct ByRole<'r>(pub Roles<'r>);

impl Authorizer for ByRole<'_> {
    fn authorize<C>(
        &mut self,
        grant: &Grant<C>,
        req: &bind::Request<'_>,
        served: &[Served],
        objects: &dyn Objects,
    ) -> Result<Decision, Denied> {
        let refused = || {
            Denied::Error(RpcError::BindRefused(detail::BindRefused {
                acr_values: None,
                max_age: None,
                unknown_: Unknown::default(),
            }))
        };
        let role = self.0.get(grant.role).ok_or_else(refused)?;
        let decision = Bootstrap.authorize(grant, req, served, objects)?;
        if decision.served == LIFECYCLE {
            return Err(refused());
        }
        let of = served
            .get(usize::from(decision.served))
            .ok_or_else(refused)?;
        let has = |group| {
            (of.meta.methods.iter().enumerate())
                .any(|(n, m)| m.groups.contains(&group) && decision.granted.contains(n))
        };
        if (has(SEARCH) && !role.may_search) || (has(PLACE) && !role.may_place) {
            return Err(refused());
        }
        Ok(decision)
    }
}

// ---- The clock ------------------------------------------------------------

/// The node's count, as a time.
#[derive(Clone, Debug)]
struct Watch<K> {
    kernel: K,
    timing: Timing,
}

impl<K: Kernel> Watch<K> {
    fn time(&self) -> Time {
        Time(self.timing.nanoseconds(self.kernel.now()))
    }

    /// Since the node began to count.
    fn now(&self) -> Duration {
        Duration::from_nanos(self.time().0)
    }
}

/// What a call sees of the clock and of its caller.
struct Seen<'a, K, N> {
    watch: &'a Watch<K>,
    node: &'a N,
    question: Duration,
}

impl<K: Kernel, N: Node> Look for Seen<'_, K, N> {
    fn now(&self) -> Duration {
        self.watch.now()
    }

    fn deadline(&self) -> Option<Duration> {
        let count = self.watch.kernel.served_deadline()?;
        Some(Duration::from_nanos(self.watch.timing.nanoseconds(count)))
    }

    fn begins(&self, piece: Piece) {
        self.node.begins(piece);
    }

    fn question(&self) -> Duration {
        self.question
    }
}

// ---- The date -------------------------------------------------------------

/// The last date, and when to ask again.
#[derive(Clone, Copy, Debug, Default)]
struct Dated {
    /// The date, and the time by the node's count from before it was asked for.
    last: Option<(Moment, Duration)>,
    due: Duration,
}

impl Dated {
    /// The latest that it can be now.
    fn now(&self, now: Duration) -> Option<Moment> {
        let (date, at) = self.last?;
        let passed = now.saturating_sub(at);
        if passed > DATE_KEPT {
            return None;
        }
        Some(later(date, passed.saturating_add(passed / DRIFT)))
    }

    fn got(&mut self, date: Option<Moment>, before: Duration, now: Duration) {
        // An old date that is still good stays, if there is no new one.
        if let Some(date) = date {
            self.last = Some((date, before));
        }
        self.due = now.saturating_add(if date.is_some() { DATE } else { DATE_AGAIN });
    }
}

/// A date so much later, and never an earlier one.
fn later(date: Moment, by: Duration) -> Moment {
    let nanos = date.nanos.saturating_add(by.subsec_nanos());
    let seconds = by.as_secs() + u64::from(nanos / 1_000_000_000);
    Moment {
        seconds: date.seconds.saturating_add_unsigned(seconds),
        nanos: nanos % 1_000_000_000,
    }
}

// ---- The policies ---------------------------------------------------------

/// How far the rules of a tree are made.
#[expect(clippy::large_enum_variant, reason = "a server has one")]
#[derive(Default)]
enum Made {
    /// Nothing is there. The schema is next.
    #[default]
    Nothing,
    /// The schema alone. The static policies are next.
    Schema(Schemas),
    /// Some of the static policies.
    Some(Schemas, Building),
    /// All.
    Whole(Rules),
    /// Something can't be read.
    Stopped(Stopped),
}

/// The rules, and what they were made from.
#[derive(Default)]
struct Policies {
    made: Made,
    /// The tree that these are compared with.
    root: Option<Hash>,
    /// None if they couldn't even be listed.
    fragments: Option<Sources>,
    statics: Option<Sources>,
}

/// The tree in memory isn't what it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Damaged;

/// What a tree has of a kind.
fn listed(sources: Result<Sources, Stopped>) -> Result<Option<Sources>, Damaged> {
    match sources {
        Ok(sources) => Ok(Some(sources)),
        Err(Stopped::Damaged) => Err(Damaged),
        Err(_) => Ok(None),
    }
}

impl Policies {
    /// Compares what is there with the newest tree, and drops at once what isn't
    /// that tree's. Old and new ones are never in memory together.
    fn follow(&mut self, newest: Option<&Newest<'_>>) -> Result<(), Damaged> {
        let Some(tree) = newest else {
            // What is half made would keep callers from hearing that the tree
            // is too old.
            if !matches!(self.made, Made::Whole(_) | Made::Stopped(_)) {
                *self = Self::default();
            }
            return Ok(());
        };
        if self.root == Some(tree.root) {
            return Ok(());
        }
        let fragments = listed(Schemas::sources(tree.records))?;
        let statics = listed(Statics::sources(tree.records))?;
        let same_schema = fragments.is_some() && fragments == self.fragments;
        let same_statics = statics.is_some() && statics == self.statics;
        if !(same_schema && same_statics) {
            self.made = match core::mem::take(&mut self.made) {
                Made::Schema(schemas) | Made::Some(schemas, _) if same_schema => {
                    Made::Schema(schemas)
                }
                Made::Whole(rules) if same_schema => Made::Schema(rules.into_schemas()),
                _ => Made::Nothing,
            };
        }
        self.root = Some(tree.root);
        self.fragments = fragments;
        self.statics = statics;
        Ok(())
    }

    /// Whether there is more to read.
    fn is_reading(&self) -> bool {
        matches!(
            self.made,
            Made::Nothing | Made::Schema(_) | Made::Some(_, _)
        )
    }

    /// Reads the next text, or the whole schema.
    fn read(&mut self, tree: &Newest<'_>) -> Result<(), Damaged> {
        let step = |schemas, building: Building| {
            Ok(match building.step(tree.records)? {
                Step::More(building) => Made::Some(schemas, building),
                Step::Whole(statics) => Made::Whole(Rules::new(schemas, statics)),
            })
        };
        let made = match core::mem::take(&mut self.made) {
            Made::Nothing => Schemas::whole(tree.records).map(Made::Schema),
            Made::Schema(schemas) => {
                Building::begin(tree.records).and_then(|building| step(schemas, building))
            }
            Made::Some(schemas, building) => step(schemas, building),
            done => Ok(done),
        };
        match made {
            Ok(made) => self.made = made,
            Err(Stopped::Damaged) => return Err(Damaged),
            // From the beginning. It can't be: the tree is the one that was
            // compared last.
            Err(Stopped::Changed) => *self = Self::default(),
            Err(why) => self.made = Made::Stopped(why),
        }
        Ok(())
    }
}

// ---- The server -----------------------------------------------------------

/// Why it serves no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// The machine was restored or resumed since the process drew its key, or
    /// nobody can say. **The process has to end.**
    Restored,
    /// The tree in memory isn't what it was. **The process has to end.**
    Damaged,
    /// What `aspis-session` stopped with.
    Stopped(Stop),
}

/// How it stands with the policies, for the program's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State<'s> {
    /// There is no tree to read them from.
    Waiting,
    /// They are being read, and nobody gets an answer.
    Reading,
    /// They are there.
    Ready,
    /// One can't be read, and **every question is denied** until the tree has
    /// others. It names a record of the tree at most.
    Stopped(&'s Stopped),
}

/// What it did, for a log. **They are numbers, and say of no request what it
/// was or what became of it.**
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// All calls but the root server's.
    pub calls: u64,
    /// Those whose caller had used up its account.
    pub over_account: u64,
    /// Those that came while the policies were read.
    pub while_reading: u64,
    /// Those that got `tree_too_stale`.
    pub stale: u64,
    /// Those that got `bad_request`.
    pub bad: u64,
    /// Of these, the ones over a limit, in time as well. Also those whose
    /// permit had ended before it could go out.
    pub over_limit: u64,
    /// Questions that were decided. A batch has several, and a search has one
    /// for each of its places. A call that is denied since a policy can't be
    /// read counts as one.
    pub questions: u64,
    /// Those that were denied.
    pub denials: u64,
    /// How often all policies were read.
    pub readings: u64,
    /// The longest call, without its way here and back.
    pub longest_call: Duration,
    /// The longest step of its own work.
    pub longest_step: Duration,
}

/// The policy decision point: what [`aspis_session::Server`] calls, and the
/// server's own work.
pub struct Pdp<'r, K, N, T, M> {
    /// Around all that the rest does.
    life: Life<M>,
    rest: Rest<'r, K, N, T>,
    ended: Option<Ended>,
}

impl<'r, K: Kernel, N: Node, T: Trees, M: Machine> Pdp<'r, K, N, T, M> {
    /// With nothing read yet. `timing` is that of the server's caller, and
    /// `life` began when the process drew the key of its hash maps. `points` is
    /// a new eventcount of the server's own.
    pub fn new(
        kernel: K,
        timing: Timing,
        node: N,
        trees: T,
        life: Life<M>,
        roles: Roles<'r>,
        points: Points,
    ) -> Self {
        let rest = Rest {
            watch: Watch { kernel, timing },
            node,
            trees,
            roles,
            parents: Told::default(),
            teller: Teller::new(points),
            policies: Policies::default(),
            date: Dated::default(),
            accounts: Accounts::default(),
            last: Task::Tree,
            newer: Newer::default(),
            counts: Counts::default(),
            question: QUESTION,
        };
        Self {
            life,
            rest,
            ended: None,
        }
    }

    /// Serves until something ends it.
    pub fn run<
        U: Authorizer,
        const G: usize,
        const A: usize,
        const B: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
    >(
        &mut self,
        server: &mut Server<'_, K, U, G, A, B, S, CELLS, MARKS>,
        buf: &mut [u8],
    ) -> Ended {
        loop {
            if let Some(ended) = self.round(server, buf) {
                return ended;
            }
        }
    }

    /// One message, if there is one before something else is due, and then one
    /// step of the server's own work. `buf` is as for [`Server::turn`].
    pub fn round<
        U: Authorizer,
        const G: usize,
        const A: usize,
        const B: usize,
        const S: usize,
        const CELLS: usize,
        const MARKS: usize,
    >(
        &mut self,
        server: &mut Server<'_, K, U, G, A, B, S, CELLS, MARKS>,
        buf: &mut [u8],
    ) -> Option<Ended> {
        if self.ended.is_some() {
            return self.ended;
        }
        let until = self.rest.due();
        match server.turn_until(self, buf, Some(until)) {
            Turn::Message | Turn::TimedOut => {}
            Turn::Advance(_) => self.rest.trees.changed(),
            Turn::Stop(stop) => return Some(Ended::Stopped(stop)),
        }
        // A call may have been the last.
        if self.ended.is_none() {
            let done = self.life.answer(|| self.rest.work());
            self.ended = match done {
                Ok(Ok(())) => None,
                Ok(Err(Damaged)) => Some(Ended::Damaged),
                Err(Restored) => Some(Ended::Restored),
            };
        }
        self.ended
    }

    /// How it stands with the policies.
    pub fn state(&self) -> State<'_> {
        let policies = &self.rest.policies;
        match &policies.made {
            Made::Whole(_) => State::Ready,
            Made::Stopped(why) => State::Stopped(why),
            _ if policies.root.is_none() => State::Waiting,
            _ => State::Reading,
        }
    }

    /// What it did so far.
    pub fn counts(&self) -> Counts {
        self.rest.counts
    }

    /// The node's copy of the tree.
    pub fn trees(&self) -> &T {
        &self.rest.trees
    }

    /// Which directory is in which, to put some in that no manager told of. **No
    /// role that ships may fill it so far,** so an object that has a parent is
    /// denied. A test build has the folders of its realm in it.
    pub fn parents_mut(&mut self) -> &mut Table {
        self.rest.parents.table_mut()
    }

    /// How long one question alone may take. **It is [`QUESTION`],** but in the
    /// boot test of the largest one ([`Look::question`]).
    pub fn question_mut(&mut self) -> &mut Duration {
        &mut self.rest.question
    }

    /// Answers a question of a caller with this role, or says why not. **Nothing
    /// is answered on another machine than the one that the key was drawn on.**
    fn answer(
        &mut self,
        payer: u16,
        role: Option<&Role<'_>>,
        method: Method,
        request: &str,
    ) -> Result<String, Failed> {
        self.does(|rest| rest.decide(payer, role, method, request))
    }

    /// Does something for a caller.
    fn does<R>(
        &mut self,
        does: impl FnOnce(&mut Rest<'r, K, N, T>) -> Result<R, Failed>,
    ) -> Result<R, Failed> {
        let answer = self.life.answer(|| does(&mut self.rest));
        match &answer {
            Err(Restored) => self.ended = Some(Ended::Restored),
            Ok(Err(Failed::Damaged)) => self.ended = Some(Ended::Damaged),
            Ok(_) => {}
        }
        answer.unwrap_or(Err(Failed::Restored))
    }
}

/// All of it that needs no thought of a restore.
struct Rest<'r, K, N, T> {
    watch: Watch<K>,
    node: N,
    trees: T,
    roles: Roles<'r>,
    /// What the managers of directories say.
    parents: Told,
    teller: Teller,
    policies: Policies,
    date: Dated,
    /// What callers used, each by the number of its grant's account.
    accounts: Accounts,
    /// The task that had the last turn.
    last: Task,
    /// Who asked for a newer tree.
    newer: Newer,
    counts: Counts,
    /// [`Pdp::question_mut`] says who changes it.
    question: Duration,
}

impl<K: Kernel, N: Node, T: Trees> Rest<'_, K, N, T> {
    // ---- Its own work ----------------------------------------------------

    /// When the wait for a message ends, by the node's count.
    fn due(&self) -> u64 {
        let now = self.watch.time();
        let at = if self.has_to_read(now) {
            now
        } else {
            let tree = match self.trees.next(now) {
                Next::Now => now,
                Next::At(at) => at,
            };
            tree.min(Time(nanos(self.date.due)))
        };
        self.watch.timing.counts(at.0)
    }

    fn has_to_read(&self, now: Time) -> bool {
        self.trees
            .newest(now)
            .is_ok_and(|tree| self.policies.is_reading() || self.policies.root != Some(tree.root))
    }

    fn is_due(&self, task: Task, now: Time) -> bool {
        match task {
            Task::Read => self.has_to_read(now),
            Task::Date => now.0 >= nanos(self.date.due),
            Task::Tree => match self.trees.next(now) {
                Next::Now => true,
                Next::At(at) => at <= now,
            },
        }
    }

    /// One step, if anything is due.
    fn work(&mut self) -> Result<(), Damaged> {
        let began = self.watch.now();
        self.follow()?;
        self.step()?;
        // Old policies are gone before the next call.
        self.follow()?;
        let newest = self.trees.newest(self.watch.time());
        let root = newest.ok().map(|tree| tree.root);
        (self.teller).tell(&self.watch.kernel, root, self.parents.moves());
        let took = self.watch.now().saturating_sub(began);
        self.counts.longest_step = self.counts.longest_step.max(took);
        Ok(())
    }

    fn step(&mut self) -> Result<(), Damaged> {
        let now = self.watch.time();
        // From the one after the last.
        let after = TASKS.iter().cycle().skip_while(|t| **t != self.last);
        let next = after.skip(1).take(TASKS.len());
        let Some(&task) = next.into_iter().find(|t| self.is_due(**t, now)) else {
            return Ok(());
        };
        self.last = task;
        self.node.works(task);
        match task {
            Task::Read => {
                if let Ok(tree) = self.trees.newest(now) {
                    self.policies.read(&tree)?;
                    let is_whole = matches!(self.policies.made, Made::Whole(_));
                    self.counts.readings += u64::from(is_whole);
                }
            }
            Task::Date => {
                let before = self.watch.now();
                let date = self.node.date();
                self.date.got(date, before, self.watch.now());
            }
            Task::Tree => self.trees.step(now),
        }
        Ok(())
    }

    fn follow(&mut self) -> Result<(), Damaged> {
        let newest = self.trees.newest(self.watch.time());
        self.policies.follow(newest.as_ref().ok())
    }

    // ---- A call ----------------------------------------------------------

    /// What is refused before the request is read.
    fn refuses(&mut self, payer: u16, decides: bool) -> Result<(), Failed> {
        let now = self.watch.now();
        self.accounts
            .look(payer, now)
            .map_err(Failed::OverAccount)?;
        if !decides {
            return Ok(());
        }
        if matches!(self.policies.made, Made::Schema(_) | Made::Some(_, _)) {
            return Err(Failed::Reading);
        }
        let newest = self.trees.newest(self.watch.time());
        let tree = newest.map_err(Failed::Stale)?;
        // Nothing is begun yet, or this tree wasn't there after the last step.
        if self.policies.is_reading() || self.policies.root != Some(tree.root) {
            return Err(Failed::Reading);
        }
        Ok(())
    }

    fn decide(
        &mut self,
        payer: u16,
        role: Option<&Role<'_>>,
        method: Method,
        request: &str,
    ) -> Result<String, Failed> {
        // No bind opened such a session.
        let role = role.ok_or(Failed::NoRole)?;
        let tree = self.trees.newest(self.watch.time());
        let tree = tree.map_err(Failed::Stale)?;
        let look = Seen {
            watch: &self.watch,
            node: &self.node,
            question: self.question,
        };
        let epoch = tree.epoch;
        let at = At {
            records: tree.records,
            epoch: tree.epoch,
            parents: self.parents.table(),
            date: self.date.now(self.watch.now()),
            role,
            look: &look,
        };
        let (answer, decided) = match &mut self.policies.made {
            Made::Whole(rules) => {
                let answer = rules.call(method, &at, request);
                (answer, rules.take_decisions())
            }
            Made::Stopped(_) => {
                let answer = deny(&at, method, request);
                let n = u64::from(answer.is_ok());
                let all = Decisions {
                    all: n,
                    denied: n,
                    ends: None,
                };
                (answer, all)
            }
            _ => return Err(Failed::Reading),
        };
        self.counts.questions += decided.all;
        self.counts.denials += decided.denied;
        let answer = answer.map_err(|end| match end {
            End::Bad(fault) => Failed::Bad(fault),
            End::Stale(least) => Failed::Stale(self.look_for_newer(payer, least, epoch)),
            End::Damaged => Failed::Damaged,
        })?;
        self.still_holds(&decided)?;
        Ok(answer)
    }

    /// A call can take seconds. **The tree may have got too old meanwhile, and
    /// what a permit rests on may have ended.** Asked again, the caller gets the
    /// denial, or the permit by something else.
    fn still_holds(&self, decided: &Decisions) -> Result<(), Failed> {
        let now = self.watch.time();
        self.trees.newest(now).map_err(Failed::Stale)?;
        let date = self.date.now(self.watch.now());
        let has_ended = |end| date.is_none_or(|date| date >= end);
        if decided.ends.is_some_and(has_ended) {
            return Err(Failed::Bad(Fault::Limit));
        }
        Ok(())
    }

    // ---- What a manager follows --------------------------------------------

    /// The tree that is decided from: its epoch, its root, its age, and the age
    /// from which on it is too old.
    fn now_newest(&self) -> Result<(NonZeroU64, Hash, u64, u64), Failed> {
        let now = self.watch.time();
        let tree = self.trees.newest(now).map_err(Failed::Stale)?;
        let staleness = nanos(Duration::from_secs(tree.staleness_s.into()));
        Ok((tree.epoch, tree.root, now.since(tree.confirmed), staleness))
    }

    fn fates(&mut self, payer: u16, asked: &fates::Request<'_>) -> Result<Fates, Failed> {
        let tree = self.trees.newest(self.watch.time());
        let tree = tree.map_err(Failed::Stale)?;
        let has = tree.epoch;
        if let Some(least) = NonZeroU64::new(asked.since).filter(|least| *least > has) {
            return Err(Failed::Stale(self.look_for_newer(payer, least, has)));
        }
        let mut each = Vec::with_capacity(asked.paths.len());
        for octets in asked.paths.iter() {
            let mut path = [0; Path::LEN];
            path.iter_mut()
                .zip(octets.iter())
                .for_each(|(to, o)| *to = o);
            let path = Path::from_octets(path).ok_or(Failed::Bad(Fault::Shape))?;
            let fate = fate(tree.records, tree.history, &path, asked.since);
            each.push(fate.map_err(|_| Failed::Damaged)?);
        }
        Ok(Fates {
            epoch: has,
            rules: tree.history.rules_changed(asked.since),
            each,
        })
    }

    fn realm(&self) -> Result<Realm, Failed> {
        let tree = self.trees.newest(self.watch.time());
        let tree = tree.map_err(Failed::Stale)?;
        let realm = crate::follow::realm(tree.records, tree.epoch);
        // The replica uses no tree without the realm's record.
        (realm.ok().flatten()).ok_or(Failed::Damaged)
    }

    /// A caller has seen a newer tree than this node has.
    fn look_for_newer(&mut self, payer: u16, least: NonZeroU64, has: NonZeroU64) -> Stale {
        let (looks, again) = self.newer.asks(payer, least, has, self.watch.now());
        if looks {
            self.trees.changed();
        }
        let now = self.watch.time();
        let again = Next::At(Time(nanos(again)));
        self.trees.next(now).min(again).stale(now)
    }

    fn count(&mut self, failed: &Failed) {
        let counts = &mut self.counts;
        match failed {
            Failed::OverAccount(_) => counts.over_account += 1,
            Failed::Reading => counts.while_reading += 1,
            Failed::Stale(_) => counts.stale += 1,
            Failed::Bad(fault) => {
                counts.bad += 1;
                counts.over_limit += u64::from(*fault == Fault::Limit);
            }
            Failed::NotPlaced(_) | Failed::NoRole | Failed::Restored | Failed::Damaged => {}
        }
    }
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// What became of the paths that a caller asked about.
struct Fates {
    epoch: NonZeroU64,
    rules: bool,
    each: Vec<types::Fate>,
}

/// Why a call has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failed {
    /// Its caller waits this long.
    OverAccount(Duration),
    Reading,
    Stale(Stale),
    Bad(Fault),
    NotPlaced(NotPlaced),
    /// Its session has no role of the table's.
    NoRole,
    /// The server is at its end.
    Restored,
    Damaged,
}

impl Failed {
    /// What the caller hears.
    fn said<'a>(self) -> Fail<'a, Error<'a>> {
        let unknown_ = Unknown::default();
        match self {
            Self::OverAccount(_) | Self::Reading => {
                let after = match self {
                    Self::OverAccount(after) => after,
                    _ => READING,
                };
                Fail::rpc(RpcError::Overloaded(detail::Overloaded { unknown_ })).after(nanos(after))
            }
            Self::Stale(stale) => {
                let after = Duration::from_millis(stale.retry_after_ms.into());
                Fail::rpc(RpcError::TreeTooStale(detail::TreeTooStale { unknown_ }))
                    .after(nanos(after))
            }
            Self::Bad(fault) => {
                let fault = match fault {
                    Fault::Syntax => types::Fault::SYNTAX,
                    Fault::Shape => types::Fault::SHAPE,
                    Fault::Limit => types::Fault::LIMIT,
                };
                Fail::app(Error::BadRequest(BadRequest { fault, unknown_ }))
            }
            Self::NotPlaced(why) => {
                let why = match why {
                    NotPlaced::NotYours => types::Unplaced::NOT_YOURS,
                    NotPlaced::Full => types::Unplaced::FULL,
                    NotPlaced::Circle => types::Unplaced::CIRCLE,
                    NotPlaced::TooDeep => types::Unplaced::TOO_DEEP,
                };
                Fail::app(Error::NotPlaced(Unplaced { why, unknown_ }))
            }
            Self::NoRole | Self::Restored | Self::Damaged => {
                Fail::rpc(RpcError::Internal(detail::Internal { unknown_ }))
            }
        }
    }
}

/// One call that wasn't refused so far.
struct Call<'a, 'r, K, N, T, M> {
    pdp: &'a mut Pdp<'r, K, N, T, M>,
    /// The number of its caller's account.
    payer: u16,
    role: Option<&'r Role<'r>>,
    /// The answer, which the reply borrows.
    text: String,
}

impl<K: Kernel, N: Node, T: Trees, M: Machine> Call<'_, '_, K, N, T, M> {
    fn ask(&mut self, method: Method, request: &str) -> Result<Str<'_>, Fail<'_, Error<'_>>> {
        match self.pdp.answer(self.payer, self.role, method, request) {
            Ok(text) => {
                self.text = text;
                Ok(Str::Borrowed(&self.text))
            }
            Err(failed) => Err(self.fails(failed)),
        }
    }

    fn fails<'f>(&mut self, failed: Failed) -> Fail<'f, Error<'f>> {
        self.pdp.rest.count(&failed);
        failed.said()
    }

    /// Does something else than deciding.
    fn does<'f, R>(
        &mut self,
        does: impl FnOnce(&mut Rest<'_, K, N, T>, u16) -> Result<R, Failed>,
    ) -> Result<R, Fail<'f, Error<'f>>> {
        let payer = self.payer;
        let done = self.pdp.does(|rest| does(rest, payer));
        done.map_err(|failed| self.fails(failed))
    }

    /// Takes the caller's word about directories.
    fn takes<'f>(
        &mut self,
        says: impl FnOnce(&mut Told, &Role<'_>) -> Result<(), NotPlaced>,
    ) -> Result<(), Fail<'f, Error<'f>>> {
        let role = self.role;
        self.does(|rest, _| {
            // No bind opened such a session.
            let role = role.ok_or(Failed::NoRole)?;
            says(&mut rest.parents, role).map_err(Failed::NotPlaced)
        })
    }
}

/// The methods of `aspis.pdp/1`. The first four differ in their types alone.
macro_rules! methods {
    ($($name:ident: $method:ident),*) => {
        impl<K: Kernel, N: Node, T: Trees, M: Machine> pdp::Server for Call<'_, '_, K, N, T, M> {
            type Cap = CSlot;
            $(
                fn $name<'a>(
                    &'a mut self,
                    _: &Ctx<'a, CSlot>,
                    req: $name::Request<'a>,
                ) -> Result<$name::Reply<'a>, Fail<'a, Error<'a>>> {
                    let answer = self.ask(Method::$method, &req.request)?;
                    Ok($name::Reply { answer, unknown_: Unknown::default() })
                }
            )*

            fn wait_points<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                _: wait_points::Request<'a>,
            ) -> Result<wait_points::Reply<'a, CapArg<'a, CSlot>>, Fail<'a, Error<'a>>> {
                Ok(wait_points::Reply {
                    changed: CapArg::Share(self.pdp.rest.teller.to_read()),
                    unknown_: Unknown::default(),
                })
            }

            fn newest<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                _: newest::Request<'a>,
            ) -> Result<newest::Reply<'a>, Fail<'a, Error<'a>>> {
                let (epoch, root, age, staleness) = self.does(|rest, _| rest.now_newest())?;
                Ok(newest::Reply {
                    epoch: epoch.get(),
                    root: Array(Seq::Owned(root.octets().to_vec())),
                    age,
                    staleness,
                    moves: self.pdp.rest.parents.moves(),
                    unknown_: Unknown::default(),
                })
            }

            fn fates<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                req: fates::Request<'a>,
            ) -> Result<fates::Reply<'a>, Fail<'a, Error<'a>>> {
                let fates = self.does(|rest, payer| rest.fates(payer, &req))?;
                Ok(fates::Reply {
                    epoch: fates.epoch.get(),
                    rules: fates.rules,
                    fates: Seq::Owned(fates.each),
                    unknown_: Unknown::default(),
                })
            }

            fn realm<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                _: realm::Request<'a>,
            ) -> Result<realm::Reply<'a>, Fail<'a, Error<'a>>> {
                let realm = self.does(|rest, _| rest.realm())?;
                Ok(realm::Reply {
                    epoch: realm.epoch.get(),
                    domain: Str::Owned(realm.domain),
                    keys: Seq::Owned(realm.keys),
                    unknown_: Unknown::default(),
                })
            }

            fn begin_again<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                _: begin_again::Request<'a>,
            ) -> Result<begin_again::Reply<'a>, Fail<'a, Error<'a>>> {
                self.takes(Told::begin)?;
                Ok(begin_again::Reply { unknown_: Unknown::default() })
            }

            fn place<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                req: place::Request<'a>,
            ) -> Result<place::Reply<'a>, Fail<'a, Error<'a>>> {
                let directory = Directory {
                    kind: &req.kind,
                    parent: req.parent.map(ObjectId::from_octets),
                };
                let id = ObjectId::from_octets(req.directory);
                self.takes(|told, role| told.place(role, id, &directory))?;
                Ok(place::Reply { unknown_: Unknown::default() })
            }

            fn remove<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                req: remove::Request<'a>,
            ) -> Result<remove::Reply<'a>, Fail<'a, Error<'a>>> {
                let id = ObjectId::from_octets(req.directory);
                self.takes(|told, role| told.remove(role, &id))?;
                Ok(remove::Reply { unknown_: Unknown::default() })
            }

            fn done<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                _: done::Request<'a>,
            ) -> Result<done::Reply<'a>, Fail<'a, Error<'a>>> {
                self.takes(Told::done)?;
                Ok(done::Reply { unknown_: Unknown::default() })
            }
        }
    };
}

methods!(
    evaluate: Evaluate,
    evaluations: Evaluations,
    search_subject: SearchSubject,
    search_action: SearchAction
);

/// The server presents one object, a node's policy decision point, which has no
/// ID.
struct Itself;

impl Objects for Itself {
    fn resolve(&self, object: Option<&[u8; 32]>) -> Option<Object> {
        object.is_none().then_some(Object::Unnamed)
    }
}

impl<K: Kernel, N: Node, T: Trees, M: Machine> Service<CSlot> for Pdp<'_, K, N, T, M> {
    fn objects(&self) -> &dyn Objects {
        &Itself
    }

    fn dispatch(
        &mut self,
        host: &mut dyn Host<CSlot>,
        served: u8,
        req: Request<'_, CSlot>,
        resp: &mut dyn Responder<Cap = CSlot>,
    ) {
        if served == LIFECYCLE {
            return lifecycle::dispatch(&mut Idle, req, resp);
        }
        let began = self.rest.watch.now();
        let session = host.session();
        let (payer, role) = (session.payer.number(), session.role);
        self.rest.counts.calls += 1;
        // One that the interface doesn't have is refused by its dispatcher.
        let method = pdp::META.methods.iter().find(|m| m.number == req.method);
        let decides = method.is_none_or(|m| {
            let others = [FOLLOW, PLACE];
            !m.groups.iter().any(|group| others.contains(group))
        });
        let refused = self.rest.refuses(payer, decides);
        match &refused {
            Ok(()) => {
                let role = self.rest.roles.get(role);
                let mut call = Call {
                    pdp: self,
                    payer,
                    role,
                    text: String::new(),
                };
                pdp::dispatch(&mut call, req, resp);
            }
            Err(failed) => {
                self.rest.count(failed);
                fail(resp, failed.said());
            }
        }
        let rest = &mut self.rest;
        let took = rest.watch.now().saturating_sub(began);
        rest.counts.longest_call = rest.counts.longest_call.max(took);
        // One that is over isn't charged for hearing so.
        if !matches!(refused, Err(Failed::OverAccount(_))) {
            rest.accounts.uses(payer, took);
        }
    }
}

/// It has no streams.
impl<K, N, T, M> Source for Pdp<'_, K, N, T, M> {
    fn pull(&mut self, _: u64, _: u64, _: &mut BatchWriter<'_>) -> Pulled {
        Pulled::Batch
    }

    fn ended(&mut self, _: u64) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn at(seconds: i64, nanos: u32) -> Moment {
        Moment { seconds, nanos }
    }

    /// It goes on with the count from before it was asked for, and a little
    /// faster.
    #[test]
    fn a_date() {
        let mut date = Dated::default();
        assert_eq!(date.now(S), None);
        date.got(Some(at(-1, 900_000_000)), 10 * S, 11 * S);
        assert_eq!(date.due, 11 * S + DATE);
        assert_eq!(date.now(10 * S), Some(at(-1, 900_000_000)));
        // A second that the call took, and 100 microseconds.
        assert_eq!(date.now(11 * S), Some(at(0, 900_100_000)));
        assert_eq!(date.now(10 * S + DATE_KEPT), Some(at(29, 903_000_000)));
        // One that didn't come takes nothing away.
        date.got(None, 20 * S, 21 * S);
        assert_eq!(date.due, 21 * S + DATE_AGAIN);
        assert!(date.now(10 * S + DATE_KEPT).is_some());
        assert_eq!(date.now(10 * S + DATE_KEPT + S / 1_000), None);
        assert_eq!(later(at(i64::MAX, 0), 2 * S).seconds, i64::MAX);
    }
}
