// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A run of the ceremony: from what is on the node to a realm, or to the
//! questions that a person must answer first.
//!
//! [`Run::step`] does one step at a time, and its program is a loop around
//! it. The steps are [`Step`]'s:
//!
//! 1. Look at what is there. A realm's results are written again if they are
//!    missing. Then the run may wait for public time servers.
//! 2. Ask. **Every question comes before anything is changed.**
//! 3. Confirm the time, and wait until it is stored.
//! 4. Clear up what a person agreed to.
//! 5. Make the IDs and four keys.
//! 6. Sign the certificates and the first revocation list (CRL).
//! 7. Save the root key, read it back, compare and erase it. The emergency
//!    secret goes with it (ADR 0098, rule 3).
//! 8. Certify the node. The same write gives it the emergency public key.
//! 9. Hand the realm in. **Before that there is no realm, and after it there
//!    is a whole one.**
//! 10. Check what was signed, and write the results.
//!
//! **What a step makes is a value that a later one takes.** So the realm
//! can't be handed in without the proof that its root key was saved and
//! erased, and no key can be destroyed without a person's answers.
//!
//! **A run can stop anywhere.** The next one starts from the beginning, finds
//! what the last one left, and asks before it touches it. There is no state
//! of a run on any disk.
//!
//! Every wait has a limit ([`Limits`]), and the run has one of its own.

mod clear;
mod clock;
mod commit;
mod crl;
mod cx;
mod end;
mod keys;
mod limits;
mod look;
mod save;
mod sign;
mod standing;
mod tell;

use alloc::boxed::Box;

use aspis_object_id::ObjectId;
use aspis_x509::{Certificate, Crl, EnterpriseNumber, fingerprint::Fingerprint};

pub use end::{Awaited, End, Known, Saved, Service, Step, Stop};
pub use limits::Limits;

use crate::{
    certificates::Keys,
    genesis::{self, Genesis, Material},
    numbers,
    questions::{self, Founding, Outcome, Plan, Vouched},
    types,
    world::{Time, World},
};
use clock::Confirmed;
use commit::Halt;
use cx::Cx;
use keys::Made;
use look::Looked;
use save::Erased;
use sign::Signed;
use standing::Standing;
use tell::{Objects, Papers, Results};

/// What the program decides, and not a person.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    /// The enterprise number that the realm's policies stand under (ADR 0083,
    /// rule 9).
    pub number: EnterpriseNumber,
    /// How long to wait.
    pub limits: Limits,
    /// Whether to wait for public time servers before a person is asked for
    /// the time.
    pub network_time: bool,
}

impl Settings {
    /// The usual ones.
    pub const fn new(number: EnterpriseNumber) -> Self {
        Self {
            number,
            limits: Limits::USUAL,
            network_time: false,
        }
    }
}

/// What [`Run::step`] gives.
#[derive(Clone, PartialEq, Debug)]
pub enum Next {
    /// The run isn't over.
    Go,
    /// It is, and this is how.
    Over(End),
}

/// A run.
pub struct Run<W: World> {
    world: W,
    settings: Settings,
    deadline: Time,
    /// What comes next.
    state: State,
}

/// The founding so far: what each step has added.
struct Founded<T> {
    looked: Box<Looked>,
    founding: Box<Founding>,
    confirmed: Confirmed,
    made: Box<T>,
}

impl<T> Founded<T> {
    /// The same with what the next step made.
    fn with<U>(self, f: impl FnOnce(T) -> U) -> Founded<U> {
        Founded {
            looked: self.looked,
            founding: self.founding,
            confirmed: self.confirmed,
            made: Box::new(f(*self.made)),
        }
    }
}

/// What the realm is made of, once its root key is erased.
struct Ready {
    made: Made,
    signed: Signed,
    erased: Erased,
}

/// A realm that is stored.
struct Stored {
    genesis: Genesis,
    objects: Objects,
    signed: Signed,
}

/// A session with a new CRL so far.
struct Renewal<T> {
    looked: Box<Looked>,
    confirmed: Confirmed,
    standing: Box<Standing>,
    made: T,
}

/// A step to do, with what it needs.
enum State {
    Look,
    Ask(Box<Looked>),
    Clock(Box<Looked>, Plan),
    Clear(Founded<()>),
    Keys(Founded<()>),
    Sign(Founded<(Made, Keys)>),
    Save(Founded<(Made, Signed)>),
    Node(Founded<Ready>),
    Commit(Founded<(Ready, Certificate)>),
    Tell(Box<Stored>),
    Open(Box<Looked>, ObjectId, Confirmed),
    Renew(Renewal<()>),
    SetCrl(Renewal<(Crl, u64)>),
    TellCrl(Renewal<(Crl, u64)>),
    Over(End),
}

impl State {
    fn step(&self) -> Option<Step> {
        Some(match self {
            Self::Look => Step::Look,
            Self::Ask(_) => Step::Ask,
            Self::Clock(..) => Step::Clock,
            Self::Clear(_) => Step::Clear,
            Self::Keys(_) | Self::Open(..) => Step::Keys,
            Self::Sign(_) | Self::Renew(_) => Step::Sign,
            Self::Save(_) => Step::Save,
            Self::Node(_) => Step::Node,
            Self::Commit(_) | Self::SetCrl(_) => Step::Commit,
            Self::Tell(_) | Self::TellCrl(_) => Step::Tell,
            Self::Over(_) => return None,
        })
    }

    /// What is known of a realm before this step.
    fn known(&self) -> Known {
        match self {
            Self::Tell(stored) => Known::There(stored.objects.realm),
            Self::Open(_, realm, _) => Known::There(*realm),
            Self::Renew(Renewal { standing, .. })
            | Self::SetCrl(Renewal { standing, .. })
            | Self::TellCrl(Renewal { standing, .. }) => Known::There(standing.realm),
            Self::Ask(looked) | Self::Clock(looked, _) => match looked.standing {
                questions::Standing::Realm(realm) => Known::There(realm),
                _ => Known::NotMade,
            },
            _ => Known::NotMade,
        }
    }
}

impl<W: World> Run<W> {
    /// A run that begins now.
    pub fn new(mut world: W, settings: Settings) -> Self {
        let deadline = world.now().after(settings.limits.run);
        Self {
            world,
            settings,
            deadline,
            state: State::Look,
        }
    }

    /// The world, for its program.
    pub fn world(&mut self) -> &mut W {
        &mut self.world
    }

    /// Does the next step. Once the run is over, it says how again, and does
    /// nothing.
    ///
    /// At its end the root key's session is closed, whatever has happened. So
    /// a root key never outlives its run.
    pub fn step(&mut self) -> Next {
        let state = core::mem::replace(&mut self.state, State::Look);
        let state = match state {
            State::Over(end) => State::Over(end),
            state => {
                let end = self.go(state);
                if let State::Over(end) = &end {
                    self.world.leave();
                    self.world.line(&alloc::format!("ceremony: {end}."));
                }
                end
            }
        };
        let next = match &state {
            State::Over(end) => Next::Over(end.clone()),
            _ => Next::Go,
        };
        self.state = state;
        next
    }

    fn go(&mut self, state: State) -> State {
        let (step, known) = (state.step().unwrap_or(Step::Look), state.known());
        let mut cx = Cx {
            w: &mut self.world,
            limits: &self.settings.limits,
            number: self.settings.number,
            deadline: self.deadline,
        };
        cx.log(format_args!("{step}"));
        let done = next(&mut cx, state, self.settings.network_time);
        self.deadline = cx.deadline;
        done.unwrap_or_else(|halt| {
            State::Over(End::Stopped {
                step,
                realm: halt.realm.unwrap_or(known),
                why: halt.why,
            })
        })
    }
}

/// Why the run stops here. Without a realm, what was known before holds.
struct Halted {
    why: Stop,
    realm: Option<Known>,
}

impl From<Stop> for Halted {
    fn from(why: Stop) -> Self {
        Self { why, realm: None }
    }
}

impl From<Halt> for Halted {
    fn from(halt: Halt) -> Self {
        Self {
            why: halt.why,
            realm: Some(halt.realm),
        }
    }
}

/// Does one step, and gives the next.
fn next<W: World>(cx: &mut Cx<'_, W>, state: State, network_time: bool) -> Result<State, Halted> {
    Ok(match state {
        State::Look => {
            let mut looked = look::look(cx)?;
            if let questions::Standing::Realm(realm) = looked.standing {
                let there = |why| Halted {
                    why,
                    realm: Some(Known::There(realm)),
                };
                let Some(newest) = standing::newest(cx, &looked).map_err(there)? else {
                    return Ok(State::Over(End::Unsigned { realm }));
                };
                standing::results(cx, &looked, &realm, newest).map_err(there)?;
            } else {
                look::results_of_no_realm(cx, &looked)?;
            }
            if network_time {
                look::network(cx, &mut looked)?;
            }
            State::Ask(Box::new(looked))
        }
        State::Ask(looked) => match look::ask(cx, &looked)? {
            Outcome::Ready(plan) => State::Clock(looked, plan),
            Outcome::Open(questions) => State::Over(match looked.standing {
                questions::Standing::Realm(realm) => End::Stands { realm, questions },
                _ => End::Open(questions),
            }),
        },
        State::Clock(looked, plan) => {
            let time: &Vouched = match &plan {
                Plan::Found(founding) => &founding.time,
                Plan::Crl(time) => time,
            };
            let confirmed = clock::confirm(cx, &looked, time)?;
            match (plan, looked.standing) {
                (Plan::Crl(_), questions::Standing::Realm(realm)) => {
                    State::Open(looked, realm, confirmed)
                }
                (Plan::Crl(_), _) => return Err(Stop::OtherRealm(None).into()),
                (Plan::Found(founding), _) => State::Clear(Founded {
                    looked,
                    founding: Box::new(founding),
                    confirmed,
                    made: Box::new(()),
                }),
            }
        }
        State::Clear(so_far) => {
            clear::clear(cx, &so_far.looked, &so_far.founding)?;
            State::Keys(so_far)
        }
        State::Keys(so_far) => {
            let made = keys::make(cx, so_far.looked.node)?;
            State::Sign(so_far.with(|()| made))
        }
        State::Sign(so_far) => {
            // The one answer to question 5 is the number of this run's
            // settings.
            let types::PolicyNumber::Documentation = so_far.founding.number;
            let Founded {
                looked,
                founding,
                confirmed,
                made,
            } = so_far;
            let (made, keys) = *made;
            let signed = sign::sign(cx, &founding.domain, cx.number, &made, keys)?;
            State::Save(Founded {
                looked,
                founding,
                confirmed,
                made: Box::new((made, signed)),
            })
        }
        State::Save(so_far) => {
            let emergency = so_far.made.0.emergency;
            let erased = save::save(cx, &so_far.looked, emergency)?;
            State::Node(so_far.with(|(made, signed)| Ready {
                made,
                signed,
                erased,
            }))
        }
        State::Node(so_far) => {
            let (ready, domain) = (&so_far.made, &so_far.founding.domain);
            let node = sign::node(cx, &ready.signed, domain, &ready.erased)?;
            State::Commit(so_far.with(|ready| (ready, node)))
        }
        State::Commit(so_far) => State::Tell(Box::new(commit(cx, so_far)?)),
        State::Tell(stored) => State::Over(tell(cx, &stored)?),
        State::Open(looked, realm, confirmed) => {
            let standing = Box::new(standing::read(cx, &realm)?);
            crl::open(cx, &standing)?;
            State::Renew(Renewal {
                looked,
                confirmed,
                standing,
                made: (),
            })
        }
        State::Renew(so_far) => {
            let status = standing::status(cx, &so_far.standing.realm)?;
            let now = cx.unix_time()?;
            let number = numbers::next(&[status.crl_number], status.epoch, Some(now), None);
            let crl = crl::sign(cx, &so_far.standing, number)?;
            State::SetCrl(Renewal {
                looked: so_far.looked,
                confirmed: so_far.confirmed,
                standing: so_far.standing,
                made: (crl, number),
            })
        }
        State::SetCrl(so_far) => {
            so_far.confirmed.check(cx)?;
            let (crl, number) = &so_far.made;
            commit::set_crl(cx, crl.as_der(), *number)?;
            cx.log(format_args!("the new revocation list is stored"));
            State::TellCrl(so_far)
        }
        State::TellCrl(so_far) => {
            let realm = so_far.standing.realm;
            let number = so_far.made.1;
            let Some(newest) = commit::signed(cx)? else {
                return Ok(State::Over(End::Unsigned { realm }));
            };
            standing::write(cx, &so_far.looked, &realm, newest)?;
            State::Over(End::Renewed { realm, number })
        }
        State::Over(end) => State::Over(end),
    })
}

/// Step 9.
fn commit<W: World>(
    cx: &mut Cx<'_, W>,
    so_far: Founded<(Ready, Certificate)>,
) -> Result<Stored, Halted> {
    let (ready, node) = *so_far.made;
    let (ids, signed) = (&ready.made.ids, ready.signed);
    let genesis = genesis::build(&Material {
        domain: &so_far.founding.domain,
        ids,
        administrator_name: &so_far.founding.administrator,
        genesis_key: signed.realm.keys().genesis(),
        root: &signed.root,
        rpc_ca: &signed.rpc_ca,
        https_ca: &signed.https_ca,
        tree: &signed.tree,
        node: &node,
        crl: &signed.crl,
        rpc_request: &signed.rpc_request,
        https_request: &signed.https_request,
        emergency_key: &ready.made.emergency_key,
    })
    .map_err(Stop::Tree)?;
    commit::ready(
        cx,
        &so_far.looked,
        &so_far.confirmed,
        &ready.made.stored,
        &ready.erased,
    )?;
    let actor = &ids.administrator;
    commit::found(cx, &ids.realm, &genesis, actor, &ready.erased)?;
    cx.log(format_args!("the realm {} exists", ids.realm));
    Ok(Stored {
        genesis,
        objects: Objects {
            realm: ids.realm,
            node: ids.node,
            administrator: Some(ids.administrator),
            administrators: Some(ids.administrators),
            service: Some(ids.service),
        },
        signed,
    })
}

/// Step 10. The realm exists, whatever is found here.
fn tell<W: World>(cx: &mut Cx<'_, W>, stored: &Stored) -> Result<End, Stop> {
    let realm = stored.objects.realm;
    let signed = &stored.signed;
    let Some(newest) = commit::signed(cx)? else {
        return Ok(End::Unsigned { realm });
    };
    let root = newest.root.unwrap_or_default();
    let now = cx.unix_time()?;
    let papers = Papers {
        anchor: &signed.anchor,
        tree: &signed.tree,
        crl: &signed.crl,
    };
    let verified = papers.verify(&root, &realm, cx.number, Some(now))?;
    let body = verified.body();
    let is_ours = tell::top(&stored.genesis) == Some(body.contents().tree)
        && body.epoch().get() == 1
        && body.previous().is_none();
    if !is_ours {
        return Err(Stop::OtherRoot);
    }
    let fingerprint = Fingerprint::of(&signed.anchor);
    tell::write(
        cx,
        &Results {
            kind: types::SessionKind::Found,
            objects: stored.objects,
            domain: signed.realm.domain(),
            fingerprint,
            epoch: 1,
            crl_number: newest.crl_number,
            root: &root,
            files: &stored.genesis.files,
            octets: &stored.genesis.octets,
        },
    )?;
    Ok(End::Founded { realm, fingerprint })
}
