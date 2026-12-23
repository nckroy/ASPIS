// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Step 1, what is there, then the wait for public time servers, and step 2,
//! the questions. **None of them changes anything.**

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;

use aspis_interfaces::aspis::{
    authz::v1::types as authz,
    keys::{manage::v1::types as manage, v1::types as keys},
};
use aspis_object_id::{ObjectId, Uuid};
use aspis_x509::RealmDomain;

use super::{
    cx::Cx,
    end::{Awaited, Moment, Service, Stop, hexadecimal, waits_for},
};
use crate::{
    disk::{Area, Body, DiskError},
    questions::{self, Fate, KeyState, Look, Outcome, Plan, Question, Row, Said, Standing},
    world::{AuthzStatus, KeyStatus, Network, Point, Shown, World},
};

/// What the key service said that it waits for.
pub(super) type Waits = keys::WaitsFor;

/// The octets of facts in one line of the log.
const FACTS_IN_LINE: usize = 64;

/// What step 1 found.
pub(super) struct Looked {
    pub node: Uuid,
    pub former: Option<Uuid>,
    pub bound: Option<RealmDomain>,
    pub authz: AuthzStatus,
    pub standing: Standing,
    pub rows: Vec<Row>,
    pub trusted: bool,
    pub root_file: Option<[u8; 32]>,
    pub recovery_key: Option<[u8; 32]>,
    pub answers: Option<Body>,
    /// What the network has said, once somebody waited for it.
    pub said: Said,
}

/// Step 1.
pub(super) fn look<W: World>(cx: &mut Cx<'_, W>) -> Result<Looked, Stop> {
    let until = cx.until(cx.limits.start)?;
    let mut told = None;
    let found = cx.wait(Point::Keys, until, |cx| {
        let status = cx.key_status()?;
        goes_on(cx, &status, &mut told)?;
        let is_ready = status.phase == manage::Phase::SERVING;
        Ok(status.node.filter(|_| is_ready).map(|node| (node, status)))
    })?;
    let (node, status) = found.ok_or_else(|| late(Awaited::Node, told))?;
    let authz = cx.wait(Point::Authz, until, |cx| {
        let status = cx.authz_status()?;
        Ok((status.phase != authz::Phase::STARTING).then_some(status))
    })?;
    let authz = authz.ok_or(Stop::Late(Awaited::Authz))?;
    let standing = standing(&authz)?;
    let rows = cx.rows()?;
    for row in &rows {
        if row.fate() == Fate::Stays && row.state == KeyState::UNKNOWN {
            cx.log(format_args!(
                "row {} of the key table is of a later version, and stays as it is",
                row.row
            ));
        }
    }
    let trusted = cx.clock()?.trusted;
    let root_file = cx.digest(Area::RootFile)?;
    let recovery_key = cx.digest(Area::RecoveryKey)?;
    let answers = match cx.read(Area::Answers)? {
        Ok(answers) => answers,
        Err(DiskError::Disk(_)) => return Err(Stop::Silent(Service::Disk)),
        Err(error) => return Err(Stop::Answers(error)),
    };
    Ok(Looked {
        node,
        former: status.former,
        bound: status.realm,
        authz,
        standing,
        rows,
        trusted,
        root_file,
        recovery_key,
        answers,
        said: Said::NotAsked,
    })
}

/// What the authorization service's phase says of a realm. **"No realm" is
/// said by one phase alone,** and nothing else is taken for it.
fn standing(status: &AuthzStatus) -> Result<Standing, Stop> {
    match (status.phase, status.realm) {
        (authz::Phase::NO_REALM, _) => Ok(Standing::NoRealm),
        (authz::Phase::UNKNOWN, _) => Ok(Standing::NotKnown),
        (authz::Phase::SERVING | authz::Phase::UNSIGNED, Some(realm)) => Ok(Standing::Realm(realm)),
        (authz::Phase::RESTORED, realm) => Err(Stop::Restored(realm)),
        (authz::Phase::DAMAGED, _) => Err(Stop::Damaged),
        (phase, _) => Err(Stop::Phase(phase.0)),
    }
}

/// Stops if the key service doesn't go on, and logs what it waits for each
/// time that this is something else.
pub(super) fn goes_on<W: World>(
    cx: &mut Cx<'_, W>,
    status: &KeyStatus,
    told: &mut Option<Waits>,
) -> Result<(), Stop> {
    let is_over = matches!(
        status.phase,
        manage::Phase::STOPPING | manage::Phase::FAILED
    );
    if is_over {
        return Err(Stop::KeysStopped(status.problem));
    }
    if status.waits_for != *told {
        *told = status.waits_for;
        if let Some(what) = status.waits_for {
            let what = waits_for(what);
            cx.log(format_args!("the key service waits for {what}"));
        }
    }
    Ok(())
}

/// The end of a wait for the key service.
pub(super) fn late(what: Awaited, told: Option<Waits>) -> Stop {
    told.map_or(Stop::Late(what), |waits| Stop::KeysLate(what, waits))
}

/// Whether public time servers vouch for the clock: they gave the last
/// confirmation, no person gave one, and it is stored.
pub(super) fn servers_vouch(clock: &Shown) -> bool {
    clock.confirmed > 0
        && clock.by_person == 0
        && clock.durable == clock.confirmed
        && clock.trusted
        && clock.trust_stored
        && clock.problem.is_none()
}

/// The wait for public time servers, for a node whose clock nobody has
/// vouched for. What they say spares a person question 3, or stands beside
/// it.
pub(super) fn network<W: World>(cx: &mut Cx<'_, W>, looked: &mut Looked) -> Result<(), Stop> {
    let until = cx.until(cx.limits.network)?;
    let mut last = Network::Absent;
    let found = cx.wait(Point::Time, until, |cx| {
        let clock = cx.clock()?;
        last = clock.network;
        looked.trusted = clock.trusted;
        if servers_vouch(&clock) {
            return Ok(Some(clock.time));
        }
        // None of these changes by itself. In any other state a time may
        // still come.
        let is_over = matches!(
            clock.network,
            Network::Off | Network::Disagree | Network::Refused
        );
        Ok((is_over || clock.by_person > 0).then_some(None))
    })?;
    looked.said = match found.flatten() {
        Some(time) => {
            cx.log(format_args!(
                "public time servers vouched for the clock, which says {}",
                Moment(time)
            ));
            Said::Vouches
        }
        None => Said::Only(last),
    };
    Ok(())
}

/// Step 2. It gives the plan, or the questions that are open, which are in
/// the log then.
pub(super) fn ask<W: World>(cx: &mut Cx<'_, W>, looked: &Looked) -> Result<Outcome, Stop> {
    let look = Look {
        node: looked.node,
        former: looked.former,
        standing: looked.standing,
        bound: looked.bound.clone(),
        trusted: looked.trusted,
        rows: &looked.rows,
        root_file: looked.root_file,
        recovery_key: looked.recovery_key,
        said: looked.said,
    };
    let answers = looked.answers.as_ref().and_then(Body::as_answers);
    let outcome = questions::ask(&look, answers.as_ref()).map_err(Stop::Questions)?;
    match &outcome {
        Outcome::Open(open) => {
            for question in open {
                show(cx, question);
            }
        }
        Outcome::Ready(Plan::Found(founding)) => {
            cx.log(format_args!(
                "the realm will be called {} for good, and its first administrator is {}",
                founding.domain, founding.administrator
            ));
        }
        Outcome::Ready(Plan::Crl(_)) => {}
    }
    Ok(outcome)
}

/// Logs a question in words, and its facts as an answer must repeat them.
fn show<W: World>(cx: &mut Cx<'_, W>, question: &Question) {
    for line in question.to_string().lines() {
        cx.log(format_args!("{line}"));
    }
    let number = question.number as u8;
    let count = question.facts.chunks(FACTS_IN_LINE).count();
    for (n, part) in (1..).zip(question.facts.chunks(FACTS_IN_LINE)) {
        let part = Hexadecimal(part);
        cx.log(format_args!(
            "question {number} facts {n} of {count}: {part}"
        ));
    }
}

struct Hexadecimal<'a>(&'a [u8]);

impl fmt::Display for Hexadecimal<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hexadecimal(f, self.0)
    }
}

/// One line for a realm that the results are about and that this node doesn't
/// have. A forgotten passphrase leaves that, or a disk that somebody set
/// back.
pub(super) fn results_of_no_realm<W: World>(
    cx: &mut Cx<'_, W>,
    looked: &Looked,
) -> Result<(), Stop> {
    // Results that can't be read say nothing of any realm.
    let Ok(Some(body)) = cx.read(Area::Results)? else {
        return Ok(());
    };
    if let Some(results) = body.as_results() {
        let (realm, node) = (
            ObjectId::from_octets(results.realm),
            ObjectId::from_octets(results.node),
        );
        let who = if node.authority() == looked.node {
            format!("this node, {node}")
        } else {
            format!("the node {node}, which this one isn't")
        };
        // Anybody may have written the name, so it is logged only if it is
        // one.
        let name = match RealmDomain::parse(&results.domain) {
            Ok(name) => format!("called {name}"),
            Err(_) => String::from("with a name that can't be"),
        };
        cx.log(format_args!(
            "the ceremony's disk has the results of the realm {realm}, {name}, founded by {who}. \
             This node's disk has no such realm now"
        ));
    }
    Ok(())
}
