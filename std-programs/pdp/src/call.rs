// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The four methods of `aspis.pdp/1`: a request's text goes in, and an answer's
//! comes out (ADR 0085, rules 6 to 8; ADR 0092, proposed, rules 7 and 12).
//!
//! **An answer is whole, or there is none.** A search has pages, and each says
//! where the next one goes on.
//!
//! [`deny`] is for a realm whose policies can't be read: every question gets a
//! denial, and it isn't an error.

use core::ops::{Bound, ControlFlow};

use aspis_authzen::{Semantic, value::Value};
use aspis_crypto::hash::Sha3_256;
use aspis_object_id::ObjectId;
use aspis_policy::{
    may_ask,
    records::Place,
    request::{self, Fault, Question},
};
use aspis_policy_load::tree::{name_of, path_of};
use aspis_tree::{
    Hash, Path, Prefix,
    key::Key,
    record::{Entry, check},
};

use crate::{
    answer::{self, TooLong},
    cost::{BATCH, PAGE, PAGE_PLACES, QUESTION, SEARCHED},
    decide::{At, Decided, End, Stop},
    look::{Piece, Turn},
    rules::Rules,
};

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::End(End::Bad(fault))
    }
}

impl From<TooLong> for Stop {
    fn from(_: TooLong) -> Self {
        Self::End(End::Bad(Fault::Limit))
    }
}

/// Refuses a caller that has seen a newer tree.
fn is_new_enough(at: &At<'_>, context: &request::Context) -> Result<(), Stop> {
    match context.min_epoch {
        Some(least) if at.epoch < least => Err(Stop::End(End::Stale(least))),
        _ => Ok(()),
    }
}

/// A method of `aspis.pdp/1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// One decision.
    Evaluate,
    /// Several about one principal.
    Evaluations,
    /// A page of principals.
    SearchSubject,
    /// A page of actions.
    SearchAction,
}

/// Denies whatever is asked, since nothing says what isn't forbidden. A request
/// that can't be read is refused all the same, and so is a caller that has seen
/// a newer tree.
pub fn deny(at: &At<'_>, method: Method, request: &str) -> Result<String, End> {
    Ok(denied(at, method, request)?)
}

fn denied(at: &At<'_>, method: Method, request: &str) -> Result<String, Stop> {
    let turn = Turn::new(at.look, QUESTION);
    turn.begin(Piece::Read)?;
    let answer = match method {
        Method::Evaluate => {
            is_new_enough(at, &request::evaluate(request)?.context)?;
            answer::decision(&Decided::Denied, at.epoch)?
        }
        Method::Evaluations => {
            let read = request::evaluations(request)?;
            is_new_enough(at, &read.context)?;
            let answers = match read.semantic {
                Semantic::DenyOnFirstDeny => 1,
                Semantic::ExecuteAll | Semantic::PermitOnFirstPermit => read.questions.len(),
            };
            answer::decisions(&vec![Decided::Denied; answers], at.epoch)?
        }
        Method::SearchSubject => {
            is_new_enough(at, &request::search_subject(request)?.context)?;
            answer::subjects(&[], None)?
        }
        Method::SearchAction => {
            is_new_enough(at, &request::search_action(request)?.context)?;
            answer::actions(&[], None)?
        }
    };
    turn.look()?;
    Ok(answer)
}

impl Rules {
    /// What this method answers.
    pub fn call(&mut self, method: Method, at: &At<'_>, request: &str) -> Result<String, End> {
        match method {
            Method::Evaluate => self.evaluate(at, request),
            Method::Evaluations => self.evaluations(at, request),
            Method::SearchSubject => self.search_subject(at, request),
            Method::SearchAction => self.search_action(at, request),
        }
    }

    /// One decision.
    pub fn evaluate(&mut self, at: &At<'_>, request: &str) -> Result<String, End> {
        Ok(self.one(at, request)?)
    }

    fn one(&mut self, at: &At<'_>, request: &str) -> Result<String, Stop> {
        let turn = Turn::new(at.look, at.look.question());
        turn.begin(Piece::Read)?;
        let read = request::evaluate(request)?;
        is_new_enough(at, &read.context)?;
        let decided = self.decide(at, &turn, &read.subject, &read.context, &read.question)?;
        let answer = answer::decision(&decided, at.epoch)?;
        turn.look()?;
        Ok(answer)
    }

    /// Several decisions about one principal, in the order of the questions. The
    /// answer that ends a batch early is its last.
    pub fn evaluations(&mut self, at: &At<'_>, request: &str) -> Result<String, End> {
        Ok(self.batch(at, request)?)
    }

    fn batch(&mut self, at: &At<'_>, request: &str) -> Result<String, Stop> {
        let mut turn = Turn::new(at.look, QUESTION);
        turn.begin(Piece::Read)?;
        let read = request::evaluations(request)?;
        is_new_enough(at, &read.context)?;
        if read.questions.len() > 1 {
            turn.may_take(BATCH);
        }
        let mut all = Vec::with_capacity(read.questions.len());
        for question in &read.questions {
            let decided = self.decide(at, &turn, &read.subject, &read.context, question)?;
            let ends = match read.semantic {
                Semantic::ExecuteAll => false,
                Semantic::DenyOnFirstDeny => decided == Decided::Denied,
                Semantic::PermitOnFirstPermit => decided != Decided::Denied,
            };
            all.push(decided);
            if ends {
                break;
            }
        }
        let answer = answer::decisions(&all, at.epoch)?;
        turn.look()?;
        Ok(answer)
    }

    /// Who may do this? It goes through the principals of the tree in the order
    /// of their paths and asks about each one. That is slow, and right for every
    /// policy.
    pub fn search_subject(&mut self, at: &At<'_>, request: &str) -> Result<String, End> {
        Ok(self.subjects(at, request)?)
    }

    fn subjects(&mut self, at: &At<'_>, request: &str) -> Result<String, Stop> {
        let turn = Turn::new(at.look, QUESTION);
        turn.begin(Piece::Read)?;
        let read = request::search_subject(request)?;
        is_new_enough(at, &read.context)?;
        let tag = tag("search_subject", request)?;
        let mut page = Page::new(&turn);
        let mut reached = match &read.page {
            None => None,
            Some(token) => Some(principals_path(place_of(token, &tag)?)?),
        };
        let question = &read.question;
        if at.role.manages(&question.resource.object.kind).is_none() {
            return Ok(answer::subjects(&[], None)?);
        }
        // Else a realm without principals would hide it.
        self.are_declared(&question.resource.object.kind, Some(&question.action))?;

        let mut found = Vec::new();
        let goes_on = 'page: loop {
            if page.is_over() {
                break true;
            }
            if let Err(over) = turn.begin(Piece::Search) {
                page.may_end(over.into())?;
                break true;
            }
            let some = some_principals(at, reached, &question.action)?;
            for (path, id) in some.may_ask {
                if page.is_over() {
                    break 'page true;
                }
                let decided = self.decide(at, &turn, &id, &read.context, question);
                match page.takes(decided)? {
                    Taken::Permitted => found.push(id),
                    Taken::Denied => {}
                    Taken::Not => break 'page true,
                }
                reached = Some(path);
            }
            if some.is_all {
                break false;
            }
            // Each time further on, so it ends with the tree.
            page.moved = true;
            reached = some.last;
        };
        let next = reached
            .filter(|_| goes_on)
            .map(|path| token(&tag, &name_of(&path)));
        Ok(answer::subjects(&found, next.as_deref())?)
    }

    /// What may the subject do with this? It asks about each action that the
    /// schema lets the object's type have, in the order of their names.
    pub fn search_action(&mut self, at: &At<'_>, request: &str) -> Result<String, End> {
        Ok(self.actions(at, request)?)
    }

    fn actions(&mut self, at: &At<'_>, request: &str) -> Result<String, Stop> {
        let turn = Turn::new(at.look, QUESTION);
        turn.begin(Piece::Read)?;
        let read = request::search_action(request)?;
        is_new_enough(at, &read.context)?;
        let tag = tag("search_action", request)?;
        let mut page = Page::new(&turn);
        let after = match &read.page {
            None => Bound::Unbounded,
            Some(token) => Bound::Excluded(place_of(token, &tag)?),
        };
        let kind = &*read.resource.object.kind;
        if at.role.manages(kind).is_none() {
            return Ok(answer::actions(&[], None)?);
        }
        self.are_declared(kind, None)?;
        let of = self.schemas.object_type(kind);
        let all: Vec<_> = of
            .into_iter()
            .flat_map(|of| of.actions.range::<str, _>((after, Bound::Unbounded)))
            .cloned()
            .collect();

        let mut found = Vec::new();
        let mut reached = None;
        let mut question = Question {
            action: String::new(),
            resource: read.resource.clone(),
        };
        let mut next = None;
        for action in &all {
            if page.is_over() {
                next = reached;
                break;
            }
            question.action = action.to_string();
            let decided = self.decide(at, &turn, &read.subject, &read.context, &question);
            match page.takes(decided)? {
                Taken::Permitted => found.push(&**action),
                Taken::Denied => {}
                Taken::Not => {
                    next = reached;
                    break;
                }
            }
            reached = Some(&**action);
        }
        let next = next.map(|name| token(&tag, name));
        Ok(answer::actions(&found, next.as_deref())?)
    }

    /// Whether the schema has the type and the action.
    fn are_declared(&self, kind: &str, action: Option<&str>) -> Result<(), Fault> {
        let has = self.schemas.object_type(kind).is_some()
            && action.is_none_or(|action| self.schemas.action(action).is_some());
        if has { Ok(()) } else { Err(Fault::Shape) }
    }
}

/// How far a page of a search got.
struct Page<'t> {
    turn: &'t Turn<'t>,
    /// Places that were decided about.
    places: usize,
    /// Whether the next page would begin further on than this one.
    moved: bool,
}

/// What became of a place.
enum Taken {
    Permitted,
    Denied,
    /// The time was up while it was looked at. The next page begins with it.
    Not,
}

impl<'t> Page<'t> {
    fn new(turn: &'t Turn<'t>) -> Self {
        Self {
            turn,
            places: 0,
            moved: false,
        }
    }

    /// Looked at before each place: whether the page ends with what it has.
    fn is_over(&self) -> bool {
        self.places >= PAGE_PLACES || self.moved && self.turn.has_taken(PAGE)
    }

    /// The time for the whole call is up. A page that got anywhere ends there.
    fn may_end(&self, why: Stop) -> Result<(), Stop> {
        if why == Stop::Over && self.moved {
            Ok(())
        } else {
            Err(why)
        }
    }

    /// Takes the decision about a place. **One that is over a bound isn't
    /// permitted,** and doesn't end the search: else one principal in too many
    /// groups would end every search.
    fn takes(&mut self, decided: Result<Decided, Stop>) -> Result<Taken, Stop> {
        let taken = match decided {
            Ok(Decided::Permitted(_)) => Taken::Permitted,
            Ok(Decided::Denied) | Err(Stop::End(End::Bad(Fault::Limit))) => Taken::Denied,
            Err(why) => {
                self.may_end(why)?;
                return Ok(Taken::Not);
            }
        };
        self.places += 1;
        self.moved = true;
        Ok(taken)
    }
}

/// Some principals of a tree, in the order of their paths.
struct Candidates {
    /// Those that may ask for the action at all.
    may_ask: Vec<(Path, ObjectId)>,
    /// The last path that was read, or where it began.
    last: Option<Path>,
    /// Whether there are no more.
    is_all: bool,
}

/// Reads at most [`SEARCHED`] records after this path. Groups are among them.
fn some_principals(at: &At<'_>, after: Option<Path>, action: &str) -> Result<Candidates, Stop> {
    let damaged = Stop::End(End::Damaged);
    let mut some = Candidates {
        may_ask: Vec::new(),
        last: after,
        is_all: true,
    };
    let mut read = 0;
    let under = Prefix::new(&first(), 8).ok_or(damaged)?;
    let walked = at.records.walk(under, after, &mut |place| {
        let Place::Record { path, octets } = place else {
            return ControlFlow::Continue(());
        };
        if read == SEARCHED {
            some.is_all = false;
            return ControlFlow::Break(());
        }
        read += 1;
        some.last = Some(path);
        if let Ok(Entry::Principal(p)) = check(&path, octets)
            && may_ask(p.state, p.kind, action)
        {
            some.may_ask
                .push((path, ObjectId::from_octets(p.principal)));
        }
        ControlFlow::Continue(())
    });
    walked.map_err(|_| damaged)?;
    Ok(some)
}

/// A path among those of principals and groups.
fn first() -> Path {
    Key::Principal(ObjectId::from_octets([0; 32])).path()
}

/// The path in a page's token. One of another tree isn't a place.
fn principals_path(place: &str) -> Result<Path, Fault> {
    let path = path_of(place).ok_or(Fault::Shape)?;
    if path.as_octets()[0] != first().as_octets()[0] {
        return Err(Fault::Shape);
    }
    Ok(path)
}

/// Which request a page is of: a hash over its method and its members, but for
/// `page`, each as it is written. **It isn't secret.** A token that somebody
/// made up only begins elsewhere.
fn tag(method: &str, request: &str) -> Result<String, Fault> {
    let mut hash = Sha3_256::new();
    let mut add = |text: &str| {
        hash.update(&(text.len() as u64).to_be_bytes());
        hash.update(text.as_bytes());
    };
    add("aspis.pdp/1");
    add(method);
    for (name, value) in Value::of(request).object().ok_or(Fault::Shape)? {
        let name: String = name.chars().collect();
        if name != "page" {
            add(&name);
            add(value.as_str());
        }
    }
    Ok(Hash::from_octets(hash.finalize()).to_string())
}

/// A token: the request's tag, and the place that was reached.
fn token(tag: &str, place: &str) -> String {
    format!("{tag}{place}")
}

/// The place in a token, if it is one of this request.
fn place_of<'t>(token: &'t str, tag: &str) -> Result<&'t str, Fault> {
    token.strip_prefix(tag).ok_or(Fault::Shape)
}
