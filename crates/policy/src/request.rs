// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The strict reader of what a manager asks: the requests of `aspis.pdp/1`,
//! which are AuthZEN's in ASPIS's profile (ADR 0085, rules 6 and 7).
//!
//! It takes everything that `aspis-authzen` writes, with members in any order
//! and with whitespace. It checks a text whole, in time that grows with its
//! length, before any memory of the policy engine's is used.
//!
//! **What it refuses, and what it passes over:**
//!
//! - A member that AuthZEN defines, and that ASPIS can't honor where it
//!   stands, is refused with [`Fault::Shape`]. A question of a batch with a
//!   `subject` or a `context` of its own is one, and so is an `action` or a
//!   `resource` for a whole batch. Passing them over would answer another
//!   question than the one that was asked.
//! - In `context`, everything that it doesn't know is refused, but for
//!   `epoch` and `action_scopes`, which are the policy decision point's to
//!   work out. It ignores what a caller says of them (ADR 0085, rule 9).
//! - Elsewhere a member that AuthZEN doesn't define is passed over, as its
//!   section 10.1.1 asks.
//!
//! An object's attributes stay pieces of the text, and so does whether its
//! type and the action exist: the schema says that, in `aspis-policy-load`.

use alloc::{string::String, vec::Vec};
use core::{fmt, num::NonZeroU64};

use aspis_authzen::{
    Channel, MAX_EVALUATIONS, MAX_PAGE_TOKEN, MAX_PARENTS, MAX_SCOPES, MAX_STRING, MAX_TEXT,
    MAX_VALUES, PRINCIPAL, Semantic, Text,
    value::{Members, Value},
};
use aspis_object_id::ObjectId;
use idl_rt::{
    json::is_i_json,
    names::{ActionTarget, MAX_ACTION_REF, MAX_NAME, is_member_name, is_name, parse_action_ref},
};

use crate::limits::ATTRIBUTE_LEVELS;

/// What is wrong with a request: the faults of `aspis.pdp/1`'s `bad_request`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// It isn't one I-JSON value (RFC 7493), or a name comes twice in one
    /// object, or an object has more members than a reader takes.
    Syntax,
    /// A member is missing, isn't of its type or stands where it can't be
    /// honored, or a value that ASPIS names isn't one.
    Shape,
    /// It is over a limit.
    Limit,
}

/// The claims of the token that a session was bound with. The manager
/// verified them.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
    /// Who issued it.
    pub iss: String,
    /// Its scopes.
    pub scopes: Vec<String>,
    /// When it expires, in seconds since 1970.
    pub exp: i64,
    /// How its holder was authenticated.
    pub acr: Option<String>,
    /// When its holder was authenticated.
    pub auth_time: Option<i64>,
}

/// Its claims are the holder's own business, so they never reach a log.
impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// What a request's `context.aspis` says.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Context {
    /// The token's claims, if there was one.
    pub token: Option<Token>,
    /// Where the session comes from.
    pub channel: Channel,
    /// The oldest tree that the caller takes an answer from.
    pub min_epoch: Option<NonZeroU64>,
}

/// An object, or an entity that an attribute names.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Named {
    /// Its object type's name. Whether there is such a type, the schema says.
    pub kind: String,
    /// Its ID.
    pub id: ObjectId,
}

/// An attribute of an object, as it stands in the request.
#[derive(Clone, Debug)]
pub struct Attribute<'t> {
    /// Its name.
    pub name: String,
    /// Its value, which nests at most
    /// [`ATTRIBUTE_LEVELS`](crate::limits::ATTRIBUTE_LEVELS) deep.
    pub value: Value<'t>,
}

/// The object that is asked about, as its manager describes it.
#[derive(Clone, Debug)]
pub struct Resource<'t> {
    /// The object.
    pub object: Named,
    /// The objects that it is directly in.
    pub parents: Vec<Named>,
    /// Its attributes. No two have one name.
    pub attributes: Vec<Attribute<'t>>,
}

/// A question: may the subject do this?
#[derive(Clone, Debug)]
pub struct Question<'t> {
    /// The action string of a method, never of a group.
    pub action: String,
    /// The object.
    pub resource: Resource<'t>,
}

/// A request of `evaluate`.
#[derive(Clone, Debug)]
pub struct Evaluate<'t> {
    /// Who asks.
    pub subject: ObjectId,
    /// What the session is.
    pub context: Context,
    /// The question.
    pub question: Question<'t>,
}

/// A request of `evaluations`: 1 to [`MAX_EVALUATIONS`] questions of one
/// principal.
#[derive(Clone, Debug)]
pub struct Evaluations<'t> {
    /// Who asks.
    pub subject: ObjectId,
    /// What the session is.
    pub context: Context,
    /// The questions, which are answered in this order.
    pub questions: Vec<Question<'t>>,
    /// Whether an answer may end the batch. Every question is answered if the
    /// request doesn't say.
    pub semantic: Semantic,
}

/// A request of `search_subject`: who may do this?
#[derive(Clone, Debug)]
pub struct SearchSubject<'t> {
    /// What the session would be.
    pub context: Context,
    /// The question.
    pub question: Question<'t>,
    /// The token of the page before, 1 to [`MAX_PAGE_TOKEN`] octets.
    pub page: Option<String>,
}

/// A request of `search_action`: what may the subject do with this?
#[derive(Clone, Debug)]
pub struct SearchAction<'t> {
    /// Who asks.
    pub subject: ObjectId,
    /// What the session is.
    pub context: Context,
    /// The object.
    pub resource: Resource<'t>,
    /// The token of the page before, 1 to [`MAX_PAGE_TOKEN`] octets.
    pub page: Option<String>,
}

/// Reads a request of `evaluate`.
pub fn evaluate(text: &str) -> Result<Evaluate<'_>, Fault> {
    let top = Top::read(text)?;
    absent([top.evaluations, top.options, top.page])?;
    Ok(Evaluate {
        subject: subject(top.subject)?,
        context: context(top.context)?,
        question: Question {
            action: action(top.action)?,
            resource: resource(top.resource)?,
        },
    })
}

/// Reads a request of `evaluations`.
pub fn evaluations(text: &str) -> Result<Evaluations<'_>, Fault> {
    let top = Top::read(text)?;
    absent([top.action, top.resource, top.page])?;
    let elements = top.evaluations.and_then(Value::array).ok_or(Fault::Shape)?;
    let mut questions = Vec::new();
    for element in elements {
        if questions.len() == MAX_EVALUATIONS {
            return Err(Fault::Limit);
        }
        let own = Top::of(element)?;
        absent([own.subject, own.context, own.evaluations, own.options])?;
        absent([own.page])?;
        questions.push(Question {
            action: action(own.action)?,
            resource: resource(own.resource)?,
        });
    }
    if questions.is_empty() {
        return Err(Fault::Shape);
    }
    Ok(Evaluations {
        subject: subject(top.subject)?,
        context: context(top.context)?,
        questions,
        semantic: top.options.map_or(Ok(Semantic::ExecuteAll), semantic)?,
    })
}

/// Reads a request of `search_subject`.
pub fn search_subject(text: &str) -> Result<SearchSubject<'_>, Fault> {
    let top = Top::read(text)?;
    absent([top.evaluations, top.options])?;
    // The subject is what is searched for.
    if principal(top.subject)?.is_some() {
        return Err(Fault::Shape);
    }
    Ok(SearchSubject {
        context: context(top.context)?,
        question: Question {
            action: action(top.action)?,
            resource: resource(top.resource)?,
        },
        page: top.page.map(page).transpose()?,
    })
}

/// Reads a request of `search_action`.
pub fn search_action(text: &str) -> Result<SearchAction<'_>, Fault> {
    let top = Top::read(text)?;
    absent([top.action, top.evaluations, top.options])?;
    Ok(SearchAction {
        subject: subject(top.subject)?,
        context: context(top.context)?,
        resource: resource(top.resource)?,
        page: top.page.map(page).transpose()?,
    })
}

/// An entity as an attribute has it, `{"type":"...","id":"..."}`, for whoever
/// converts the attributes by the schema.
pub fn named(value: Value<'_>) -> Result<Named, Fault> {
    let (mut kind, mut id) = (None, None);
    for (name, value) in object(value)? {
        if name.is("type") {
            kind = Some(type_name(value)?);
        } else if name.is("id") {
            id = Some(object_id(value)?);
        } else {
            no_member_of(&name, &["properties"])?;
        }
    }
    Ok(Named {
        kind: kind.ok_or(Fault::Shape)?,
        id: id.ok_or(Fault::Shape)?,
    })
}

/// The members that AuthZEN gives a request, or a question of a batch.
#[derive(Clone, Copy, Default)]
struct Top<'t> {
    subject: Option<Value<'t>>,
    action: Option<Value<'t>>,
    resource: Option<Value<'t>>,
    context: Option<Value<'t>>,
    evaluations: Option<Value<'t>>,
    options: Option<Value<'t>>,
    page: Option<Value<'t>>,
}

impl<'t> Top<'t> {
    /// Checks a text whole, and finds its members.
    fn read(text: &'t str) -> Result<Self, Fault> {
        if text.len() > MAX_TEXT {
            return Err(Fault::Limit);
        }
        if !is_i_json(text) {
            return Err(Fault::Syntax);
        }
        // I-JSON has no noncharacter, and no string of ASPIS's holds U+0000
        // (ADR 0062, rule 4).
        if holds_nul(text) {
            return Err(Fault::Shape);
        }
        let whole = Value::of(text);
        let size = whole.size();
        if size.values > MAX_VALUES || size.longest > MAX_STRING {
            return Err(Fault::Limit);
        }
        Self::of(whole)
    }

    fn of(value: Value<'t>) -> Result<Self, Fault> {
        let mut top = Self::default();
        for (name, value) in object(value)? {
            let member = if name.is("subject") {
                &mut top.subject
            } else if name.is("action") {
                &mut top.action
            } else if name.is("resource") {
                &mut top.resource
            } else if name.is("context") {
                &mut top.context
            } else if name.is("evaluations") {
                &mut top.evaluations
            } else if name.is("options") {
                &mut top.options
            } else if name.is("page") {
                &mut top.page
            } else {
                continue;
            };
            *member = Some(value);
        }
        Ok(top)
    }
}

/// Whether a string of a checked text holds U+0000. A control character is
/// written as an escape there, and a backslash is only in a string.
fn holds_nul(text: &str) -> bool {
    let mut rest = text.as_bytes();
    while let Some(at) = rest.iter().position(|&b| b == b'\\') {
        let escape = rest.get(at + 1..).unwrap_or_default();
        if escape.starts_with(b"u0000") {
            return true;
        }
        rest = escape.get(1..).unwrap_or_default();
    }
    false
}

/// Refuses what this method, or this place, can't honor.
fn absent<const N: usize>(members: [Option<Value<'_>>; N]) -> Result<(), Fault> {
    if members.iter().any(Option::is_some) {
        return Err(Fault::Shape);
    }
    Ok(())
}

/// Refuses a member that AuthZEN defines here, and that ASPIS doesn't use.
fn no_member_of(name: &Text<'_>, refused: &[&str]) -> Result<(), Fault> {
    if refused.iter().any(|r| name.is(r)) {
        return Err(Fault::Shape);
    }
    Ok(())
}

fn object(value: Value<'_>) -> Result<Members<'_>, Fault> {
    value.object().ok_or(Fault::Shape)
}

fn string(value: Value<'_>) -> Result<String, Fault> {
    Ok(value.string().ok_or(Fault::Shape)?.chars().collect())
}

/// A name of at most `most` octets.
fn name(value: Value<'_>, most: usize, is: impl FnOnce(&[u8]) -> bool) -> Result<String, Fault> {
    let name = string(value)?;
    if name.len() > most || !is(name.as_bytes()) {
        return Err(Fault::Shape);
    }
    Ok(name)
}

fn type_name(value: Value<'_>) -> Result<String, Fault> {
    name(value, MAX_NAME, is_name)
}

fn object_id(value: Value<'_>) -> Result<ObjectId, Fault> {
    let text: Option<[u8; ObjectId::TEXT_LEN]> = value.string().and_then(|s| s.ascii());
    ObjectId::parse_text(&text.ok_or(Fault::Shape)?).map_err(|_| Fault::Shape)
}

/// A number that Cedar has one for, written as digits.
fn long(value: Value<'_>) -> Result<i64, Fault> {
    let number = value.string().and_then(|s| s.number());
    let number = number.ok_or(Fault::Shape)?;
    i64::try_from(number).map_err(|_| Fault::Shape)
}

/// `{"type":"aspis.principal","id":"..."}`, where the ID may be missing. A
/// caller says no more of a principal: the policy decision point finds out
/// itself (ADR 0019, rule 5).
fn principal(value: Option<Value<'_>>) -> Result<Option<ObjectId>, Fault> {
    let (mut is_principal, mut id) = (false, None);
    for (name, value) in object(value.ok_or(Fault::Shape)?)? {
        if name.is("type") {
            is_principal = value.string().is_some_and(|s| s.is(PRINCIPAL));
        } else if name.is("id") {
            id = Some(object_id(value)?);
        } else {
            no_member_of(&name, &["properties"])?;
        }
    }
    if !is_principal {
        return Err(Fault::Shape);
    }
    Ok(id)
}

fn subject(value: Option<Value<'_>>) -> Result<ObjectId, Fault> {
    principal(value)?.ok_or(Fault::Shape)
}

/// `{"name":"..."}`: the action string of a method.
fn action(value: Option<Value<'_>>) -> Result<String, Fault> {
    let is_method =
        |s: &[u8]| parse_action_ref(s).is_ok_and(|a| matches!(a.target, ActionTarget::Method(_)));
    let mut found = None;
    for (member, value) in object(value.ok_or(Fault::Shape)?)? {
        if member.is("name") {
            found = Some(name(value, MAX_ACTION_REF, is_method)?);
        } else {
            no_member_of(&member, &["properties"])?;
        }
    }
    found.ok_or(Fault::Shape)
}

/// `{"type":"...","id":"...","properties":{...}}`.
fn resource(value: Option<Value<'_>>) -> Result<Resource<'_>, Fault> {
    let (mut kind, mut id) = (None, None);
    let (mut parents, mut attributes) = (Vec::new(), Vec::new());
    for (member, value) in object(value.ok_or(Fault::Shape)?)? {
        if member.is("type") {
            kind = Some(type_name(value)?);
        } else if member.is("id") {
            id = Some(object_id(value)?);
        } else if member.is("properties") {
            for (member, value) in object(value)? {
                // No attribute's name begins with "@" (ADR 0085, rule 6).
                if member.is("@parents") {
                    for parent in value.array().ok_or(Fault::Shape)? {
                        if parents.len() == MAX_PARENTS {
                            return Err(Fault::Limit);
                        }
                        parents.push(named(parent)?);
                    }
                    continue;
                }
                let name: String = member.chars().collect();
                if !is_member_name(name.as_bytes()) {
                    return Err(Fault::Shape);
                }
                if value.size().levels > ATTRIBUTE_LEVELS {
                    return Err(Fault::Limit);
                }
                attributes.push(Attribute { name, value });
            }
        }
    }
    Ok(Resource {
        object: Named {
            kind: kind.ok_or(Fault::Shape)?,
            id: id.ok_or(Fault::Shape)?,
        },
        parents,
        attributes,
    })
}

/// `{"aspis":{...}}`, and nothing beside it.
fn context(value: Option<Value<'_>>) -> Result<Context, Fault> {
    let mut members = object(value.ok_or(Fault::Shape)?)?;
    let (name, aspis) = members.next().ok_or(Fault::Shape)?;
    if !name.is("aspis") || members.next().is_some() {
        return Err(Fault::Shape);
    }
    let (mut token, mut channel, mut node, mut min_epoch) = (None, None, None, None);
    for (name, value) in object(aspis)? {
        if name.is("token") {
            token = Some(claims(value)?);
        } else if name.is("channel") {
            channel = value.string();
        } else if name.is("node") {
            node = Some(object_id(value)?);
        } else if name.is("min_epoch") {
            // An epoch isn't a number of Cedar's, so it may be any but 0.
            let epoch = value.string().and_then(|s| s.number());
            min_epoch = Some(epoch.and_then(NonZeroU64::new).ok_or(Fault::Shape)?);
        } else if !name.is("epoch") && !name.is("action_scopes") {
            return Err(Fault::Shape);
        }
    }
    let channel = match (channel, node) {
        (Some(c), None) if c.is("local") => Channel::Local,
        (Some(c), Some(node)) if c.is("remote") => Channel::Remote(node),
        _ => return Err(Fault::Shape),
    };
    Ok(Context {
        token,
        channel,
        min_epoch,
    })
}

fn claims(value: Value<'_>) -> Result<Token, Fault> {
    let (mut iss, mut scopes, mut exp) = (None, None, None);
    let (mut acr, mut auth_time) = (None, None);
    for (name, value) in object(value)? {
        if name.is("iss") {
            iss = Some(string(value)?);
        } else if name.is("scopes") {
            let mut all = Vec::new();
            for scope in value.array().ok_or(Fault::Shape)? {
                if all.len() == MAX_SCOPES {
                    return Err(Fault::Limit);
                }
                all.push(string(scope)?);
            }
            scopes = Some(all);
        } else if name.is("exp") {
            exp = Some(long(value)?);
        } else if name.is("acr") {
            acr = Some(string(value)?);
        } else if name.is("auth_time") {
            auth_time = Some(long(value)?);
        } else {
            return Err(Fault::Shape);
        }
    }
    Ok(Token {
        iss: iss.ok_or(Fault::Shape)?,
        scopes: scopes.ok_or(Fault::Shape)?,
        exp: exp.ok_or(Fault::Shape)?,
        acr,
        auth_time,
    })
}

/// `{"evaluations_semantic":"..."}`.
fn semantic(options: Value<'_>) -> Result<Semantic, Fault> {
    let mut found = Semantic::ExecuteAll;
    for (name, value) in object(options)? {
        if name.is("evaluations_semantic") {
            let text = value.string().ok_or(Fault::Shape)?;
            found = [
                Semantic::ExecuteAll,
                Semantic::DenyOnFirstDeny,
                Semantic::PermitOnFirstPermit,
            ]
            .into_iter()
            .find(|s| text.is(s.name()))
            .ok_or(Fault::Shape)?;
        }
    }
    Ok(found)
}

/// `{"token":"..."}`. A limit of the caller's own can't be honored, so it is
/// refused.
fn page(value: Value<'_>) -> Result<String, Fault> {
    let mut found = None;
    for (name, value) in object(value)? {
        if name.is("token") {
            found = Some(string(value)?);
        } else {
            no_member_of(&name, &["limit", "properties"])?;
        }
    }
    let token = found.ok_or(Fault::Shape)?;
    match token.len() {
        0 => Err(Fault::Shape),
        1..=MAX_PAGE_TOKEN => Ok(token),
        _ => Err(Fault::Limit),
    }
}
