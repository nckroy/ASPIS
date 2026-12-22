// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The resolver with its calls (ADR 0078, rules 4, 5 and 10): a process's
//! namespace, over `aspis-session`.
//!
//! [`Namespace`] has the prefixes of the startup block's NAMESPACE record. A
//! prefix that has a bind grant is bound when a path first needs it, and its
//! session is kept. One that has a session is used as it is.
//!
//! **One [`Until`] bounds a whole resolution,** its binds and its calls, of
//! which there may be 128. The caller has to give it.
//!
//! **After a call that says to bind again,** as when the name service has
//! started again, the prefix's session is dropped. The call fails, and the
//! caller's next one binds.
//!
//! A `Namespace` has room for the sessions of 8 prefixes, about 28 KiB. That
//! is a ninth of the main thread's default stack, and nearly half of another
//! thread's.

use aspis_interfaces::aspis::directory::v1::{
    self as directory, errors::Error as Refusal, methods, types, types::MemberKind,
};
use aspis_rt::{slots::CSlot, start::Start};
use aspis_session::{Binder, Caller, Kernel, NotBound, Session, Until, Want};
use aspis_startup_block::MAX_PREFIXES;
use idl_rt::{
    channel::CallOptions,
    error::{AppError, CallError, Disposition, ErrorKey, ErrorKind, Outcome},
    view::{Bytes, Str, Unknown},
    wire::Id,
};

use crate::{
    name::MAX_PATH,
    resolve::{Answer, End, Error, On, Origin, Resolver, Step, Variables},
};

/// The action group that a resolution needs, to bind with
/// ([`Namespace::new`]).
pub const LOOKUP: &[Str<'static>] = &[Str::Borrowed("lookup")];

/// A client of a directory.
pub type Client<'a, K> = directory::Client<Session<'a, K>>;

/// A resolved path.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Path {
    octets: [u8; MAX_PATH],
    len: usize,
}

impl Path {
    fn new(path: &[u8]) -> Result<Path, Failed> {
        let mut octets = [0; MAX_PATH];
        let to = octets.get_mut(..path.len());
        to.ok_or(Failed::Path(Error::TooLong))?
            .copy_from_slice(path);
        let len = path.len();
        Ok(Path { octets, len })
    }
}

impl core::ops::Deref for Path {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.octets.get(..self.len).unwrap_or(&[])
    }
}

impl core::fmt::Debug for Path {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.escape_ascii())
    }
}

/// An open directory. A later path can start at it ([`From`]).
#[derive(Debug)]
pub struct Directory<'a, K: Kernel> {
    pub client: Client<'a, K>,
    /// Its path, with every link filled in. That is what `..` goes by.
    pub path: Path,
}

/// Where a path that doesn't begin with `/` starts.
#[derive(Debug)]
pub enum From<'d, 'a, K: Kernel> {
    /// Nowhere: such a path is refused.
    Table,
    Open(&'d mut Directory<'a, K>),
    /// There, and it may not leave the directory.
    Beneath(&'d mut Directory<'a, K>),
}

/// What a path leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub end: End,
    pub kind: MemberKind,
    /// Its ID, where it has one and isn't a link.
    pub object: Option<Id>,
    pub path: Path,
}

/// Why a path led nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// The path itself, whether the resolver found it out or a manager.
    Path(Error),
    /// A call failed, or a bind did.
    Call {
        outcome: Outcome,
        disposition: Disposition,
        key: ErrorKey,
    },
    /// The manager gave a session that won't do, or none.
    Session,
}

impl core::convert::From<Error> for Failed {
    fn from(e: Error) -> Failed {
        Failed::Path(e)
    }
}

fn call<E: AppError>(e: &CallError<'_, E>) -> Failed {
    Failed::Call {
        outcome: e.outcome,
        disposition: e.disposition,
        key: match &e.kind {
            ErrorKind::App(e) => e.key(),
            ErrorKind::Rpc(e) => e.key(),
            ErrorKind::Foreign(e) => e.key,
        },
    }
}

/// A refusal of a method that takes a path. What it says of the path is the
/// path's failure, as if the resolver had found it out.
pub fn refused(e: CallError<'_, Refusal<'_>>) -> Failed {
    match e.app() {
        Some(Refusal::NoSuchEntry(_)) => Failed::Path(Error::NoSuchName),
        Some(Refusal::NotADirectory(_)) => Failed::Path(Error::NotADirectory),
        _ => call(&e),
    }
}

/// The answer that a link is.
// Octets that a reply holds are borrowed. With `idl-rt`'s `alloc` there is
// another kind.
#[allow(irrefutable_let_patterns)]
pub fn at_link(link: types::AtLink<'_>) -> Result<Answer<'_>, Failed> {
    let Bytes::Borrowed(target) = link.target else {
        return Err(Failed::Path(Error::BadAnswer));
    };
    Ok(Answer::Link {
        variant: link.kind == MemberKind::VARIANT_LINK,
        target,
        consumed: link.consumed.into(),
    })
}

/// What a prefix leads to.
#[derive(Debug)]
struct Reach<'a, K: Kernel> {
    /// The grant to bind with. None: the spawner gave the session.
    grant: Option<CSlot>,
    client: Option<Client<'a, K>>,
}

/// A process's namespace (module docs).
#[derive(Debug)]
pub struct Namespace<'a, K: Kernel> {
    caller: Caller<'a, K>,
    label: &'a str,
    groups: &'a [Str<'a>],
    variables: Variables<'a>,
    paths: [&'a [u8]; MAX_PREFIXES],
    reaches: [Option<Reach<'a, K>>; MAX_PREFIXES],
    len: usize,
}

impl<'a, K: Kernel> Namespace<'a, K> {
    /// The namespace of the startup block. None when it names a capability
    /// that isn't in a slot of the process's root.
    ///
    /// `label` is the process's name in the managers' logs. `groups` are the
    /// action groups to bind for, [`LOOKUP`] or more: a grant that allows
    /// fewer is refused.
    pub fn new(
        start: &Start<'a>,
        caller: &Caller<'a, K>,
        label: &'a str,
        groups: &'a [Str<'a>],
    ) -> Option<Self> {
        let mut n = Namespace {
            caller: caller.clone(),
            label,
            groups,
            variables: Variables {
                systype: start.systype(),
                ..Variables::default()
            },
            paths: [&[]; MAX_PREFIXES],
            reaches: [const { None }; MAX_PREFIXES],
            len: 0,
        };
        let places = n.paths.iter_mut().zip(&mut n.reaches);
        for ((prefix, address), (path, reach)) in start.prefixes().zip(places) {
            let slot = start.slot(address)?;
            let channel = || Session::borrowed(caller, slot, directory::MINOR);
            *path = prefix.path;
            *reach = Some(match prefix.grant {
                true => Reach {
                    grant: Some(slot),
                    client: None,
                },
                false => Reach {
                    grant: None,
                    client: Some(directory::Client { channel: channel() }),
                },
            });
            n.len += 1;
        }
        Some(n)
    }

    /// Says what a path leads to. `follow` says whether a link at its end is
    /// followed.
    pub fn walk(
        &mut self,
        path: &[u8],
        from: From<'_, 'a, K>,
        follow: bool,
        until: Until,
    ) -> Result<Found, Failed> {
        let (end, entry, path) = self.resolve(path, from, follow, until, walk)?;
        let (kind, object) = entry;
        Ok(Found {
            end,
            kind,
            object,
            path,
        })
    }

    /// Opens the directory that a path leads to.
    pub fn open(
        &mut self,
        path: &[u8],
        from: From<'_, 'a, K>,
        until: Until,
    ) -> Result<Directory<'a, K>, Failed> {
        let caller = self.caller.clone();
        let (_, channel, path) = self.resolve(path, from, true, until, |c, path, opts| {
            open(&caller, c, path, opts)
        })?;
        let channel = channel.ok_or(Failed::Session)?;
        let client = directory::Client { channel };
        Ok(Directory { client, path })
    }

    /// Resolves a path, and makes the caller's own call with its last part:
    /// any method that takes a path and stops at a link. `last` makes it, and
    /// says what the path led to there and what the call gave
    /// ([`refused`] and [`at_link`] help). The result has the latter and the
    /// resolved path.
    ///
    /// What the call brought is dropped if the resolver refuses its answer,
    /// so a session in it has to be a [`Session`], which closes itself.
    pub fn resolve<T>(
        &mut self,
        path: &[u8],
        from: From<'_, 'a, K>,
        follow: bool,
        until: Until,
        mut last: impl for<'r> FnMut(
            &'r mut Client<'a, K>,
            &[u8],
            &CallOptions,
        ) -> Result<(Answer<'r>, T), Failed>,
    ) -> Result<(End, T, Path), Failed> {
        let opts = CallOptions::new(until.deadline());
        let at;
        let (origin, mut start) = match from {
            From::Table => (Origin::Table, None),
            From::Open(d) => {
                at = d.path;
                (Origin::Open(&at), Some(&mut d.client))
            }
            From::Beneath(d) => {
                at = d.path;
                (Origin::Beneath(&at), Some(&mut d.client))
            }
        };
        let paths = self.paths;
        let table = paths.get(..self.len).unwrap_or(&[]);
        let mut r = Resolver::new(path, origin, table, self.variables, follow)?;
        loop {
            let (on, path, is_last) = match r.step()? {
                Step::Walk { on, path } => (on, path, false),
                Step::Last { on, path } => (on, path, true),
            };
            let client = match on {
                On::Start => start.as_deref_mut().ok_or(Failed::Session)?,
                On::Prefix(i) => self.reach(i, until)?,
            };
            let made = if is_last {
                last(client, path, &opts).map(|(answer, got)| (answer, Some(got)))
            } else {
                walk(client, path, &opts).map(|(answer, _)| (answer, None))
            };
            let (answer, got) = match made {
                Ok(made) => made,
                Err(e) => {
                    self.forget(on, e);
                    return Err(e);
                }
            };
            if let Some(end) = r.answer(answer)? {
                let got = got.ok_or(Failed::Path(Error::BadAnswer))?;
                return Ok((end, got, Path::new(r.path())?));
            }
        }
    }

    /// The session of a prefix, bound now if it wasn't.
    fn reach(&mut self, i: usize, until: Until) -> Result<&mut Client<'a, K>, Failed> {
        let reach = self.reaches.get_mut(i).and_then(Option::as_mut);
        let reach = reach.ok_or(Failed::Session)?;
        if let (Some(grant), None) = (reach.grant, &reach.client) {
            let want = Want {
                groups: Some(self.groups),
                ..Want::all(&directory::META, self.label)
            };
            let mut binder = Binder::new(&self.caller, grant);
            let channel = binder.bind(&want, until).map_err(|e| match e {
                NotBound::Call(e) => call(&e),
                NotBound::Short { .. } => Failed::Session,
            })?;
            reach.client = Some(directory::Client { channel });
        }
        reach.client.as_mut().ok_or(Failed::Session)
    }

    /// Drops a prefix's session if the failure says to bind again and there
    /// is a grant to do that with.
    fn forget(&mut self, on: On, e: Failed) {
        let ended = matches!(e, Failed::Call { disposition, .. }
            if disposition == Disposition::REBIND);
        let On::Prefix(i) = on else { return };
        if let Some(Some(reach)) = self.reaches.get_mut(i)
            && ended
            && reach.grant.is_some()
        {
            reach.client = None;
        }
    }
}

/// `walk`, and its entry's kind and ID.
fn walk<'r, K: Kernel>(
    client: &'r mut Client<'_, K>,
    path: &[u8],
    opts: &CallOptions,
) -> Result<(Answer<'r>, (MemberKind, Option<Id>)), Failed> {
    let req = methods::walk::Request {
        path: Bytes::Borrowed(path),
        unknown_: Unknown::default(),
    };
    Ok(match client.walk(opts, req).map_err(refused)?.result {
        types::Walked::Entry(e) if e.directory => (Answer::Directory, (e.kind, e.object)),
        types::Walked::Entry(e) => (Answer::Object, (e.kind, e.object)),
        types::Walked::Link(l) => {
            let kind = l.kind;
            (at_link(l)?, (kind, None))
        }
        _ => (Answer::Elsewhere, (MemberKind::OBJECT, None)),
    })
}

/// `open`, and the session that came.
fn open<'r, 'a, K: Kernel>(
    caller: &Caller<'a, K>,
    client: &'r mut Client<'_, K>,
    path: &[u8],
    opts: &CallOptions,
) -> Result<(Answer<'r>, Option<Session<'a, K>>), Failed> {
    let req = methods::open::Request {
        path: Bytes::Borrowed(path),
        interface: directory::ID,
        major: directory::MAJOR,
        min_minor: 0,
        unknown_: Unknown::default(),
    };
    let mut got = client.open(opts, req).map_err(refused)?;
    let reply = got.reply;
    let minor = reply.minor.unwrap_or(0);
    // Whatever came is a session from here on, so it is closed if it can't be
    // used, or if the resolver won't have the answer.
    let taken = reply
        .session
        .map(|r| got.caps.take_bound(r, &directory::META, 0, minor));
    let (session, short) = match taken {
        None => (None, false),
        Some(Ok((cap, minor))) => (Some(Session::new(caller, cap, minor)), false),
        Some(Err(e)) => (e.cap.map(|cap| Session::new(caller, cap, 0)), true),
    };
    if short {
        return Err(Failed::Session);
    }
    Ok(match reply.result {
        types::Opened::Directory(_) => (Answer::Directory, session),
        types::Opened::Link(l) => (at_link(l)?, None),
        _ => (Answer::Elsewhere, None),
    })
}
