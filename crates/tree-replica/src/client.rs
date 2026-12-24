// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Client`], a [`Source`] over a session of `aspis.tree/1`.
//!
//! **One session is kept.** When it is gone, as after a restart of the
//! service, a call makes one new bind, and no more. When to try again is the
//! replica's to say, so nothing here waits or loops.
//!
//! **Each call ends within [`CALL`],** with the bind and all else that it
//! needs. A session that is gone is closed too, which can take the second that
//! `aspis-session` gives a close.
//!
//! **A new session has a new eventcount,** since each run of the service has
//! its own. The client asks for it right after the bind, before the call that
//! the bind was for, and gives it to its owner. **The order matters:** the
//! owner reads its count, or binds it to its thread, then the replica asks for
//! the newest root, and then the owner waits. So it misses no change. **The
//! call that the bind was for needn't be that question,** so whoever makes no
//! use of [`Bell`](crate::bell::Bell) has to see to it. If a change is missed
//! all the same, the tree is late and never wrong: the replica asks again by
//! itself.
//!
//! **Nothing that the service says is believed here.** The replica checks it.
//! What the client adds is [`Client::trouble`], why the last call got no
//! answer, for its owner's log.

use alloc::vec::Vec;

use aspis_interfaces::aspis::tree::v1::{
    self as tree,
    errors::Error,
    methods::{changes, file, list, newest, prove, record, trust, wait_points},
    types::FileKind,
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Long, NotBound, Session, Until, Want};
use aspis_tree::Path;
use idl_rt::{
    channel::{CallOptions, WithCaps},
    error::{CallError, Outcome, RpcError},
    meta::InterfaceMeta,
    rpc::v1::types::IndeterminateCause,
    view::{Array, Bytes, Seq, Unknown},
};

use crate::source::{Newest, Page, Part, Proved, Refused, SECOND, Source, Trust};

/// How long a call may take, in nanoseconds, with a bind if it needs one.
pub const CALL: u64 = SECOND;

/// The longest answer, in octets: the room that a [`Client`] needs.
pub const ROOM: usize = longest(&tree::META);

/// The client's name in the service's log.
const LABEL: &str = "aspis-tree-replica";

const fn longest(meta: &InterfaceMeta) -> usize {
    let mut most = 0;
    let mut rest = meta.methods;
    while let [method, more @ ..] = rest {
        if let Some(reply) = &method.reply
            && reply.max > most
        {
            most = reply.max;
        }
        rest = more;
    }
    most as usize
}

/// How a call failed, or a bind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Failure {
    /// What is known of whether it ran.
    pub outcome: Outcome,
    /// The error's name, if this client knows it.
    pub error: Option<&'static str>,
}

/// Why a call got no answer that the replica can use now. For a log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// The service can't say at the moment.
    NotNow,
    /// The grant's role lets this program read nothing. That stays so until
    /// somebody changes the grant.
    NotYours,
    /// There is no session: the bind failed.
    Bind(Failure),
    /// The call failed, or its answer can't be read.
    Call(Failure),
}

/// How a call ended, if not with an answer.
enum Ended {
    /// The service refused it, and the replica has a use for that.
    Told(Refused),
    /// The session is gone, or the run of the service that had it.
    Gone(Failure),
    Failed(Trouble),
}

impl Ended {
    fn of(e: &CallError<'_, Error<'_>>) -> Self {
        match e.app() {
            Some(Error::Moved(moved)) => return Self::Told(Refused::Moved(moved.epoch)),
            Some(Error::Gone(_)) => return Self::Told(Refused::Gone),
            Some(Error::NoRecord(_) | Error::NoFile(_)) => return Self::Told(Refused::Absent),
            Some(Error::NotNow(_)) => return Self::Failed(Trouble::NotNow),
            Some(Error::NotYours(_)) => return Self::Failed(Trouble::NotYours),
            _ => {}
        }
        let failure = Failure {
            outcome: e.outcome,
            error: e.rpc().and_then(RpcError::name),
        };
        match e.rpc() {
            Some(RpcError::SessionEnded(_)) => Self::Gone(failure),
            // The methods change nothing, so asking twice does no harm.
            Some(RpcError::Indeterminate(d)) if d.cause == IndeterminateCause::SERVER_EXITED => {
                Self::Gone(failure)
            }
            _ => Self::Failed(Trouble::Call(failure)),
        }
    }
}

type Tree<'a, K> = tree::Client<Session<'a, K>>;

/// A client of the authorization service, for one replica (module docs).
#[derive(Debug)]
pub struct Client<'a, K: Kernel, F> {
    caller: Caller<'a, K>,
    grant: CSlot,
    session: Option<Tree<'a, K>>,
    /// The session's eventcount.
    changed: Option<CSlot>,
    /// What long answers need, while no session has it.
    long: Option<Long<'a, K>>,
    tell: F,
    trouble: Option<Trouble>,
}

impl<'a, K: Kernel, F: FnMut(CSlot)> Client<'a, K, F> {
    /// Over a bind grant on the authorization service, which stays the
    /// caller's. Nothing is called yet.
    ///
    /// `room` is for long answers, and one shorter than [`ROOM`] loses some.
    /// `copier` copies them out of the service's memory. Should the kernel ever
    /// refuse to unmap that, no more long answers arrive, and only a new
    /// process has a cure.
    ///
    /// `tell` gets the eventcount of each new session, which advances whenever
    /// there may be a newer root (module docs). The slot stays the client's,
    /// and is good as long as [`Self::changed`] says it. A thread that the
    /// eventcount is bound to keeps it until it is unbound.
    pub fn new(
        caller: &Caller<'a, K>,
        grant: CSlot,
        copier: K::Copier,
        room: &'a mut [u8],
        tell: F,
    ) -> Self {
        Self {
            caller: caller.clone(),
            grant,
            session: None,
            changed: None,
            // No request is long.
            long: Some(Long {
                copier,
                answer: room,
                out: None,
            }),
            tell,
            trouble: None,
        }
    }

    /// Why the last call got no answer, or `None` if it got one. Whoever
    /// writes it to a log does so when it changes.
    pub const fn trouble(&self) -> Option<Trouble> {
        self.trouble
    }

    /// The eventcount of the session that is there.
    pub const fn changed(&self) -> Option<CSlot> {
        self.changed
    }

    /// One call, on a new session if the one that was there is gone.
    fn call<T>(
        &mut self,
        ask: impl Fn(&mut Tree<'a, K>, &CallOptions) -> Result<T, Ended>,
    ) -> Result<T, Refused> {
        let now = self.caller.kernel.now();
        let until = Until::At(now.saturating_add(self.caller.timing.counts(CALL)));
        let options = CallOptions::new(until.deadline());
        let mut result = self.try_once(until, &options, &ask);
        // On a session that was new, or not made, there is no second try.
        if let Err((Ended::Gone(_), false)) = result {
            result = self.try_once(until, &options, &ask);
        }
        let ended = result.map_err(|(ended, _)| ended);
        self.trouble = match ended {
            Ok(_) | Err(Ended::Told(_)) => None,
            Err(Ended::Gone(failure)) => Some(Trouble::Call(failure)),
            Err(Ended::Failed(trouble)) => Some(trouble),
        };
        ended.map_err(|ended| match ended {
            Ended::Told(refused) => refused,
            Ended::Gone(_) | Ended::Failed(_) => Refused::NotNow,
        })
    }

    /// The same, on one session. With an error it says whether that session
    /// was new.
    fn try_once<T>(
        &mut self,
        until: Until,
        options: &CallOptions,
        ask: &impl Fn(&mut Tree<'a, K>, &CallOptions) -> Result<T, Ended>,
    ) -> Result<T, (Ended, bool)> {
        let is_new = self.session.is_none();
        let done = self.ready(until, options).and_then(|()| {
            let session = self.session.as_mut().ok_or(NO_SESSION)?;
            ask(session, options)
        });
        done.map_err(|ended| {
            if let Ended::Gone(_) = ended {
                self.forget();
            }
            (ended, is_new)
        })
    }

    /// Makes a session if there is none, and gets its eventcount if that
    /// isn't here yet.
    fn ready(&mut self, until: Until, options: &CallOptions) -> Result<(), Ended> {
        if self.session.is_none() {
            let mut binder = Binder::new(&self.caller, self.grant);
            let bound = binder.bind(&Want::all(&tree::META, LABEL), until);
            let mut channel = bound.map_err(|e| {
                Ended::Failed(Trouble::Bind(match e {
                    NotBound::Call(e) => Failure {
                        outcome: e.outcome,
                        error: e.rpc().and_then(RpcError::name),
                    },
                    NotBound::Short { .. } => Failure {
                        outcome: Outcome::Refused,
                        error: None,
                    },
                }))
            })?;
            channel.set_long(self.long.take());
            self.session = Some(tree::Client { channel });
        }
        if self.changed.is_some() {
            return Ok(());
        }
        let session = self.session.as_mut().ok_or(NO_SESSION)?;
        let req = wait_points::Request {
            unknown_: Unknown::default(),
        };
        let WithCaps { reply, mut caps } = session
            .wait_points(options, req)
            .map_err(|e| Ended::of(&e))?;
        // An answer can come without it, when no slot was free. Without it
        // no change would be heard, so the next call asks once more.
        let changed = caps.take(reply.changed).ok_or(NO_EVENTCOUNT)?;
        self.changed = Some(changed);
        (self.tell)(changed);
        Ok(())
    }
}

impl<K: Kernel, F> Client<'_, K, F> {
    /// Lets go of the session, and of what came with it.
    fn forget(&mut self) {
        if let Some(changed) = self.changed.take() {
            self.caller.space.discard(&self.caller.kernel, changed);
        }
        if let Some(mut session) = self.session.take() {
            self.long = session.channel.set_long(None);
            // Its drop closes it.
        }
    }
}

impl<K: Kernel, F> Drop for Client<'_, K, F> {
    fn drop(&mut self) {
        self.forget();
    }
}

/// What a call without a session gets. None is made: there was one just
/// before.
const NO_SESSION: Ended = Ended::Gone(Failure {
    outcome: Outcome::Refused,
    error: Some("session_ended"),
});

const NO_EVENTCOUNT: Ended = Ended::Failed(Trouble::Call(Failure {
    outcome: Outcome::Failed,
    error: None,
}));

/// A path's octets, for a request.
fn octets(path: &[u8; Path::LEN]) -> Array<'_, u8, { Path::LEN as u32 }> {
    Array(Seq::from(&path[..]))
}

impl<K: Kernel, F: FnMut(CSlot)> Source for Client<'_, K, F> {
    fn newest(&mut self) -> Result<Newest, Refused> {
        self.call(|tree, options| {
            let req = newest::Request {
                unknown_: Unknown::default(),
            };
            let got = tree.newest(options, req).map_err(|e| Ended::of(&e))?;
            Ok(Newest {
                root: got.root.map(|root| root.to_vec()),
                current: got.current,
                crl_number: got.crl_number,
            })
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.call(|tree, options| {
            let req = trust::Request {
                unknown_: Unknown::default(),
            };
            let got = tree.trust(options, req).map_err(|e| Ended::of(&e))?;
            Ok(Trust {
                certificate: got.certificate.to_vec(),
                crl_number: got.crl_number,
                crl_length: got.crl_length,
            })
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.call(|tree, options| {
            let req = file::Request {
                which,
                from,
                unknown_: Unknown::default(),
            };
            let got = tree.file(options, req).map_err(|e| Ended::of(&e))?;
            Ok(part(&got.part, got.length))
        })
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        self.call(|tree, options| {
            let req = changes::Request {
                epoch,
                from,
                unknown_: Unknown::default(),
            };
            let got = tree.changes(options, req).map_err(|e| Ended::of(&e))?;
            Ok(part(&got.part, got.length))
        })
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        self.call(|tree, options| {
            let req = list::Request {
                epoch,
                under: Bytes::default(),
                after: after.as_ref().map(octets),
                unknown_: Unknown::default(),
            };
            let got = tree.list(options, req).map_err(|e| Ended::of(&e))?;
            Ok(Page {
                items: got.items.to_vec(),
                more: got.more,
            })
        })
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        self.call(|tree, options| {
            let req = record::Request {
                epoch,
                path: octets(path.as_octets()),
                from,
                unknown_: Unknown::default(),
            };
            let got = tree.record(options, req).map_err(|e| Ended::of(&e))?;
            Ok(part(&got.part, got.length))
        })
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        self.call(|tree, options| {
            let req = prove::Request {
                path: octets(path.as_octets()),
                unknown_: Unknown::default(),
            };
            let got = tree.prove(options, req).map_err(|e| Ended::of(&e))?;
            Ok(Proved {
                epoch: got.epoch,
                record: got.record.map(|record| record.to_vec()),
                proof: got.proof.to_vec(),
            })
        })
    }
}

fn part(octets: &[u8], length: u32) -> Part {
    Part {
        octets: Vec::from(octets),
        length,
    }
}
