// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Client`], a [`Source`] over a session of `aspis.font/1`.
//!
//! **One session is kept.** A look at the service's eventcount says that its run
//! has ended: then it isn't there any more. The next call makes one new bind,
//! and gets the new run's eventcount with it. When to try again is the
//! [`Fetcher`](crate::fetch::Fetcher)'s to say.
//!
//! **Each call ends within [`CALL`],** a bind too. A session that is gone is
//! closed, which can take the second that `aspis-session` gives a close.

use alloc::vec::Vec;

use aspis_font_info::{About, Frame, Name, limits::CHAIN};
use aspis_interfaces::aspis::font::v1::{
    self as font,
    errors::Error,
    methods::{list, outlines, state, wait_points},
    types,
};
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, Caller, Kernel, Session, Until, Want};
use idl_rt::{
    channel::{CallOptions, Channel, WithCaps},
    error::{CallError, RpcError},
    view::{Str, Unknown},
};

use crate::fetch::{Digest, No, Ready, Source, State, Theirs};

/// How long a call may take, in nanoseconds.
pub const CALL: u64 = 1_000_000_000;

/// The client's name in the service's log.
const LABEL: &str = "aspis-text";
/// What it asks for, which is all that its grant allows.
const GROUPS: &[Str<'static>] = &[Str::Borrowed("read")];

type Fonts<'a, K> = font::Client<Session<'a, K>>;

/// A client of the font service (module docs).
#[derive(Debug)]
pub struct Client<'a, K: Kernel> {
    caller: Caller<'a, K>,
    grant: CSlot,
    /// With the eventcount of the service's run.
    there: Option<(Fonts<'a, K>, CSlot)>,
    /// How many sessions there were.
    sessions: u64,
}

impl<'a, K: Kernel> Client<'a, K> {
    /// Over a bind grant on the font service, which stays the caller's. Nothing
    /// is called yet.
    pub fn new(caller: &Caller<'a, K>, grant: CSlot) -> Self {
        Self {
            caller: caller.clone(),
            grant,
            there: None,
            sessions: 0,
        }
    }

    fn until(&self) -> Until {
        let now = self.caller.kernel.now();
        Until::At(now.saturating_add(self.caller.timing.counts(CALL)))
    }

    fn call<T>(
        &mut self,
        ask: impl FnOnce(&mut Fonts<'a, K>, &CallOptions) -> Result<T, No>,
    ) -> Result<T, No> {
        let options = CallOptions::new(self.until().deadline());
        let (fonts, _) = self.there.as_mut().ok_or(No::Away)?;
        ask(fonts, &options)
    }

    fn bind(&mut self) -> Result<CSlot, No> {
        let until = self.until();
        let mut binder = Binder::new(&self.caller, self.grant);
        let want = Want {
            groups: Some(GROUPS),
            ..Want::all(&font::META, LABEL)
        };
        let bound = binder.bind(&want, until);
        let channel = bound.map_err(|_| No::Away)?;
        let mut fonts = font::Client { channel };
        let options = CallOptions::new(until.deadline());
        let req = wait_points::Request {
            unknown_: Unknown::default(),
        };
        let WithCaps { reply, mut caps } = fonts.wait_points(&options, req).map_err(|e| no(&e))?;
        // An answer can come without it, when no slot was free.
        let changed = caps.take(reply.changed).ok_or(No::Away)?;
        self.there = Some((fonts, changed));
        self.sessions += 1;
        Ok(changed)
    }

    /// Lets go of the session, and of what came with it.
    fn forget(&mut self) {
        if let Some((_, changed)) = self.there.take() {
            // The session's drop closes it.
            self.caller.space.discard(&self.caller.kernel, changed);
        }
    }
}

impl<K: Kernel> Drop for Client<'_, K> {
    fn drop(&mut self) {
        self.forget();
    }
}

fn no(e: &CallError<'_, Error<'_>>) -> No {
    match e.app() {
        Some(Error::Changed(_)) => No::Changed,
        Some(Error::NoFont(_)) => No::NoFont,
        _ => No::Away,
    }
}

impl<K: Kernel> Source for Client<'_, K> {
    fn ready(&mut self) -> Result<Ready, No> {
        let there = self.there.as_ref().map(|(_, changed)| *changed);
        let count = there.and_then(|changed| self.caller.kernel.count(changed));
        let count = match count {
            Some(count) => count,
            None => {
                self.forget();
                let changed = self.bind()?;
                self.caller.kernel.count(changed).ok_or(No::Away)?
            }
        };
        Ok(Ready {
            session: self.sessions,
            count,
        })
    }

    fn state(&mut self) -> Result<State, No> {
        let mut gone = false;
        let state = self.call(|fonts, options| {
            let state = asks::state(fonts, options);
            state.map_err(|(no, is_gone)| {
                gone = is_gone;
                no
            })
        });
        // Each list begins here, so a session that is gone is noticed soon.
        if gone {
            self.forget();
        }
        state
    }

    fn list(&mut self, generation: u64, from: u8) -> Result<(Vec<Theirs>, bool), No> {
        self.call(|fonts, options| asks::list(fonts, options, generation, from))
    }

    fn outlines(
        &mut self,
        serial: u32,
        block: u32,
        into: &mut Vec<u8>,
        most: usize,
    ) -> Result<usize, No> {
        self.call(|fonts, options| asks::outlines(fonts, options, (serial, block), into, most))
    }
}

/// The questions over any channel, and what is made of the answers. The fuzz target
/// `font-calls` asks them of a service that says anything.
pub mod asks {
    use super::*;

    type Fonts<C> = font::Client<C>;

    /// What the service says of itself, or why not, and whether the session has ended
    /// although the service's run may go on.
    pub fn state<C: Channel>(
        fonts: &mut Fonts<C>,
        options: &CallOptions,
    ) -> Result<State, (No, bool)> {
        let req = state::Request {
            unknown_: Unknown::default(),
        };
        let got = fonts.state(options, req).map_err(|e| {
            let is_gone = matches!(e.rpc(), Some(RpcError::SessionEnded(_)));
            (no(&e), is_gone)
        })?;
        let name = |text: &str| Name::new(text).ok_or((No::Away, false));
        Ok(State {
            generation: got.generation,
            checking: got.checking,
            mono: name(&got.mono)?,
            sans: name(&got.sans)?,
            fallbacks: (got.fallbacks.iter().take(CHAIN))
                .map(|family| name(&family))
                .collect::<Result<_, _>>()?,
        })
    }

    /// As [`Source::list`].
    pub fn list<C: Channel>(
        fonts: &mut Fonts<C>,
        options: &CallOptions,
        generation: u64,
        from: u8,
    ) -> Result<(Vec<Theirs>, bool), No> {
        let req = list::Request {
            generation,
            from,
            unknown_: Unknown::default(),
        };
        let got = fonts.list(options, req).map_err(|e| no(&e))?;
        let list = got.fonts.iter().map(|font| theirs(&font));
        Ok((list.collect::<Result<_, _>>()?, got.more))
    }

    /// As [`Source::outlines`], of a font's block.
    pub fn outlines<C: Channel>(
        fonts: &mut Fonts<C>,
        options: &CallOptions,
        (serial, block): (u32, u32),
        into: &mut Vec<u8>,
        most: usize,
    ) -> Result<usize, No> {
        let req = outlines::Request {
            serial,
            block,
            from: u32::try_from(into.len()).map_err(|_| No::Away)?,
            unknown_: Unknown::default(),
        };
        let got = fonts.outlines(options, req).map_err(|e| no(&e))?;
        if into.len() + got.part.len() > most {
            return Err(No::Away);
        }
        into.extend_from_slice(&got.part);
        usize::try_from(got.length).map_err(|_| No::Away)
    }
}

/// A font as an answer has it. Whether it is within the limits is looked at
/// later, but its name has to be one.
fn theirs(font: &types::Font<'_>) -> Result<Theirs, No> {
    let mut digest: Digest = [0; 64];
    for (to, from) in digest.iter_mut().zip(font.digest.0.iter()) {
        *to = from;
    }
    Ok(Theirs {
        serial: font.serial,
        digest,
        about: About {
            family: Name::new(&font.family).ok_or(No::Away)?,
            weight: font.weight,
            italic: font.italic,
            monospaced: font.monospaced,
            units: font.units,
            ascent: font.ascent,
            descent: font.descent,
            advance: font.advance,
            cell: font.cell.as_ref().map(|cell| Frame {
                left: cell.left,
                bottom: cell.bottom,
                right: cell.right,
                top: cell.top,
            }),
        },
    })
}
