// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What a command gets from whoever runs it, and there is no other way for it
//! to anything. In a pad that is the shell. For a program it will be its startup
//! block, its streams and the process manager.

use alloc::vec::Vec;

use aspis_names::resolve::Variables;
use aspis_session::{Caller, Kernel, Session, Until};
use aspis_words::{ending::Failure, screen::Line, when::Moment};
use idl_rt::{meta::InterfaceMeta, wire::Id};

/// What stays the same while a line runs.
#[derive(Clone, Copy, Debug)]
pub struct Setting<'r> {
    /// The working directory: a path that begins with `/`.
    pub directory: &'r [u8],
    /// The node's virtual count when the line was entered. A time that somebody
    /// typed is the time of that moment. None if nobody knows when that was.
    pub entered: Option<u64>,
    /// Which build of ASPIS this is, for `-version`.
    pub build: &'r str,
}

/// Which session a command needs.
#[derive(Clone, Copy, Debug)]
pub struct Ask<'r> {
    /// None for the only object that the interface has here: the root of the
    /// names, the node, or the realm's people.
    pub object: Option<Id>,
    pub interface: &'static InterfaceMeta,
    pub minimum_minor: u16,
    /// The action groups of the methods that it will call, and no others.
    pub groups: &'r [&'static str],
}

/// The pad is closed, so nobody reads any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

/// Whoever runs a line of commands (module docs).
pub trait World<'a, K: Kernel + 'a> {
    /// What the thread's calls are made with.
    fn caller(&self) -> Caller<'a, K>;

    /// The values of the variables in links.
    fn variables(&self) -> Variables<'a>;

    /// A session of its own for the command, which closes it. If its answers may
    /// be long, it has what that needs ([`Session::set_long`]). It asks for no
    /// more than `ask` says.
    ///
    /// A refusal is the system error that a bind would have given, and never
    /// one of whoever stands between.
    fn session(&mut self, ask: &Ask<'_>, until: Until) -> Result<Session<'a, K>, Failure>;

    /// The date now, if the node has one that this person may know and that can
    /// be relied on.
    fn date(&mut self, until: Until) -> Option<Moment>;

    /// Whether somebody stopped the line. Once it says so, it says so until the
    /// line has ended. A call that waits then is canceled from outside.
    fn stopped(&self) -> bool;

    /// Asks a person, in these lines, and says whether the answer is yes. A stop, and a pad that
    /// is closed, mean no.
    fn ask(&mut self, question: Vec<Line>) -> bool;

    /// The command is about to send a change, `text`, such as `crd lab/x`. From
    /// now on somebody else says that nobody knows how it ended, if this
    /// process does. The number is for [`changed`](World::changed). None if
    /// nobody took it: then nothing is sent.
    fn changing(&mut self, text: &str) -> Option<u64>;

    /// How the change ended is known, and in the pad if there was something to
    /// say.
    fn changed(&mut self, number: u64);

    /// Shows lines, below all others.
    fn show(&mut self, lines: Vec<Line>) -> Result<(), Gone>;

    /// Shows a sentence of this crate's, when there is no memory for a line.
    fn tell(&mut self, text: &'static str);

    /// Waits until this count, or until somebody stops the line.
    fn pause(&mut self, until: u64);
}
