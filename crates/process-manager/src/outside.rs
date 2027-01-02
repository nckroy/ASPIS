// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is outside of the [`Machine`](crate::machine::Machine): dm, the kernel's
//! jobs, the programs and the log. The program has the calls, and the tests a
//! simple model.
//!
//! **Each of these comes back soon.** None waits for a program longer than
//! [`QUESTION`](crate::limits::QUESTION), and none ends a job: that takes as long
//! as there is memory to clear, and the second thread does it
//! ([`Ender`](crate::ender::Ender)).

use aspis_log::{Number, fixed};

use crate::{ender::Work, limits::PROGRAMS};

/// What dm wants (`aspis.pad.programs/1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wishes {
    /// The number of the login, or None while nobody is logged in.
    pub login: Option<u64>,
    /// How many programs.
    pub wanted: usize,
    /// The places whose program lost its pad.
    pub closed: [bool; PROGRAMS],
}

/// How a program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// It had nothing more to do.
    Done,
    /// It crashed, or ended with another status than 0.
    Failed,
    /// It said nothing for too long.
    Hung,
    /// It was ended with its login, or with the process manager.
    Stopped,
    /// It never ran.
    NotStarted,
}

/// A call of dm's that gave nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoDm {
    /// It didn't answer in time, or has no room for the call. The same again may
    /// be answered.
    Later,
    /// The session is over, or another one is the current one: dm has ended, or
    /// another run of the process manager's is there.
    Gone,
}

/// Why dm gave no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPlace {
    Dm(NoDm),
    /// That login is over.
    OtherLogin,
    /// dm takes another program to be there.
    Occupied,
}

/// The kernel refused memory, a share or a job. That is no fault of a program's,
/// and it may be otherwise soon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoRoom;

/// Why a program didn't start. **Whatever was made for it is still there,** and
/// goes when its room is cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotStarted {
    /// Its file isn't the one that was built: its digest is another one.
    Damaged,
    /// Memory, a share, or something else that the spawn engine needs.
    Refused,
}

/// What a program answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    Yes,
    /// Nothing in time, or something else.
    Nothing,
}

/// Who takes a line that is fixed words and integers: the program's log.
/// `aspis_log::fixed!` calls it.
pub trait Tell {
    fn fixed(&self, line: aspis_log::Line, text: &'static str, numbers: &[Number]);
}

macro_rules! lines {
    ($($name:ident, $level:ident, $text:literal;)*) => {
        /// A line of the log, with one number: the program's run, or the login's.
        /// **Every one is fixed words,** since programs hold what people type.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Line {
            $($name,)*
        }

        impl Line {
            pub const ALL: [Line; [$(Line::$name),*].len()] = [$(Line::$name),*];

            /// The words, with a pair of braces where the number goes.
            pub const fn text(self) -> &'static str {
                match self {
                    $(Line::$name => $text,)*
                }
            }

            pub fn tell(self, log: &impl Tell, number: u64) {
                match self {
                    $(Line::$name => fixed!(log, $level, $text, number),)*
                }
            }
        }
    };
}

lines! {
    Started, INFO, "program {}: started";
    Ready, INFO, "program {}: ready";
    Done, INFO, "program {}: ended, since it had nothing more to do";
    Crashed, WARNING, "program {}: crashed, or ended with an error";
    Hung, WARNING, "program {}: ended, since it no longer answered";
    NeverReady, WARNING, "program {}: ended, since it never said it was ready";
    TookTooLong, WARNING, "program {}: ended, since it went on without its window";
    Damaged, WARNING, "program {}: no start, since its file is damaged";
    NotStarted, WARNING, "program {}: no start, since something that it needs was refused";
    NoRoom, WARNING, "login {}: there is no memory or no share for a program now";
    LoginOver, INFO, "login {}: over, and all its programs are stopped";
    LoginCleared, INFO, "login {}: nothing is left of its programs";
    DmGone, NOTICE, "login {}: dm is gone, and all its programs are stopped";
}

/// See the [module](self). A room is below [`ROOMS`](crate::limits::ROOMS), a
/// login's job below [`LOGINS`](crate::limits::LOGINS), and a place below
/// [`PROGRAMS`].
pub trait Outside {
    /// The bind capability of a place.
    type Pad;

    /// The time in milliseconds, which never goes back.
    fn now(&self) -> u64;

    // dm.

    /// Makes this process manager dm's current one. All places are free then.
    fn begin(&mut self) -> Result<(), NoDm>;

    fn wishes(&mut self) -> Result<Wishes, NoDm>;

    /// The bind capability of a place, for this run alone.
    fn place(&mut self, login: u64, place: usize, run: u64) -> Result<Self::Pad, NoPlace>;

    /// This run is over and runs no more. The next one in its place starts in
    /// `next` milliseconds, if that is known.
    fn ended(&mut self, place: usize, run: u64, how: How, next: Option<u64>) -> Result<(), NoDm>;

    // Jobs.

    /// Makes an empty job for a login.
    fn make_login(&mut self, login: usize) -> Result<(), NoRoom>;

    /// Gives a login's job what a room is made of. It stays with that job until
    /// that ends. If it can do half of it, the same call again does the rest.
    fn add_room(&mut self, login: usize, room: usize) -> Result<(), NoRoom>;

    /// Checks the program's digest, makes a job for it in the login's, and starts
    /// it there.
    fn start(
        &mut self,
        login: usize,
        room: usize,
        run: u64,
        pad: Self::Pad,
    ) -> Result<(), NotStarted>;

    /// Stops all threads in the job of a room. None of them runs again.
    fn stop_program(&mut self, room: usize);

    /// The same for the job of a login, with every program in it.
    fn stop_login(&mut self, login: usize);

    /// Gives the second thread something to do. There is always room for it
    /// ([`WORKS`](crate::ender::WORKS)).
    fn hand_over(&mut self, work: Work);

    // The programs.

    /// Asks a program whether it takes calls, and waits for
    /// [`QUESTION`](crate::limits::QUESTION) at most. When this comes back nothing
    /// of the question is under way any more.
    fn alive(&mut self, room: usize) -> Said;

    /// Asks a program to end, in the same way.
    fn ask_stop(&mut self, room: usize) -> Said;

    /// The number is that of the program's run, or the login's ([`Line`]).
    fn line(&mut self, line: Line, number: u64);
}
