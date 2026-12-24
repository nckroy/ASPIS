// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What only the process can do: map memory, bind an eventcount to its
//! thread, keep a record, draw random octets, and write to the log. The
//! program has one [`Machine`], and the tests have another.

use core::fmt;

use aspis_net::{Keep, stack::Line};
use aspis_rt::slots::CSlot;

use crate::link::Why;

/// The process, as the worker sees it.
pub trait Machine {
    /// The driver's memory, mapped.
    type Slots: Slots;
    /// What a client gets of the server's for a while.
    type Flow: Flow;

    /// Maps the first `octets` octets of the driver's memory, to read and
    /// to write, and binds the driver's eventcount to the worker's thread,
    /// so that its advances end a turn. Both capabilities are the machine's
    /// from here. None if the memory is shorter or can't be mapped, or if
    /// the eventcount can't be bound: then it has deleted both, and given
    /// their slots back.
    fn attach(&mut self, frames: CSlot, events: CSlot, octets: usize) -> Option<Self::Slots>;

    /// Undoes [`Machine::attach`]: ends the mapping and the binding, and
    /// deletes both capabilities. The driver may have ended, and its memory
    /// and its eventcount with it.
    fn detach(&mut self, slots: Self::Slots);

    /// Makes the memory and the eventcount for the flow at this place of
    /// [`ROWS`](aspis_net::policy::ROWS). It is asked once for each place,
    /// when a client first opens that flow. A program that has no memory
    /// left for it can only end.
    fn flow(&mut self, place: usize) -> Self::Flow;

    /// Writes this over the record that the last run left.
    fn keep(&mut self, keep: &Keep);

    /// Whether the random octets that the worker got last are still its own.
    /// It is asked at the start of each wake and of each client's request,
    /// and before the octets are used, so it costs little while nothing
    /// happened. After [`Fresh::NotYet`] it is asked again once it was left
    /// alone for as long as it took, and for a second at least.
    ///
    /// **It is over in [`TRY_MOST_MS`](crate::draws::TRY_MOST_MS) or less,**
    /// since a client may wait for it. [`Tries`](crate::draws::Tries) has the
    /// limit of each time.
    fn fresh(&mut self) -> Fresh;

    /// Writes a line to the log. The worker holds back all but 10 of its own
    /// in a minute, and so does the stack.
    fn log(&mut self, note: Note);

    /// The network can be used from now on, or no longer. It is told of each
    /// change, and begins as unusable.
    fn usable(&mut self, is: bool);
}

/// What became of the random octets that the worker has (ADR 0076, rule 8).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fresh {
    /// They are as good as before: the node wasn't restored since they were
    /// drawn.
    Same,
    /// The node was restored, and these are 32 new octets. They were drawn
    /// after the last restore.
    Drawn {
        /// The octets.
        octets: [u8; 32],
        /// This machine is a copy of another one, which has the old octets
        /// and the old addresses too.
        copied: bool,
    },
    /// The node was restored, or may have been, and there are no new octets
    /// yet. The next answer but this one is [`Fresh::Drawn`].
    NotYet,
}

/// Without its octets.
impl fmt::Debug for Fresh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fresh::Same => f.write_str("Same"),
            Fresh::Drawn { copied, .. } => write!(f, "Drawn {{ copied: {copied} }}"),
            Fresh::NotYet => f.write_str("NotYet"),
        }
    }
}

/// The driver's memory. The worker reaches it only right after a call that
/// the driver answered.
pub trait Slots {
    /// Copies octets out. False if they don't all lie in the memory.
    fn read(&mut self, at: usize, to: &mut [u8]) -> bool;
    /// Copies octets in. False if they don't all lie in the memory, and then
    /// nothing is written.
    fn write(&mut self, at: usize, from: &[u8]) -> bool;
}

/// A flow's memory, of [`clients::OCTETS`](crate::clients::OCTETS) octets,
/// and its eventcount. Both are the server's, and stay mapped.
pub trait Flow {
    /// Ends what the last client was given: its capabilities, and every
    /// mapping that it made with them.
    fn take_back(&mut self);
    /// Fills the memory with zeros. Nobody has it then.
    fn clear(&mut self);
    /// Copies octets out. They lie in the memory.
    fn read(&mut self, at: usize, to: &mut [u8]);
    /// Copies octets in. They lie in the memory.
    fn write(&mut self, at: usize, from: &[u8]);
    /// Tells the client that there is something new.
    fn advance(&mut self);
    /// A client's capabilities: the memory, to read and to write, and the
    /// eventcount, to read. An answer shares them.
    fn lend(&mut self) -> (&CSlot, &CSlot);
}

/// A line for the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Note {
    /// The stack's, about the network.
    Stack(Line),
    /// The driver gave its link, with so many slots to receive and to send.
    Driver {
        /// To receive.
        receive: u16,
        /// To send.
        send: u16,
    },
    /// The driver's session is gone, or didn't come about. The worker tries
    /// again, and says nothing more while the reason stays the same.
    NoDriver(Why),
    /// The node was restored, and there are no new random octets yet. Nothing
    /// is sent until there are.
    NoRandom,
    /// The node was restored, and every address is checked again. A copy of
    /// another machine has new addresses, and its clients' flows are over.
    Restored {
        /// It is a copy.
        copied: bool,
    },
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The program says these in its own words (step 5 of C75).
            Note::Stack(line) => write!(f, "{line:?}"),
            Note::Driver { receive, send } => {
                write!(f, "has the link, with {receive} and {send} slots")
            }
            Note::NoDriver(why) => write!(f, "no driver: {why}"),
            Note::NoRandom => f.write_str("restored: no network without new random octets"),
            Note::Restored { copied: false } => {
                f.write_str("restored: every address is checked again")
            }
            Note::Restored { copied: true } => {
                f.write_str("a copy of another machine: it takes new addresses")
            }
        }
    }
}
