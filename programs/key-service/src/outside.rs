// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is outside the service's logic: its two servers, its clock, W, its
//! clients' eventcount and its log ([`aspis_keys::world::World`]).

use aspis_driver::Calls;
use aspis_key_sessions::{Drawn, Mapped, Stored, now};
use aspis_keys::decide::Why;
use aspis_keys::job::Job;
use aspis_keys::row::PAGE;
use aspis_keys::service::Problem;
use aspis_keys::world::{
    Clock, Entropy, EntropyError, Facts, Machine, Note, PIECE, Piece, Searcher, Storage,
    StoreError, Time, Watcher,
};
use aspis_log::fixed;
use aspis_object_id::{ObjectId, Uuid};
use aspis_session::{Kernel as _, Rt};

use crate::JOB;
use crate::record::LOG;
use crate::setup::Points;

pub struct Outside<'p> {
    pub caller: &'p Calls<'p>,
    pub entropy: Drawn<'p, Rt, aspis_random::Mapped>,
    pub storage: Stored<'p, Rt, Mapped>,
    pub points: Points,
    /// Something secret came or went since the thread last cleared its stack.
    pub secret: bool,
}

impl Clock for Outside<'_> {
    fn now(&mut self) -> Time {
        now(self.caller)
    }
}

impl Entropy for Outside<'_> {
    fn restores(&mut self) -> Option<u64> {
        self.entropy.restores()
    }

    fn machine(&mut self, until: Time) -> Result<Machine, EntropyError> {
        self.entropy.machine(until)
    }

    fn generate(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        self.secret = true;
        self.entropy.generate(out, until)
    }

    fn generate_pr(&mut self, out: &mut [u8], until: Time) -> Result<(), EntropyError> {
        self.secret = true;
        self.entropy.generate_pr(out, until)
    }
}

impl Storage for Outside<'_> {
    fn facts(&mut self, until: Time) -> Result<Facts, StoreError> {
        self.storage.facts(until)
    }

    fn read(
        &mut self,
        at: usize,
        part: &mut [u8; PIECE],
        until: Time,
    ) -> Result<Piece, StoreError> {
        self.secret = true;
        self.storage.read(at, part, until)
    }

    fn put(&mut self, at: usize, part: &[u8], until: Time) -> Result<(), StoreError> {
        self.secret = true;
        self.storage.put(at, part, until)
    }

    fn replace(&mut self, len: usize, until: Time) -> Result<(), StoreError> {
        self.storage.replace(len, until)
    }

    fn renew(&mut self, len: usize, authority: Uuid, until: Time) -> Result<(), StoreError> {
        self.storage.renew(len, authority, until)
    }

    fn reserve(
        &mut self,
        authority: Uuid,
        count: u32,
        until: Time,
    ) -> Result<(u64, u64), StoreError> {
        self.storage.reserve(authority, count, until)
    }

    fn make_table(&mut self, table: &ObjectId, until: Time) -> Result<(), StoreError> {
        self.storage.make_table(table, until)
    }

    fn read_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &mut [u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError> {
        self.secret = true;
        self.storage.read_row(table, row, page, until)
    }

    fn write_row(
        &mut self,
        table: &ObjectId,
        row: usize,
        page: &[u8; PAGE],
        until: Time,
    ) -> Result<(), StoreError> {
        self.secret = true;
        self.storage.write_row(table, row, page, until)
    }
}

impl Searcher for Outside<'_> {
    /// The service asks for it only while a search is on, or to begin one.
    fn job(&self) -> &Job {
        &JOB
    }

    fn go(&mut self) {
        // It fails only for a slot that has no eventcount.
        let gone = self.caller.kernel.advance(self.points.go);
        assert!(gone, "the search isn't told");
    }
}

impl Watcher for Outside<'_> {
    fn changed(&mut self) {
        let told = self.caller.kernel.advance(self.points.changed);
        assert!(told, "the clients aren't told");
    }

    fn note(&mut self, note: Note) {
        match note {
            Note::NoSigns => fixed!(
                LOG,
                WARNING,
                "neither the disk nor the machine has a number, so a copy of this node won't be noticed"
            ),
            Note::Renewing(why) => match why {
                Why::First => fixed!(LOG, NOTICE, "the disk is new, and gets an identity"),
                Why::SlotLost => fixed!(
                    LOG,
                    ERROR,
                    "the disk was in use, and its identity is gone: it gets another one"
                ),
                Why::Moved => fixed!(
                    LOG,
                    WARNING,
                    "the disk or the machine is another one than before: it gets a new identity"
                ),
                Why::Decided => fixed!(
                    LOG,
                    WARNING,
                    "an earlier start decided that the node gets a new identity"
                ),
            },
            Note::Adopted => fixed!(LOG, NOTICE, "a number of the disk or the machine is new"),
            Note::StartNotStored => fixed!(LOG, WARNING, "this start couldn't be counted"),
            Note::TableGone => fixed!(LOG, ERROR, "the key table isn't there: its keys are lost"),
            Note::Table(id) => fixed!(
                LOG,
                INFO,
                "the key table is this node's object {}",
                id.sequence()
            ),
            Note::NothingFound => fixed!(LOG, NOTICE, "a search found no key"),
            Note::Stopped(problem) => stopped(problem),
            Note::MarkNotStored => fixed!(
                LOG,
                ERROR,
                "the copy couldn't be marked: the next start may take the identity for its own"
            ),
            Note::OtherEmergency { is: Some(_), .. } => {
                fixed!(LOG, WARNING, "another emergency key is stored than before")
            }
            Note::OtherEmergency { is: None, .. } => {
                fixed!(
                    LOG,
                    WARNING,
                    "the emergency key of another realm was removed"
                )
            }
        }
    }
}

fn stopped(problem: Problem) {
    match problem {
        Problem::NewMachine => fixed!(LOG, WARNING, "this machine is a copy: no more signatures"),
        Problem::Damaged => fixed!(LOG, ERROR, "the stored identity is damaged"),
        Problem::UnknownFormat => {
            fixed!(
                LOG,
                ERROR,
                "the stored identity has a format of another version"
            )
        }
        Problem::NoKeyFound => fixed!(LOG, ERROR, "the searches find no key"),
        Problem::AuthoritiesFull => {
            fixed!(LOG, ERROR, "the disk has no room for another identity")
        }
        Problem::Renounced => {
            fixed!(
                LOG,
                WARNING,
                "the node's identity was given up: no more signatures"
            )
        }
    }
}
