// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The start, in pieces of a turn each, so that a message is answered
//! between any two; the same way back after a commit whose answer was lost;
//! and the signature of the newest body.

use alloc::{boxed::Box, vec::Vec};

use aspis_crypto::composite::{CompositeVerifyingKey, prehash};
use aspis_object_id::{ObjectId, Uuid, well_known};
use aspis_tree::{Node, ReadNodes, root::TreeKey};

use super::{Authz, Next, Phase, Retry, Signed};
use crate::{
    disk::{Sizes, Trouble},
    error::{SetError, WaitsFor},
    limits::*,
    restore::{AFTER_A_RESTORE, AfterRestore},
    scheme::Scheme,
    state::{self, Ids, State, StateError},
    world::{File, Note, StoreError, Time, World},
};

/// What a start does next.
#[derive(Clone, Copy)]
pub(super) enum Stage {
    /// Put every file back to what was last committed.
    Revert,
    /// Ask for the node's authority.
    Node,
    /// Open the state.
    Open(Uuid),
    /// Read it.
    Load,
    /// Open this one of the other files.
    Files(u8),
    /// Compare the newest body with the tree's top and the log's end.
    Compare,
}

/// Why a piece of a start didn't end well.
enum Failed {
    /// It is tried again.
    Again,
    /// The state is of a format that this version doesn't know.
    Format(u16),
    Damaged(&'static str),
}

impl From<Trouble> for Failed {
    fn from(e: Trouble) -> Self {
        match e {
            Trouble::Damaged(what) => Self::Damaged(what),
            _ => Self::Again,
        }
    }
}

impl From<StoreError> for Failed {
    fn from(_: StoreError) -> Self {
        Self::Again
    }
}

impl<W: World, S: Scheme> Authz<W, S> {
    /// One piece of a start.
    pub(super) fn start(&mut self, turn: Turn) -> Next {
        match self.piece(turn, self.stage) {
            Ok(Some(next)) => {
                self.stage = next;
                self.retry = Retry::NONE;
                Next::Now
            }
            Ok(None) => {
                self.retry = Retry::NONE;
                Next::Now
            }
            Err(Failed::Again) => {
                let at = self.w.now().after(START_AGAIN);
                self.retry.at = at;
                Next::At(at)
            }
            Err(Failed::Format(format)) => {
                self.w.note(Note::UnknownFormat(format));
                self.enter(Phase::Damaged);
                Next::Idle
            }
            Err(Failed::Damaged(what)) => {
                self.damaged(what);
                Next::Idle
            }
        }
    }

    /// A call that is all of its turn may take its whole limit.
    fn alone(&mut self) -> Time {
        self.w.now().after(STORAGE_LIMIT)
    }

    fn piece(&mut self, turn: Turn, stage: Stage) -> Result<Option<Stage>, Failed> {
        Ok(match stage {
            Stage::Revert => {
                let until = self.alone();
                self.w.revert(until)?;
                self.dirty = false;
                Some(Stage::Node)
            }
            Stage::Node => {
                let until = self.w.now().after(KEY_LIMIT);
                let node = self.w.node(until).map_err(|_| Failed::Again)?;
                Some(Stage::Open(node))
            }
            Stage::Open(node) => {
                let id = state_id(node).ok_or(Failed::Again)?;
                let until = self.alone();
                match self.w.open(File::State, &id, until)? {
                    Some(state::LEN) => Some(Stage::Load),
                    Some(_) => return Err(Failed::Damaged("the state's length")),
                    // Whose state is looked for elsewhere, and when it is
                    // certain that there never was a realm, is the next step's
                    // (C30a, step 3). Until then nobody may take this for a
                    // disk without a realm.
                    None => {
                        self.w.note(Note::NoState);
                        self.enter(Phase::Unknown);
                        None
                    }
                }
            }
            Stage::Load => {
                let mut disk = self.disk(turn);
                let mut pages = Vec::with_capacity(state::PAGES);
                for page in 0..state::PAGES {
                    pages.push(disk.array(File::State, (page * PAGE) as u64)?);
                }
                let state = State::from_pages(&pages).map_err(|e| match e {
                    StateError::Format(format) => Failed::Format(format),
                    StateError::Damaged(what) => Failed::Damaged(what),
                })?;
                self.sizes = Sizes::default();
                self.loading = Some(Box::new(state));
                Some(Stage::Files(0))
            }
            Stage::Files(_) | Stage::Compare => {
                let Some(state) = self.loading.take() else {
                    return Ok(Some(Stage::Revert));
                };
                let next = self.with_state(turn, stage, &state);
                if let Ok(None) = next {
                    self.begin_with(state);
                } else {
                    self.loading = Some(state);
                }
                next?
            }
        })
    }

    /// The pieces after the state was read.
    fn with_state(
        &mut self,
        turn: Turn,
        stage: Stage,
        state: &State,
    ) -> Result<Option<Stage>, Failed> {
        if let Stage::Files(n) = stage {
            let more = self.open_file(state, n)?;
            return Ok(Some(if more {
                Stage::Files(n + 1)
            } else {
                Stage::Compare
            }));
        }
        self.compare(turn, state)?;
        Ok(None)
    }

    /// Opens the `n`th file beside the state, and says whether there was one.
    fn open_file(&mut self, state: &State, n: u8) -> Result<bool, Failed> {
        let ids = &state.ids;
        let current = state.current();
        let (file, id, least) = match n {
            0 => {
                let least = u64::from(state.nodes.end()) * Node::STORED_LEN as u64;
                (File::Nodes, ids.nodes, least)
            }
            1 => {
                let least = u64::from(state.records.end()) * u64::from(UNIT);
                (File::Records, ids.records, least)
            }
            2 => (File::Links, ids.links, 0),
            3 => {
                let files = state.realm.iter().flat_map(|r| &r.files);
                let end = files.map(|f| f.at + f.len).max();
                (File::Public, ids.public, end.unwrap_or(0).into())
            }
            4 => match current {
                Some((row, s)) => (File::Segment(row), s.id, s.octets.into()),
                None => return Ok(false),
            },
            _ => return Ok(false),
        };
        let until = self.alone();
        let size = self
            .w
            .open(file, &id, until)?
            .filter(|size| *size >= least)
            .ok_or(Failed::Damaged("a file's length"))?;
        match file {
            File::Nodes => self.sizes.nodes = size,
            File::Records => self.sizes.records = size,
            File::Links => self.sizes.links = size,
            File::Public => self.sizes.public = size,
            File::Segment(row) => self.sizes.current = Some((row, size)),
            File::State => {}
        }
        Ok(true)
    }

    /// Whether the files are the ones that the state speaks of: the tree's
    /// top, and the end of the log.
    fn compare(&mut self, turn: Turn, state: &State) -> Result<(), Failed> {
        let Some(realm) = state.realm else {
            return Ok(());
        };
        let mut disk = self.disk(turn);
        if let Some(top) = realm.top
            && disk.read(top.at)?.hash() != Ok(top.hash)
        {
            return Err(Failed::Damaged("the tree's top node"));
        }
        let newest = disk.link(realm.newest.number)?;
        let before = match realm.newest.number - 1 {
            n if n == realm.folded.number => realm.folded.hash,
            n => disk.link(n)?.link,
        };
        let right = newest.link == realm.newest.hash
            && newest.follows(&before)
            && newest.epoch == state.epoch()
            && state.current().is_some_and(|(_, s)| {
                u64::from(newest.at) + newest.entry_len() == u64::from(s.octets)
            });
        let made = disk.link(realm.body_link)?;
        if !right || made.link != realm.body.contents().audit || made.epoch != state.epoch() {
            return Err(Failed::Damaged("the end of the log"));
        }
        Ok(())
    }

    /// The state was read, and it is whole.
    fn begin_with(&mut self, state: Box<State>) {
        let phase = match &state.realm {
            None => Phase::NoRealm,
            // The one place where the open question is asked.
            Some(realm) if realm.restored && AFTER_A_RESTORE == AfterRestore::NewKeyFirst => {
                Phase::Restored
            }
            Some(realm) => match &self.signed {
                // Nothing was stored since, so the root that this run has is
                // the newest still.
                Some(signed) if signed.body == realm.body => Phase::Serving,
                _ => Phase::Unsigned,
            },
        };
        self.state = Some(state);
        self.enter(phase);
    }

    /// Nobody knows whether the last commit was stored: the files are put back
    /// and read again.
    pub(super) fn start_over(&mut self) {
        self.w.note(Note::CommitUnknown);
        self.state = None;
        self.stage = Stage::Revert;
        self.retry = Retry::NONE;
        self.enter(Phase::Starting);
    }

    /// Stores a state that says "no realm", with its empty files. **It is for
    /// a disk of which it is certain that it never had a realm.** Finding that
    /// out is step 3's of C30a, and it is this method's only caller then.
    pub fn store_no_realm(&mut self) -> Result<(), SetError> {
        let turn = self.turn();
        if self.phase != Phase::Unknown {
            return Err(SetError::NotNow(WaitsFor::PERSON));
        }
        self.revert(turn).map_err(|e| self.refused(e))?;
        let made = self.write_no_realm(turn).map_err(|e| self.refused(e))?;
        let until = self.disk(turn).until().map_err(|e| self.refused(e))?;
        // The whole limit, since nothing follows.
        let until = until.max(self.w.now().after(STORAGE_LIMIT));
        let files = [
            File::State,
            File::Nodes,
            File::Records,
            File::Links,
            File::Public,
        ];
        self.commit(&files, until)?;
        self.state = Some(made);
        self.enter(Phase::NoRealm);
        Ok(())
    }

    fn write_no_realm(&mut self, turn: Turn) -> Result<Box<State>, Trouble> {
        let mut disk = self.disk(turn);
        let until = turn.call(disk.look()?, SMALL_LIMIT);
        let mut random = [[0; 5]; 4];
        let mut octets = [0; 20];
        disk.w
            .generate(&mut octets, until)
            .map_err(|_| Trouble::Storage)?;
        for (to, from) in random.iter_mut().zip(octets.chunks(5)) {
            *to = crate::octets::padded(from);
        }
        let mut create = |file, random, size| {
            let until = disk.until()?;
            *disk.dirty = true;
            let id = disk.w.create(file, random, size, until)?;
            Ok::<ObjectId, Trouble>(id)
        };
        let [a, b, c, d] = random;
        let nodes = u64::from(NODES_GROW) * Node::STORED_LEN as u64;
        let records = u64::from(UNITS_GROW) * u64::from(UNIT);
        let links = LINKS_GROW * crate::log::Link::LEN as u64;
        create(File::State, [0; 5], state::LEN)?;
        let ids = Ids {
            nodes: create(File::Nodes, a, nodes)?,
            records: create(File::Records, b, records)?,
            links: create(File::Links, c, links)?,
            public: create(File::Public, d, PAGE as u64)?,
        };
        *disk.sizes = Sizes {
            nodes,
            records,
            links,
            public: PAGE as u64,
            ..Sizes::default()
        };
        let state = Box::new(State::new(ids));
        for (page, octets) in state.pages(None) {
            disk.put(File::State, page * PAGE as u64, &octets[..])?;
        }
        Ok(state)
    }

    /// Commits, and says what came of it.
    pub(super) fn commit(&mut self, files: &[File], until: Time) -> Result<(), SetError> {
        match self.w.commit(files, until) {
            Ok(()) => {
                self.dirty = false;
                Ok(())
            }
            Err(StoreError::Unknown) => {
                self.start_over();
                Err(SetError::Unfinished)
            }
            Err(StoreError::Refused) => Err(SetError::NotNow(WaitsFor::STORAGE)),
            Err(StoreError::Full) => Err(SetError::NoSpace),
        }
    }

    // ---- The signature ---------------------------------------------------

    /// One more try for the newest body: the key, if it isn't known, or the
    /// signature.
    pub(super) fn sign_again(&mut self, turn: Turn) -> Next {
        let done = if self.has_its_key() {
            self.sign(turn)
        } else {
            self.ask_key()
        };
        if !done {
            let now = self.w.now();
            self.retry.failed(now);
            return Next::At(self.retry.at);
        }
        Next::Now
    }

    fn body(&self) -> Option<&aspis_tree::root::RootBody> {
        self.state.as_ref()?.realm.as_ref().map(|r| &r.body)
    }

    fn has_its_key(&self) -> bool {
        let id = self.key.as_ref().map(TreeKey::id);
        id.is_some() && id == self.body().map(|b| b.key_id())
    }

    /// Asks for the key service's key. The newest body names its key by a
    /// hash, so a key that has that hash is the one that its generation was
    /// given to.
    fn ask_key(&mut self) -> bool {
        let Some(body) = self.body().copied() else {
            return false;
        };
        let until = self.w.now().after(KEY_LIMIT);
        let Ok(key) = self.w.public_key(until) else {
            return false;
        };
        let key = CompositeVerifyingKey::from_bytes(&key[..]).ok();
        let key = key.map(|key| TreeKey::new(body.generation(), key));
        self.key = key.filter(|key| key.id() == body.key_id());
        if self.key.is_none() {
            self.w.note(Note::OtherKey(body.epoch().get()));
        }
        self.key.is_some()
    }

    /// Has the newest body signed, checks the signature, and makes it the
    /// newest root. It touches no page.
    pub(super) fn sign(&mut self, turn: Turn) -> bool {
        let (Some(realm), true) = (
            self.state.as_ref().and_then(|s| s.realm),
            self.has_its_key(),
        ) else {
            return false;
        };
        let Some(until) = turn.sign(self.w.now()) else {
            return false;
        };
        let body = realm.body;
        let mut octets = body.octets();
        let Ok(signature) = self.w.sign(&prehash(&octets), until) else {
            return false;
        };
        let verified = self
            .key
            .as_ref()
            .and_then(|key| S::verify(&body, &signature, key));
        let Some(verified) = verified else {
            self.w.note(Note::WrongSignature(body.epoch().get()));
            return false;
        };
        octets.extend_from_slice(&signature[..]);
        self.signed = Some(Signed {
            body,
            octets,
            verified,
            top: realm.top,
            whole: true,
        });
        self.retry = Retry::NONE;
        self.phase = Phase::Serving;
        self.w.changed();
        true
    }
}

/// The state object's ID under a node's authority.
fn state_id(node: Uuid) -> Option<ObjectId> {
    well_known::authz_state(node)
}
