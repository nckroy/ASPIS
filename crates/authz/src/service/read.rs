// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What readers get: `aspis.tree` and `aspis.audit`. None of it changes
//! anything.
//!
//! **A reader of the tree is held to its role before anything is looked
//! up.** Who may read the audit log is said by its session, which has the
//! group `read` or none.

use alloc::vec::Vec;

use aspis_interfaces::aspis::tree::v1::{
    MINOR,
    types::{FileKind, Item as Listed, Leaf, Marker},
};
use aspis_tree::{Cursor, Found, Item, Path, get, prove};
use idl_rt::view::Bytes;

use super::{Authz, Phase, set::encode};
use crate::{
    disk::{Disk, Trouble, extent},
    error::ReadError,
    limits::*,
    log::{self, HEAD, Head, Salt},
    octets::array,
    rules::trouble,
    scheme::Scheme,
    set::{Caller, prefix, prefix_octets},
    state::{Point, State},
    world::{File, World},
};

/// The most octets of one answer's part (`max_part`).
const PART: usize = 8192;
/// The longest record that `list` gives (`max_listed`).
const LISTED: u32 = 2048;
/// The longest that `prove` gives (`max_proved`).
const PROVED: u32 = 3072;
/// Links in a page (`max_links`).
const PAGE_OF_LINKS: u64 = 64;

/// `newest`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Newest<'a> {
    /// The newest signed root.
    pub root: Option<&'a [u8]>,
    /// Whether it is the newest epoch's.
    pub current: bool,
    /// The number of the newest CRL, or 0.
    pub crl_number: u64,
}

/// A part of something, and the length of the whole.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    /// The octets.
    pub part: Vec<u8>,
    /// How many there are in all.
    pub length: u32,
}

/// `trust`: what a reader needs to trust a root.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TrustNow {
    /// The certificate of the key that signs the tree's roots.
    pub certificate: Vec<u8>,
    /// The number of the CRL.
    pub crl_number: u64,
    /// Its length, for `file`.
    pub crl_length: u32,
}

/// `prove`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Proved {
    /// The epoch of the newest signed root.
    pub epoch: u64,
    /// The record, if there is one and it is short.
    pub record: Option<Vec<u8>>,
    /// The proof against that root.
    pub proof: Vec<u8>,
}

/// `info` of the audit log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Info {
    /// The newest link.
    pub newest: Point,
    /// The last that was folded.
    pub folded: Point,
    /// The oldest entry whose parts are there.
    pub oldest: u64,
    /// The octets of the entries.
    pub octets: u64,
}

impl<W: World, S: Scheme> Authz<W, S> {
    /// `newest`. It reads no file.
    pub fn newest(&self, caller: &Caller<'_>) -> Result<Newest<'_>, ReadError> {
        if caller.role.0 == 0 {
            return Err(ReadError::NotYours);
        }
        let signed = self.signed();
        let state = self.state().and_then(|s| s.realm);
        // While a lost commit is read back, the state isn't known.
        let crl_number = match state {
            Some(realm) => realm.crl_number,
            None => signed.map_or(0, |s| s.crl_number),
        };
        Ok(Newest {
            root: signed.map(|s| &s.octets[..]),
            current: self.phase == Phase::Serving && signed.is_some(),
            crl_number,
        })
    }

    /// `changes`: a part of the *what* of the entry that made an epoch.
    pub fn changes(
        &mut self,
        caller: &Caller<'_>,
        epoch: u64,
        from: u32,
    ) -> Result<Answer, ReadError> {
        if !caller.reads_all() {
            return Err(ReadError::NotYours);
        }
        self.read_with(caller, |s, turn, state| {
            let newest = state.epoch();
            if epoch > newest {
                return Err(ReadError::Moved(newest).into());
            }
            let realm = state.realm.ok_or(ReadError::NotNow)?;
            // The epochs of the links never go down, and of those with one
            // epoch the first made it.
            let (mut low, mut high) = (realm.folded.number + 1, realm.newest.number);
            let mut disk = s.disk(turn);
            while low < high {
                let middle = low + (high - low) / 2;
                if disk.link(middle)?.epoch < epoch {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            let link = disk.link(low)?;
            // Only change sets, new keys and new CRLs make epochs.
            if link.epoch != epoch || !matches!(link.kind, 1 | 3 | 4) {
                return Err(ReadError::Gone.into());
            }
            let (_, part) = s.part(turn, state, &link, true, from)?;
            Ok(Answer {
                part,
                length: link.what_len,
            })
        })
    }

    /// `list`: canonical `item`s, one after another, and whether there may be
    /// more.
    pub fn list(
        &mut self,
        caller: &Caller<'_>,
        epoch: u64,
        under: &[u8],
        after: Option<[u8; Path::LEN]>,
    ) -> Result<(Vec<u8>, bool), ReadError> {
        let allowed = match under.first() {
            Some(tree) => caller.may_read(*tree, false),
            None => caller.reads_all(),
        };
        if !allowed {
            return Err(ReadError::NotYours);
        }
        let nothing = Ok((Vec::new(), false));
        let Some(under) = prefix(under) else {
            return nothing;
        };
        let after = match after.map(Path::from_octets) {
            // A place after every path.
            Some(None) => return nothing,
            Some(after) => after,
            None => None,
        };
        self.read_with(caller, |s, turn, state| {
            let top = s.top_of(state, epoch)?;
            let mut disk = s.disk(turn);
            // The last item may have been a marker, which covers more than its
            // own place.
            let after = match after {
                Some(path) => Some(match get(&mut disk, top, &path).map_err(trouble)? {
                    Found::Revoked { prefix, .. } => prefix.last(),
                    _ => path,
                }),
                None => None,
            };
            let mut cursor = Cursor::new(top, under, after);
            let mut out = Vec::new();
            let mut first = None;
            loop {
                if first.is_some_and(|first| disk.reads - first >= LIST_NODES) {
                    return Ok((out, true));
                }
                let next = match cursor.next(&mut disk).map_err(trouble) {
                    Ok(Some(item)) => list_item(&mut disk, &item),
                    Ok(None) => return Ok((out, false)),
                    Err(e) => Err(e),
                };
                let item = match next {
                    // What was read in time is an answer.
                    Err(Trouble::Late) if !out.is_empty() => return Ok((out, true)),
                    next => next?,
                };
                if out.len() + item.len() > PART {
                    return Ok((out, true));
                }
                out.extend_from_slice(&item);
                first = first.or(Some(disk.reads));
            }
        })
    }

    /// `record`: a part of one record.
    pub fn record(
        &mut self,
        caller: &Caller<'_>,
        epoch: u64,
        path: [u8; Path::LEN],
        from: u32,
    ) -> Result<Answer, ReadError> {
        let path = readable(caller, path)?;
        self.read_with(caller, |s, turn, state| {
            let top = s.top_of(state, epoch)?;
            let mut disk = s.disk(turn);
            let Found::Present(record) = get(&mut disk, top, &path).map_err(trouble)? else {
                return Err(ReadError::NoRecord.into());
            };
            let octets = disk.record(&record)?;
            let part = octets.get(from as usize..).unwrap_or_default();
            Ok(Answer {
                part: part.get(..PART).unwrap_or(part).to_vec(),
                length: record.len,
            })
        })
    }

    /// `prove`: the epoch of the newest signed root, the record if there is a
    /// short one, and the proof.
    pub fn prove(
        &mut self,
        caller: &Caller<'_>,
        path: [u8; Path::LEN],
    ) -> Result<Proved, ReadError> {
        let path = readable(caller, path)?;
        self.read_with(caller, |s, turn, _| {
            let signed = s.signed().filter(|s| s.whole).ok_or(ReadError::NotNow)?;
            let (epoch, top) = (signed.body.epoch().get(), signed.top);
            let mut disk = s.disk(turn);
            let proof = prove(&mut disk, top, &path).map_err(trouble)?;
            let record = match get(&mut disk, top, &path).map_err(trouble)? {
                Found::Present(record) if record.len <= PROVED => Some(disk.record(&record)?),
                _ => None,
            };
            Ok(Proved {
                epoch,
                record,
                proof,
            })
        })
    }

    /// `trust`.
    pub fn trust(&mut self, caller: &Caller<'_>) -> Result<TrustNow, ReadError> {
        if caller.role.0 == 0 {
            return Err(ReadError::NotYours);
        }
        self.read(|s, turn, state| {
            const WHERE: Trouble = Trouble::Damaged("the public files");
            let realm = state.realm.ok_or(ReadError::NotNow)?;
            let tree = FileKind::TREE_CERTIFICATE.0;
            let certificate = s.disk(turn).public(&realm, tree)?.ok_or(WHERE)?;
            let crl = extent(&realm.files, FileKind::CRL.0).ok_or(WHERE)?;
            Ok(TrustNow {
                certificate,
                crl_number: realm.crl_number,
                crl_length: crl.len,
            })
        })
    }

    /// `file`: a part of a public file, by its kind.
    pub fn file(
        &mut self,
        caller: &Caller<'_>,
        which: FileKind,
        from: u32,
    ) -> Result<Answer, ReadError> {
        if caller.role.0 == 0 {
            return Err(ReadError::NotYours);
        }
        self.read(|s, turn, state| {
            let realm = state.realm.ok_or(ReadError::NotNow)?;
            let file = extent(&realm.files, which.0).ok_or(ReadError::NoFile)?;
            let len = (file.len.saturating_sub(from) as usize).min(PART);
            let mut part = alloc::vec![0; len];
            if len > 0 {
                let at = u64::from(file.at) + u64::from(from);
                s.disk(turn).get(File::Public, at, &mut part)?;
            }
            Ok(Answer {
                part,
                length: file.len,
            })
        })
    }

    /// `info` of the audit log. It reads no file.
    pub fn log_info(&self) -> Result<Info, ReadError> {
        let state = self.state().filter(|_| self.is_readable());
        let state = state.ok_or(ReadError::NotNow)?;
        let realm = state.realm.ok_or(ReadError::NotNow)?;
        let oldest = state.segments.iter().flatten().map(|s| s.first).min();
        Ok(Info {
            newest: realm.newest,
            folded: realm.folded,
            oldest: oldest.unwrap_or(realm.newest.number + 1),
            octets: state.contents(),
        })
    }

    /// `links`: the links from a number on, at most 64.
    pub fn links(&mut self, from: u64) -> Result<Vec<log::Link>, ReadError> {
        self.read(|s, turn, state| {
            let realm = state.realm.ok_or(ReadError::NotNow)?;
            if from <= realm.folded.number {
                return Err(ReadError::Gone.into());
            }
            let mut disk = s.disk(turn);
            let mut out = Vec::new();
            for number in from..=realm
                .newest
                .number
                .min(from.saturating_add(PAGE_OF_LINKS - 1))
            {
                out.push(disk.link(number)?);
            }
            Ok(out)
        })
    }

    /// `entry`: a part of the *what* or the *who* of an entry, with its salt.
    pub fn entry(
        &mut self,
        number: u64,
        what: bool,
        from: u32,
    ) -> Result<(Salt, Answer), ReadError> {
        self.read(|s, turn, state| {
            let realm = state.realm.ok_or(ReadError::NotNow)?;
            if number == 0 || number > realm.newest.number {
                return Err(ReadError::NoEntry.into());
            }
            if state.segment_of(number).is_none() {
                return Err(ReadError::Gone.into());
            }
            let link = s.disk(turn).link(number)?;
            let length = if what {
                link.what_len
            } else {
                link.who_len.into()
            };
            if from >= length {
                return Err(ReadError::NoEntry.into());
            }
            let (head, part) = s.part(turn, state, &link, what, from)?;
            let salt = if what { head.what_salt } else { head.who_salt };
            Ok((salt, Answer { part, length }))
        })
    }

    // ---- What they share -------------------------------------------------

    /// Whether the state is known and may be read.
    const fn is_readable(&self) -> bool {
        matches!(
            self.phase,
            Phase::Serving | Phase::Unsigned | Phase::Restored
        )
    }

    /// Reads the tree for a client. After a restore only the ceremony may.
    fn read_with<T>(
        &mut self,
        caller: &Caller<'_>,
        read: impl FnOnce(&mut Self, Turn, &State) -> Result<T, Stopped>,
    ) -> Result<T, ReadError> {
        use aspis_interfaces::aspis::authz::v1::types::Role;
        if self.phase == Phase::Restored && !caller.has(Role::CEREMONY) {
            return Err(ReadError::NotNow);
        }
        self.read(read)
    }

    /// Reads the state's files. A set that was refused may have left
    /// something in them, which goes first.
    fn read<T>(
        &mut self,
        read: impl FnOnce(&mut Self, Turn, &State) -> Result<T, Stopped>,
    ) -> Result<T, ReadError> {
        let turn = self.turn();
        if !self.is_readable() {
            return Err(ReadError::NotNow);
        }
        if self.revert(turn).is_err() {
            return Err(ReadError::NotNow);
        }
        let state = self.state.take().ok_or(ReadError::NotNow)?;
        let done = read(self, turn, &state);
        self.state = Some(state);
        done.map_err(|e| match e {
            Stopped::Refused(e) => e,
            Stopped::Trouble(Trouble::Damaged(what)) => {
                self.damaged(what);
                ReadError::NotNow
            }
            Stopped::Trouble(_) => ReadError::NotNow,
        })
    }

    /// The top of the newest stored tree, if that is the epoch asked for.
    fn top_of(&self, state: &State, epoch: u64) -> Result<Option<aspis_tree::Link>, ReadError> {
        if state.epoch() != epoch {
            return Err(ReadError::Moved(state.epoch()));
        }
        Ok(state.realm.and_then(|r| r.top))
    }

    /// The fields of an entry, and a part of its *what* or *who*.
    fn part(
        &mut self,
        turn: Turn,
        state: &State,
        link: &log::Link,
        what: bool,
        from: u32,
    ) -> Result<(Head, Vec<u8>), Stopped> {
        let (row, segment) = state.segment_of(link.number).ok_or(ReadError::Gone)?;
        let mut disk = self.disk(turn);
        disk.open_segment(row, segment)?;
        let file = File::Segment(row);
        let head = Head::decode(&disk.array(file, link.at.into())?).ok();
        let same = |h: &Head| {
            (h.number, h.kind, h.what_len, h.who_len)
                == (link.number, link.kind, link.what_len, link.who_len)
        };
        let head = head
            .filter(same)
            .ok_or(Trouble::Damaged("an entry of the log"))?;
        let begin = u64::from(link.at) + HEAD as u64;
        let (begin, len) = if what {
            (begin, head.what_len)
        } else {
            (begin + u64::from(head.what_len), head.who_len.into())
        };
        let len = (len.saturating_sub(from) as usize).min(PART);
        let mut part = alloc::vec![0; len];
        if len > 0 {
            disk.get(file, begin + u64::from(from), &mut part)?;
        }
        Ok((head, part))
    }
}

/// Why a read ends without an answer.
enum Stopped {
    Refused(ReadError),
    Trouble(Trouble),
}

impl From<ReadError> for Stopped {
    fn from(e: ReadError) -> Self {
        Self::Refused(e)
    }
}

impl From<Trouble> for Stopped {
    fn from(e: Trouble) -> Self {
        Self::Trouble(e)
    }
}

/// The path, if the client may ask for this one. A tree above 15 is
/// nobody's.
fn readable(caller: &Caller<'_>, path: [u8; Path::LEN]) -> Result<Path, ReadError> {
    let path = Path::from_octets(path).ok_or(ReadError::NotYours)?;
    if caller.may_read(path.tree(), true) {
        Ok(path)
    } else {
        Err(ReadError::NotYours)
    }
}

/// One item as `list` gives it.
fn list_item<W: World>(disk: &mut Disk<'_, W>, item: &Item) -> Result<Vec<u8>, Trouble> {
    let record = match item {
        Item::Leaf { record, .. } if record.len <= LISTED => Some(disk.record(record)?),
        _ => None,
    };
    let listed = match item {
        Item::Leaf { path, record: at } => Listed::Leaf(Leaf {
            path: array(path.as_octets()),
            hash: array(at.hash.as_octets()),
            length: at.len,
            record: record.as_deref().map(Bytes::from),
        }),
        Item::Marker { prefix, epoch } => Listed::Marker(Marker {
            prefix: prefix_octets(prefix),
            epoch: *epoch,
        }),
    };
    encode(MINOR, |w, cx| listed.encode(w, cx)).map_err(|_| Trouble::Damaged("an item"))
}
