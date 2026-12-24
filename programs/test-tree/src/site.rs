// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Site`], what the stand-in answers: every method of `aspis.tree/1`, as
//! its interface has it, from the realm of [`realm`](crate::realm), or from one
//! of [`worlds`](crate::worlds).

use alloc::{collections::BTreeMap, vec, vec::Vec};

use aspis_interfaces::aspis::tree::v1::{
    MINOR,
    consts::{MAX_LISTED, MAX_PART, MAX_PROVED},
    types::{FileKind, Item, Leaf},
};
use aspis_tree::{Path, hash, prove};
use aspis_tree_replica::source::{Newest, Page, Part, Proved, Refused, Source, Trust};
use idl_rt::{
    view::{Array, Bytes, Seq},
    wire::{EncodeCx, Writer},
};

use crate::{
    papers::{Failed, Keys, Papers, ROOT},
    realm::{Epoch, build, epochs, same},
    worlds::World,
};

/// The epochs of a world. The second one's tree is the first one's.
const TWO: usize = 2;

/// What is served.
#[derive(Clone, Debug)]
enum Has {
    /// The realm's epochs, from 1 on.
    Epochs(Vec<Epoch>),
    /// The tree of a world.
    Pages(Pages),
}

/// One tree, as its readers get it. Its records are nowhere else: there are 8
/// MiB of them.
#[derive(Clone, Debug)]
struct Pages {
    roots: [Vec<u8>; TWO],
    /// Each page, and the path of its last record.
    pages: Vec<(Path, Vec<u8>)>,
    /// The records that are too long for a page.
    longer: BTreeMap<Path, Vec<u8>>,
}

/// The realm, and the epoch of it that is served.
#[derive(Clone, Debug)]
pub struct Site {
    papers: Papers,
    has: Has,
    /// 0: none.
    serves: u64,
    /// Whether the newest epoch's last page is held back, and whether a reader
    /// has asked for it since.
    holds: bool,
    is_awaited: bool,
}

impl Site {
    /// The realm on this day, of which nothing is served yet. `run` is the
    /// program's run, from 1 on.
    pub fn new(now: i64, run: u64) -> Result<Self, Failed> {
        let keys = Keys::committed().ok_or(Failed("the keys"))?;
        let has = Has::Epochs(epochs(&keys)?);
        Self::with(&keys, has, now, run)
    }

    /// The same, with the tree of a world.
    pub fn of(world: World, now: i64, run: u64) -> Result<Self, Failed> {
        let keys = Keys::committed().ok_or(Failed("the keys"))?;
        let records = world.records()?;
        let roots = same(&keys, &records)?;
        let mut pages: Vec<(Path, Vec<u8>)> = Vec::new();
        let mut longer = BTreeMap::new();
        for (path, record) in records {
            let item = listed(&path, &record);
            match pages.last_mut() {
                Some((last, page)) if page.len() + item.len() <= MAX_PART as usize => {
                    page.extend(item);
                    *last = path;
                }
                _ => pages.push((path, item)),
            }
            if record.len() > MAX_LISTED as usize {
                longer.insert(path, record);
            }
        }
        let has = Has::Pages(Pages {
            roots,
            pages,
            longer,
        });
        Self::with(&keys, has, now, run)
    }

    fn with(keys: &Keys, has: Has, now: i64, run: u64) -> Result<Self, Failed> {
        Ok(Self {
            papers: Papers::signed(keys, now, run)?,
            has,
            serves: 0,
            holds: false,
            is_awaited: false,
        })
    }

    /// The last epoch that there is.
    pub fn last(&self) -> u64 {
        match &self.has {
            Has::Epochs(epochs) => epochs.len() as u64,
            Has::Pages(_) => TWO as u64,
        }
    }

    /// Serves this epoch from now on. 0 is none. False if there is no such.
    pub fn serve(&mut self, epoch: u64) -> bool {
        let is_there = epoch <= self.last();
        if is_there {
            self.serves = epoch;
            (self.holds, self.is_awaited) = (false, false);
        }
        is_there
    }

    /// The same, but for the last page of its tree: `NotNow` is the answer to
    /// whoever asks for that, until an epoch is served again. So a reader has
    /// all but one page of it, for as long as a test likes.
    pub fn hold_back(&mut self, epoch: u64) -> bool {
        let is_there = self.serve(epoch);
        self.holds = is_there;
        is_there
    }

    /// Whether a reader has asked for the page that is held back.
    pub fn is_awaited(&self) -> bool {
        self.is_awaited
    }

    /// Whether this epoch can be read.
    fn epoch(&self, number: u64) -> Result<usize, Refused> {
        if self.serves == 0 {
            return Err(Refused::NotNow);
        }
        let at = number.checked_sub(1).and_then(|n| usize::try_from(n).ok());
        at.filter(|_| number <= self.serves)
            .ok_or(Refused::Moved(self.serves))
    }

    /// The tree that is read: the newest one alone.
    fn newest_only(&self, number: u64) -> Result<usize, Refused> {
        let epoch = self.epoch(number)?;
        if number < self.serves {
            return Err(Refused::Moved(self.serves));
        }
        Ok(epoch)
    }

    fn root(&self) -> Option<&[u8]> {
        let at = self.epoch(self.serves).ok()?;
        match &self.has {
            Has::Epochs(epochs) => Some(&epochs.get(at)?.root),
            Has::Pages(world) => Some(world.roots.get(at)?),
        }
    }
}

fn part(octets: &[u8], from: u32) -> Part {
    let rest = octets.get(from as usize..).unwrap_or_default();
    Part {
        octets: rest.iter().copied().take(MAX_PART as usize).collect(),
        length: octets.len() as u32,
    }
}

/// A record as a page has it.
fn listed(path: &Path, record: &[u8]) -> Vec<u8> {
    let cx = EncodeCx {
        minor: MINOR,
        ..EncodeCx::ANY
    };
    let hash = hash::record(record).octets();
    let is_short = record.len() <= MAX_LISTED as usize;
    let leaf = Item::Leaf(Leaf {
        path: Array(Seq::Slice(&path.as_octets()[..])),
        hash: Array(Seq::Slice(&hash)),
        length: record.len() as u32,
        record: is_short.then(|| Bytes::from(record)),
    });
    let mut measured = Writer::measure();
    let mut octets = Vec::new();
    if leaf.encode(&mut measured, &cx).is_ok() {
        octets = vec![0; measured.len()];
        if leaf.encode(&mut Writer::new(&mut octets), &cx).is_err() {
            octets.clear();
        }
    }
    octets
}

impl Source for Site {
    fn newest(&mut self) -> Result<Newest, Refused> {
        let root = self.root().map(<[u8]>::to_vec);
        Ok(Newest {
            current: root.is_some(),
            root,
            crl_number: self.papers.crl_number,
        })
    }

    fn trust(&mut self) -> Result<Trust, Refused> {
        self.epoch(self.serves)?;
        Ok(Trust {
            certificate: self.papers.tree.clone(),
            crl_number: self.papers.crl_number,
            crl_length: self.papers.crl.len() as u32,
        })
    }

    fn file(&mut self, which: FileKind, from: u32) -> Result<Part, Refused> {
        self.epoch(self.serves)?;
        match which {
            FileKind::ROOT_CERTIFICATE => Ok(part(ROOT, from)),
            FileKind::TREE_CERTIFICATE => Ok(part(&self.papers.tree, from)),
            FileKind::CRL => Ok(part(&self.papers.crl, from)),
            _ => Err(Refused::Absent),
        }
    }

    fn changes(&mut self, epoch: u64, from: u32) -> Result<Part, Refused> {
        if epoch == 0 {
            return Err(Refused::Gone);
        }
        let at = self.epoch(epoch)?;
        match &self.has {
            Has::Epochs(epochs) => Ok(part(&epochs[at].what, from)),
            // It doesn't say, so the whole tree is read.
            Has::Pages(_) => Err(Refused::Gone),
        }
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let mut page = Page {
            items: Vec::new(),
            more: false,
        };
        let after = |path: &Path| after.is_none_or(|after| path.octets() > after);
        let at = self.newest_only(epoch)?;
        let epochs = match &self.has {
            Has::Epochs(epochs) => epochs,
            Has::Pages(world) => {
                // A page is asked for by the last record of the one before.
                let n = world.pages.partition_point(|(last, _)| !after(last));
                let (_, items) = world.pages.get(n).ok_or(Refused::Absent)?;
                page.items.clone_from(items);
                page.more = n + 1 < world.pages.len();
                if self.holds && !page.more {
                    self.is_awaited = true;
                    return Err(Refused::NotNow);
                }
                return Ok(page);
            }
        };
        for (path, record) in epochs[at].records.iter().filter(|(path, _)| after(path)) {
            let item = listed(path, record);
            if page.items.len() + item.len() > MAX_PART as usize {
                page.more = true;
                break;
            }
            page.items.extend(item);
        }
        Ok(page)
    }

    fn record(&mut self, epoch: u64, path: &Path, from: u32) -> Result<Part, Refused> {
        let at = self.newest_only(epoch)?;
        let records = match &self.has {
            Has::Epochs(epochs) => &epochs[at].records,
            Has::Pages(world) => &world.longer,
        };
        Ok(part(records.get(path).ok_or(Refused::Absent)?, from))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        let at = self.epoch(self.serves)?;
        let Has::Epochs(epochs) = &self.has else {
            // Nobody asks a world for one.
            return Err(Refused::NotNow);
        };
        let records = &epochs[at].records;
        let (mut store, top) = build(records).map_err(|_| Refused::NotNow)?;
        let proof = prove(&mut store, top, path).map_err(|_| Refused::NotNow)?;
        let record = records.get(path);
        Ok(Proved {
            epoch: self.serves,
            record: record.filter(|r| r.len() <= MAX_PROVED as usize).cloned(),
            proof,
        })
    }
}
