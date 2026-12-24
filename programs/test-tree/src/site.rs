// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! [`Site`], what the stand-in answers: every method of `aspis.tree/1`, as
//! its interface has it, from the realm of [`realm`](crate::realm).

use alloc::{vec, vec::Vec};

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
    realm::{Epoch, build, epochs},
};

/// The realm, and the epoch of it that is served.
#[derive(Clone, Debug)]
pub struct Site {
    papers: Papers,
    epochs: Vec<Epoch>,
    /// 0: none.
    serves: u64,
}

impl Site {
    /// The realm on this day, of which nothing is served yet. `run` is the
    /// program's run, from 1 on.
    pub fn new(now: i64, run: u64) -> Result<Self, Failed> {
        let keys = Keys::committed().ok_or(Failed("the keys"))?;
        Ok(Self {
            papers: Papers::signed(&keys, now, run)?,
            epochs: epochs(&keys)?,
            serves: 0,
        })
    }

    /// The last epoch that there is.
    pub fn last(&self) -> u64 {
        self.epochs.len() as u64
    }

    /// Serves this epoch from now on. 0 is none. False if there is no such.
    pub fn serve(&mut self, epoch: u64) -> bool {
        let is_there = epoch <= self.last();
        if is_there {
            self.serves = epoch;
        }
        is_there
    }

    /// The epoch with this number.
    fn epoch(&self, number: u64) -> Result<&Epoch, Refused> {
        if self.serves == 0 {
            return Err(Refused::NotNow);
        }
        let at = number.checked_sub(1).and_then(|n| usize::try_from(n).ok());
        let epoch = at.and_then(|at| self.epochs.get(at));
        epoch
            .filter(|_| number <= self.serves)
            .ok_or(Refused::Moved(self.serves))
    }

    /// The tree that is read: the newest one alone.
    fn newest_only(&self, number: u64) -> Result<&Epoch, Refused> {
        let epoch = self.epoch(number)?;
        if number < self.serves {
            return Err(Refused::Moved(self.serves));
        }
        Ok(epoch)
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
        let root = self.epoch(self.serves).ok().map(|epoch| epoch.root.clone());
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
        Ok(part(&self.epoch(epoch)?.what, from))
    }

    fn list(&mut self, epoch: u64, after: Option<[u8; Path::LEN]>) -> Result<Page, Refused> {
        let mut page = Page {
            items: Vec::new(),
            more: false,
        };
        let after = |path: &Path| after.is_none_or(|after| path.octets() > after);
        let records = &self.newest_only(epoch)?.records;
        for (path, record) in records.iter().filter(|(path, _)| after(path)) {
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
        let records = &self.newest_only(epoch)?.records;
        Ok(part(records.get(path).ok_or(Refused::Absent)?, from))
    }

    fn prove(&mut self, path: &Path) -> Result<Proved, Refused> {
        let records = &self.epoch(self.serves)?.records;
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
