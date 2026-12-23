// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The part of a file or a disk that the copies lie in.

use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use aspis_crash_copy::{Failed, Medium, PLACE_LEN, PLACES, Room, places};
use aspis_gpt::{Error, Guid, ReadError, SECTOR_SIZE, Scratch, Sector, SectorReader, find};

use crate::open_file;

/// The octets of all places.
const COPIES_LEN: u64 = PLACES as u64 * PLACE_LEN;

/// The copies' partition, or one place by itself.
pub struct Disk {
    path: PathBuf,
    file: File,
    /// Where it begins in the file, and how long it is.
    base: u64,
    length: u64,
    places: usize,
    /// Why the last access failed, which [`Failed`] can't say.
    error: Option<io::Error>,
}

/// A file or a disk, with its size.
fn sized(path: &Path, writes: bool) -> Result<(File, u64), String> {
    let mut file = open_file(path, writes)?;
    let says = |e: io::Error| format!("{}: {e}", path.display());
    let kind = file.metadata().map_err(says)?;
    if kind.is_dir() {
        return Err(format!("{} is a directory", path.display()));
    }
    // For a disk, Linux says how large it is here. macOS says 0.
    let size = match kind.is_file() {
        true => kind.len(),
        false => file.seek(SeekFrom::End(0)).unwrap_or(0),
    };
    if size == 0 && !kind.is_file() {
        return Err(format!(
            "this system doesn't say how large {} is: copy it to a file first, and name that \
             file here",
            path.display()
        ));
    }
    Ok((file, size))
}

struct Sectors<'a>(&'a File, u64);

impl SectorReader for Sectors<'_> {
    fn sectors(&self) -> u64 {
        self.1 / SECTOR_SIZE as u64
    }

    fn read(&mut self, lba: u64, into: &mut Sector) -> Result<(), ReadError> {
        let at = lba.checked_mul(SECTOR_SIZE as u64).ok_or(ReadError)?;
        self.0.read_exact_at(into, at).map_err(|_| ReadError)
    }
}

impl Disk {
    /// One place by itself.
    pub fn region(path: &Path, writes: bool) -> Result<Self, String> {
        let (file, size) = sized(path, writes)?;
        if size < PLACE_LEN {
            return Err(format!(
                "{} has {size} octets, and a copy's place has {PLACE_LEN}",
                path.display()
            ));
        }
        Ok(Self {
            path: path.into(),
            file,
            base: 0,
            length: PLACE_LEN,
            places: 1,
            error: None,
        })
    }

    /// The copies' partition of a disk.
    pub fn find(path: &Path, writes: bool) -> Result<Self, String> {
        let (file, size) = sized(path, writes)?;
        let mut sectors = Sectors(&file, size);
        let found = find(&mut sectors, &mut Scratch::new(), Guid::ASPIS_CRASH_COPIES);
        let partition = found.map(|found| found.partition).map_err(|e| {
            let why = match e {
                Error::NotFound => "it has no partition for crash copies".into(),
                Error::Ambiguous => "it has more than one partition for crash copies".into(),
                e => format!("its partition table can't be read ({e}): is it a whole disk?"),
            };
            format!("{}: {why}", path.display())
        })?;
        let octets = |sectors: u64| sectors.checked_mul(SECTOR_SIZE as u64);
        let (base, length) = octets(partition.first)
            .zip(octets(partition.sectors()))
            .ok_or(format!("{}: too large", path.display()))?;
        if length < COPIES_LEN {
            return Err(format!(
                "{}: the copies' partition has {length} octets, and the places take {COPIES_LEN}",
                path.display()
            ));
        }
        Ok(Self {
            path: path.into(),
            file,
            base,
            length,
            places: PLACES,
            error: None,
        })
    }

    /// How many places there are.
    pub fn places(&self) -> usize {
        self.places
    }

    /// Says that an access failed, and why.
    pub fn failed(&mut self, what: &str) -> String {
        let why = self
            .error
            .take()
            .map_or("the copy ends too early".into(), |e| e.to_string());
        format!("{} can't be {what}: {why}", self.path.display())
    }

    /// Writes zeros over a whole place, its head first.
    pub fn wipe(&mut self, index: usize) -> Result<(), String> {
        let done = places::erase(self, index, &mut Box::new(Room::new()));
        done.map_err(|_| self.failed("written"))
    }

    /// Writes zeros over what the partition has behind the last place.
    pub fn wipe_rest(&mut self) -> Result<(), String> {
        let zeros = vec![0; 1 << 20];
        let mut at = self.places as u64 * PLACE_LEN;
        while at < self.length {
            let now = (self.length - at).min(zeros.len() as u64);
            let done = self.write(at, &zeros[..now as usize]);
            done.map_err(|_| self.failed("written"))?;
            at += now;
        }
        self.flush().map_err(|_| self.failed("written"))
    }

    /// Where an access lies in the file.
    fn at(&self, at: u64, len: usize) -> Result<u64, Failed> {
        let end = at.checked_add(len as u64).ok_or(Failed)?;
        if end > self.length {
            return Err(Failed);
        }
        self.base.checked_add(at).ok_or(Failed)
    }

    fn noted(&mut self, done: io::Result<()>) -> Result<(), Failed> {
        done.map_err(|e| {
            self.error = Some(e);
            Failed
        })
    }
}

impl Medium for Disk {
    fn read(&mut self, at: u64, to: &mut [u8]) -> Result<(), Failed> {
        let done = self.file.read_exact_at(to, self.at(at, to.len())?);
        self.noted(done)
    }

    fn write(&mut self, at: u64, from: &[u8]) -> Result<(), Failed> {
        let done = self.file.write_all_at(from, self.at(at, from.len())?);
        self.noted(done)
    }

    fn flush(&mut self) -> Result<(), Failed> {
        let done = self.file.sync_all();
        self.noted(done)
    }
}
