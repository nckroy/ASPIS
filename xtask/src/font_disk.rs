// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask fonts`: the font disk, on which a person's own font files come to
//! a node (C44a, step S4).
//!
//! ```text
//! cargo xtask fonts add <file>...      checks fonts, and puts them on the disk
//! cargo xtask fonts list               what is on it
//! cargo xtask fonts remove <name>...   takes files off it
//!     [--disk <file>]                  another font disk than that of
//!                                      `cargo xtask run --window --login`
//! ```
//!
//! **Nothing is built for it.** The disk is a file, `build/login-realm/fonts.img`,
//! in the format that `aspis_fonts::disk` has. A node reads it while it runs, and
//! has a copy of its own of each font that somebody loaded there.
//!
//! **It works while a node has the disk.** The file is always the same one, and
//! never changes its length. [`BEING_WRITTEN`] takes the place of the table first,
//! and the table comes last, so a node never reads half of it. One that reads a
//! font meanwhile finds out by its digest. If this is cut off, the next `add`
//! begins an empty disk.
//!
//! **It writes to font disks alone.** A file that is neither empty nor one is
//! refused, so no wrong name costs a node its disk.
//!
//! Each file is checked as the node checks it, with the same code, and refused in
//! the words of the node's `fl`. If one is refused, none is written.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use aspis_commands::commands;
use aspis_font_info::About;
use aspis_fonts::{
    Checked,
    disk::{self, ALIGNMENT, Disk, FILES, FileName, HEAD, MARK, Offer, SECTOR, SIZE, Unread},
    library, limits,
    loading::Unused,
};
use aspis_interfaces::aspis::{font::v1::types::FontProblem, node::v1::types as node};
use initfs::{Builder, Kind};

use crate::{build_dir, fail, fonts, found::Lock, qemu::Second};

const USAGE: &str = "usage: cargo xtask fonts add <file>... | list | remove <name>... \
                     [--disk <font disk>]";
/// In the trial realm's directory.
pub const NAME: &str = "fonts.img";
/// What the disk begins with as long as this writes it. No reader takes that for a
/// table.
const BEING_WRITTEN: &[u8] = b"ASPIS font disk, being written\n";

/// `cargo xtask fonts`.
pub fn run(args: &[String]) {
    let (what, file) = parse(args).unwrap_or_else(|e| fail(e));
    let file = file.unwrap_or_else(|| of_login(&build_dir()));
    let mut out = io::stdout().lock();
    does(&what, &file, &mut out).unwrap_or_else(|e| fail(e));
}

/// What `cargo xtask fonts` with these arguments does and says, on this disk.
pub fn asked(args: &[String], file: &Path) -> Result<String, String> {
    let (what, _) = parse(args)?;
    let mut out = Vec::new();
    does(&what, file, &mut out)?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

/// The disk that `cargo xtask run --window --login` gives the node, below the
/// build's directory.
pub fn of_login(build: &Path) -> PathBuf {
    build.join(crate::login_window::DIR).join(NAME)
}

#[derive(Debug, PartialEq, Eq)]
enum What {
    Add(Vec<PathBuf>),
    List,
    Remove(Vec<String>),
}

fn parse(args: &[String]) -> Result<(What, Option<PathBuf>), String> {
    let (mut names, mut disk) = (Vec::new(), None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--disk" => disk = Some(it.next().ok_or(USAGE)?.into()),
            option if option.starts_with('-') => return Err(USAGE.into()),
            name => names.push(name.to_string()),
        }
    }
    if names.is_empty() {
        return Err(USAGE.into());
    }
    let what = match (names.remove(0).as_str(), names.is_empty()) {
        ("add", false) => What::Add(names.into_iter().map(PathBuf::from).collect()),
        ("list", true) => What::List,
        ("remove", false) => What::Remove(names),
        _ => return Err(USAGE.into()),
    };
    Ok((what, disk))
}

fn does(what: &What, file: &Path, out: &mut impl io::Write) -> Result<(), String> {
    let mut say = |text: String| writeln!(out, "{text}").map_err(|e| e.to_string());
    match what {
        What::Add(from) => {
            let new = candidates(from)?;
            // So that a wrong font costs no disk.
            let disk = FontDisk::open(file, true)?;
            let is_cut_off = disk.state == Is::CutOff;
            let names: Vec<&str> = new.iter().map(|font| &font.name[..]).collect();
            let mut files = disk.files_without(&names)?;
            files.extend(
                new.iter()
                    .map(|font| (font.name.clone(), font.octets.clone())),
            );
            disk.write(files)?;
            if is_cut_off {
                say(
                    "The last change of this disk was cut off, so it begins anew: what was on it \
                     is gone."
                        .into(),
                )?;
            }
            for Candidate { name, about, .. } in &new {
                say(format!("{name}: {}. {}", described(about), use_of(about)))?;
            }
            say("On the node, lfont -disk shows what is there, and fl loads one:".into())?;
            for Candidate { name, about, .. } in &new {
                let then = match about.monospaced {
                    true => format!(", and then: stfont \"{}\"", about.family.as_str()),
                    false => String::new(),
                };
                say(format!("  fl {name}{then}"))?;
            }
        }
        What::List => {
            if !file.exists() {
                let file = file.display();
                return say(format!(
                    "There is no font disk yet ({file}). cargo xtask fonts add makes one."
                ));
            }
            let disk = FontDisk::open(file, false)?;
            if disk.state == Is::CutOff {
                return Err(CUT_OFF.into());
            }
            let offers = disk.offers()?;
            for offer in &offers {
                let name = offer.name.as_str();
                let is = match disk::read(&mut Opened(&disk), offer) {
                    Ok(octets) => match checked(&octets) {
                        Ok(about) => format!("{}. {}", described(&about), use_of(&about)),
                        Err(why) => format!("{} octets. {why}", octets.len()),
                    },
                    Err(why) => damaged(why).into(),
                };
                say(format!("{name}: {is}"))?;
            }
            let (count, s) = (offers.len(), if offers.len() == 1 { "" } else { "s" });
            say(format!("{count} file{s} on {}", file.display()))?;
        }
        What::Remove(names) => {
            if !file.exists() {
                return Err(format!("There is no font disk {}.", file.display()));
            }
            let disk = FontDisk::open(file, true)?;
            if disk.state == Is::CutOff {
                return Err(CUT_OFF.into());
            }
            let offers = disk.offers()?;
            let is_there = |name: &str| offers.iter().any(|offer| offer.name.as_str() == name);
            if let Some(none) = names.iter().find(|name| !is_there(name)) {
                return Err(format!(
                    "The font disk has no file {none:?}, so nothing was taken off it. cargo xtask \
                     fonts list shows what it has."
                ));
            }
            let names: Vec<&str> = names.iter().map(|name| &name[..]).collect();
            let files = disk.files_without(&names)?;
            disk.write(files)?;
            for name in names {
                say(format!("{name} is off the font disk."))?;
            }
            say(
                "A node that loaded it keeps its own copy, until somebody there types dlfont."
                    .into(),
            )?;
        }
    }
    Ok(())
}

const CUT_OFF: &str = "The last change of this disk was cut off, and nothing on it can be read. \
                       cargo xtask fonts add begins it anew.";

/// A font that goes on the disk.
struct Candidate {
    name: String,
    octets: Vec<u8>,
    about: About,
}

/// Reads and checks them all, or says of each why not.
fn candidates(from: &[PathBuf]) -> Result<Vec<Candidate>, String> {
    let mut new: Vec<Candidate> = Vec::new();
    let mut wrong = Vec::new();
    for file in from {
        match candidate(file) {
            Ok(font) => match new.iter().any(|other| other.name == font.name) {
                true => wrong.push(format!(
                    "{}: another of these files is named {} on the disk too. Rename one.",
                    file.display(),
                    font.name
                )),
                false => new.push(font),
            },
            Err(why) => wrong.push(format!("{}: {why}", file.display())),
        }
    }
    match wrong.is_empty() {
        true => Ok(new),
        false => Err(format!("{}\nNothing was written.", wrong.join("\n"))),
    }
}

fn candidate(file: &Path) -> Result<Candidate, String> {
    let name = name_of(file)?;
    // No more than a font may have, whatever this is.
    let open = File::open(file).map_err(|e| e.to_string())?;
    if !open.metadata().is_ok_and(|m| m.is_file()) {
        return Err("This is no file.".into());
    }
    let mut octets = Vec::new();
    open.take(limits::FILE as u64 + 1)
        .read_to_end(&mut octets)
        .map_err(|e| e.to_string())?;
    let about = checked(&octets)?;
    let is_same = |(_, octets): &(&str, Vec<u8>)| {
        Checked::new(octets).is_ok_and(|shipped| {
            let of = |a: &About| (a.family, a.weight, a.italic);
            of(&shipped.about) == of(&about)
        })
    };
    if fonts::data().iter().any(is_same) {
        return Err(refused(FontProblem::SHIPPED).into());
    }
    Ok(Candidate {
        name,
        octets,
        about,
    })
}

/// What a person at the node hears. The node manager hands the font service's
/// number on.
fn refused(why: FontProblem) -> &'static str {
    commands::font_problem(node::FontProblem(why.0))
}

/// What the node would say of it.
fn checked(octets: &[u8]) -> Result<About, &'static str> {
    Checked::new(octets)
        .map(|font| font.about)
        .map_err(|why| refused(library::problem(Unused::Refused(why))))
}

/// The name that it has on the disk: that of the file, in small letters, with a
/// `-` for all that no name there can have.
fn name_of(file: &Path) -> Result<String, String> {
    let name = file.file_name().ok_or("This is no file.")?;
    let name = name.to_string_lossy().to_lowercase();
    let mut is = String::new();
    for c in name.chars() {
        match c {
            'a'..='z' | '0'..='9' | '.' | '_' => is.push(c),
            _ if is.ends_with('-') => {}
            _ => is.push('-'),
        }
    }
    // The end says what it is.
    let (stem, end) = is.rsplit_once('.').unwrap_or((&is, ""));
    let room = initfs::NAME_MAX.saturating_sub(end.len() + 1);
    let stem = stem.get(..room).unwrap_or(stem);
    let is = [stem, end].join(if end.is_empty() { "" } else { "." });
    FileName::new(&is).ok_or("The font disk can't have a file of this name. Rename it.")?;
    Ok(is)
}

fn described(about: &About) -> String {
    let slant = if about.italic { "italic" } else { "upright" };
    format!(
        "{:?}, weight {}, {slant}",
        about.family.as_str(),
        about.weight
    )
}

const fn use_of(about: &About) -> &'static str {
    match about.monospaced {
        true => "Windows can use it, and documents.",
        false => "Documents can use it. Windows can't, since its letters aren't all equally wide.",
    }
}

const fn damaged(why: Unread) -> &'static str {
    match why {
        Unread::TooLong => "It is longer than a font may be.",
        _ => "It is damaged. Take it off, and add it again.",
    }
}

/// What was found on a disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    Whole,
    /// Somebody was stopped while they wrote it.
    CutOff,
}

/// A font disk that nobody else writes or reads through this command.
///
/// **The lock is on a file beside it.** On macOS QEMU holds a lock on a disk that a
/// node has, and one on the same file would wait for the node's end.
struct FontDisk {
    file: File,
    path: PathBuf,
    length: u64,
    state: Is,
    _lock: Lock,
}

/// The same to read from.
struct Opened<'a>(&'a FontDisk);

impl FontDisk {
    /// Opens it, and makes it if it `writes` and there is none.
    fn open(path: &Path, writes: bool) -> Result<Self, String> {
        let of = |e: io::Error| format!("{}: {e}", path.display());
        if writes && let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(of)?;
        }
        let mut beside = path.as_os_str().to_owned();
        beside.push("-lock");
        let lock = Lock::take(
            Path::new(&beside),
            "another cargo xtask fonts has this font disk. Try again in a moment",
        )?;
        let mut how = OpenOptions::new();
        how.read(true).write(writes).create(writes).truncate(false);
        let file = how.open(path).map_err(of)?;
        let is = file.metadata().map_err(of)?;
        let none = || {
            format!(
                "{} is no font disk, so it stays as it is. cargo xtask fonts makes one by itself, \
                 where there is no file yet.",
                path.display()
            )
        };
        if !is.is_file() {
            return Err(none());
        }
        let mut disk = Self {
            file,
            path: path.into(),
            length: is.len(),
            state: Is::Whole,
            _lock: lock,
        };
        if disk.length == 0 && writes {
            // From here on it can be told from any other file.
            disk.begins_to_write()?;
            disk.file.set_len(SIZE).map_err(of)?;
            disk.length = SIZE;
            disk.puts(Vec::new())?;
            return Ok(disk);
        }
        let mut first = [0; BEING_WRITTEN.len()];
        if disk.length < HEAD as u64 {
            return Err(none());
        }
        disk.file.read_exact_at(&mut first, 0).map_err(of)?;
        if first == BEING_WRITTEN {
            disk.state = Is::CutOff;
            // It may have been cut off before it had its length.
            if writes && disk.length < SIZE {
                disk.file.set_len(SIZE).map_err(of)?;
                disk.length = SIZE;
            }
        } else if disk::offers(&mut Opened(&disk)).is_err() {
            return Err(none());
        }
        Ok(disk)
    }

    fn offers(&self) -> Result<Vec<Offer>, String> {
        disk::offers(&mut Opened(self))
            .map_err(|_| format!("{} can't be read.", self.path.display()))
    }

    /// Every file that is on it but these, whole.
    fn files_without(&self, names: &[&str]) -> Result<Vec<(String, Vec<u8>)>, String> {
        if self.state == Is::CutOff {
            return Ok(Vec::new());
        }
        let mut files = Vec::new();
        for offer in self.offers()? {
            let name = offer.name.as_str();
            if names.contains(&name) {
                continue;
            }
            let octets = disk::read(&mut Opened(self), &offer).map_err(|_| {
                format!(
                    "{name}, which is on the font disk, is damaged, so nothing was changed. Take \
                     it off first: cargo xtask fonts remove {name}"
                )
            })?;
            files.push((name.into(), octets));
        }
        Ok(files)
    }

    /// Writes these files, and no others.
    fn write(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        if files.len() > FILES {
            return Err(format!(
                "The font disk has room for {FILES} files. cargo xtask fonts remove takes one off. \
                 Nothing was changed."
            ));
        }
        self.puts(files)
    }

    fn puts(&self, files: Vec<(String, Vec<u8>)>) -> Result<(), String> {
        let image = image(files)?;
        if image.len() as u64 > self.length {
            return Err(format!(
                "All of these fonts need {} MiB, and the font disk has {}. cargo xtask fonts \
                 remove takes one off. Nothing was changed.",
                image.len().div_ceil(1 << 20),
                self.length >> 20
            ));
        }
        let (head, rest) = image.split_at(HEAD);
        self.begins_to_write()?;
        let of = |e: io::Error| format!("{}: {e}", self.path.display());
        self.file.write_all_at(rest, HEAD as u64).map_err(of)?;
        self.file.sync_all().map_err(of)?;
        self.file.write_all_at(head, 0).map_err(of)?;
        self.file.sync_all().map_err(of)
    }

    fn begins_to_write(&self) -> Result<(), String> {
        let mut first = [0; HEAD];
        first[..BEING_WRITTEN.len()].copy_from_slice(BEING_WRITTEN);
        let of = |e: io::Error| format!("{}: {e}", self.path.display());
        self.file.write_all_at(&first, 0).map_err(of)?;
        self.file.sync_all().map_err(of)
    }
}

impl Disk for Opened<'_> {
    fn begin(&mut self) -> Result<u64, Unread> {
        Ok(self.0.length)
    }

    fn read(&mut self, sector: u64, into: &mut [u8]) -> Result<(), Unread> {
        let at = sector
            .checked_mul(SECTOR as u64)
            .ok_or(Unread::Unreadable)?;
        let read = self.0.file.read_exact_at(into, at);
        read.map_err(|_| Unread::Unreadable)
    }
}

/// A font disk's octets with these files, without what is behind the last.
fn image(files: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>, String> {
    let mut builder = Builder::new(ALIGNMENT);
    builder.manifest(MARK.to_vec());
    for (name, octets) in files {
        let added = builder.add(&name, Kind::Data, octets);
        added.map_err(|_| format!("The font disk can't have a file {name}. Rename it."))?;
    }
    let mut image = builder.build().map_err(|e| e.to_string())?;
    image.resize(image.len().next_multiple_of(SECTOR).max(HEAD), 0);
    Ok(image)
}

/// The font disk as a node has it: it can only read it. It is made, empty, if it
/// isn't there.
pub fn attached(path: &Path) -> Result<Second, String> {
    let disk = FontDisk::open(path, true)?;
    if disk.state == Is::CutOff {
        eprintln!("xtask: {}: {CUT_OFF}", path.display());
    }
    Ok(Second {
        file: path.into(),
        serial: disk::SERIAL.into(),
        writes: false,
    })
}

#[cfg(test)]
mod tests;
