// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The encrypted copies of crashed servers' memory, on a computer that isn't
//! the node (the proposed record 0098): `cargo xtask crash-copies` runs it.
//!
//! ```text
//! crash-copies list <disk>
//! crash-copies open <disk> <number> <file>
//! crash-copies open <disk> <number> <file> --root-key <root key file>
//! crash-copies erase <disk> <number> | --all
//! ```
//!
//! `<disk>` is an image of a node's disk, or a disk whose size this system
//! tells. The copies lie in **eschatology**, the partition of it that is set
//! aside for them, with room for 16 or 64 as a rule. `--region <file>` in its
//! place is a file with one copy by itself, which has the number 1.
//!
//! - `list` needs no secret. It shows each copy's number, server, time, how
//!   the server ended, the size, and which keys open it. Then it says for how
//!   many days copies are kept there, as far as the partition knows.
//! - `open` asks for the passphrase that was in force when the copy was made,
//!   checks the whole copy, and writes the core file that is in it to `<file>`,
//!   which only its owner may read, whatever the folder gives to others. It
//!   never writes over a file, and one that fails leaves nothing.
//! - `open --root-key` is the emergency way, for a node whose passphrase is
//!   lost. It asks for the recovery key of the root key's file, and takes the
//!   emergency key from that file. **It never uses the root key** that is in
//!   there too, and clears it at once. Of the disk it reads the copy alone, so
//!   the node's store may be damaged or gone.
//! - `erase` asks for the word `erase`. It takes away the key first, then
//!   writes zeros over the whole place. `--all` does so for every place, and
//!   for what eschatology has behind them. For how many days copies are kept
//!   stays there.
//!
//! **Input from outside.** Whoever wrote the disk chose every octet of it. So
//! what is shown of it is cleaned of control characters, and the memory that
//! it asks for is judged before any is set aside.

#![forbid(unsafe_code)]

mod disk;
mod recovery;
mod show;
mod terminal;

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aspis_crash_copy::page;
use aspis_crash_copy::types::{CrashHead, KeyKind};
use aspis_crash_copy::{OpenError, PAGE, PLACES, SEALED, open};
use aspis_crypto::xwing::XWingSecretKey;
use aspis_keys::root::{FileError, MAX_FILE};
use aspis_keys::{RootFile, RootSecrets};
use aspis_seal::{Salt, SealCost, UnlockKey, crash};
use zeroize::Zeroizing;

use disk::Disk;

const USAGE: &str = "usage: cargo xtask crash-copies list <disk>
       cargo xtask crash-copies open <disk> <number> <file> [--root-key <root key file>]
       cargo xtask crash-copies erase <disk> <number> | --all
       with --region <file> in place of <disk>: one copy by itself, number 1
The copies lie in eschatology, the partition of a node's disk that is set aside for them.";

/// That a number isn't a copy's, where there are so many places.
fn no_number(text: &str, places: usize) -> String {
    format!("a copy's number is from 1 to {places}, not {text}")
}

/// What to do, to which disk.
#[derive(Debug, PartialEq, Eq)]
struct Job {
    medium: PathBuf,
    /// Whether the file is one place by itself.
    region: bool,
    what: What,
}

#[derive(Debug, PartialEq, Eq)]
enum What {
    List,
    Open {
        number: usize,
        file: PathBuf,
        /// The root key's file, for the emergency way.
        root_key: Option<PathBuf>,
    },
    Erase {
        number: usize,
    },
    EraseAll,
}

/// Reads the arguments. The error is the usage, or says what is wrong.
fn parse(args: &[String]) -> Result<Job, String> {
    let usage = || USAGE.to_string();
    let (command, rest) = args.split_first().ok_or_else(usage)?;
    let (region, rest) = match rest {
        [first, rest @ ..] if first == "--region" => (true, rest),
        _ => (false, rest),
    };
    let (medium, rest) = rest.split_first().ok_or_else(usage)?;
    let places = if region { 1 } else { PLACES };
    let number = |text: &String| {
        let number = text.parse().ok().filter(|n| (1..=places).contains(n));
        number.ok_or(no_number(&format!("{text:?}"), places))
    };
    let what = match (command.as_str(), rest) {
        ("list", []) => What::List,
        ("open", [n, file]) => What::Open {
            number: number(n)?,
            file: file.into(),
            root_key: None,
        },
        ("open", [n, file, option, root_key]) if option == "--root-key" => What::Open {
            number: number(n)?,
            file: file.into(),
            root_key: Some(root_key.into()),
        },
        ("erase", [all]) if all == "--all" => What::EraseAll,
        ("erase", [n]) => What::Erase { number: number(n)? },
        _ => return Err(usage()),
    };
    if medium.starts_with("--") {
        return Err(usage());
    }
    Ok(Job {
        medium: medium.into(),
        region,
        what,
    })
}

fn run(job: &Job) -> Result<(), String> {
    let writes = matches!(job.what, What::Erase { .. } | What::EraseAll);
    let mut disk = if job.region {
        Disk::region(&job.medium, writes)
    } else {
        Disk::find(&job.medium, writes)
    }?;
    if let What::Open { number, .. } | What::Erase { number } = &job.what
        && *number > disk.places()
    {
        return Err(no_number(&number.to_string(), disk.places()));
    }
    match &job.what {
        What::List => list(&mut disk),
        What::Open {
            number,
            file,
            root_key,
        } => open_copy(&mut disk, *number, file, root_key.as_deref()),
        What::Erase { number } => erase(&mut disk, Some(*number)),
        What::EraseAll => erase(&mut disk, None),
    }
}

/// The head's page of the copy with this number.
fn head_page(disk: &mut Disk, number: usize) -> Result<[u8; PAGE], String> {
    let mut octets = [0; PAGE];
    disk.place(number)?
        .read(0, &mut octets)
        .map_err(|_| disk.failed("read"))?;
    Ok(octets)
}

fn list(disk: &mut Disk) -> Result<(), String> {
    let mut lines = Vec::new();
    for number in 1..=disk.places() {
        let octets = head_page(disk, number)?;
        match page::read(&octets) {
            Ok(None) => {}
            Ok(Some(head)) => lines.push(show::line(number, &head)),
            Err(e) => lines.push(format!("{number:>3}  {}", OpenError::Head(e))),
        }
    }
    if lines.is_empty() {
        println!("There are no copies.");
    } else {
        println!("{}", show::HEADING);
        lines.iter().for_each(|line| println!("{line}"));
    }
    if let Some(head) = disk.head()? {
        println!("{}", show::kept(disk.places(), head.days));
    }
    Ok(())
}

fn open_copy(
    disk: &mut Disk,
    number: usize,
    file: &Path,
    root_key: Option<&Path>,
) -> Result<(), String> {
    if fs::symlink_metadata(file).is_ok() {
        return Err(exists(file));
    }
    let octets = head_page(disk, number)?;
    let head = page::read(&octets)
        .map_err(|e| OpenError::Head(e).to_string())?
        .ok_or(format!("there is no copy with the number {number}"))?;
    let has = |kind| head.keys.iter().any(|key| key.kind == kind);
    let (kind, secret, refused) = match root_key {
        Some(_) if !has(KeyKind::Emergency) => {
            return Err("this copy has no emergency key: only the passphrase opens it".into());
        }
        Some(root_key) => (
            KeyKind::Emergency,
            emergency_key(root_key)?,
            "the copy was made for another root key's file, or its head was changed",
        ),
        None if !has(KeyKind::Administrator) => {
            return Err(
                "no passphrase opens this copy, only its emergency key: name the root key's \
                 file with --root-key"
                    .into(),
            );
        }
        None => {
            if has(KeyKind::Emergency) {
                eprintln!("With --root-key <root key file> this copy opens without a passphrase.");
            }
            (
                KeyKind::Administrator,
                administrators_key(&head)?,
                "the passphrase is wrong, or the copy's head was changed",
            )
        }
    };

    // The whole file is in memory until every piece is checked. It is never
    // longer than a place.
    let mut core = Zeroizing::new(Vec::with_capacity(head.core_length as usize));
    let mut buffer = Box::new([0; SEALED]);
    let mut place = disk.place(number)?;
    open(&mut place, kind, &secret, &mut buffer, &mut |octets| {
        core.extend_from_slice(octets);
        Ok(())
    })
    .map_err(|e| match e {
        OpenError::Refused => refused.into(),
        e => e.to_string(),
    })?;
    write_new(file, &core)?;
    print!("{}", report(&head, file));
    Ok(())
}

/// The administrator's secret key, from the passphrase that a person types.
fn administrators_key(head: &CrashHead<'_>) -> Result<XWingSecretKey, String> {
    // Whoever wrote the disk chose the cost: judge it before any memory is
    // set aside.
    let cost = SealCost::check(head.memory_kib, head.passes).map_err(|_| {
        format!(
            "the copy asks for {} KiB of memory and {} passes to test a passphrase, which no \
             node does",
            head.memory_kib, head.passes
        )
    })?;
    let salt: Vec<u8> = head.salt.iter().collect();
    let salt = salt.try_into().ok().and_then(|salt| Salt::new(salt).ok());
    let salt = salt.ok_or("the copy's salt is zeros, which no node has")?;

    let which = show::which_passphrase(head.time.as_ref());
    let phrase = terminal::hidden(
        &which,
        "a node's passphrase has only the letters, digits and signs of ASCII",
    )?;
    let text = phrase.as_bytes().ok_or(format!(
        "a node's passphrase has {} to {} characters",
        aspis_seal::phrase::LEAST,
        aspis_seal::phrase::MOST
    ))?;
    let mut memory = cost
        .reserve()
        .map_err(|e| format!("{} KiB of memory: {e}", cost.memory_kib()))?;
    let unlock = UnlockKey::derive(text, &salt, cost, &mut memory).map_err(|e| e.to_string())?;
    drop((phrase, memory));
    crash::secret_key(&unlock).map_err(|e| e.to_string())
}

/// The realm's emergency secret key, from the root key's file and the recovery
/// key that a person types. The root key is in that file too: it is cleared
/// here, and nothing is done with it.
fn emergency_key(path: &Path) -> Result<XWingSecretKey, String> {
    let says = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut octets = Vec::new();
    // One octet more than a file has shows that it is too long.
    open_file(path, false)?
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut octets)
        .map_err(says)?;
    // A file that can't be one is told before anybody types a secret, so it
    // must not say a word of the recovery key.
    let file = RootFile::read(&octets).map_err(|e| {
        let what = match e {
            FileError::Unknown(_) => {
                "isn't a root key's file, or a later version of ASPIS wrote it"
            }
            FileError::Damaged => "isn't a whole root key's file: it is damaged or cut off",
        };
        format!("{} {what}", path.display())
    })?;
    let typed = terminal::hidden(
        "The recovery key of the root key's file opens it: 64 hexadecimal digits. Spaces and \
         hyphens don't count.",
        recovery::FORM,
    )?;
    let recovery = recovery::read(&typed).ok_or(recovery::FORM)?;
    drop(typed);
    // The cipher can't tell the two apart.
    let refused = "the recovery key isn't this file's, or the root key's file is damaged";
    let RootSecrets {
        private_key,
        emergency,
    } = file.open(&recovery).map_err(|_| refused)?;
    drop((private_key, recovery));
    emergency.secret_key().ok_or(refused.to_string())
}

fn exists(file: &Path) -> String {
    format!("{} is there already: name a new file", file.display())
}

/// Writes a file that only its owner may read. It has its name only once all
/// of it is there, and takes no other's. If it fails, nothing is left.
///
/// Until then it lies in a folder of its own beside it. On a Mac a folder can
/// give everything in it to others, whatever the file's mode says: a new file
/// gets the folder's access control list. The folder made here has none.
fn write_new(file: &Path, octets: &[u8]) -> Result<(), String> {
    let name = file.file_name().ok_or("name a file to write")?;
    let mut folder = name.to_os_string();
    folder.push(format!(".unfinished-{}", std::process::id()));
    let folder = file.with_file_name(folder);
    let says = |e: std::io::Error| format!("{}: {e}", file.display());
    DirBuilder::new()
        .mode(0o700)
        .create(&folder)
        .map_err(|e| format!("{}: {e}", folder.display()))?;
    // It is this program's from here on, so it goes away again.
    let unfinished = Unfinished {
        file: folder.join("core"),
        folder,
    };
    for_the_owner_alone(&unfinished.folder)?;
    let mut to = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&unfinished.file)
        .map_err(says)?;
    let mode = to.metadata().map_err(says)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{}: this file system doesn't keep a file to its owner: choose another place",
            file.display()
        ));
    }
    to.write_all(octets).map_err(says)?;
    to.sync_all().map_err(says)?;
    drop(to);
    // A second name for the same file, which fails if the name is taken. To
    // rename it would write over what is there.
    fs::hard_link(&unfinished.file, file).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => exists(file),
        _ => says(e),
    })
}

/// Takes a new folder's access control list away. Asking the system itself
/// takes `unsafe`, or one more dependency.
#[cfg(target_os = "macos")]
fn for_the_owner_alone(folder: &Path) -> Result<(), String> {
    // By its path: another `chmod` may not know the option.
    let done = std::process::Command::new("/bin/chmod")
        .arg("-N")
        .arg(folder)
        .output();
    let why = match done {
        Ok(done) if done.status.success() => return Ok(()),
        Ok(done) => String::from_utf8_lossy(&done.stderr).trim().to_string(),
        Err(e) => format!("/bin/chmod: {e}"),
    };
    Err(format!(
        "a file here can't be kept from others ({why}): choose another place"
    ))
}

/// On Linux a new file's mode also bounds what an inherited list gives: 0600
/// gives nobody else anything.
#[cfg(not(target_os = "macos"))]
fn for_the_owner_alone(_: &Path) -> Result<(), String> {
    Ok(())
}

/// A file and its folder, both of which this program made, that go away.
struct Unfinished {
    folder: PathBuf,
    file: PathBuf,
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        // The file may never have been made.
        let _ = fs::remove_file(&self.file);
        if let Err(e) = fs::remove_dir(&self.folder) {
            eprintln!("{}: {e}: delete it", self.folder.display());
        }
    }
}

/// What to know of a copy that was opened.
fn report(head: &CrashHead<'_>, file: &Path) -> String {
    let mut out = format!(
        "{}: {} octets, the memory of {} (run {}), which {}.\n",
        file.display(),
        show::grouped(head.core_length.into()),
        show::clean(&head.server),
        head.run,
        show::ended(head.ended),
    );
    let left_out = [
        (head.pages_left_out, "pages, for want of room"),
        (head.holes, "pages that couldn't be read, and are zeros"),
        (head.threads_left_out.into(), "threads"),
    ];
    for (count, what) in left_out.iter().filter(|(count, _)| *count != 0) {
        out += &format!("Left out: {} {what}.\n", show::grouped(*count));
    }
    let hex = |octets: Vec<u8>| -> String { octets.iter().map(|o| format!("{o:02x}")).collect() };
    out += &format!(
        "The build that it belongs to has these SHA3-256 digests:\n  \
         the server's program  {}\n  the initial image     {}\n\
         To read it: lldb --core {} <the server's program from that build>\n\
         A copy proves nothing about who made it: anybody who can write the disk can.\n\
         Delete the file when you are done. It has everything that the server had in memory, \
         keys too.\n",
        hex(head.program.iter().collect()),
        hex(head.image.iter().collect()),
        file.display(),
    );
    out
}

fn erase(disk: &mut Disk, number: Option<usize>) -> Result<(), String> {
    let all = 1..=disk.places();
    let numbers = number.map_or(all, |number| number..=number);
    match number {
        Some(number) => {
            let octets = head_page(disk, number)?;
            let what = match page::read(&octets) {
                Ok(Some(head)) => show::line(number, &head),
                Ok(None) => format!("{number:>3}  no copy"),
                Err(e) => format!("{number:>3}  {}", OpenError::Head(e)),
            };
            eprintln!("This erases for good:\n{what}");
        }
        None => {
            list(disk)?;
            eprintln!("This erases every copy for good.");
        }
    }
    eprintln!("Type the word erase to go on:");
    if terminal::line()?.trim() != "erase" {
        return Err("nothing was erased".into());
    }
    // Every key goes before any body.
    for number in numbers.clone() {
        let cleared = disk.place(number)?.clear();
        cleared.map_err(|_| disk.failed("written"))?;
    }
    for number in numbers {
        disk.wipe(number)?;
    }
    if number.is_none() {
        disk.wipe_rest()?;
    }
    println!("Erased.");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect()
    {
        Ok(args) => args,
        Err(arg) => {
            eprintln!("crash-copies: {arg:?} isn't UTF-8");
            return ExitCode::from(2);
        }
    };
    let job = match parse(&args) {
        Ok(job) => job,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    match run(&job) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("crash-copies: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Opens a file, to write as well if `writes`.
fn open_file(path: &Path, writes: bool) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .write(writes)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Job, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&args)
    }

    #[test]
    fn arguments() {
        let job = |medium: &str, region, what| {
            Ok(Job {
                medium: medium.into(),
                region,
                what,
            })
        };
        let open = |number| What::Open {
            number,
            file: "out".into(),
            root_key: None,
        };
        let by_root_key = What::Open {
            number: 2,
            file: "out".into(),
            root_key: Some("k".into()),
        };
        assert_eq!(parsed("list a.img"), job("a.img", false, What::List));
        assert_eq!(parsed("list --region r"), job("r", true, What::List));
        assert_eq!(parsed("open a.img 16 out"), job("a.img", false, open(16)));
        assert_eq!(parsed("open --region r 1 out"), job("r", true, open(1)));
        assert_eq!(
            parsed("open --region r 1 out --root-key k").map(|job| (job.region, job.what)),
            Ok((
                true,
                What::Open {
                    number: 1,
                    file: "out".into(),
                    root_key: Some("k".into()),
                }
            ))
        );
        assert_eq!(
            parsed("open a.img 2 out --root-key k"),
            job("a.img", false, by_root_key)
        );
        let erase = |number| What::Erase { number };
        assert_eq!(parsed("erase a.img 3"), job("a.img", false, erase(3)));
        assert_eq!(
            parsed("erase a.img --all"),
            job("a.img", false, What::EraseAll)
        );
        for wrong in [
            "",
            "list",
            "list --region",
            "list --all",
            "list a b",
            "open a",
            "open a 1",
            "open a 1 b c",
            "open a 1 b --root-key",
            "open a 1 b --root-key k more",
            "open a 1 --root-key k",
            "open a 1 b --root-kez k",
            "list a --root-key k",
            "erase a",
            "erase a 1 2",
            "erase --all",
            "burn a",
        ] {
            assert_eq!(parsed(wrong), Err(USAGE.into()), "{wrong}");
        }
        // A smaller partition says later that it has no such place.
        assert_eq!(parsed("erase a.img 64"), job("a.img", false, erase(64)));
        for number in ["0", "65", "-1", "x", "1x", "99999999999999999999"] {
            let e = parsed(&format!("open a {number} b")).unwrap_err();
            assert!(e.contains("from 1 to 64"), "{e}");
        }
        assert!(parsed("erase --region r 2").unwrap_err().contains("1 to 1"));
    }

    /// Something that has the unfinished file's name stays, whatever it is,
    /// and the error names it.
    #[test]
    fn what_has_the_unfinished_files_name_stays() {
        let name = |what: &str| format!("aspis-{what}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name("unfinished"));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("core");
        let other = dir.join(format!("core.unfinished-{}", std::process::id()));
        fs::write(&other, "mine").unwrap();
        let as_file = write_new(&file, b"new").unwrap_err();
        let kept = fs::read(&other).unwrap();
        fs::remove_file(&other).unwrap();
        fs::create_dir(&other).unwrap();
        fs::write(other.join("core"), "mine").unwrap();
        let as_folder = write_new(&file, b"new").unwrap_err();
        let kept_too = fs::read(other.join("core")).unwrap();
        let made = file.exists();
        fs::remove_dir_all(&other).unwrap();
        let works = write_new(&file, b"new");
        let written = fs::read(&file);
        let left = fs::read_dir(&dir).unwrap().count();
        fs::remove_dir_all(&dir).unwrap();
        for e in [as_file, as_folder] {
            assert!(e.contains(".unfinished-") && e.contains("exists"), "{e}");
        }
        assert_eq!(
            (kept, kept_too, made),
            (b"mine".to_vec(), b"mine".to_vec(), false)
        );
        assert_eq!(
            (works, written.unwrap(), left),
            (Ok(()), b"new".to_vec(), 1)
        );
    }
}
