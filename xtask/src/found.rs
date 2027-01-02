// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Founds a realm on a new node in QEMU, for a person at a terminal (C35; ADR
//! 0094).
//!
//! ```text
//! cargo xtask found --test-build [--disk <disk image>]
//! ```
//!
//! It asks the person all that a founding needs ([`person`]), and boots a new
//! disk with an image that has the ceremony's program. That program asks its
//! questions in the log, and the answers go onto a second disk while the node
//! runs ([`talk`]). The person sees the recovery key and the first
//! administrator's code once, and types both back.
//!
//! | File | What it is |
//! |---|---|
//! | `X` | The node's disk, with the realm. It boots the everyday image, without the ceremony |
//! | `X-root-key` | The second disk, with the realm's root key, encrypted under the recovery key |
//! | `X.founding`, `X-root-key.founding` | The same two until all is done |
//! | `X.founding.lock` | There while a founding of this disk runs |
//! | `build/found/` | The images of this founding, its log, and a lock: one founding runs at a time |
//!
//! **There is a realm once there is a file `X`,** and its name is the last
//! thing that changes. Whatever fails before that, or if the person stops or
//! closes the window, both disks are deleted. If this computer stops, or
//! somebody kills the program, what is left are `.founding` files, which the
//! next founding deletes: the key that opens what is handed over was in the
//! memory of a program that ended. **In one case they are a realm:** if the
//! root key's disk has its name and the node's hasn't, only that name is
//! missing ([`Names::are_free`]).
//!
//! **The two secrets come here encrypted** to a key that is made for this one
//! founding (`aspis_ceremony::hand_over`), and its private half never leaves
//! this process. They are shown to a person at a terminal and to nobody else:
//! no option, variable or file gives them out without one. What is encrypted is
//! deleted from the second disk before that disk gets its name.
//!
//! **Only a test build can found a realm so far** (ADR 0083, rule 9), and the
//! realm is a test realm for good.

pub mod disk;
pub mod person;
pub mod scripted;
mod talk;
mod terminal;
#[cfg(test)]
mod tests;

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aspis_ceremony::hand_over::{About, KeyName, PrivateKey, Secrets, Unopened, open};
use aspis_object_id::ObjectId;
use aspis_seal::Phrase;
use zeroize::Zeroizing;

use self::person::{Given, Person, Stopped};
use self::talk::{Heard, Talk};
use crate::{Flavor, boot_test, build, build_dir, esp, fail, image, qemu};

const USAGE: &str = "usage: cargo xtask found --test-build [--disk <disk image>]";

/// Where the node's disk goes if nobody says it.
const DISK: &str = "realm.img";
/// How large the store's partition is, in MiB.
pub const STORE_MIB: u64 = image::DEFAULT_STORE_MIB;
/// The kernel's arguments: a test kernel boots the root server instead of its
/// own tests.
pub const ARGS: &str = "test.boot";
/// The second disk's serial number, by which its driver knows it
/// (`tools/boot-manifest/src/entries/ceremony.rs`).
const ROOT_KEY_SERIAL: &str = "ASPIS-ROOT-KEY-1";
/// How long a person's founding may take. The program on the node gives up
/// after 3 hours.
const LIMIT: Duration = Duration::from_secs(4 * 3_600);
/// How long the node may take to turn itself off.
const OFF: Duration = Duration::from_secs(300);
/// How often a person may type each of the two secrets.
const TRIES: u32 = 5;
/// The directory of a person's founding, below the build's.
const WORK: &str = "found";

const NOT_IN_PRODUCTION: &str = "\
ASPIS can't found a realm that lasts yet. Every realm's certificates have fields under the
enterprise number of whoever makes the system, and ASPIS has none of its own so far.
What you can have is a test realm, on a test build. It works the same way, but its
certificates have a number that is kept for examples, and it can never become a real one:

    cargo xtask found --test-build

Nothing was written.";

/// `cargo xtask found`.
pub fn run(args: &[String]) {
    let disk = parse(args).unwrap_or_else(|e| fail(e));
    let names = Names::of(&disk).unwrap_or_else(|e| fail(e));
    names.are_free().unwrap_or_else(|e| fail(e));
    terminal::holds_on().unwrap_or_else(|e| fail(e));
    clear_up_after_a_panic();
    terminal::is_there().unwrap_or_else(|e| fail(e));
    let work = build_dir().join(WORK);
    fs::create_dir_all(&work).unwrap_or_else(|e| fail(format!("{}: {e}", work.display())));
    let lock = Lock::take(&work.join("lock"), "another founding runs in this folder");
    let _lock = lock.unwrap_or_else(|e| fail(e));
    build(Flavor::Test);
    let own = |images: PathBuf, name| own(&images, &work.join(name)).unwrap_or_else(|e| fail(e));
    let mut machines = InQemu {
        founding: own(boot_test::founding_images(), "founding"),
        everyday: own(boot_test::founded_images(), "everyday"),
        args: ARGS.into(),
        smp: 4,
        config: "a72-v2".into(),
        hvf: false,
        work: WORK.into(),
        store_mib: STORE_MIB,
        write_log: None,
    };
    let done = {
        let mut person = terminal::Terminal::new().unwrap_or_else(|e| fail(e));
        found(&names, &mut person, &mut machines, LIMIT)
    };
    if let Err(why) = done {
        fail(why);
    }
}

/// Copies a set of images to a directory that only this founding writes to. The
/// second set goes onto the disk many minutes after it was made, and a boot
/// test makes its own in the same place.
fn own(images: &Path, to: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    for file in ["aspis.efi", "initfs.img"] {
        let from = images.join(file);
        fs::copy(&from, to.join(file)).map_err(|e| format!("{}: {e}", from.display()))?;
    }
    Ok(to.into())
}

fn parse(args: &[String]) -> Result<PathBuf, String> {
    let (mut disk, mut is_test) = (None, false);
    let mut args = args.iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--test-build" => is_test = true,
            "--disk" => {
                let value = args
                    .next()
                    .ok_or(format!("--disk needs a value; {USAGE}"))?;
                disk = Some(PathBuf::from(value));
            }
            _ => return Err(format!("unknown option {a}; {USAGE}")),
        }
    }
    match is_test {
        true => Ok(disk.unwrap_or_else(|| build_dir().join(DISK))),
        false => Err(NOT_IN_PRODUCTION.into()),
    }
}

/// The files of a founding.
pub struct Names {
    /// The node's disk, in the end.
    pub disk: PathBuf,
    /// The root key's, in the end.
    pub root_key: PathBuf,
    /// Both until then.
    disk_now: PathBuf,
    root_key_now: PathBuf,
    lock: PathBuf,
}

impl Names {
    /// Those for this disk. Its directory must be there.
    pub fn of(disk: &Path) -> Result<Self, String> {
        let of = |e: io::Error| format!("{}: {e}", disk.display());
        let name = disk
            .file_name()
            .ok_or_else(|| format!("{}: no file can have this name", disk.display()))?;
        let dir = match disk.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let dir = fs::canonicalize(dir).map_err(of)?;
        let with = |end: &str| {
            let mut name = name.to_owned();
            name.push(end);
            dir.join(name)
        };
        Ok(Self {
            disk: with(""),
            root_key: with("-root-key"),
            disk_now: with(".founding"),
            root_key_now: with("-root-key.founding"),
            lock: with(".founding.lock"),
        })
    }

    /// Refuses names that something has already.
    pub fn are_free(&self) -> Result<(), String> {
        let is_there = |path: &Path| fs::symlink_metadata(path).is_ok();
        let disk = self.disk.display();
        let root_key = self.root_key.display();
        match (is_there(&self.disk), is_there(&self.root_key)) {
            (false, false) => Ok(()),
            (true, _) => Err(format!(
                "there is a file {disk} already, and it may have a realm. A realm needs a new \
                 disk. Name another one with --disk. Nothing was written."
            )),
            // The root key's disk gets its name after all else is done.
            (false, true) if is_there(&self.disk_now) && !is_there(&self.root_key_now) => {
                Err(format!(
                    "a founding was cut off at its very last step. Its realm is whole, and only the \
                 node's disk has no name yet. Give it its name, and the realm is founded:\n\n    \
                   mv '{now}' '{disk}'\n\n\
                 Don't move {root_key}: it is the only copy of that realm's root key. Nothing was \
                 written.",
                    now = self.disk_now.display()
                ))
            }
            (false, true) => Err(format!(
                "there is a file {root_key} and no {disk}. It may have the root key of a realm \
                 whose disk is elsewhere, and be the only copy. Move it, or name another disk \
                 with --disk. Nothing was written."
            )),
        }
    }
}

/// The files that this founding made and that count for nothing yet.
#[derive(Clone, Default)]
struct Made(Arc<Mutex<Vec<PathBuf>>>);

/// Those of the founding that a person started, for [`clear_up`].
static MADE: Mutex<Option<Made>> = Mutex::new(None);

impl Made {
    fn add(&self, file: &Path) {
        self.files().push(file.into());
    }

    /// `file` has another name now.
    fn renamed(&self, from: &Path, to: &Path) {
        for file in self.files().iter_mut().filter(|f| *f == from) {
            *file = to.into();
        }
    }

    /// They are to stay.
    fn count(&self) {
        self.files().clear();
    }

    /// Deletes them. Gives what is wrong if one can't be deleted.
    fn delete(&self) -> Vec<String> {
        let files = std::mem::take(&mut *self.files());
        let gone = |f: &PathBuf| match fs::remove_file(f) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Some(format!("{} can't be deleted: {e}", f.display()))
            }
            _ => None,
        };
        files.iter().filter_map(gone).collect()
    }

    fn files(&self) -> std::sync::MutexGuard<'_, Vec<PathBuf>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Has a panic do what [`fail`] does. This program's build ends at once then,
/// with nothing dropped, whichever thread it was.
fn clear_up_after_a_panic() {
    let says = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |why| {
        clear_up();
        says(why);
    }));
}

/// What `fail` does before it ends the program: a founding's files go, and the
/// terminal is as it was.
pub fn clear_up() {
    terminal::put_back();
    let made = MADE.lock().map(|mut made| made.take());
    if let Ok(Some(made)) = made {
        for why in made.delete() {
            terminal::warn(&why);
        }
        terminal::warn("there is no realm, and the disks of this founding are deleted");
    }
}

/// The machine that a founding runs on.
pub trait Machine {
    /// Appends the lines that came since the last call.
    fn take_lines(&mut self, seen: &mut String);
    /// Appends all that are still to come, once it is off. The last ones may be
    /// on their way when its status is there already.
    fn finish(&mut self, seen: &mut String);
    /// The line that has no end yet.
    fn rest(&self) -> &str;
    /// Types this.
    fn send(&mut self, text: &str);
    /// Whether it is off, and its status if so.
    fn ended(&mut self) -> Option<i32>;
    /// Lets a moment pass.
    fn wait(&mut self);
}

/// Whoever makes the disks and the machine.
pub trait Machines {
    /// Makes a new disk that boots the image that founds a realm.
    fn new_disk(&mut self, disk: &Path) -> Result<(), String>;
    /// Starts a machine with these two disks, of which the first says that its
    /// serial number is `serial`.
    fn start(
        &mut self,
        disk: &Path,
        root_key: &Path,
        serial: &str,
    ) -> Result<Box<dyn Machine>, String>;
    /// Has the disk boot the everyday image, which can't found a realm.
    fn everyday(&mut self, disk: &Path) -> Result<(), String>;
    /// Where the log is, for a person who wants to know why it failed.
    fn log(&self) -> Option<PathBuf>;
}

/// The root key's disk, as QEMU's second one: its file and its serial number.
pub fn second(root_key: &Path) -> qemu::Second {
    qemu::Second {
        file: root_key.into(),
        serial: ROOT_KEY_SERIAL.into(),
        writes: true,
    }
}

/// Machines in QEMU.
pub struct InQemu {
    /// The images that found a realm.
    pub founding: PathBuf,
    /// Those of every start afterwards.
    pub everyday: PathBuf,
    pub args: String,
    pub smp: u32,
    pub config: String,
    /// Whether the hypervisor runs it, and not emulation.
    pub hvf: bool,
    /// The run's directory, below the build's.
    pub work: String,
    /// How large the store's partition is, in MiB.
    pub store_mib: u64,
    /// Where QEMU logs each write of the node's disk, for a test.
    pub write_log: Option<PathBuf>,
}

const LOG: &str = "founding.log";

impl InQemu {
    /// The ESP's own image, which isn't left beside the person's disks.
    fn esp(&self) -> PathBuf {
        self.dir().join("esp.img")
    }

    fn dir(&self) -> PathBuf {
        build_dir().join(&self.work)
    }

    /// Starts QEMU with these two disks ([`Machines::start`]).
    pub fn launch(&self, disk: &Path, root_key: &Path, serial: &str) -> qemu::Qemu {
        qemu::start(&qemu::Options {
            flavor: Flavor::Test,
            config: self.config.clone(),
            hvf: self.hvf,
            smp: self.smp,
            args: self.args.clone(),
            images: Some(self.founding.clone()),
            work: Some(self.work.clone()),
            log: self.log(),
            disk: Some(disk.into()),
            disk_serial: Some(serial.into()),
            second: Some(second(root_key)),
            write_log: self.write_log.clone(),
            is_talked_to: true,
            timeout: None,
            ..qemu::Options::default()
        })
    }

    fn boot(args: &str) -> esp::Boot {
        esp::Boot {
            args: args.into(),
            ..esp::Boot::default()
        }
    }
}

impl Machines for InQemu {
    fn new_disk(&mut self, disk: &Path) -> Result<(), String> {
        let work = self.dir();
        fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
        let boot = Self::boot(&self.args);
        image::write_from(disk, &self.esp(), &self.founding, &boot, self.store_mib);
        Ok(())
    }

    fn start(
        &mut self,
        disk: &Path,
        root_key: &Path,
        serial: &str,
    ) -> Result<Box<dyn Machine>, String> {
        Ok(Box::new(self.launch(disk, root_key, serial)))
    }

    fn everyday(&mut self, disk: &Path) -> Result<(), String> {
        image::replace_esp(disk, &self.esp(), &self.everyday, &Self::boot(ARGS))
    }

    fn log(&self) -> Option<PathBuf> {
        Some(self.dir().join(LOG))
    }
}

impl Machine for qemu::Qemu {
    fn take_lines(&mut self, seen: &mut String) {
        self.take_lines(seen);
    }

    fn finish(&mut self, seen: &mut String) {
        self.finish(seen);
    }

    fn rest(&self) -> &str {
        self.rest()
    }

    fn send(&mut self, text: &str) {
        self.send(text);
    }

    fn ended(&mut self) -> Option<i32> {
        self.exited()
    }

    fn wait(&mut self) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A realm that was founded.
#[derive(Debug)]
pub struct Founded {
    pub realm: ObjectId,
    pub node: ObjectId,
    /// All that the node showed.
    pub log: String,
    /// How long the node took, from its start until it was off.
    pub took: Duration,
}

/// Founds a realm. After an error there is none, and none of its files.
pub fn found(
    names: &Names,
    person: &mut dyn Person,
    machines: &mut dyn Machines,
    limit: Duration,
) -> Result<Founded, String> {
    names.are_free()?;
    let made = Made::default();
    let done = attempt(names, person, machines, limit, &made);
    let undone = made.delete();
    if let Ok(mut all) = MADE.lock() {
        *all = None;
    }
    let founded = done.map_err(|why| {
        let mut text = format!("{why}\nThere is no realm.");
        match undone.is_empty() {
            true => text += " The disks of this founding are deleted.",
            false => text += &format!(" Delete by hand: {}.", undone.join("; ")),
        }
        text
    })?;
    // Nothing depends on what is said now. The realm is there.
    let _ = person.tell(&finished(names, &founded));
    Ok(founded)
}

fn finished(names: &Names, founded: &Founded) -> String {
    let (disk, root_key) = (names.disk.display(), names.root_key.display());
    format!(
        "\nThe realm is founded.\n\n  \
           The realm:            {}\n  \
           The node's disk:      {disk}\n  \
           The root key's disk:  {root_key}\n\n\
         Keep the root key's disk apart from the recovery key, and not on this computer: whoever\n\
         has both rules the realm. The node doesn't need it to run.\n\n\
         To start the node, which asks for the disk's passphrase each time:\n\n  \
           cargo xtask run --test-build --ask-passphrase --args {ARGS} --disk {disk}\n\n\
         Don't rename or move the node's disk. The node takes that for another machine.\n\n\
         A terminal may keep what it showed all the same. Close this window now, and in tmux or\n\
         GNU screen end the session too.",
        founded.realm,
    )
}

fn attempt(
    names: &Names,
    person: &mut dyn Person,
    machines: &mut dyn Machines,
    limit: Duration,
    made: &Made,
) -> Result<Founded, String> {
    let given = person::ask(person, names)?;
    let _lock = Lock::take(&names.lock, "another founding of the same disk runs")?;
    // Another founding may have ended while the person answered.
    names.are_free()?;
    leftovers(names, person)?;
    if let Ok(mut all) = MADE.lock() {
        *all = Some(made.clone());
    }
    let key = new_key()?;

    made.add(&names.disk_now);
    machines.new_disk(&names.disk_now)?;
    for_its_owner_alone(&names.disk_now)?;
    made.add(&names.root_key_now);
    let mut second = disk::Second::create(&names.root_key_now)?;
    let serial = qemu::serial_to_be(&names.disk);
    let serial = serial.map_err(|e| format!("{}: {e}", names.disk.display()))?;

    let mut talk = Talk::new(&given, key.public_key());
    second.answer(&talk.answers(person.clock())?)?;
    let began = Instant::now();
    let machine = machines.start(&names.disk_now, &names.root_key_now, &serial)?;
    let ran = run_node(machine, &mut talk, person, &given, &mut second, limit);
    let took = began.elapsed();
    let said = ran.map_err(|why| match machines.log() {
        Some(log) => format!("{why}\nWhat the node logged is in {}.", log.display()),
        None => why,
    })?;

    // First that the node encrypted to our key and to no other: whoever could
    // put another key on the disk could have put anything there.
    let ours = KeyName::of(&key.public_key()).to_string();
    if said.key != ours {
        return Err(format!(
            "The node encrypted the two secrets to the key {}, and ours is {ours}. Somebody \
             changed the second disk during the founding, so nothing on it can be trusted.",
            said.key
        ));
    }
    let results = second.results()?;
    if results.realm.to_string() != said.realm
        || results.node.authority() != said.node
        || results.domain != given.domain
    {
        return Err("What the second disk says of the realm isn't what the node logged.".into());
    }
    let about = About {
        realm: &results.realm,
        node: &results.node,
        file: &second.root_file()?,
    };
    let secrets = open(&key, &about, &second.hand_over()?).map_err(|e| {
        match e {
            Unopened::NotWhole => "What the node handed over isn't whole.",
            Unopened::OtherFormat(_) => "What the node handed over has a form of another version.",
            Unopened::DoesNotOpen => {
                "What the node handed over doesn't open. It isn't for this founding, or somebody \
                 changed it."
            }
        }
        .to_string()
    })?;
    drop(key);
    hand_over(person, &secrets, &given)?;
    drop(secrets);

    // From here on nobody has to do anything, and nobody has to be there.
    second.forget_hand_over()?;
    drop(second);
    machines.everyday(&names.disk_now)?;
    let founded = Founded {
        realm: results.realm,
        node: results.node,
        log: std::mem::take(&mut talk.seen),
        took,
    };
    rename(made, &names.root_key_now, &names.root_key)?;
    // **The last change of all.**
    rename(made, &names.disk_now, &names.disk)?;
    made.count();
    Ok(founded)
}

/// Deletes what a founding left that was cut off.
fn leftovers(names: &Names, person: &mut dyn Person) -> Result<(), String> {
    for file in [&names.disk_now, &names.root_key_now] {
        match fs::remove_file(file) {
            Ok(()) => person.tell(&format!(
                "{} was left by a founding that was cut off. It is deleted: what opens its \
                 realm's root key was in the memory of the program that ended.",
                file.display()
            ))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", file.display())),
        }
    }
    Ok(())
}

/// Lets nobody but its owner read the file.
fn for_its_owner_alone(file: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let set = fs::set_permissions(file, fs::Permissions::from_mode(0o600));
    set.map_err(|e| format!("{}: {e}", file.display()))
}

/// Gives a file its name for good, with all that was written to it, and never
/// writes over another one.
fn rename(made: &Made, from: &Path, to: &Path) -> Result<(), String> {
    let of = |e: io::Error| format!("{} can't become {}: {e}", from.display(), to.display());
    File::open(from).and_then(|f| f.sync_all()).map_err(of)?;
    if fs::symlink_metadata(to).is_ok() {
        return Err(of(io::ErrorKind::AlreadyExists.into()));
    }
    fs::rename(from, to).map_err(of)?;
    made.renamed(from, to);
    let dir = to.parent().unwrap_or(Path::new("."));
    File::open(dir).and_then(|d| d.sync_all()).map_err(of)
}

/// A pair of keys for one founding.
fn new_key() -> Result<PrivateKey, String> {
    let of = |e: io::Error| format!("/dev/urandom: {e}");
    let mut octets = Zeroizing::new([0; 32]);
    let mut from = File::open("/dev/urandom").map_err(of)?;
    from.read_exact(&mut octets[..]).map_err(of)?;
    PrivateKey::from_bytes(&octets).map_err(|e| format!("a new key: {e:?}"))
}

/// The file that says that a founding runs, or a node on its disk.
pub struct Lock {
    path: PathBuf,
    /// Closing it gives the lock back.
    _file: File,
}

impl Lock {
    /// `busy` says why not, if somebody has it.
    pub fn take(path: &Path, busy: &str) -> Result<Self, String> {
        let of = |e: io::Error| format!("{}: {e}", path.display());
        // Whoever had it before may delete the file between the opening and
        // the locking.
        for _ in 0..100 {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(path)
                .map_err(of)?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    return Err(format!("{busy} ({}). Nothing was written.", path.display()));
                }
                Err(TryLockError::Error(e)) => return Err(of(e)),
            }
            let ours = file.metadata().map_err(of)?.ino();
            if fs::metadata(path).is_ok_and(|m| m.ino() == ours) {
                return Ok(Self {
                    path: path.into(),
                    _file: file,
                });
            }
        }
        Err(of(io::ErrorKind::ResourceBusy.into()))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Still locked, so it is this founding's.
        let _ = fs::remove_file(&self.path);
    }
}

/// What the node said of its realm.
struct Said {
    realm: String,
    key: String,
    node: aspis_object_id::Uuid,
}

/// Talks with the node until it is off. The machine is stopped in any case.
fn run_node(
    mut machine: Box<dyn Machine>,
    talk: &mut Talk,
    person: &mut dyn Person,
    given: &Given,
    second: &mut disk::Second,
    limit: Duration,
) -> Result<Said, String> {
    person.tell("\nThe node starts. This window shows the steps. Control and C stop it.")?;
    let began = Instant::now();
    let mut typed = Typed::default();
    let mut off: Option<Instant> = None;
    loop {
        if person.stops() {
            return Err(Stopped.into());
        }
        let ended = machine.ended();
        match ended {
            Some(_) => machine.finish(&mut talk.seen),
            None => machine.take_lines(&mut talk.seen),
        }
        if talk.seen.contains("KERNEL PANIC") {
            return Err("The node's kernel panicked.".into());
        }
        if off.is_none() {
            typed.type_in(&mut *machine, &talk.seen, &given.passphrase)?;
        }
        while let Some(heard) = talk.next() {
            match heard {
                Heard::Step(step) => person.tell(&format!("  {step}"))?,
                Heard::Asks => second.answer(&talk.answers(person.clock())?)?,
                Heard::Over => {
                    // It is only done if it says so.
                    talk.founded()?;
                    person.tell("  The realm is made. The node turns itself off.")?;
                    machine.send("poweroff\n");
                    off = Some(Instant::now());
                }
            }
        }
        if let Some(status) = ended {
            // Otherwise not all of it may be on the disk.
            let in_order = talk.seen.contains("shutdown: storage: finished, after ")
                && talk.seen.contains("power: off, reason ");
            return match off {
                Some(_) if status == 0 && in_order => talk.founded(),
                Some(_) => Err("The node didn't turn itself off in good order.".into()),
                None => Err(format!("The node stopped too early, with status {status}.")),
            };
        }
        if began.elapsed() > limit || off.is_some_and(|since| since.elapsed() > OFF) {
            return Err("The node took too long.".into());
        }
        machine.wait();
    }
}

/// The passphrase, which the boot stub asks for twice.
#[derive(Default)]
struct Typed {
    times: usize,
    /// How much of the log there was when it was last typed.
    at: usize,
}

impl Typed {
    fn type_in(
        &mut self,
        machine: &mut dyn Machine,
        seen: &str,
        phrase: &Phrase,
    ) -> Result<(), String> {
        const PROMPTS: [&str; 2] = [crate::phrase::NEW, crate::phrase::AGAIN];
        let prompt = |n: usize| PROMPTS.get(n).and_then(|p| p.split_once(':'));
        let Some((_, prompt)) = prompt(self.times) else {
            return Ok(());
        };
        if !machine.rest().contains(prompt) || (self.times > 0 && seen.len() == self.at) {
            return Ok(());
        }
        let octets = phrase.as_bytes().ok_or("no passphrase")?;
        let mut line = Zeroizing::new(String::with_capacity(octets.len() + 1));
        line.extend(octets.iter().map(|o| char::from(*o)));
        line.push('\n');
        machine.send(&line);
        self.times += 1;
        self.at = seen.len();
        Ok(())
    }
}

/// Shows the two secrets, and has both typed back. **The code too:** a node
/// keeps its hash alone, so a digit that was copied wrong would be a realm that
/// nobody can ever log in to, and nobody would know before the first login.
fn hand_over(person: &mut dyn Person, secrets: &Secrets, given: &Given) -> Result<(), String> {
    let digits = person::recovery_text(&secrets.recovery);
    let code = secrets.code.text();
    let text = Zeroizing::new(format!(
        "These two are shown once. Write both down now, on paper.\n\n\
         The recovery key. It opens the realm's root key, on the second disk. Keep it apart\n\
         from that disk. Nobody can make another one:\n\n    \
           {}\n\n\
         The first code of {}. It is typed once, at the first login, and whoever has it first\n\
         becomes that person:\n\n    \
           {}\n",
        *digits,
        given.administrator,
        code.as_str(),
    ));
    person.shows(&text, &mut |person| {
        typed_back(person, "recovery key", 64, &|typed| {
            person::recovery_is(typed, &secrets.recovery)
        })?;
        person.tell("That is the recovery key.")?;
        typed_back(person, "first code", 32, &|typed| {
            person::code_is(typed, &secrets.code)
        })
    })?;
    person.tell(
        "Both are right, and they are cleared from this window.\n\
         Wait a moment: the disks are being finished.",
    )?;
    Ok(())
}

/// Has one of the secrets typed from the paper.
fn typed_back(
    person: &mut dyn Person,
    what: &str,
    digits: usize,
    is_right: &dyn Fn(&Phrase) -> bool,
) -> Result<(), String> {
    for left in (0..TRIES).rev() {
        let typed = person.hidden(&format!("Type the {what} from your paper, then Enter:"))?;
        if is_right(&typed) {
            return Ok(());
        }
        if left > 0 {
            person.tell(&format!(
                "That isn't the {what}: {digits} digits from 0 to 9 and a to f. Spaces and \
                 hyphens don't count. Tries left: {left}."
            ))?;
        }
    }
    Err(format!(
        "The {what} was typed wrong {TRIES} times. A realm whose {what} nobody has written down \
         can't be kept."
    ))
}
