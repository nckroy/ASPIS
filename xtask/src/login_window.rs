// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask run --window --login`: a node on whose screen a person logs in
//! (C38 and C46a, step L9), and what the boot test's rows `login-window` share
//! with it.
//!
//! The first time it founds a trial realm by itself, with fixed answers, and
//! keeps the node's disk in `build/login-realm/`. Later starts boot the same disk,
//! with the image that was just built. `--new-realm` erases the realm first.
//!
//! | File | What it is |
//! |---|---|
//! | `realm.img` | The node's disk, with the realm and all that a person did |
//! | `realm.img-root-key` | The realm's root key, which nobody can open: its recovery key is thrown away |
//! | `realm.txt` | Which node this is, the first one-time code, and which rights the realm was founded with, for its owner alone |
//! | `fonts.img` | The font disk, which `cargo xtask fonts` writes and the node reads. `--new-realm` leaves it |
//! | `lock` | One run at a time |
//!
//! **Nothing here is a secret,** and the text on the terminal says so. The realm's
//! keys are a test's, which everybody has, the disk's passphrase is the tests', and
//! the code stands in a file. `cargo xtask found` does the same with a person's own
//! answers, and writes no code down.
//!
//! No test opens the window. The boot test's row `login-window-command` does all the
//! rest of the command in a directory of its own, and logs in through QEMU's
//! monitor.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aspis_object_id::{ObjectId, Uuid};

use crate::boot_test::MOVES;
use crate::found::scripted::Scripted;
use crate::found::{self, InQemu, Lock, Names};
use crate::{Flavor, boot_test, build, build_dir, esp, fail, font_disk, image, phrase, qemu, root};

/// `boot_manifest::test_login_window::ARGUMENTS`, whose test looks for each in the
/// table.
const ARGUMENTS: [&str; 4] = [
    "root.names.test-node",
    "root.node.test-node",
    "root.dm.test-node",
    "root.fonts.test-node",
];

/// The trial realm's name, and its first administrator's.
pub const DOMAIN: &str = "trial.test";
pub const ADMINISTRATOR: &str = "alice";
/// Somebody else in it, whom a test build of the provider makes at its first start,
/// with a one-time code that everybody can read
/// (`programs/provider/src/guest.rs`), and the argument that asks for them.
pub const GUEST: &str = "bob";
pub const GUEST_CODE: &str = "6775-6573-7420-6f66-2061-2074-7269-616c";
pub const WITH_GUEST: &str = "root.provider.guest=1";
/// The key service's test keys: a founding has the first nine, and what comes
/// later the others.
pub const FOUNDS_WITH: &str = "root.keys.test-key=0";
pub const GOES_ON_WITH: &str = "root.keys.test-key=9";

pub const DIR: &str = "login-realm";
const DISK: &str = "realm.img";
const NOTES: &str = "realm.txt";
const LOCK: &str = "lock";
/// How long the founding may take.
const LIMIT: Duration = Duration::from_secs(30 * 60);

/// The kernel arguments that tell four of the servers which node this is. The
/// name service reads the digits alone.
pub fn arguments(node: Uuid) -> Result<String, String> {
    if !node.is_v8() {
        return Err(format!("{node} is no node"));
    }
    let [names, others @ ..] = ARGUMENTS;
    let digits = node.to_string().replace('-', "");
    let others = others.map(|name| format!(" {name}={node}")).concat();
    Ok(format!("{names}={digits}{others}"))
}

/// A trial realm on a disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Realm {
    pub node: Uuid,
    /// The first administrator's one-time code. It is good once.
    pub code: String,
    /// [`rights`] at its founding. Empty if that was before it was written down.
    pub rights: String,
}

/// A number for the policies that a realm founded today gets. A realm keeps those of
/// its founding, and nothing brings it newer ones yet, so an older one refuses what
/// came since.
fn rights() -> Result<String, String> {
    let dir = root().join("crates/ceremony/policies");
    let of = |e: std::io::Error| format!("{}: {e}", dir.display());
    let files = fs::read_dir(&dir).map_err(of)?;
    let mut files: Vec<_> = files.flatten().map(|file| file.path()).collect();
    files.retain(|file| file.extension().is_some_and(|end| end == "cedar"));
    files.sort();
    let mut all = Vec::new();
    for file in files {
        all.extend(fs::read(file).map_err(of)?);
        all.push(0);
    }
    let digest = initfs::sha512(&all);
    Ok(digest[..8].iter().map(|b| format!("{b:02x}")).collect())
}

impl Realm {
    fn notes(&self) -> String {
        format!(
            "A trial realm of cargo xtask run --window --login. Nothing here is a secret.\n\
             node={}\ncode={}\nrights={}\n",
            self.node, self.code, self.rights
        )
    }

    fn is_older(&self) -> Result<bool, String> {
        Ok(self.rights != rights()?)
    }

    fn of_notes(text: &str) -> Option<Realm> {
        let of = |name: &str| text.lines().find_map(|l| l.strip_prefix(name));
        let node: Uuid = of("node=")?.parse().ok()?;
        let code = of("code=")?.to_string();
        let rights = of("rights=").unwrap_or("").to_string();
        (node.is_v8() && !code.is_empty()).then_some(Realm { node, code, rights })
    }
}

/// Where a trial realm is.
pub struct Place(PathBuf);

impl Place {
    /// In this directory, which is made if it isn't there.
    pub fn new(above: &Path) -> Result<Place, String> {
        let dir = above.join(DIR);
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Place(dir))
    }

    pub fn disk(&self) -> PathBuf {
        self.0.join(DISK)
    }

    /// Whoever has this has the realm for itself.
    fn lock(&self) -> Result<Lock, String> {
        Lock::take(
            &self.0.join(LOCK),
            "another cargo xtask run --login has this realm",
        )
    }

    /// Deletes the realm: the files that this module makes, and no other.
    fn erase(&self) -> Result<bool, String> {
        let names = Names::of(&self.disk())?;
        let mut had = false;
        for file in [names.disk, names.root_key, self.0.join(NOTES)] {
            match fs::remove_file(&file) {
                Ok(()) => had = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", file.display())),
            }
        }
        Ok(had)
    }

    /// The realm that is there. None if there is no disk.
    pub fn realm(&self) -> Result<Option<Realm>, String> {
        if !self.disk().exists() {
            return Ok(None);
        }
        let notes = self.0.join(NOTES);
        let realm = fs::read_to_string(&notes)
            .ok()
            .and_then(|text| Realm::of_notes(&text));
        realm.map(Some).ok_or(format!(
            "there is a realm in {}, and {NOTES} beside it doesn't say which node it is. Start \
             with a new one: cargo xtask run --window --login --new-realm",
            self.0.display()
        ))
    }

    /// Founds the trial realm, for which there is no disk yet, on the machine that
    /// `o` has. It takes a minute or two. `work` is a directory below the build's.
    pub fn found(&self, work: &str, o: &qemu::Options) -> Result<Realm, String> {
        // What a founding left that was cut off. It counts for nothing.
        self.erase()?;
        let names = Names::of(&self.disk())?;
        let not_yet = names.disk.clone();
        let mut person = Scripted::new(DOMAIN, ADMINISTRATOR, phrase::FIXED, not_yet);
        person.says_steps_alone = true;
        let mut machines = InQemu {
            founding: boot_test::founding_images(),
            everyday: boot_test::login_window_images(),
            args: format!("{} {FOUNDS_WITH}", found::ARGS),
            smp: o.smp,
            config: o.config.clone(),
            hvf: o.hvf,
            work: work.into(),
            store_mib: found::STORE_MIB,
            write_log: None,
        };
        let founded = found::found(&names, &mut person, &mut machines, LIMIT)?;
        self.keeps(&founded.node, &person)
    }

    fn keeps(&self, node: &ObjectId, person: &Scripted) -> Result<Realm, String> {
        let secrets = person.secrets.as_ref().ok_or("nobody saw the code")?;
        let realm = Realm {
            node: node.authority(),
            code: secrets[1].to_string(),
            rights: rights()?,
        };
        let notes = self.0.join(NOTES);
        let mut file = OpenOptions::new();
        file.create_new(true).write(true).mode(0o600);
        file.open(&notes)
            .and_then(|mut f| f.write_all(realm.notes().as_bytes()))
            .map_err(|e| format!("{}: {e}", notes.display()))?;
        Ok(realm)
    }

    /// Has the disk boot the image that was just built, and `o` that disk, on a
    /// person's machine. What comes back is the size of its screen.
    pub fn boots(
        &self,
        realm: &Realm,
        work: &Path,
        o: &mut qemu::Options,
    ) -> Result<String, String> {
        let images = boot_test::login_window_images();
        fs::create_dir_all(work).map_err(|e| format!("{}: {e}", work.display()))?;
        image::replace_esp(
            &self.disk(),
            &work.join("esp.img"),
            &images,
            &esp::Boot::default(),
        )?;
        let node = arguments(realm.node)?;
        let own = [found::ARGS, GOES_ON_WITH, WITH_GUEST, &node, &o.args];
        o.args = own.join(" ");
        o.images = Some(images);
        o.disk = Some(self.disk());
        let fonts = o.font_disk.clone();
        let fonts = fonts.unwrap_or_else(|| self.0.join(font_disk::NAME));
        o.second = Some(font_disk::attached(&fonts)?);
        if !o.timeout_given {
            o.timeout = None;
        }
        Ok(boot_test::persons_machine(o))
    }
}

/// What is said before anything is built.
const BUILDS: &str = "\
xtask: builds the kernel and every program of this image. The first time takes some minutes,
xtask: and later ones less than one. Then QEMU's window opens, and this says what to type.";

const FOUNDS: &str = "\
xtask: there is no trial realm yet, so one is founded now. It takes a minute or two, and only
xtask: the first time.";

/// For a realm that was founded with other policies than today's.
const OLDER: &str = "\
xtask: NOTE: an earlier build founded this trial realm, and a realm keeps the rights of its
xtask: founding. Whatever came since is refused there, to administrators too. For fonts that is
xtask: lfont, fl, stfont and dlfont. A new realm has all rights of today, and the old one is
xtask: erased for it, with all that is in it:
xtask:   cargo xtask run --window --login --new-realm";

/// What a person at the window has to know.
fn says(realm: &Realm, dir: &Path, asks: bool) -> String {
    let code = &realm.code;
    let disks = match asks {
        false => "Type nothing: xtask types it.".into(),
        true => format!(
            "Type it\nxtask:    here, in this terminal: {}",
            phrase::FIXED
        ),
    };
    let dir = dir.display();
    format!(
        "\
xtask: this is a trial realm on a test image. Everybody has its keys, and what you type can be
xtask: read on this machine: use no name and no passphrase that you use elsewhere.
xtask:
xtask: 1. Click into QEMU's window. Only then all keys reach ASPIS, on a Mac too, which keeps
xtask:    some of them otherwise. Control-Option-G lets the mouse go again. The keyboard is read
xtask:    as an American one. On a laptop, hold fn for every function key.
xtask: 2. The node asks for its disk's passphrase first. {disks}
xtask: 3. Wait until the pad in the middle says \"Press F12 to log in.\" It says what it waits for
xtask:    until then. Press F12, and type:
xtask:      the first time:  {ADMINISTRATOR}, Enter, and then this one-time code, Enter:
xtask:                       {code}
xtask:                       Then choose a passphrase of 15 characters or more, typed twice.
xtask:                       Remember it: the code is good once.
xtask:      after that:      {ADMINISTRATOR}, Enter, your passphrase, Enter.
xtask:    {ADMINISTRATOR} is the realm's administrator. For somebody who isn't one, log out and type
xtask:    {GUEST}, Enter, and the first time this code: {GUEST_CODE}
xtask: 4. The first pad opens. Type help, ld /, crd /lab, obty /lab, pst or date, each with
xtask:    Enter. Shift-F9 shows the function keys, and help the commands.
xtask: 5. To move and size a window:
{MOVES}
xtask: 6. To lock the screen: F12, the arrow down, Enter. To open it again: F12 and your
xtask:    passphrase. It locks itself when nobody uses it for 15 minutes.
xtask: 7. To log out: type lo. That ends all your programs, whatever they do. To shut the node
xtask:    down: type shut, and answer y. This ends then.
xtask:    If you only close QEMU's window, that is a loss of power, which the disk survives.
xtask:
xtask: Fonts of your own, also while this runs: cargo xtask fonts add FILE in another terminal.
xtask: The administrator types lfont -disk then, and fl with the file's name there.
xtask:
xtask: The realm stays for the next time, in
xtask:   {dir}
xtask: To erase it with all that is in it, and to found another one:
xtask:   cargo xtask run --window --login --new-realm"
    )
}

/// Has `o` boot the trial realm, which is founded if there is none. The lock is
/// the caller's until the node is off.
pub fn show(o: &mut qemu::Options) -> Lock {
    eprintln!("{BUILDS}");
    let place = Place::new(&build_dir()).unwrap_or_else(|e| fail(e));
    let lock = place.lock().unwrap_or_else(|e| fail(e));
    if o.new_realm {
        match place.erase().unwrap_or_else(|e| fail(e)) {
            true => eprintln!("xtask: the trial realm is erased"),
            false => eprintln!("xtask: there was no trial realm to erase"),
        }
    }
    // Before a build of minutes.
    let there = place.realm().unwrap_or_else(|e| fail(e));
    build(Flavor::Test);
    let realm = there.unwrap_or_else(|| {
        eprintln!("{FOUNDS}");
        place.found(DIR, o).unwrap_or_else(|e| fail(e))
    });
    let work = build_dir().join(DIR);
    let size = place.boots(&realm, &work, o).unwrap_or_else(|e| fail(e));
    eprintln!("{}", says(&realm, &place.0, o.ask_passphrase));
    eprintln!("{}", boot_test::screens_size(&size, o.gpu));
    if realm.is_older().unwrap_or_else(|e| fail(e)) {
        eprintln!("xtask:\n{OLDER}");
    }
    lock
}

#[cfg(test)]
mod tests {
    use aspis_ceremony::code::Code;

    use super::*;

    const NODE: &str = "61737069-732d-8074-8065-73742d617574";

    fn realm() -> Realm {
        Realm {
            node: NODE.parse().unwrap(),
            code: "ABCD-EFGH-JKLM-NPQR".into(),
            rights: rights().unwrap(),
        }
    }

    fn empty(name: &str) -> Place {
        let dir = std::env::temp_dir().join(format!("aspis-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Place::new(&dir).unwrap()
    }

    #[test]
    fn four_servers_are_told_the_node() {
        assert_eq!(
            arguments(realm().node).unwrap(),
            format!(
                "root.names.test-node=61737069732d8074806573742d617574 \
                 root.node.test-node={NODE} root.dm.test-node={NODE} \
                 root.fonts.test-node={NODE}"
            )
        );
        // Another version of UUID is nobody's authority.
        let other = "61737069-732d-4074-8065-73742d617574".parse().unwrap();
        assert!(arguments(other).is_err());
    }

    /// A person reads which name, code or passphrase to type, how to lock, to log
    /// out and to shut down, and how to erase it all.
    #[test]
    fn a_person_is_told_all_they_need() {
        let text = says(&realm(), Path::new("/x/build/login-realm"), false);
        let words = [
            ADMINISTRATOR,
            "ABCD-EFGH-JKLM-NPQR",
            GUEST,
            GUEST_CODE,
            aspis_login::texts::PRESS_TO_LOG_IN,
            MOVES,
            "To lock the screen: F12, the arrow down, Enter.",
            "To log out: type lo.",
            "type shut, and answer y",
            "/x/build/login-realm",
            "cargo xtask run --window --login --new-realm",
            "cargo xtask fonts add FILE",
        ];
        for word in words {
            assert!(text.contains(word), "{word}");
        }
        assert!(text.contains("xtask types it.") && !text.contains(phrase::FIXED));
        let asked = says(&realm(), Path::new("/x"), true);
        assert!(asked.contains(phrase::FIXED) && !asked.contains("xtask types it."));
        let text = [text, asked].join("\n");
        for line in text
            .lines()
            .chain(BUILDS.lines())
            .chain(FOUNDS.lines())
            .chain(OLDER.lines())
        {
            assert!(line.starts_with("xtask:") && line.len() <= 96, "{line}");
        }
    }

    /// The provider makes the person whom this names, with this code.
    #[test]
    fn the_guest_is_the_providers() {
        let source = include_str!("../../programs/provider/src/guest.rs");
        assert!(source.contains(&format!("const NAME: &str = \"{GUEST}\";")));
        let code = Code::read(GUEST_CODE.as_bytes()).unwrap();
        assert_eq!(code.text().as_str(), GUEST_CODE);
        let octets = str::from_utf8(code.octets()).unwrap();
        assert!(source.contains(&format!("[u8; 16] = *b\"{octets}\";")));
        assert!(source.contains(GUEST_CODE));
        let asked = "p.text(\"guest\") == \"1\"";
        assert!(source.contains(asked) && WITH_GUEST == "root.provider.guest=1");
    }

    /// The commands that they are told are there, and work in every directory.
    #[test]
    fn the_commands_are_there() {
        let text = says(&realm(), Path::new("/x"), false);
        for name in [
            "help", "ld", "crd", "obty", "pst", "date", "lo", "shut", "lfont", "fl",
        ] {
            let is_there = aspis_words::shell::SHELL
                .commands
                .iter()
                .any(|c| c.name == name);
            assert!(is_there && text.contains(name), "{name}");
        }
    }

    #[test]
    fn the_notes_say_which_node_it_is() {
        let place = empty("login-notes");
        assert_eq!(place.realm(), Ok(None));
        assert_eq!(place.erase(), Ok(false));
        fs::write(place.disk(), "a disk").unwrap();
        let why = place.realm().unwrap_err();
        assert!(why.contains("--new-realm"), "{why}");
        fs::write(place.0.join(NOTES), realm().notes()).unwrap();
        assert_eq!(place.realm(), Ok(Some(realm())));
        for bad in ["", "node=x\ncode=y\n", "node=\n"] {
            assert_eq!(Realm::of_notes(bad), None, "{bad:?}");
        }
        // A realm of before is told from today's.
        assert!(!realm().is_older().unwrap());
        let today = realm().notes();
        let (before, _) = today.split_once("rights=").unwrap();
        for before in [before.into(), format!("{before}rights=0011223344556677\n")] {
            assert!(Realm::of_notes(&before).unwrap().is_older().unwrap());
        }
        // Nothing but its own files goes.
        fs::write(place.0.join("another"), "").unwrap();
        assert_eq!(place.erase(), Ok(true));
        assert_eq!(place.realm(), Ok(None));
        assert!(place.0.join("another").exists());
        fs::remove_dir_all(place.0.parent().unwrap()).unwrap();
    }

    #[test]
    fn one_run_at_a_time() {
        let place = empty("login-lock");
        let lock = place.lock().unwrap();
        let why = place.lock().err().unwrap();
        assert!(why.contains("another cargo xtask run --login"), "{why}");
        drop(lock);
        assert!(place.lock().is_ok());
        fs::remove_dir_all(place.0.parent().unwrap()).unwrap();
    }
}
