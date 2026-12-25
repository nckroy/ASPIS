// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The passphrase of a disk, as xtask types it and looks for it (C22; ADR
//! 0036).
//!
//! - **A test's disk has the fixed phrase [`FIXED`].** It is here alone, so no
//!   image may have it, a test image neither, and `check-production` looks.
//! - **A run says that it types one, and never which** (`qemu`). After each
//!   run whose stub asks, the boot test looks for every phrase in the whole
//!   log ([`shown`]), and one row looks for it in the machine's memory
//!   ([`Secrets`]).
//! - **A production image that somebody runs needs a person** ([`prepare`]):
//!   only a test build's run is answered from here. Of a disk that exists, what
//!   is on it counts, and not the command line alone: a production stub would
//!   take [`FIXED`], which anybody can read here, as the passphrase of a new
//!   disk. The tests' own production boots type one of that run alone
//!   ([`random`]), on a disk that they make.

use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::Path;
use std::time::Duration;

use aspis_seal::cost::WEAK_COST_MARKER;

use crate::lines::{Phrase, Script};
use crate::{Flavor, image, qemu};

/// What the boot test's disks are locked with.
pub const FIXED: &str = "quince harbor lantern velvet otter";
/// Two that aren't it, and don't have it in them.
pub const WRONG: [&str; 2] = [
    "quince harbor lantern velvet heron",
    "mosaic harbor lantern velvet otter",
];

/// The stub's prompts, as a script waits for them.
pub const NEW: &str = "prompt:New passphrase: ";
pub const AGAIN: &str = "prompt:Once more: ";
pub const PRESENT: &str = "prompt:Passphrase: ";

/// The phrases that a script types, by number: the right one, and the wrong
/// ones after it.
pub fn phrases(right: &str) -> Vec<Phrase> {
    let all = [right].into_iter().chain(WRONG);
    all.map(|p| Phrase(p.into())).collect()
}

/// A phrase for one run, that nobody knows.
pub fn random() -> Result<String, String> {
    let mut octets = [0; 16];
    let of = |e| format!("/dev/urandom: {e}");
    let mut from = fs::File::open("/dev/urandom").map_err(of)?;
    from.read_exact(&mut octets).map_err(of)?;
    Ok(octets.map(|o| format!("{o:02x}")).join(" "))
}

/// Types [`FIXED`] at a disk's first start, and nothing else.
pub fn first_start() -> Script {
    let steps = [(NEW, "type:0"), (AGAIN, "type:0")];
    let steps = steps.map(|(when, send)| (when.into(), send.into()));
    // For a machine 4 times slower than a developer's.
    Script::new(steps.into(), Duration::from_secs(120)).typing(phrases(FIXED))
}

/// Whoever types the passphrase of a run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Who {
    /// Nobody: the image doesn't ask.
    Nobody,
    /// A person, on our own input.
    Person,
    /// A person, in QEMU's window alone.
    Window,
    /// xtask types [`FIXED`].
    Xtask,
}

/// The flavor of the stub that a run boots, whose command line says `flavor`:
/// a test build's only if the disk's own stub is one too, if there is a `disk`.
fn booted(flavor: Flavor, disk: Option<&Path>) -> Result<Flavor, String> {
    let (Flavor::Test, Some(disk)) = (flavor, disk) else {
        return Ok(flavor);
    };
    // The one that takes the weak cost: a lock that it makes protects nothing.
    let stub = image::read(disk, "aspis.efi")?;
    let is_test = |part: &[u8]| part == WEAK_COST_MARKER;
    match stub.windows(WEAK_COST_MARKER.len()).any(is_test) {
        true => Ok(Flavor::Test),
        false => Ok(Flavor::Production),
    }
}

/// Who types in a run whose image `prompts`, or doesn't. `asked` is
/// `--ask-passphrase`, and `terminal` whether our own input is one.
fn who(
    prompts: bool,
    flavor: Flavor,
    asked: bool,
    window: bool,
    terminal: bool,
) -> Result<Who, String> {
    match (prompts, flavor) {
        _ if asked && terminal => Ok(Who::Person),
        _ if asked => Err("--ask-passphrase needs a terminal to type on".into()),
        (false, _) => Ok(Who::Nobody),
        (true, Flavor::Test) => Ok(Who::Xtask),
        (true, Flavor::Production) if terminal => Ok(Who::Person),
        (true, Flavor::Production) if window => Ok(Who::Window),
        (true, Flavor::Production) => Err(
            "this image asks for the disk's passphrase, and only a person can type it: \
             run it in a terminal"
                .into(),
        ),
    }
}

/// Decides who types the disk's passphrase in a `cargo xtask run`, whose
/// images are built. Without a person, a production image that asks is
/// refused before QEMU starts, whatever flavor the command line says.
pub fn prepare(o: &mut qemu::Options) -> Result<(), String> {
    let terminal = io::stdin().is_terminal();
    let flavor = booted(o.flavor, o.disk.as_deref())?;
    let who = who(prompts(o)?, flavor, o.ask_passphrase, o.window, terminal)?;
    match who {
        Who::Nobody => {}
        Who::Xtask => {
            // As often as a disk that has another phrase asks before its text
            // says what to do, and no more: the run then ends at its limit.
            let rules = [(NEW, 1), (AGAIN, 1), (PRESENT, 3)];
            let rules = rules.map(|(when, most)| (when.into(), "type:0".into(), most));
            o.script = Script::default()
                .typing(phrases(FIXED))
                .whenever(rules.into());
        }
        Who::Person | Who::Window => {
            eprintln!("xtask: this node may ask for its disk's passphrase: type it");
            o.ask_passphrase = who == Who::Person;
            if !o.timeout_given {
                o.timeout = None;
            }
        }
    }
    Ok(())
}

/// Whether a run's stub asks for a passphrase: its image has a storage server,
/// and its disk a partition for the store.
fn prompts(o: &qemu::Options) -> Result<bool, String> {
    let octets = if let Some(disk) = &o.disk {
        image::read(disk, "initfs.img")?
    } else if o.gpt.is_some() {
        let images = o.images.clone().unwrap_or_else(|| o.flavor.out());
        let file = images.join("initfs.img");
        fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?
    } else {
        return Ok(false);
    };
    let image = initfs::Image::parse(&octets).map_err(|e| format!("the initial image: {e}"))?;
    Ok(aspis_unlock::asks(&image))
}

/// The first line of `seen` that has one of `phrases` in it, by its number:
/// the line itself isn't for a log.
pub fn shown(seen: &str, phrases: &[Phrase]) -> Option<usize> {
    let has = |line: &str| phrases.iter().any(|Phrase(p)| line.contains(p.as_str()));
    seen.lines().position(has).map(|n| n + 1)
}

/// What is looked for in a machine's memory: octets, and what they are.
pub struct Secrets(Vec<(&'static str, Vec<u8>)>);

/// How much of a phrase is looked for at a time, in characters. A ring of
/// typed keys may have it in two parts.
const PART: usize = 8;

/// How many zeros in a row are passed over at once.
const BLANK: usize = 4096;

impl Secrets {
    /// Nothing yet.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Every part of a phrase, as each layer below a prompt may have it: in
    /// octets, in UTF-16, as UEFI's `EFI_INPUT_KEY` and `EFI_KEY_DATA`, and
    /// as Rust's `char`.
    pub fn phrase(&mut self, phrase: &str) {
        let chars: Vec<char> = phrase.chars().collect();
        // Parts that overlap by half, so any 12 characters in a row have one.
        for part in chars.windows(PART).step_by(PART / 2) {
            let mut each = |what, len: usize, at: usize| {
                let octets = part.iter().flat_map(|c| {
                    let mut unit = vec![0; len];
                    unit[at] = *c as u8;
                    unit
                });
                self.0.push((what, octets.collect()));
            };
            each("a passphrase, in octets", 1, 0);
            each("a passphrase, in UTF-16", 2, 0);
            each("a passphrase, as typed keys", 4, 2);
            each("a passphrase, as typed keys with their state", 12, 2);
            each("a passphrase, as characters", 4, 0);
        }
    }

    /// Octets, such as a key. A half of them counts, since a register or a
    /// block cipher's state may have only that.
    pub fn octets(&mut self, what: &'static str, octets: &[u8]) {
        for half in octets.chunks(octets.len().div_ceil(2)) {
            self.0.push((what, half.to_vec()));
        }
    }

    /// Octets that count only all together: a part of them may be anything.
    pub fn whole(&mut self, what: &'static str, octets: Vec<u8>) {
        self.0.push((what, octets));
    }

    /// Where each is in what `from` gives: what it is, and its place.
    pub fn find(&self, mut from: impl Read) -> io::Result<Vec<(&'static str, u64)>> {
        let longest = self.0.iter().map(|(_, o)| o.len()).max().unwrap_or(1);
        // By the first two octets, so that most places cost one look.
        let mut first: Vec<Vec<usize>> = vec![Vec::new(); 1 << 16];
        let pair = |o: &[u8]| usize::from(u16::from_le_bytes([o[0], o[1]]));
        for (n, (_, octets)) in self.0.iter().enumerate() {
            first[pair(octets)].push(n);
        }
        let blank = vec![0; BLANK + longest];
        let mut found = Vec::new();
        let (mut piece, mut start) = (Vec::new(), 0u64);
        loop {
            let kept = piece.len();
            piece.resize(kept + (16 << 20), 0);
            let n = from.read(&mut piece[kept..])?;
            piece.truncate(kept + n);
            // What may still go on in the next piece is left for then.
            let end = match n {
                0 => piece.len().saturating_sub(1),
                _ => piece.len().saturating_sub(longest),
            };
            let mut at = 0;
            while at < end {
                // Most of a memory is zeros, and nothing here is.
                let next = piece.get(at..at + BLANK + longest);
                if at.is_multiple_of(64) && next.is_some_and(|n| n == &blank[..n.len()]) {
                    at += BLANK;
                    continue;
                }
                for &one in &first[pair(&piece[at..])] {
                    let (what, octets) = &self.0[one];
                    if piece[at..].starts_with(octets) {
                        found.push((*what, start + at as u64));
                    }
                }
                at += 1;
            }
            if n == 0 {
                return Ok(found);
            }
            piece.drain(..end);
            start += end as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::esp;

    /// Nobody waits for a person who isn't there, and no production run is
    /// answered by xtask.
    #[test]
    fn who_types() {
        use Flavor::{Production, Test};
        for terminal in [false, true] {
            for flavor in [Production, Test] {
                assert_eq!(who(false, flavor, false, false, terminal), Ok(Who::Nobody));
            }
            assert_eq!(who(true, Test, false, false, terminal), Ok(Who::Xtask));
        }
        for prompts in [false, true] {
            for flavor in [Production, Test] {
                assert_eq!(who(prompts, flavor, true, false, true), Ok(Who::Person));
                assert!(who(prompts, flavor, true, false, false).is_err());
            }
        }
        assert_eq!(who(true, Production, false, true, true), Ok(Who::Person));
        assert_eq!(who(true, Production, false, true, false), Ok(Who::Window));
        let why = who(true, Production, false, false, false).unwrap_err();
        assert!(why.contains("only a person can type it"), "{why}");
    }

    /// `--test-build` doesn't make a production image on a disk one that xtask
    /// types for, and a test image on a disk isn't one without it.
    #[test]
    fn the_image_on_the_disk_counts() {
        use Flavor::{Production, Test};
        let dir = std::env::temp_dir().join(format!("aspis-phrase-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (esp, disk) = (dir.join("esp.img"), dir.join("aspis.img"));
        let fixed = esp::Fixed {
            epoch: "0".into(),
            first: 2048,
        };
        let marked = [&b"a stub "[..], WEAK_COST_MARKER, b" and more"].concat();
        for (stub, is) in [(&b"a stub"[..], Production), (&marked, Test)] {
            esp::only_menu(&esp, &esp::Boot::default(), &fixed);
            esp::put(&esp, "aspis.efi", stub);
            image::for_test(&disk, &fs::read(&esp).unwrap(), 8);
            assert_eq!(booted(Test, Some(&disk)), Ok(is));
            assert_eq!(booted(Production, Some(&disk)), Ok(Production));
            assert_eq!(booted(Test, None), Ok(Test));
            let who = who(
                true,
                booted(Test, Some(&disk)).unwrap(),
                false,
                false,
                false,
            );
            assert_eq!(who == Ok(Who::Xtask), is == Test, "{who:?}");
        }
        // One without a stub is refused, and not guessed about.
        esp::only_menu(&esp, &esp::Boot::default(), &fixed);
        image::for_test(&disk, &fs::read(&esp).unwrap(), 8);
        let why = booted(Test, Some(&disk)).unwrap_err();
        assert!(why.contains("no aspis.efi in its ESP"), "{why}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The phrases can be typed, and none has another in it, or a search for
    /// one would find the other.
    #[test]
    fn the_phrases_are_three() {
        let all = phrases(FIXED);
        assert_eq!(all.len(), 3);
        for (n, Phrase(a)) in all.iter().enumerate() {
            assert!((15..=128).contains(&a.len()) && a.is_ascii());
            for (m, Phrase(b)) in all.iter().enumerate() {
                assert!(n == m || !a.contains(b.as_str()));
            }
        }
    }

    #[test]
    fn a_phrase_in_a_log_is_found() {
        let log = |line: &str| format!("Passphrase: *****\n{line}\nquince harbor\n");
        assert_eq!(shown(&log("nothing"), &phrases(FIXED)), None);
        for p in [FIXED, WRONG[0], WRONG[1]] {
            assert_eq!(shown(&log(&format!("x {p}!")), &phrases(FIXED)), Some(2));
        }
        assert_eq!(shown(&log("another one"), &phrases("another one")), Some(2));
    }

    /// Each form of a phrase is found, in one piece or in two, and so is half
    /// a key, also where two reads of the file meet.
    #[test]
    fn secrets_in_a_memory_are_found() {
        let key: Vec<u8> = (100..132).collect();
        let mut secrets = Secrets::new();
        secrets.phrase(FIXED);
        secrets.octets("a key", &key);
        let units = |len: usize, at: usize, text: &str| -> Vec<u8> {
            let unit = |c: char| {
                let mut unit = vec![0; len];
                unit[at] = c as u8;
                unit
            };
            text.chars().flat_map(unit).collect()
        };
        let look = |octets: &[u8], at: usize| {
            let mut memory = vec![0x5a; (16 << 20) + 4096];
            memory[at..at + octets.len()].copy_from_slice(octets);
            // One form may look like part of another one too.
            let found = secrets.find(&memory[..]).unwrap();
            found.into_iter().map(|(what, _)| what).collect::<Vec<_>>()
        };
        let edge = (16 << 20) - 7;
        assert_eq!(look(b"quince", 5), [""; 0]);
        assert_eq!(look(&key[..15], 5), [""; 0]);
        assert_eq!(look(&key[16..], edge), ["a key"]);
        assert_eq!(look(&key[..16], (16 << 20) + 4080), ["a key"]);
        let forms = [
            (1, 0, "a passphrase, in octets"),
            (2, 0, "a passphrase, in UTF-16"),
            (4, 2, "a passphrase, as typed keys"),
            (12, 2, "a passphrase, as typed keys with their state"),
            (4, 0, "a passphrase, as characters"),
        ];
        for (len, at, what) in forms {
            assert!(look(&units(len, at, FIXED), 777).contains(&what));
            assert!(look(&units(len, at, &FIXED[9..21]), edge).contains(&what));
        }
    }
}
