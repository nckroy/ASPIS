// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

use super::*;

use crate::font_text::made::Made;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aspis-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn disk(&self) -> PathBuf {
        self.0.join("below/fonts.img")
    }

    fn file(&self, name: &str, octets: &[u8]) -> String {
        let file = self.0.join(name);
        fs::write(&file, octets).unwrap();
        file.to_str().unwrap().into()
    }

    fn font(&self, name: &str, family: &'static str) -> String {
        self.file(name, &Made::plain(family).file())
    }

    /// What the command says.
    fn does(&self, args: &[&str]) -> Result<String, String> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).into()).collect();
        let (what, disk) = parse(&args)?;
        assert_eq!(disk, None);
        let mut out = Vec::new();
        does(&what, &self.disk(), &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    /// The names that a node reads there, each with a whole file.
    fn read(&self) -> Result<Vec<String>, Unread> {
        let mut disk = Drive(fs::read(self.disk()).unwrap());
        let offers = disk::offers(&mut disk)?;
        let whole = |offer: &Offer| disk::read(&mut disk, offer).is_ok();
        assert!(offers.iter().all(whole));
        Ok(offers.iter().map(|o| o.name.as_str().into()).collect())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Drive(Vec<u8>);

impl Disk for Drive {
    fn begin(&mut self) -> Result<u64, Unread> {
        Ok(self.0.len() as u64)
    }

    fn read(&mut self, sector: u64, into: &mut [u8]) -> Result<(), Unread> {
        let at = sector as usize * SECTOR;
        let part = self.0.get(at..at + into.len()).ok_or(Unread::Unreadable)?;
        into.copy_from_slice(part);
        Ok(())
    }
}

/// What a person does with it, one thing after the other.
#[test]
fn fonts_come_and_go() {
    let dir = Dir::new("font-disk");
    let said = dir.does(&["list"]).unwrap();
    assert!(
        said.contains("no font disk yet") && !dir.disk().exists(),
        "{said}"
    );
    let mut varied = Made::plain("Two Widths");
    varied.letters[40].advance = 700;
    let [one, two] = [
        dir.font("A Font.TTF", "Squares"),
        dir.file("two.ttf", &varied.file()),
    ];
    let said = dir.does(&["add", &one, &two]).unwrap();
    for text in [
        "a-font.ttf: \"Squares\", weight 400, upright. Windows can use it, and documents.",
        "two.ttf: \"Two Widths\", weight 400, upright. Documents can use it. Windows can't",
        "  fl a-font.ttf, and then: stfont \"Squares\"\n",
        "  fl two.ttf\n",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    assert_eq!(dir.read().unwrap(), ["a-font.ttf", "two.ttf"]);
    assert_eq!(fs::metadata(dir.disk()).unwrap().len(), SIZE);

    // The same name again is another file in its place.
    let again = dir.font("a font.ttf", "Other Squares");
    dir.does(&["add", &again]).unwrap();
    let said = dir.does(&["list"]).unwrap();
    assert!(said.contains("a-font.ttf: \"Other Squares\""), "{said}");
    assert!(
        said.contains("2 files on ") && !said.contains("\"Squares\""),
        "{said}"
    );

    let why = dir.does(&["remove", "two.ttf", "three.ttf"]).unwrap_err();
    assert!(why.contains("no file \"three.ttf\""), "{why}");
    assert_eq!(dir.read().unwrap().len(), 2);
    dir.does(&["remove", "two.ttf"]).unwrap();
    assert_eq!(dir.read().unwrap(), ["a-font.ttf"]);
    dir.does(&["remove", "a-font.ttf"]).unwrap();
    assert_eq!(dir.read().unwrap(), [""; 0]);
    assert_eq!(fs::metadata(dir.disk()).unwrap().len(), SIZE);
}

/// A file that the node would refuse doesn't get there, and neither does any other
/// of the same command. It makes no disk either.
#[test]
fn what_the_node_would_refuse() {
    let dir = Dir::new("font-disk-refuses");
    let good = dir.font("good.ttf", "Squares");
    let noto = fs::read(crate::root().join("assets/fonts/NotoSansMono-Regular.ttf")).unwrap();
    let long = vec![0; limits::FILE + 1];
    // In a weight that the system's own hasn't.
    let mut heavy = Made::plain("Noto Sans Mono");
    heavy.weight = 900;
    let heavy = heavy.file();
    let cases: [(&str, &[u8], &str); 7] = [
        (
            "story.ttf",
            b"Once upon a time",
            "It is no font that ASPIS can read.",
        ),
        (
            "web.woff2",
            b"wOF2\0\0\0\0\0\0\0\0",
            "It is a font for web pages (WOFF).",
        ),
        (
            "many.ttc",
            b"ttcf\0\x01\0\0\0\0\0\x02",
            "The file holds several fonts.",
        ),
        ("long.ttf", &long, "The file is longer than a font may be."),
        ("noto.ttf", &noto, "came with the system"),
        ("heavy.ttf", &heavy, "came with the system"),
        (
            "half.ttf",
            &noto[..noto.len() / 2],
            "The font file is broken",
        ),
    ];
    for (name, octets, text) in cases {
        let bad = dir.file(name, octets);
        let why = dir.does(&["add", &good, &bad]).unwrap_err();
        assert!(why.contains(text) && why.contains(name), "{name}: {why}");
        assert!(
            why.ends_with("Nothing was written.") && !why.contains("good.ttf"),
            "{why}"
        );
        assert!(!dir.disk().exists(), "{name}");
    }
    let other = dir.font("GOOD.ttf ", "Other");
    let twice = dir.does(&["add", &good, &good]).unwrap_err();
    assert!(
        twice.contains("another of these files is named good.ttf"),
        "{twice}"
    );
    dir.does(&["add", &good, &other]).unwrap();
    assert_eq!(dir.read().unwrap(), ["good.ttf", "good.ttf-"]);
    let gone = dir.does(&["add", "/nowhere/a.ttf"]).unwrap_err();
    assert!(gone.contains("No such file"), "{gone}");
    let what = dir.does(&["add", dir.0.to_str().unwrap()]).unwrap_err();
    assert!(what.contains("This is no file."), "{what}");
}

/// It writes to font disks alone.
#[test]
fn no_other_file_is_touched() {
    let dir = Dir::new("font-disk-others");
    let font = dir.font("a.ttf", "Squares");
    fs::create_dir_all(dir.disk().parent().unwrap()).unwrap();
    let mut initfs = Builder::new(ALIGNMENT);
    initfs.manifest(b"a boot manifest".to_vec());
    let initfs = initfs.build().unwrap();
    for other in [
        vec![0; 1 << 20],
        b"a letter".to_vec(),
        vec![0xff; HEAD],
        initfs,
    ] {
        fs::write(dir.disk(), &other).unwrap();
        for args in [&["add", &font][..], &["list"], &["remove", "a.ttf"]] {
            let why = dir.does(args).unwrap_err();
            assert!(
                why.contains("is no font disk, so it stays as it is"),
                "{why}"
            );
        }
        assert!(attached(&dir.disk()).is_err());
        assert!(fs::read(dir.disk()).unwrap() == other);
    }
}

/// It is stopped at each of its writes. A node then reads the disk of before, or
/// that of after, or hears that it can't be read, and never half of a file.
#[test]
fn a_disk_that_is_half_written() {
    let dir = Dir::new("font-disk-half");
    let one = dir.font("one.ttf", "One");
    dir.does(&["add", &one]).unwrap();
    let before = fs::read(dir.disk()).unwrap();
    let two = dir.font("two.ttf", "Two");
    dir.does(&["add", &two]).unwrap();
    let after = fs::read(dir.disk()).unwrap();
    let mut marked = before.clone();
    marked[..HEAD].fill(0);
    marked[..BEING_WRITTEN.len()].copy_from_slice(BEING_WRITTEN);
    for written in [0, 1, HEAD, 3 * HEAD, after.len() - HEAD] {
        let mut half = marked.clone();
        half[HEAD..HEAD + written].copy_from_slice(&after[HEAD..HEAD + written]);
        fs::write(dir.disk(), &half).unwrap();
        assert_eq!(dir.read(), Err(Unread::Unreadable));
        for args in [&["list"][..], &["remove", "one.ttf"]] {
            let why = dir.does(args).unwrap_err();
            assert!(why.contains("was cut off"), "{why}");
        }
        assert!(attached(&dir.disk()).is_ok());
        let said = dir.does(&["add", &two]).unwrap();
        assert!(said.contains("so it begins anew"), "{said}");
        assert_eq!(dir.read().unwrap(), ["two.ttf"]);
    }
    // It was stopped as it made the file.
    for marked in [&b""[..], &marked[..HEAD]] {
        fs::write(dir.disk(), marked).unwrap();
        dir.does(&["add", &two]).unwrap();
        assert_eq!(dir.read().unwrap(), ["two.ttf"]);
        assert_eq!(fs::metadata(dir.disk()).unwrap().len(), SIZE);
    }
    // Something else damaged a file.
    dir.does(&["add", &one]).unwrap();
    let mut octets = fs::read(dir.disk()).unwrap();
    // The mark comes first: `manifest` is before both names.
    octets[2 * HEAD + 100] ^= 1;
    fs::write(dir.disk(), &octets).unwrap();
    let said = dir.does(&["list"]).unwrap();
    assert!(said.contains("one.ttf: It is damaged."), "{said}");
    let why = dir.does(&["add", &two, &one]).map(|_| ());
    assert_eq!(why, Ok(()), "the damaged one is replaced");
    octets[2 * HEAD + 200] ^= 1;
    fs::write(dir.disk(), &octets).unwrap();
    let why = dir.does(&["add", &two]).unwrap_err();
    assert!(
        why.contains("one.ttf, which is on the font disk, is damaged"),
        "{why}"
    );
    dir.does(&["remove", "one.ttf"]).unwrap();
    assert_eq!(dir.read().unwrap(), ["two.ttf"]);
}

#[test]
fn a_full_disk() {
    let dir = Dir::new("font-disk-full");
    let font = Made::plain("Squares").file();
    let files: Vec<String> = (0..=FILES)
        .map(|n| dir.file(&format!("{n}.ttf"), &font))
        .collect();
    let args = |files: &'static str, all: &[String]| -> Vec<String> {
        [files.to_string()]
            .into_iter()
            .chain(all.iter().cloned())
            .collect()
    };
    let does = |args: Vec<String>| {
        let args: Vec<&str> = args.iter().map(|a| &a[..]).collect();
        dir.does(&args)
    };
    does(args("add", &files[..FILES])).unwrap();
    assert_eq!(dir.read().unwrap().len(), FILES);
    let why = does(args("add", &files[FILES..])).unwrap_err();
    assert!(why.contains("room for"), "{why}");
    assert_eq!(dir.read().unwrap().len(), FILES);

    // By their octets.
    let disk = FontDisk::open(&dir.disk(), true).unwrap();
    let large = |n: usize| {
        let files = (0..n).map(|n| (format!("{n}.ttf"), vec![7; limits::FILE]));
        disk.write(files.collect())
    };
    let why = large(16).unwrap_err();
    assert!(why.contains("and the font disk has 64"), "{why}");
    assert_eq!(dir.read().unwrap().len(), FILES);
    large(15).unwrap();
    assert_eq!(dir.read().unwrap().len(), 15);
}

#[test]
fn names_on_the_disk() {
    let long = format!("{}.ttf", "a".repeat(60));
    for (file, name) in [
        ("CourierPrime.ttf", "courierprime.ttf"),
        ("/a/Some Font (bold).otf", "some-font-bold-.otf"),
        ("Caf\u{e9}.ttf", "caf-.ttf"),
        (&long, &format!("{}.ttf", "a".repeat(36))),
    ] {
        assert_eq!(name_of(Path::new(file)).unwrap(), name);
    }
    for none in [
        "/",
        "..",
        "a.an end that is much longer than forty letters are",
    ] {
        assert!(name_of(Path::new(none)).is_err(), "{none}");
    }
}

#[test]
fn only_what_is_meant_is_taken() {
    let of = |line: &str| {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&args)
    };
    let add = What::Add(vec!["a".into(), "b".into()]);
    assert_eq!(of("add a --disk x b"), Ok((add, Some("x".into()))));
    assert_eq!(of("list"), Ok((What::List, None)));
    for bad in [
        "",
        "add",
        "remove",
        "list a",
        "erase a",
        "add --force a",
        "add a --disk",
    ] {
        assert!(of(bad).unwrap_err().starts_with("usage: "), "{bad}");
    }
}

/// QEMU locks a disk that a node has, as somebody else may. Nobody waits for that.
#[test]
fn somebody_else_has_a_lock_on_it() {
    let dir = Dir::new("font-disk-locked");
    let font = dir.font("a.ttf", "Squares");
    attached(&dir.disk()).unwrap();
    let node = File::open(dir.disk()).unwrap();
    node.lock_shared().unwrap();
    dir.does(&["add", &font]).unwrap();
    assert_eq!(dir.read().unwrap(), ["a.ttf"]);
    // And two of these don't write at once.
    let other = FontDisk::open(&dir.disk(), true).unwrap();
    let why = dir.does(&["add", &font]).unwrap_err();
    assert!(why.contains("another cargo xtask fonts"), "{why}");
    drop(other);
    dir.does(&["list"]).unwrap();
    let below = fs::read_dir(dir.disk().parent().unwrap()).unwrap();
    assert_eq!(below.count(), 1, "the lock is gone");
}

/// The node can only read it, and knows it by its serial number.
#[test]
fn a_node_reads_it() {
    let dir = Dir::new("font-disk-node");
    let second = attached(&dir.disk()).unwrap();
    assert_eq!(dir.read().unwrap(), [""; 0]);
    assert_eq!((&second.serial[..], second.writes), ("aspis-fonts", false));
}
