// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! An entry's environment: a round trip, tables of good and bad lines, and
//! what the kernel arguments add.

use aspis_boot::env::{
    Error, MAX, MAX_RUN, RUN, RootKey, Writer, check, check_manifest, compose, get, is_name,
    root_key, run, vars,
};

/// The variables of `block`, or what breaks it.
fn read(block: &[u8]) -> Result<Vec<(&str, &[u8])>, Error> {
    vars(block).collect()
}

/// The arguments left out: each key, and why.
type LeftOut = Vec<(String, Error)>;

/// `compose` with the kernel arguments `line`: the environment, and the
/// arguments left out.
fn composed(
    len: usize,
    entry: &str,
    n: u16,
    manifest: &[u8],
    line: &str,
) -> (Result<Vec<u8>, Error>, LeftOut) {
    let args: Vec<_> = kargs::parse(line.as_bytes())
        .map(|a| a.expect("a good command line"))
        .collect();
    let mut buf = vec![0xee; len];
    let mut left = Vec::new();
    let r = compose(&mut buf, entry, n, manifest, args.into_iter(), |k, e| {
        left.push((k.to_owned(), e));
    })
    .map(<[u8]>::to_vec);
    (r, left)
}

#[test]
fn what_is_written_reads_back() {
    let all: [(&str, &[u8]); 5] = [
        ("PATH", b"/bin:/sbin"),
        ("empty", b""),
        ("_x-1.y", b"a=b=c"),
        ("LATIN1", b"\xff\x01 \n"),
        ("log-level", b"debug"),
    ];
    let mut buf = [0xee; 256];
    let mut w = Writer::new(&mut buf);
    for (n, v) in all {
        assert_eq!(w.set(n, v.iter().copied()), Ok(()));
    }
    let block = w.finish();
    assert_eq!(read(block), Ok(all.to_vec()));
    assert_eq!(check_manifest(block), Ok(()));
    for (n, v) in all {
        assert_eq!(get(block, n), Some(v));
    }
    assert_eq!(get(block, "PAT"), None);
    assert_eq!(block.last(), Some(&0));
}

#[test]
fn good_and_bad_blocks() {
    type Good = (&'static [u8], &'static [(&'static str, &'static [u8])]);
    let good: [Good; 4] = [
        (b"", &[]),
        (b"A=\0", &[("A", b"")]),
        (b"a=1\0b==\0", &[("a", b"1"), ("b", b"=")]),
        (b"root.x=1\0", &[("root.x", b"1")]),
    ];
    for (block, want) in good {
        assert_eq!(read(block), Ok(want.to_vec()), "{block:?}");
        assert_eq!(check(block), Ok(()), "{block:?}");
    }
    let bad: [(&[u8], Error); 13] = [
        (b"A=1", Error::Unended),
        (b"A=1\0B", Error::Unended),
        (b"\0", Error::NoValue),
        (b"A=1\0\0", Error::NoValue),
        (b"A\0", Error::NoValue),
        (b"=1\0", Error::BadName),
        (b"1A=1\0", Error::BadName),
        (b"-a=1\0", Error::BadName),
        (b".a=1\0", Error::BadName),
        (b"a b=1\0", Error::BadName),
        (b"a\xff=1\0", Error::BadName),
        (b"A=1\0B=2\0A=1\0", Error::Duplicate),
        (b"A=1\0A=2\0", Error::Duplicate),
    ];
    for (block, want) in bad {
        assert_eq!(check(block), Err(want), "{block:?}");
        assert_eq!(check_manifest(block), Err(want), "{block:?}");
    }
    // The system's own names, which only a manifest is refused.
    for block in [&b"ASPIS_RUN=1\0"[..], b"A=1\0ASPIS_=\0"] {
        assert_eq!(check(block), Ok(()));
        assert_eq!(check_manifest(block), Err(Error::Reserved));
    }
    // Reading stops at what breaks the format.
    let mut v = vars(b"A=1\0B\0C=2\0");
    assert_eq!(v.next(), Some(Ok(("A", &b"1"[..]))));
    assert_eq!(v.next(), Some(Err(Error::NoValue)));
    assert_eq!(v.next(), None);
    assert_eq!(get(b"A=1\0B\0C=2\0", "C"), None);
}

#[test]
fn names() {
    for n in ["a", "_", "A9", "a.b-c_d"] {
        assert!(is_name(n.as_bytes()), "{n}");
    }
    for n in ["", "9", "a=b", "a b", "\u{e9}"] {
        assert!(!is_name(n.as_bytes()), "{n}");
    }
}

#[test]
fn a_set_that_fails_changes_nothing() {
    let mut buf = [0; 12];
    let mut w = Writer::new(&mut buf);
    assert_eq!(w.set("a", b"1234".iter().copied()), Ok(()));
    let before = w.written().to_vec();
    assert_eq!(w.set("b c", b"1".iter().copied()), Err(Error::BadName));
    assert_eq!(w.set("b", b"1\x002".iter().copied()), Err(Error::BadValue));
    assert_eq!(w.set("b", b"1234".iter().copied()), Err(Error::TooLong));
    // A longer value for the variable there is, by one octet too many.
    assert_eq!(
        w.set("a", b"1234567890".iter().copied()),
        Err(Error::TooLong)
    );
    assert_eq!(w.written(), before);
    // And one that fills the buffer, in the old one's place.
    assert_eq!(w.set("a", b"123456789".iter().copied()), Ok(()));
    assert_eq!(w.finish(), b"a=123456789\0");
}

#[test]
fn an_environment_is_at_most_a_page() {
    let mut buf = vec![0; 2 * MAX];
    let mut w = Writer::new(&mut buf);
    // The name, the `=` and the zero octet.
    let most = vec![b'x'; MAX - 3];
    assert_eq!(
        w.set("a", most.iter().copied().chain(*b"x")),
        Err(Error::TooLong)
    );
    assert_eq!(w.set("a", most.iter().copied()), Ok(()));
    assert_eq!(w.set("b", b"".iter().copied()), Err(Error::TooLong));
    assert_eq!(w.finish().len(), MAX);
}

#[test]
fn keys_under_root() {
    let entry = |entry, key| Some(RootKey::Entry { entry, key });
    assert_eq!(root_key("root.monitor"), Some(RootKey::Own("monitor")));
    assert_eq!(root_key("root.names.log"), entry("names", "log"));
    assert_eq!(
        root_key("root.names.log.level"),
        entry("names", "log.level")
    );
    assert_eq!(root_key("root"), None);
    assert_eq!(root_key("rooty.a.b"), None);
    assert_eq!(root_key("console.cell"), None);
}

/// An argument wins over the manifest's value, its key unchanged. Others'
/// are left alone.
#[test]
fn kernel_arguments_win() {
    let (env, left) = composed(
        MAX,
        "names",
        7,
        b"log=info\0ttl=5\0",
        "root.names.log=debug root.storage.ttl=9 root.x=1 ttl=8 \
         root.names.log.level=2 root.names.flag root.names.say=\"a \\\"b\\\" \\\\c\"",
    );
    let env = env.expect("composed");
    assert_eq!(
        read(&env),
        Ok(vec![
            (RUN, &b"7"[..]),
            ("ttl", b"5"),
            ("log", b"debug"),
            ("log.level", b"2"),
            ("flag", b""),
            ("say", b"a \"b\" \\c"),
        ])
    );
    assert_eq!(left, vec![]);
    // The last of two arguments with one key is the one in force.
    let (env, _) = composed(MAX, "a", 1, b"", "root.a.k=1 root.a.k=2");
    assert_eq!(env, Ok(b"ASPIS_RUN=1\0k=2\0".to_vec()));
}

/// What doesn't fit is left out and named, and the manifest's value
/// stands. A later, shorter one still goes in.
#[test]
fn what_does_not_fit_is_left_out() {
    let (env, left) = composed(
        24,
        "a",
        1,
        b"k=12345\0",
        "root.a.k=1234567890 root.a.long=123 root.a.z=1",
    );
    assert_eq!(env, Ok(b"ASPIS_RUN=1\0k=12345\0z=1\0".to_vec()));
    assert_eq!(
        left,
        vec![
            ("root.a.k".to_owned(), Error::TooLong),
            ("root.a.long".to_owned(), Error::TooLong)
        ]
    );
    // The manifest's own must fit.
    let (env, _) = composed(16, "a", 1, b"k=12345\0", "");
    assert_eq!(env, Err(Error::TooLong));
    let (env, _) = composed(64, "a", 1, b"ASPIS_RUN=2\0", "");
    assert_eq!(env, Err(Error::Reserved));
}

#[test]
fn the_number_of_the_run() {
    for n in [1, 9, 10, 100, 999, 1000, 4090, MAX_RUN] {
        let (env, _) = composed(MAX, "a", n, b"", "");
        let env = env.expect("composed");
        assert_eq!(env, format!("{RUN}={n}\0").into_bytes());
        assert_eq!(run(&env), Some(n));
    }
    for n in [0, MAX_RUN + 1, u16::MAX] {
        assert_eq!(composed(MAX, "a", n, b"", "").0, Err(Error::BadValue));
    }
    for bad in [
        &b""[..],
        b"ASPIS_RUN=\0",
        b"ASPIS_RUN=0\0",
        b"ASPIS_RUN=01\0",
        b"ASPIS_RUN=+1\0",
        b"ASPIS_RUN=4096\0",
        b"ASPIS_RUN=99999\0",
        b"ASPIS_RUN=1x\0",
    ] {
        assert_eq!(run(bad), None, "{bad:?}");
    }
}

#[test]
fn the_deadline_scale_is_a_whole_number_from_1() {
    use aspis_boot::env::{DEADLINE_SCALE, deadline_scale};
    let scale = |v: &str| deadline_scale(format!("a {DEADLINE_SCALE}{v} b").as_bytes());
    assert_eq!(deadline_scale(b"root.x=2"), Some(1), "none given");
    assert_eq!(scale("=1"), Some(1));
    assert_eq!(scale("=20"), Some(20));
    assert_eq!(scale("=4294967295"), Some(u32::MAX));
    for bad in ["", "=0", "=+3", "=-1", "=1.5", "=3x", "=4294967296"] {
        assert_eq!(scale(bad), None, "{bad:?}");
    }
    assert_eq!(
        scale("=2 root.deadline-scale=3"),
        Some(3),
        "the last counts"
    );
    // An error of the line's own grammar ends it, and the kernel says so.
    assert_eq!(scale("="), Some(1));
}
