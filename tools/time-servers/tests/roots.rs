// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The comparison with Mozilla's list, on a small list in its form, and what
//! the program does without a network.

use std::fmt::Write;
use std::process::Command;

use aspis_public_cert::UnixTime;
use aspis_public_cert::roots::ALL;
use time_servers::{certdata, compare, day, expected, list};

/// `octets` as `certdata.txt` writes them.
fn octal(octets: &[u8]) -> String {
    let mut out = String::from("MULTILINE_OCTAL\n");
    for line in octets.chunks(16) {
        for o in line {
            write!(out, "\\{o:03o}").unwrap();
        }
        out.push('\n');
    }
    out + "END"
}

/// Mozilla's list as it would be with our three roots alone. The issuer and
/// serial number only have to be the same in both objects.
fn mozilla() -> String {
    let mut out = String::from("#\n# certdata.txt\n#\n\nBEGINDATA\n");
    for (i, root) in ALL.iter().enumerate() {
        let id = format!(
            "CKA_LABEL UTF8 \"{}\"\nCKA_ISSUER {}\nCKA_SERIAL_NUMBER {}\n",
            root.name(),
            octal(b"an issuer"),
            octal(&[2, 1, i as u8]),
        );
        write!(
            out,
            "\n# Certificate\nCKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE\n\
             CKA_TOKEN CK_BBOOL CK_TRUE\n{id}CKA_VALUE {}\n\
             CKA_NSS_SERVER_DISTRUST_AFTER CK_BBOOL CK_FALSE\n\
             \n# Trust\nCKA_CLASS CK_OBJECT_CLASS CKO_NSS_TRUST\n{id}\
             CKA_TRUST_SERVER_AUTH CK_TRUST CKT_NSS_TRUSTED_DELEGATOR\n",
            octal(root.certificate()),
        )
        .unwrap();
    }
    out
}

#[test]
fn unchanged_roots_pass() {
    let text = mozilla();
    assert_eq!(certdata::read(&text).unwrap().len(), 3);
    assert_eq!(compare(&text, &ALL), [""; 0]);
}

/// Each way in which one root's entry can change is found, and says so.
#[test]
fn a_changed_root_is_found() {
    let text = mozilla();
    let change = |from: &str, to: &str| compare(&text.replacen(from, to, 1), &ALL);
    let name = ALL[0].name();
    for (from, to, why) in [
        (
            "CKA_VALUE MULTILINE_OCTAL\n\\060",
            "CKA_VALUE MULTILINE_OCTAL\n\\061",
            "another certificate of this name",
        ),
        (
            "CKT_NSS_TRUSTED_DELEGATOR",
            "CKT_NSS_MUST_VERIFY_TRUST",
            "no longer trusts it",
        ),
        (
            "CKT_NSS_TRUSTED_DELEGATOR",
            "CKT_NSS_NOT_TRUSTED",
            "no longer trusts it",
        ),
        (
            "CKA_NSS_SERVER_DISTRUST_AFTER CK_BBOOL CK_FALSE",
            "CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL\n\\062\\065\nEND",
            "set a day",
        ),
        // The trust in it is gone, and that in another stays.
        ("CKO_NSS_TRUST", "CKO_NSS_OTHER", "no longer trusts it"),
    ] {
        let wrong = change(from, to);
        assert_eq!(wrong.len(), 1, "{to}: {wrong:?}");
        assert!(
            wrong[0].starts_with(name) && wrong[0].contains(why),
            "{wrong:?}"
        );
    }
    // Another list, which has none of them.
    let other = text.split("\n# Certificate").nth(1).unwrap();
    let wrong = compare(other, &ALL[1..]);
    assert_eq!(wrong.len(), 2);
    assert!(wrong.iter().all(|w| w.contains("no longer has it")));
}

/// Something else than Mozilla's list is refused, not taken for a list
/// without the roots.
#[test]
fn another_file_is_refused() {
    let text = mozilla();
    let cut = &text[..text.find("END").unwrap()];
    for (bad, why) in [
        ("", "no certificate"),
        ("<html>", "no certificate"),
        (cut, "ends inside a value"),
        ("CKA_TOKEN CK_BBOOL CK_TRUE\n", "before any object"),
        ("CKA_CLASS X Y\nCKA_CLASS\nCKA_A B C\nCKA_A B C\n", "twice"),
        (
            "CKA_CLASS X Y\nCKA_V MULTILINE_OCTAL\n\\999\nEND\n",
            "line 3",
        ),
        (
            "CKA_CLASS X Y\nCKA_V MULTILINE_OCTAL\n\\400\nEND\n",
            "line 3",
        ),
        (
            "CKA_CLASS X Y\nCKA_V MULTILINE_OCTAL\n\\+12\nEND\n",
            "line 3",
        ),
    ] {
        let wrong = compare(bad, &ALL);
        assert_eq!(wrong.len(), 1, "{bad}");
        assert!(wrong[0].contains(why), "{wrong:?}");
    }
}

#[test]
fn dates_are_written_right() {
    for (seconds, text) in [
        (0, "1970-01-01"),
        (951_782_399, "2000-02-28"),
        (951_782_400, "2000-02-29"),
        (951_868_800, "2000-03-01"),
        (1_797_940_800, "2026-12-22"),
        (1_798_761_599, "2026-12-31"),
        (1_798_761_600, "2027-01-01"),
        (4_107_542_400, "2100-03-01"),
        (UnixTime::MAX.seconds(), "9999-12-31"),
    ] {
        assert_eq!(day(UnixTime::new(seconds).unwrap()), text);
    }
}

/// The list is in order on the day it was made, and each server has its row.
/// Later than the first root's end, it isn't.
#[test]
fn the_list_is_in_order() {
    let at = |t| list(UnixTime::new(t).unwrap());
    assert_eq!(at(1_797_940_800), [""; 0]);
    let wrong = at(2_080_000_000);
    assert_eq!(wrong, ["ISRG Root X1: isn't valid today"]);
    assert!(expected::of("time.example.test").is_none());
}

/// The program itself, without `--ask-real-servers`: it says that it asked
/// nobody. The `openssl` it is given would fail if it were run.
#[test]
fn the_program_asks_nobody_by_itself() {
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_time-servers"))
            .args(["--openssl", "/nonexistent/openssl"])
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
        (out.status.code(), text)
    };
    let (code, text) = run(&[]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("No server was asked"), "{text}");
    assert!(text.contains("The roots weren't compared"), "{text}");

    let path = std::env::temp_dir().join(format!("time-servers-{}.txt", std::process::id()));
    std::fs::write(&path, mozilla()).unwrap();
    let (code, text) = run(&["--certdata", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Nothing has changed"), "{text}");

    let (code, text) = run(&["--certdata", "/nonexistent/certdata.txt"]);
    assert_eq!(code, Some(1), "{text}");
    for bad in [&["--certdata"][..], &["--ask"], &["now"]] {
        let (code, text) = run(bad);
        assert_eq!(code, Some(2), "{text}");
        assert!(text.contains("OpenSSL 3.5"), "{text}");
    }
}
