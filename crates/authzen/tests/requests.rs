// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The work of the request reader in `aspis-policy`, which walks a text with
//! this library's `value`, is linear in the text. It is counted in steps, so
//! a slow host changes nothing. The I-JSON check before it has its own test
//! in `idl-rt`.
//!
//! It is one test in its own program, since the steps are the program's.

use aspis_authzen::{MAX_TEXT, testing::steps};
use aspis_object_id::ObjectId;
use aspis_policy::request::{evaluate, evaluations, search_action, search_subject};

/// Most steps for each octet of a text, in one reading. The most measured is
/// 6.5. An octet is passed
/// over once for each level around it, and once more when the text and the
/// attribute that it is in are measured.
const STEPS_PER_OCTET: u64 = 8;

/// A text of about `len` octets whose attributes are `piece`, over and over.
fn texts(len: usize) -> Vec<(&'static str, String)> {
    let id = ObjectId::from_octets([0xab; 32]);
    let head = format!(
        r#"{{"subject":{{"type":"aspis.principal","id":"{id}"}},"action":{{"name":"aspis.file/1/read"}},"context":{{"aspis":{{"channel":"local"}}}},"resource":{{"type":"aspis.file","id":"{id}","properties":{{"#
    );
    let parent = format!(r#"{{"type":"aspis.directory","id":"{id}"}}"#);
    let fill = |before: &str, piece: &str, last: &str, after: &str| {
        let room = len - head.len() - before.len() - last.len() - after.len();
        let n = room / piece.len();
        format!("{head}{before}{}{last}{after}", piece.repeat(n))
    };
    let deep = |n: usize| ("[".repeat(n), "]".repeat(n));
    let (open, close) = deep(8);
    let batch = format!(
        r#"{{"action":{{"name":"aspis.file/1/read"}},"resource":{{"type":"aspis.file","id":"{id}"}}}}"#
    );
    let batch_head = format!(
        r#"{{"subject":{{"type":"aspis.principal","id":"{id}"}},"context":{{"aspis":{{"channel":"local"}}}},"evaluations":["#
    );
    let questions = (len - batch_head.len() - batch.len() - 2) / (batch.len() + 1);
    vec![
        ("spaces", fill("", " ", "", "}}}")),
        ("spaces behind", fill("}}}", " ", "", "")),
        ("escapes", fill("\"a\":\"", r"\u00e9", "", "\"}}}")),
        ("backslashes", fill("\"a\":\"", r"\\", "", "\"}}}")),
        ("letters", fill("\"a\":\"", "x", "", "\"}}}")),
        ("values", fill("\"a\":[", "1,", "1", "]}}}")),
        ("strings", fill("\"a\":[", "\"\",", "1", "]}}}")),
        ("a deep array", {
            fill(
                &format!("\"a\":{open}"),
                "1,",
                "1",
                &format!("{close}}}}}}}"),
            )
        }),
        ("parents", {
            fill("\"@parents\":[", &format!("{parent},"), &parent, "]}}}")
        }),
        (
            "questions",
            format!(
                "{batch_head}{}{batch}]}}",
                format!("{batch},").repeat(questions)
            ),
        ),
        ("never closed", fill("\"a\":[", "[", "", "")),
    ]
}

#[test]
fn the_work_is_linear() {
    let mut most = 0;
    for len in [1_024, 4_096, 16_384, MAX_TEXT] {
        for (what, text) in texts(len) {
            assert!(text.len() <= len && text.len() + 300 > len, "{what}");
            for (method, read) in [
                ("evaluate", (|t| drop(evaluate(t))) as fn(&str)),
                ("evaluations", |t| drop(evaluations(t))),
                ("search_subject", |t| drop(search_subject(t))),
                ("search_action", |t| drop(search_action(t))),
            ] {
                let before = steps();
                read(&text);
                let took = steps() - before;
                assert!(
                    took <= STEPS_PER_OCTET * len as u64,
                    "{method}, {what}: {took} steps for {len} octets"
                );
                most = most.max(took * 10 / len as u64);
            }
        }
    }
    // The bound is one that a text comes near.
    println!("at most {}.{} steps for an octet", most / 10, most % 10);
    assert!(most >= 10 * STEPS_PER_OCTET / 3, "{most}");
}
