// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The reader's work is linear in the text, counted in steps, so a slow
//! host changes nothing. The steps are those after the I-JSON check
//! (`aspis_authzen::testing`), which `crates/idl-rt/tests/json.rs` holds to
//! linear time.

mod common;

use std::num::NonZeroU64;

use aspis_authzen::{
    Asked, MAX_TEXT, Semantic, actions, decision, decisions, subjects, testing::steps,
};
use common::{batch, key_text, padded, permit};

/// Most steps for each octet of a text, in one reading. The most measured is
/// 7: an octet of a permit's path is passed over at each level around it, and
/// read as a digit when the answer is checked and again when it is used.
const STEPS_PER_OCTET: u64 = 8;

const ASKED: Asked = Asked {
    min_epoch: NonZeroU64::new(1),
};

type Reader = fn(&str);

/// The six ways to read a text, whatever each makes of it.
const READERS: [(&str, Reader); 6] = [
    ("decision", |t| {
        let _ = decision(t, &ASKED).map(|d| format!("{d:?}").len());
    }),
    ("subjects", |t| {
        let _ = subjects(t).map(|p| p.results.count());
    }),
    ("actions", |t| {
        let _ = actions(t).map(|p| p.results.count());
    }),
    ("execute_all", |t| batched(t, Semantic::ExecuteAll)),
    ("deny_on_first_deny", |t| {
        batched(t, Semantic::DenyOnFirstDeny)
    }),
    ("permit_on_first_permit", |t| {
        batched(t, Semantic::PermitOnFirstPermit)
    }),
];

fn batched(text: &str, semantic: Semantic) {
    let _ = decisions(text, &ASKED, 64, semantic).map(Iterator::count);
}

/// The hostile and the costly texts, each filled to `len` octets.
fn texts(len: usize) -> Vec<(&'static str, String)> {
    let fill = |head: &str, piece: &str, tail: &str| {
        let n = (len - head.len() - tail.len()) / piece.len();
        padded(&format!("{head}{}{tail}", piece.repeat(n)), len)
    };
    let one = permit();
    let paths = format!("{},", key_text(1, 0xcd));
    let last = format!("{}],\"epoch\":\"9\"}}}}}}", key_text(1, 0xcd));
    let head = format!(
        r#"{{"decision":true,"context":{{"aspis":{{"policies":[{}],"depends":["#,
        key_text(3, 1)
    );
    vec![
        ("spaces", padded(&one, len)),
        (
            "spaces before",
            format!("{}{one}", " ".repeat(len - one.len())),
        ),
        ("paths", fill(&head, &paths, &last)),
        (
            "answers",
            fill(
                r#"{"evaluations":["#,
                r#"{"decision":false},"#,
                r#"{"decision":false}]}"#,
            ),
        ),
        (
            "permits",
            fill(
                r#"{"evaluations":["#,
                &format!("{one},"),
                &format!("{one}]}}"),
            ),
        ),
        (
            "a long name",
            fill(r#"{"decision":false,""#, "a", r#"":1}"#),
        ),
        (
            "an escaped name",
            fill(r#"{"decision":false,""#, "\\u0061", r#"":1}"#),
        ),
        (
            "a long unknown value",
            fill(r#"{"decision":false,"x":["#, r#"{"a":["]"]},"#, r#"1]}"#),
        ),
        (
            "results",
            fill(
                r#"{"results":["#,
                r#"{"name":"a.b/1/c"},"#,
                r#"{"name":"a.b/1/c"}]}"#,
            ),
        ),
        (
            "a long string",
            fill(
                r#"{"decision":false,"context":{"aspis":{"reason":""#,
                "é",
                r#""}}}"#,
            ),
        ),
        ("numbers", fill(r#"{"decision":false,"x":"#, "1", "}")),
    ]
}

/// One test, because the count is the whole process's.
#[test]
fn work_is_linear_in_the_text() {
    let mut most = 0u64;
    for len in [MAX_TEXT / 4, MAX_TEXT / 2, MAX_TEXT] {
        for (name, text) in texts(len) {
            assert_eq!(text.len(), len, "{name}");
            // Each is good JSON, so each gets past the first check.
            assert!(idl_rt::json::is_i_json(&text), "{name}");
            for (reader, read) in READERS {
                let before = steps();
                read(&text);
                let each = (steps() - before).div_ceil(len as u64);
                assert!(each > 0, "{reader} didn't look at {name}");
                assert!(
                    each <= STEPS_PER_OCTET,
                    "{reader}, {name}: {each} steps an octet at {len}"
                );
                most = most.max(each);
            }
        }
        // Over the limit nothing is read at all.
        let before = steps();
        let over = padded(&batch(&[&permit()]), MAX_TEXT + 1);
        READERS.iter().for_each(|(_, read)| read(&over));
        assert_eq!(steps(), before);
    }
    eprintln!("most steps an octet: {most}");
}
