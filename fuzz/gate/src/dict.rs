// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! libFuzzer dictionaries, one per target (docs/design/call-language.md,
//! "The harness"). `cargo xtask fuzz build` writes each to
//! `build/fuzz/dict/targets/<target>.dict`, beside, and never over, the
//! per-grammar dictionaries C07's `cargo xtask fuzz-dict` writes to
//! `build/fuzz/dict/<grammar>.dict`.
//!
//! Each holds the literals of the target's grammars, from
//! [`abnf::Grammar::literals`] (C06 left dictionaries to C71), and the
//! target's own words. C07 has since put `abnf::dict` on main, with the
//! core widths' interesting integers as well; switching the literal half
//! here to it is left for a later follow-up.

use crate::{
    repo::{self, GRAMMARS},
    seeds,
};

/// libFuzzer skips dictionary entries longer than this.
pub const MAX_ENTRY: usize = 64;

/// One entry in libFuzzer's dictionary syntax: a quoted string with `\\`,
/// `\"` and `\xHH` escapes, and other printable ASCII as itself.
pub fn escape(entry: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in entry {
        match b {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02X}")),
        }
    }
    s.push('"');
    s
}

/// A dictionary file: the entries sorted, each once, without the empty one
/// and those over [`MAX_ENTRY`], one a line. Empty when nothing is left.
pub fn render(mut entries: Vec<Vec<u8>>) -> String {
    entries.retain(|e| !e.is_empty() && e.len() <= MAX_ENTRY);
    entries.sort();
    entries.dedup();
    entries.iter().map(|e| escape(e) + "\n").collect()
}

/// The literals of the named repository grammars (and of RFC 5234's
/// rules, which every grammar loads).
fn literals(names: &[&str]) -> Vec<Vec<u8>> {
    names
        .iter()
        .filter_map(|n| repo::loaded(n))
        .flat_map(|g| g.literals().map(<[u8]>::to_vec).collect::<Vec<_>>())
        .collect()
}

/// The rule names a grammar text defines: a name at column 0 (RFC 5234,
/// section 4).
pub fn rule_names(text: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = text
        .split(|&b| b == b'\n')
        .filter(|l| l.first().is_some_and(u8::is_ascii_alphabetic))
        .map(|l| {
            let end = l
                .iter()
                .position(|&b| !(b.is_ascii_alphanumeric() || b == b'-'))
                .unwrap_or(l.len());
            String::from_utf8_lossy(&l[..end]).into_owned()
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn words(w: &[&str]) -> Vec<Vec<u8>> {
    w.iter().map(|s| s.as_bytes().to_vec()).collect()
}

/// RFC 5234's core rule names.
const RFC5234: &[&str] = &[
    "ALPHA", "BIT", "CHAR", "CR", "CRLF", "CTL", "DIGIT", "DQUOTE", "HEXDIG", "HTAB", "LF", "LWSP",
    "OCTET", "SP", "VCHAR", "WSP",
];

/// `abnf-grammar`: ABNF's tokens, the comment forms that mean something,
/// the core rule names, and every repository grammar's literals.
pub fn grammar() -> Vec<Vec<u8>> {
    let mut d = words(&[
        " = ",
        " =/ ",
        " / ",
        "*",
        "1*",
        "0*0",
        "( ",
        " )",
        "[ ",
        " ]",
        "%x",
        "%d",
        "%b",
        "%s\"",
        "%i\"",
        "\"",
        "<",
        ">",
        "-",
        ".",
        ";",
        "\r\n",
        "\n",
        "\n ",
        "\t",
        "; uses: ",
        "; uses: core\n",
        "; uses: chain-1\n",
        "; constraint: ",
        "4294967295",
    ]);
    d.extend(words(RFC5234));
    let core = GRAMMARS.iter().find(|g| g.name == "core").expect("core");
    d.extend(rule_names(core.text).into_iter().map(String::into_bytes));
    d.extend(literals(
        &repo::GRAMMARS.iter().map(|g| g.name).collect::<Vec<_>>(),
    ));
    d
}

/// Big-endian "interesting" integers at widths 1, 2, 4 and 8: 0, 1, the
/// unsigned maximum (and -1), and the signed boundaries (ADR 0062, rule 2:
/// core integers are big-endian).
pub fn be_integers() -> Vec<Vec<u8>> {
    let mut d = Vec::new();
    for w in [1usize, 2, 4, 8] {
        let bits = 8 * w as u32;
        let max = u64::MAX >> (64 - bits);
        for v in [0, 1, max, max >> 1, (max >> 1) + 1] {
            d.push(v.to_be_bytes()[8 - w..].to_vec());
        }
    }
    d
}

/// `abnf-match`: every `<grammar>/<rule>` frame header it accepts, the
/// literals of the grammars it matches against, and big-endian integers.
pub fn matcher() -> Vec<Vec<u8>> {
    let mut d = Vec::new();
    for g in GRAMMARS {
        for r in rule_names(g.text) {
            d.push(format!("{}/{r}\n", g.name).into_bytes());
        }
    }
    for f in repo::fixtures() {
        for r in rule_names(f.text.as_bytes()) {
            d.push(format!("{}/{r}\n", f.name).into_bytes());
        }
    }
    d.extend(literals(&repo::matchable_names()));
    d.extend(be_integers());
    d
}

/// `abnf-vectors`: the directives, tags and escapes of vector files, and
/// the rule names of the grammars they are checked against.
pub fn vectors() -> Vec<Vec<u8>> {
    let mut d = words(&[
        "# rule: ",
        "# max-length: ",
        "# caps: ",
        "# unwrapped: ",
        "ok\t",
        "err\t",
        "errc\t",
        "ok@",
        "err@",
        "errc@",
        "\\t",
        "\\\\",
        "\\\"",
        "\\x",
        "\\x0d",
        "\n",
        "#",
    ]);
    for g in GRAMMARS {
        d.extend(rule_names(g.text).into_iter().map(String::into_bytes));
    }
    d
}

/// `abnf-constraint`: the vocabulary's keywords, from
/// `grammars/constraint.abnf`, and the comment marker.
pub fn constraint() -> Vec<Vec<u8>> {
    let mut d = words(&[
        "; constraint: ",
        "constraint:",
        "..",
        ", ",
        "-",
        "18446744073709551615",
        "-9223372036854775808",
    ]);
    d.extend(literals(&["constraint"]));
    d
}

/// `kargs-parse`: the kernel-argument grammar's literals, and the keys
/// the kernel reads (`grammars/kernel-args.vectors`).
pub fn kargs_parse() -> Vec<Vec<u8>> {
    let mut d = words(&["=", "=\"", "\" ", "\\\"", "\\\\", "."]);
    d.extend(literals(&["kernel-args"]));
    for (_, line) in seeds::octets_of("kernel-args") {
        if let Some(meaning) = crate::oracle::kargs_meaning(&line) {
            d.extend(meaning.into_iter().map(|(k, _)| k.into_bytes()));
        }
    }
    d
}

/// `kargs-grub`: what GRUB writes, and the kernel-argument dictionary.
pub fn kargs_grub() -> Vec<Vec<u8>> {
    let mut d = kargs_parse();
    d.extend(words(&[
        "BOOT_IMAGE=",
        "BOOT_IMAGE=/aspis.efi ",
        "\\'",
        "\"",
        " ",
    ]));
    d
}

/// No dictionary: `abnf-generated`'s bytes are choices, not text.
pub fn none() -> Vec<Vec<u8>> {
    Vec::new()
}

/// Pieces of object IDs' text form (ADR 0070, rule 2), none over
/// [`MAX_ENTRY`] octets: a whole text is 72, which [`render`] would drop.
/// The reserved authority's UUID (the Max UUID), with and without the
/// hyphen after it; `aspis.rpc`'s tail; a version 8 authority; a minted
/// sequence number; the version and the interface class with their
/// hyphens; and the hyphen.
pub fn object_id_pieces() -> Vec<Vec<u8>> {
    use aspis_object_id::{Uuid, well_known};
    let rpc = well_known::rpc().to_text();
    let max = Uuid::MAX.to_text();
    let mut d = vec![max.to_vec(), [&max[..], b"-"].concat()];
    // `-0000000000000001-01-0006-0000000000`: everything after the
    // authority.
    d.push(rpc[Uuid::TEXT_LEN..].to_vec());
    d.extend(words(&[
        "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90",
        "-0000000000010000",
        "-01-",
        "-0006-",
        "-",
    ]));
    d
}

/// `object-id-text`: the object ID grammar's literals; the pieces of the
/// text form ([`object_id_pieces`]); the Nil UUID and the all-zero
/// sequence and random fields; each registered class's field between its
/// hyphens (ADR 0070, rule 3); the octets the parser judges apart from
/// a lowercase digit: uppercase digits, the letters just past `f` and
/// `F`, and the characters just outside `0`–`9`, `A`–`F` and `a`–`f`;
/// and `{` and `}`, the braced UUID form's delimiters, which the vectors
/// refuse (`grammars/object-id.vectors`).
pub fn object_id_text() -> Vec<Vec<u8>> {
    use aspis_object_id::{Uuid, class::REGISTRY};
    let mut d = literals(&["object-id"]);
    d.extend(object_id_pieces());
    d.push(Uuid::NIL.to_text().to_vec());
    d.extend(
        REGISTRY
            .iter()
            .map(|(c, _)| format!("-{:04x}-", c.0).into_bytes()),
    );
    d.extend(words(&[
        "0000000000000000",
        "0000000000",
        "A",
        "F",
        "g",
        "G",
        "/",
        ":",
        "@",
        "`",
        "{",
        "}",
    ]));
    d
}

/// `policy-text`: the words and signs of Cedar's language, and pieces of
/// JSON.
pub fn policy_text() -> Vec<Vec<u8>> {
    words(&[
        "permit(",
        "forbid(",
        "principal",
        "action",
        "resource",
        "context",
        "when {",
        "unless {",
        "?principal",
        "?resource",
        "@id(\"a\")",
        "==",
        "!=",
        "<=",
        ">=",
        "&&",
        "||",
        "::",
        " in ",
        " like \"*",
        " has ",
        " is ",
        "if ",
        " then ",
        " else ",
        "true",
        "false",
        ".contains(",
        ".containsAll(",
        ".containsAny(",
        ".isEmpty()",
        ".getTag(",
        ".hasTag(",
        "A::\"a\"",
        "context.a",
        "[context,",
        "{a:",
        " is A in ",
        "ip(\"::1\")",
        ".isInRange(",
        ".isLoopback()",
        "decimal(\"1.0\")",
        ".lessThan(",
        "datetime(\"2024-01-01\")",
        ".toDate()",
        "duration(\"1h\")",
        ".toHours()",
        "};",
        "//",
        "\\*",
        "\\u{61}",
        "((((",
        "))))",
        "9223372036854775807",
        "-9223372036854775808",
        "{\"a\":",
        "[{\"",
        "\"}]",
        "\\u0061",
        "\"__entity\":{\"type\":\"A\",\"id\":\"b\"}",
        "\"__extn\":{\"fn\":\"ip\",\"arg\":\"",
        "null",
        "1e9",
    ])
}

/// `authzen-answer`: its grammar's literals and those of the grammars it
/// uses; the members' names, whole and escaped; whole small answers; a
/// path; and the ends of the numbers it reads.
pub fn authzen_answer() -> Vec<Vec<u8>> {
    let mut d = literals(&["authzen", "json"]);
    d.extend(object_id_pieces());
    d.extend(words(&[
        "{\"decision\":true,",
        "{\"decision\":false}",
        "\"\\u0064ecision\":",
        "\"context\":{",
        "\"aspis\":{",
        "\"policies\":[",
        "\"depends\":[],",
        "\"epoch\":\"1\"",
        "\"step_up\":{\"max_age\":\"300\"}",
        "\"acr_values\":\"a\"",
        "\"reason\":\"tree_too_stale\"",
        "\"evaluations\":[",
        "\"results\":[",
        "\"page\":{\"next_token\":\"\"},",
        "{\"name\":\"aspis.file/1/read\"}",
        "\"type\":\"aspis.principal\"",
        "\"0f",
        "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
        "18446744073709551615",
        "18446744073709551616",
        "\\u",
        "\\ud83d\\ude00",
        "\\u0000",
        "1e999",
        "null",
    ]));
    d
}

/// `authzen-request`: the same grammars' literals; the members' names, whole
/// and escaped, and the ones that are refused where they stand; whole small
/// parts of a request; and the ends of the numbers and the lengths it reads.
pub fn authzen_request() -> Vec<Vec<u8>> {
    let mut d = literals(&["authzen", "json"]);
    d.extend(object_id_pieces());
    d.extend(words(&[
        "\"subject\":{\"type\":\"aspis.principal\",\"id\":\"",
        "\"\\u0073ubject\":",
        "\"action\":{\"name\":\"aspis.file/1/read\"}",
        "aspis.file/1/@read",
        "\"resource\":{\"type\":\"aspis.file\",\"id\":\"",
        "\"properties\":{},",
        "\"@parents\":[",
        "\"context\":{\"aspis\":{\"channel\":\"local\"}}",
        "\"channel\":\"remote\",\"node\":\"",
        "\"token\":{\"iss\":\"a\",\"scopes\":[],\"exp\":\"1\"},",
        "\"acr\":\"a\"",
        "\"auth_time\":\"1\"",
        "\"min_epoch\":\"1\",",
        "\"epoch\":0,",
        "\"action_scopes\":[],",
        "\"evaluations\":[",
        "\"options\":{\"evaluations_semantic\":\"deny_on_first_deny\"}",
        "\"permit_on_first_permit\"",
        "\"page\":{\"token\":\"a\"}",
        "\"limit\":1",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551615",
        "18446744073709551616",
        "\\u",
        "\\ud83d\\ude00",
        "\\u0000",
        "[[[[[[[[[",
        "1e999",
        "null",
    ]));
    d
}

/// The `call-` targets: the call-header grammar's literals; word 0 of each
/// message type, and the protocol methods' numbers; a trace context's
/// first word; the spill length's limits; an envelope's `retry_after` and
/// `cause` tags; and big-endian integers (ADR 0064; ADR 0066).
pub fn call() -> Vec<Vec<u8>> {
    use aspis_call::{MAX_MESSAGE, extension::TRACE_CONTEXT, protocol::ProtocolMethod};
    let mut d = literals(&["call-header"]);
    for (code, words) in [(1, 4), (2, 1), (3, 1), (4, 3), (5, 1), (6, 1)] {
        d.push(vec![aspis_call::VERSION, code, 0, 0, 1, 2, words, 0]);
    }
    // An error reply with method 0, which no other message may carry.
    d.push(vec![aspis_call::VERSION, 3, 0, 0, 0, 0, 1, 0]);
    // A request with a trace context, and a spilled one.
    d.push(vec![aspis_call::VERSION, 1, 0, 0, 1, 2, 8, 0]);
    d.push(vec![aspis_call::VERSION, 1, 0, 1, 1, 2, 4, 0]);
    d.extend(ProtocolMethod::ALL.map(|m| m.number().to_be_bytes().to_vec()));
    d.push(vec![TRACE_CONTEXT, 3, 0, 1, 0, 0, 0, 0]);
    let max = u64::from(MAX_MESSAGE);
    d.extend([max, max - 8, max - 32].map(|n| n.to_be_bytes().to_vec()));
    d.extend([vec![0, 7, 0, 0, 0, 50], vec![0, 8, 0, 0, 0, 8]]);
    d.extend(be_integers());
    d
}

/// The `rpc-` targets: [`call`]'s, word 0 of a request between nodes, the
/// methods between network servers, the start of a frame with each number of
/// capabilities, and of a descriptor of each kind (C29).
pub fn rpc() -> Vec<Vec<u8>> {
    let mut d = call();
    d.push(vec![aspis_call::VERSION, 1, 0, 0, 1, 2, 5, 0]);
    d.push(vec![aspis_call::VERSION, 2, 0, 2, 1, 2, 1, 0]);
    d.extend(aspis_rpc::peer::PeerMethod::ALL.map(|m| m.number().to_be_bytes().to_vec()));
    d.extend((0..=3).map(|n| vec![n, 0, 0, 0]));
    d.extend([[1, 2], [2, 15], [3, 1]].map(|k| [&k[..], &[0; 6]].concat()));
    let limit = aspis_rpc::BODY_LIMIT;
    d.extend([limit, limit + 1].map(|n| n.to_be_bytes().to_vec()));
    d
}

/// `call-server`: [`call`]'s, and what a script is made of: the start of a
/// record of each kind, a request's head with a request ID, and the
/// interface that its binds name.
pub fn call_server() -> Vec<Vec<u8>> {
    use crate::call_server_target::op;
    let mut d = call();
    d.extend((0..op::COUNT).map(|op| vec![op, 0, 8]));
    d.push(vec![op::SHAPED, 0, 8, 7, 0, 0, 0, 5, 0, 0, 0]);
    d.push(vec![op::SHAPED, 0, 8, 0, 12, 0, 0, 1, 0, 0, 0]);
    d.push(vec![op::RAW, 0, 40, 7, 0]);
    d.push(aspis_call::testing::fixtures::COUNTER.id.to_vec());
    d.push(vec![0, 0, 0, 1, 0, 0, 0, 4, b'r', b'a', b'r', b'e']);
    d
}

/// `call-client`: [`call`]'s, the start of a result of each kind, an
/// envelope's "nothing ran, retry later", and a request, which is no
/// answer.
pub fn call_client() -> Vec<Vec<u8>> {
    use crate::call_client_target::{own_request, results};
    let mut d = call();
    d.extend((0..=results::FAILED).map(|k| vec![k, 0, 0, 0]));
    d.push(vec![results::SAYS, 0, 0, 3, 0, 1, 18]);
    d.push(vec![results::SAYS, 0, 0, 5, 0, 1, 18, 0, 9]);
    d.push(vec![results::REPLY, 5, 0, 5, 0, 0, 0, 0, 0]);
    d.push(own_request());
    d
}

/// `call-reader`: the start of an event of each kind, the events that say
/// most in fewest octets, a batch's entries, an end with an error, and
/// integers.
pub fn call_reader() -> Vec<Vec<u8>> {
    use crate::call_reader_target::{batch, event, events::*};
    let mut d: Vec<_> = (0..NUMBER).map(|k| event(k, &[])).collect();
    d.extend([batch(&[]), batch(&[1]), batch(&[1, 2])]);
    d.push(event(COUNT, &[1]));
    d.extend((0..=6).map(|reason| event(END, &[reason])));
    d.push([&[1][..], &[0; 7], &[1, 0, 0, 0, 0]].concat());
    d.push([&[3][..], &[0; 7], &[1], &[0; 7], &[1]].concat());
    d.extend(be_integers());
    d
}

/// `call-envelope`: [`call`]'s, and the start of an envelope for an error of
/// each interface whose errors it reads.
pub fn call_envelope() -> Vec<Vec<u8>> {
    let mut d = call();
    for t in crate::call_core_targets::TABLES {
        let major = t.module.major.to_be_bytes();
        d.push([&t.id[..], &major, &[0, 1]].concat());
    }
    d.push(vec![3, 1]);
    d.push(vec![0, 0, 0, 4, 0, 0, 0, 0]);
    d
}

/// `call-text`: integers, short strings with what JSON escapes, and the
/// starts of tail fields.
pub fn call_text() -> Vec<Vec<u8>> {
    let mut d = be_integers();
    d.extend(
        ["\"", "\\", "\u{1}", "\u{7F}", "\u{2028}", "\u{10FFFF}"].map(|s| {
            let n = (s.len() as u32).to_be_bytes();
            [&n[..], s.as_bytes()].concat()
        }),
    );
    d.extend((1..=8).map(|tag| vec![0, tag, 0, 0, 0, 4]));
    d
}

/// `idl-bind`: a bind's tail fields, its interface, and lists of its
/// groups.
pub fn idl_bind() -> Vec<Vec<u8>> {
    let mut d = be_integers();
    d.push(aspis_call::testing::fixtures::COUNTER.id.to_vec());
    for g in ["all", "rare"] {
        d.push([&[0, 0, 0, g.len() as u8], g.as_bytes()].concat());
    }
    d.extend([0xAA, 0xBB, 0xCC].map(|b| vec![b; 32]));
    d.extend((1..=6).map(|tag| vec![0, tag, 0, 0, 0, 32]));
    d
}

/// The object identifier in every signed root, the domain of the tree's
/// hashes, and the values that its fields turn on: the numbers of the
/// trees, a branch's bits, and a marker's lengths.
fn tree() -> Vec<Vec<u8>> {
    let mut d = literals(&["authorization-tree"]);
    d.extend(be_integers());
    d.extend((0..=16).map(|tree| vec![tree]));
    for bits in [3u16, 4, 260, 261, 263, 264] {
        d.push(bits.to_be_bytes().to_vec());
    }
    d
}

/// `tree-proof`: the tree's grammar and numbers; the paths and hashes of
/// the golden file's smaller trees; and the lengths a marker may have
/// (ADR 0084, rule 5).
pub fn tree_proof() -> Vec<Vec<u8>> {
    use crate::tree_targets::{FIXED, golden_words};
    let mut d = tree();
    d.extend([13, 17, 25, 26, 29, 31, 33].map(|len| vec![len]));
    d.extend(golden_words("proof", 1));
    d.extend(FIXED.iter().map(|t| t.model.root().to_vec()));
    d
}

/// `tree-root`: the tree's grammar and numbers, and the realms, key IDs and
/// hashes of the known roots.
pub fn tree_root() -> Vec<Vec<u8>> {
    use crate::{tree_model::body_hash, tree_targets::bodies};
    let mut d = tree();
    d.push(crate::tree_model::ALGORITHM.to_vec());
    for (_, _, body) in bodies() {
        d.extend([body.realm, body.key_id, body_hash(&body.octets())].map(|x| x.to_vec()));
    }
    d
}

/// `tree-record`: the generated grammar's literals, integers, each arm's
/// number, the classes, kinds and dates that rule 10 turns on, and the
/// reserved authority.
pub fn tree_record() -> Vec<Vec<u8>> {
    let mut d: Vec<_> = crate::tree_targets::RECORD_GRAMMAR
        .literals()
        .map(<[u8]>::to_vec)
        .collect();
    d.extend(be_integers());
    d.extend((0..=11).map(|arm| vec![0, arm]));
    d.extend([1, 3, 4, 5, 0x0d].map(|class| vec![0, class]));
    for n in [
        255u32,
        0xff_ffff,
        0x100_0000,
        999_999_999,
        1_000_000_000,
        2_350,
        // The realm's two settings.
        120,
        86_400,
        7,
    ] {
        d.push(n.to_be_bytes().to_vec());
    }
    d.push(604_800u64.to_be_bytes().to_vec());
    d.push(vec![0xff; 16]);
    d
}

/// `key-record`: integers, the lengths and the tags of the records, the
/// classes of a key's and a realm's ID, a file's first octets, and the contents
/// of the golden slot's short fields.
pub fn key_record() -> Vec<Vec<u8>> {
    let mut d = literals(&["realm.test", "none.invalid", "ASPIS-TEST-SERIAL-20"]);
    d.extend(be_integers());
    for len in [
        416u32,
        432,
        464,
        1_216,
        1_220,
        2_350,
        20,
        16,
        249,
        999_999_999,
        1_000_000_000,
    ] {
        d.push(len.to_be_bytes().to_vec());
    }
    d.extend([5u16, 10, 11, 12, 13, 14, 15, 16].map(|tag| tag.to_be_bytes().to_vec()));
    d.push(vec![1, 0, 0x0f]);
    d.push(vec![1, 0, 0x02]);
    d.push(vec![0, 1, 0, 1, 1]);
    d.push(vec![0, 1, 1]);
    let slot = crate::key_targets::golden("slot-full");
    let slot = crate::key_model::open_slot(&slot, &crate::key_targets::SLOT_KEY);
    let slot = slot.expect("the golden slot");
    // The authority, the first wrapping key with its row, and a former
    // authority.
    d.extend([4..20, 2_798..2_831, 3_079..3_095].map(|at| slot[at].to_vec()));
    d
}

/// `ca-request`: integers, the lengths of the parts of `aspis.ca/1`, the
/// realms' names, and pieces of a request and an answer: keys and paths.
pub fn ca_request() -> Vec<Vec<u8>> {
    let mut d = literals(&["realm.example", "other.example", "ASPISTRT"]);
    d.extend(be_integers());
    for len in [
        319u32, 2_350, 3_072, 3_693, 3_898, 7_168, 8_876, 10_240, 65_536,
    ] {
        d.push(len.to_be_bytes().to_vec());
    }
    d.push(vec![0, 8]);
    let request = crate::ca_targets::good_request_octets();
    let answer = crate::ca_targets::good_answer_octets(0);
    let answer = crate::ca_model::Answer::read(&answer).expect("a good answer");
    d.push(request[4..36].to_vec());
    d.extend(answer.proofs.iter().map(|(path, ..)| path.to_vec()));
    d
}

/// `authz-state`: integers, the limits that the stored forms name, and
/// pieces of what a life of the service stored: hashes, IDs and a body.
pub fn authz_state() -> Vec<Vec<u8>> {
    let mut d = literals(&["ASPISAZS", "ASPISTRT"]);
    d.extend(be_integers());
    for n in [48u32, 1_024, 32_767, 32_768, 262_144, 524_288] {
        d.push(n.to_be_bytes().to_vec());
    }
    let header = crate::authz_targets::golden("header-realm");
    // The realm's ID, the top, the newest link, and the body's hashes.
    d.extend([280..312, 360..400, 408..448, 610..642, 650..682].map(|at| header[at].to_vec()));
    // Both of a body's lengths, and the first octets of each arm of *what*.
    d.extend([193u16, 205].map(|n| n.to_be_bytes().to_vec()));
    d.extend((1..=6).map(|arm| vec![0, arm, 0, 0]));
    d
}

/// `crash-copy`: integers, the lengths and limits that a head may have, the
/// kinds, days, and pieces of a copy's head, and the front of eschatology, the
/// partition for the copies.
pub fn crash_copy() -> Vec<Vec<u8>> {
    let mut d = literals(&["storage-server", "key-service", "eschatology"]);
    d.extend([7u32, 30, 365, 3_650].map(|days| days.to_be_bytes().to_vec()));
    d.extend(be_integers());
    for n in [
        48u32,
        1_120,
        4_052,
        65_536,
        65_552,
        127 * 65_536,
        127 * 65_552,
        999_999_999,
        1_000_000_000,
    ] {
        d.push(n.to_be_bytes().to_vec());
    }
    for n in [
        2_592_000u64,
        1_800_000_000,
        1 << 63,
        (1 << 63) - 1,
        u64::MAX,
    ] {
        d.push(n.to_be_bytes().to_vec());
    }
    d.push(vec![0, 1, 1]);
    d.extend((1..=4).map(|n| vec![0, 0, 0, n]));
    let head = &crate::crash_targets::FIXED[0].head;
    d.push([&[1], &head.keys[0].ciphertext[..32]].concat());
    d.push([&48u32.to_be_bytes()[..], &head.keys[0].wrapped].concat());
    d.push(head.body_hash.clone());
    d
}

/// `log-ring`: the script's steps, states of a slot, lengths, numbers at the
/// limits, the front end's counters, and a record's parts.
pub fn log_ring() -> Vec<Vec<u8>> {
    use crate::log_target::{RIGHT, op};
    let mut d = words(&["lines", "refused", "calls", "served"]);
    d.extend((0..op::COUNT).map(|step| vec![step, 1]));
    for n in [
        1,
        2,
        5,
        64,
        129,
        1 << 32,
        (1 << 32) + 1,
        1 << 62,
        (1 << 62) + 1,
        1 << 63,
        u64::MAX,
    ] {
        d.push([&[op::NUMBER][..], &n.to_be_bytes()].concat());
        d.push([&[op::READER][..], &n.to_be_bytes()].concat());
        d.push([&[op::STATE, 1][..], &n.to_be_bytes()].concat());
        d.push(n.to_le_bytes().to_vec());
    }
    for n in [0u16, 15, 19, 496, 497, u16::MAX] {
        d.push([&[op::LENGTH, 1][..], &n.to_be_bytes()].concat());
    }
    d.extend((5..=9).map(|tag| vec![0, tag, 0, 0, 0]));
    d.push(RIGHT[0].clone());
    d.push(RIGHT[1][RIGHT[1].len() - 40..].to_vec());
    d
}

/// `log-kept`: the script's steps, cursors and page numbers at the limits,
/// and the parts of the other pages.
pub fn log_kept() -> Vec<Vec<u8>> {
    use crate::log_kept_target::op;
    let mut d = words(&["ASPISLOG", "ALOG", "kernel", "root"]);
    d.extend((0..op::COUNT).map(|step| vec![step, 1]));
    for n in [1, 8, 15, 16, 1 << 62, (1 << 62) + 1, u64::MAX] {
        d.push([&[op::NUMBER, 0][..], &n.to_be_bytes()].concat());
        d.push([&[op::HEAD, 1, 1][..], &n.to_be_bytes()].concat());
        d.push(n.to_be_bytes().to_vec());
    }
    d.push(vec![op::PAGE, 0, 1, op::LINE, 0, 0, 0]);
    d.push(vec![op::PAGE, 1, 1, op::LINE, 1, 0, 0]);
    d.push(vec![op::READ, 0, 0]);
    d.push(vec![op::FRAME, 0, 2, 20]);
    d.push([op::STRETCH, 0, op::PAGE, 0, 1, op::LINE, 0, 0, 0].to_vec());
    for sizes in [[8u32, 32, 1, 1], [128, 512, 4, 366]] {
        d.push(sizes.map(u32::to_be_bytes).concat());
    }
    // Where an entry's body begins, and its report's.
    for at in [4u16, 64, 636, 1024, 1444, 1464, 1508, 1916, 1924] {
        d.push(at.to_be_bytes().to_vec());
    }
    d
}

/// `idl-names`: the names grammar's literals, the references'
/// separators and limits, the reserved words, pieces of an interface ID's
/// text form, and the embedded interfaces' references.
pub fn idl_names() -> Vec<Vec<u8>> {
    let mut d = literals(&["names"]);
    d.extend(words(&[
        "/", ".", "!", "!#", "/@", "/*", "_", "0", "65535", "65536",
    ]));
    d.extend(words(&idl_rt::names::CEDAR_RESERVED));
    d.extend(words(&idl_rt::names::RUST_RESERVED));
    d.extend(object_id_pieces());
    d.extend(
        crate::idl_targets::interface_refs()
            .into_iter()
            .map(String::into_bytes),
    );
    d
}

/// `idl-front-end`: the IDL grammar's literals, the built-in types, the
/// attributes the checker knows, the fragments of a file, pieces of the
/// object ID text form, and the embedded interfaces' references.
pub fn idl_front_end() -> Vec<Vec<u8>> {
    let mut d = literals(&["idl"]);
    d.extend(object_id_pieces());
    d.extend(words(&idl::parse::BUILTIN_TYPES));
    // The attributes the checker knows (crates/idl/src/check.rs reads the
    // table), and `json`, an argument of `format`.
    d.extend(words(&idl::canon::ATTRIBUTE_ORDER));
    d.extend(words(&["json"]));
    d.extend(words(&[
        "edition 2026;\n",
        "interface ",
        "[id(",
        "object_id(reserved(",
        "object_id(",
        "version(1.",
        "since(1.",
        "deprecated(1.",
        "use ",
        ".{",
        "};",
        "@1 ",
        "-> (",
        "stream<",
        "cap<",
        "array<",
        "seq<",
        "///",
        "//!",
        "1023",
        "1024",
        // `retry`'s other argument, and the result field the canonical
        // form writes as a bare type.
        "never",
        "retry(never)",
        "result",
        "-> (result: ",
        // Doc comments' Markdown: a fence, a link, an autolink and
        // ordered list items.
        "```",
        "](",
        "<https:",
        "1. ",
        "2) ",
        "\n///   ",
        // A `[kernel]` interface's shapes (C17a): the struct and alias
        // lines its types are written with, an error list, a stream's
        // `after`, and K28's regions, which the checker knows by their
        // struct's name and holds to K28's fields, by name, type and order
        // (`idl::kernel`'s table of them is private, so they are written
        // out here).
        "[closed] struct ",
        "alias ",
        "error(",
        "error e = 1;",
        "-> stream<",
        "after: u64?",
        idl::kernel::MESSAGE,
        idl::kernel::DELIVERY,
        idl::kernel::SLOT_NAME,
        "seq<slot_name, 3>",
        "label: u64",
        "data: bytes<960>",
        "caps: seq<u64, 3>",
        "transferred: u8",
        "unwrapped: u8",
        "badges: seq<u64, 3>",
        "advance: bool",
        "badge: u64",
        "cnode: u64",
        "index: u64",
        "depth: u8",
    ]));
    // UTF-8 forms of three and four octets that the lexer checks one by
    // one: U+D7FF (`ED` with its narrow second octet), U+40000 (`F1`) and
    // U+10FFFF (`F4`).
    d.extend([
        b"\xED\x9F\xBF".to_vec(),
        b"\xF1\x80\x80\x80".to_vec(),
        b"\xF4\x8F\xBF\xBF".to_vec(),
    ]);
    d.extend(
        crate::idl_targets::interface_refs()
            .into_iter()
            .map(String::into_bytes),
    );
    d
}

/// `idl-generated`: the frames only. The rest of an input is the
/// generator's choices, not text.
pub fn idl_frames() -> Vec<Vec<u8>> {
    crate::idl_repo::MODULES
        .iter()
        .map(|m| crate::idl_repo::frame(m).into_bytes())
        .collect()
}

/// `idl-decode`: the frames, big-endian integers, every embedded wire
/// grammar's literals, and JSON's tokens, for `[format(json)]` strings.
pub fn idl_decode() -> Vec<Vec<u8>> {
    let mut d = idl_frames();
    d.extend(be_integers());
    d.extend(words(&[
        "{\"",
        "\":",
        "\",\"",
        "\\u",
        "\\ud83d\\ude00",
        "\\t",
        "\u{1F600}",
        "[[[[",
    ]));
    for i in crate::idl_repo::LOADED.iter() {
        for g in &i.wire {
            d.extend(g.literals().map(<[u8]>::to_vec));
        }
    }
    d
}

/// The `idl-kernel-` rows (C17a), over the word codec: little-endian
/// words, as `idl_rt::kernel::Reader` reads them: counts and lengths of 0
/// and 1, each sequence, string and bytes bound the `[kernel]` interfaces
/// use and one past it ([`idl_kernel_bounds`]), the buffer's 116 words and
/// 928 octets of room, a page, and the extremes.
pub fn idl_kernel_words() -> Vec<Vec<u8>> {
    let mut bounds: Vec<u64> = vec![0, 1, 2, 7, 8, 116, 117, 928, 929, 4096, u64::MAX, 1 << 63];
    for b in idl_kernel_bounds() {
        bounds.extend([b, b.saturating_add(1)]);
    }
    bounds.sort_unstable();
    bounds.dedup();
    bounds.iter().map(|v| v.to_le_bytes().to_vec()).collect()
}

/// Every bound of a `seq`, `string` or `bytes` that the `[kernel]`
/// interfaces' IDL files write, read from the files themselves, so the
/// dictionary follows them as they change. An array's length is no count
/// on the wire, so it isn't one; a bound named by a constant isn't read,
/// and no `[kernel]` interface has one.
pub fn idl_kernel_bounds() -> Vec<u64> {
    let mut out = Vec::new();
    for i in crate::idl_repo::LOADED.iter().filter(|i| {
        i.checked
            .unit()
            .file
            .interface
            .attrs
            .iter()
            .any(|a| a.name.name == "kernel")
    }) {
        let text = core::str::from_utf8(i.repo.idl).unwrap_or_default();
        for open in ["seq<", "string<", "bytes<"] {
            let mut rest = text;
            while let Some(at) = rest.find(open) {
                rest = &rest[at + open.len()..];
                // The type's text, to its own `>`.
                let mut depth = 0usize;
                let mut end = None;
                for (k, c) in rest.char_indices() {
                    match c {
                        '<' => depth += 1,
                        '>' if depth == 0 => {
                            end = Some(k);
                            break;
                        }
                        '>' => depth -= 1,
                        _ => {}
                    }
                }
                let Some(end) = end else { break };
                let inner = &rest[..end];
                let bound = inner.rsplit(',').next().unwrap_or(inner).trim();
                if let Ok(b) = bound.parse::<u64>() {
                    out.push(b);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Big-endian `u16`s, as the crypto entries read lengths.
fn u16s(values: &[u16]) -> Vec<Vec<u8>> {
    values.iter().map(|v| v.to_be_bytes().to_vec()).collect()
}

/// `crypto-decode`: each algorithm's TLS codepoint (2 octets, big-endian),
/// OID content octets and JOSE name; the deprecated `EdDSA`; the
/// composite's prefix and label, and the fixed octets around its RSA
/// modulus; the Ed25519 identity, its non-canonical encoding and ℓ; the context lengths at and past the limit; and
/// big-endian integers.
pub fn crypto_decode() -> Vec<Vec<u8>> {
    use crate::crypto_targets::{
        ED25519_IDENTITY, ED25519_L, ED25519_NON_CANONICAL, RSA_DER_AFTER, RSA_DER_BEFORE,
    };
    let mut d = Vec::new();
    for &alg in aspis_crypto::algorithm::Algorithm::ALL {
        if let Some(cp) = alg.tls() {
            d.push(
                crate::crypto_targets::tls_parts(cp)
                    .1
                    .to_be_bytes()
                    .to_vec(),
            );
        }
        if let Some(oid) = alg.oid_der() {
            d.push(oid.to_vec());
        }
        if let Some(j) = alg.jose() {
            d.push(crate::crypto_targets::jose_parts(j).1.as_bytes().to_vec());
        }
    }
    d.push(b"EdDSA".to_vec());
    d.push(aspis_crypto::composite::PREFIX.to_vec());
    d.push(aspis_crypto::composite::LABEL.to_vec());
    d.push(RSA_DER_BEFORE.to_vec());
    d.push(RSA_DER_AFTER.to_vec());
    d.extend([ED25519_IDENTITY, ED25519_NON_CANONICAL, ED25519_L].map(|b| b.to_vec()));
    d.extend(u16s(&[255, 256, 300]));
    d.extend(be_integers());
    d
}

/// `crypto-aead`: none. A tag that verifies can't come from a dictionary;
/// the accept path comes from the sealed seeds.
pub fn crypto_aead() -> Vec<Vec<u8>> {
    none()
}

/// `crypto-differential`: the composite's prefix and label; the context
/// lengths at and past the limit, SHAKE256's longest output and HKDF's
/// (255 × HashLen) as `u16`s; and big-endian integers.
pub fn crypto_differential() -> Vec<Vec<u8>> {
    let mut d = vec![
        aspis_crypto::composite::PREFIX.to_vec(),
        aspis_crypto::composite::LABEL.to_vec(),
    ];
    d.extend(u16s(&[255, 256, 300, 1024, 8160, 12240]));
    d.extend(be_integers());
    d
}

/// Little-endian `values` at `width` octets: the loader's formats are
/// little-endian (K79, K65; ADR 0037, rule 2).
fn le(values: &[u64], width: usize) -> Vec<Vec<u8>> {
    values
        .iter()
        .map(|v| v.to_le_bytes()[..width].to_vec())
        .collect()
}

/// Little-endian "interesting" integers at widths 2, 4 and 8, as
/// [`be_integers`] gives big-endian ones.
fn le_integers() -> Vec<Vec<u8>> {
    be_integers()
        .into_iter()
        .map(|mut v| {
            v.reverse();
            v
        })
        .collect()
}

/// `elf-load-plan`: the ELF identification; the segment types, flags,
/// dynamic tags and relocation types `aspis-elf` reads, as the 4- and
/// 8-octet little-endian fields that hold them; the page and the bounds
/// (K79); and little-endian integers.
pub fn elf_load_plan() -> Vec<Vec<u8>> {
    use aspis_elf::*;
    let mut d = vec![b"\x7fELF\x02\x01\x01".to_vec(), b"\x7fELF".to_vec()];
    d.extend(le(&[u64::from(ET_DYN), u64::from(EM_AARCH64), 56, 64], 2));
    let types = [
        PT_NULL,
        PT_LOAD,
        PT_DYNAMIC,
        PT_INTERP,
        PT_NOTE,
        PT_PHDR,
        PT_TLS,
        PT_GNU_EH_FRAME,
        PT_GNU_STACK,
        PT_GNU_RELRO,
        PT_GNU_PROPERTY,
    ];
    d.extend(le(&types.map(u64::from), 4));
    d.extend(le(
        &[
            u64::from(PF_R),
            u64::from(PF_R | PF_W),
            u64::from(PF_R | PF_X),
        ],
        4,
    ));
    let tags = [
        DT_NULL,
        DT_NEEDED,
        DT_RELA,
        DT_RELASZ,
        DT_RELAENT,
        DT_TEXTREL,
        DT_FLAGS,
        DT_FLAGS_1,
        DT_RELACOUNT,
        DT_RELR,
        DT_DEBUG,
    ];
    d.extend(le(&tags, 8));
    d.extend(le(
        &[
            u64::from(R_AARCH64_RELATIVE),
            u64::from(R_AARCH64_NONE),
            257,
        ],
        8,
    ));
    d.extend(le(&[PAGE, RELA_LEN, MAX_SPAN, MAX_STACK, MAX_TLS], 8));
    d.extend(le_integers());
    d
}

/// `startup-block`: the magic, the record types and the critical bit as
/// little-endian `u32`s, the minimum block's header, the bounds, the
/// request-ID prefix's tag, a namespace's entry and parts of paths, and
/// little-endian integers (K65).
pub fn startup_block() -> Vec<Vec<u8>> {
    use aspis_startup_block::{MAX_RANGES, PREFIX_ENTRY_LEN, RANGE_LIMIT, SPAWN_TAG, kind};
    let mut d = vec![aspis_startup_block::MAGIC.to_vec()];
    let types = [
        kind::LIBRARY,
        kind::CAPS,
        kind::MEMORY_ENDPOINT,
        kind::SELF,
        kind::UNTYPED,
        kind::ENVIRONMENT,
        kind::ID,
        kind::MAIN_THREAD,
        kind::IMAGE,
        kind::REQUEST_ID_PREFIX,
        kind::RANGES,
        kind::CPU_FEATURES,
        kind::NAMESPACE,
        kind::LAST + 1,
        0x8000_0000,
    ];
    d.extend(le(&types.map(u64::from), 4));
    d.extend(le(&[4096, 32, 64, 2048, MAX_RANGES as u64], 4));
    d.push(SPAWN_TAG.to_vec());
    // A whole namespace entry, and the parts of a path.
    let mut entry = vec![0u8; PREFIX_ENTRY_LEN];
    entry[2] = 2;
    entry[8..10].copy_from_slice(b"/a");
    d.push(entry);
    d.extend(words(&["/", "//", "/.", "/.."]));
    d.extend(le(&[RANGE_LIMIT], 8));
    d.extend(le_integers());
    d
}

/// `initfs-parse`: the grammar's literals, the magic, the kinds as
/// octets, the reserved names, and little-endian integers (ADR 0037,
/// rule 2).
pub fn initfs_parse() -> Vec<Vec<u8>> {
    let mut d = literals(&["initfs"]);
    d.push(initfs::MAGIC.to_vec());
    d.extend(words(&["manifest", "root-server", "-", ".", "_"]));
    d.extend(le(&[64, 128, 4096, 65536], 4));
    d.extend(le_integers());
    d
}

/// Big-endian `values` at `width` octets.
fn be(values: &[u64], width: usize) -> Vec<Vec<u8>> {
    let octets = values.iter().map(|v| v.to_be_bytes());
    octets.map(|o| o[8 - width..].to_vec()).collect()
}

/// `store-format`: the magic, the sample blocks' UUIDs and first object,
/// the addresses and generations that they name, the working versions'
/// attributes, the longest attribute and the largest object, and
/// big-endian integers (ADR 0077; the store's `format`).
pub fn store_format() -> Vec<Vec<u8>> {
    use aspis_store::{format::key, testing::samples};
    let mut d = words(&["ASPISTOR"]);
    d.push(samples::UUID.as_octets().to_vec());
    d.push(samples::AUTHORITY.as_octets().to_vec());
    d.push(samples::a().as_octets().to_vec());
    d.extend(be(&[7, 8, 9, 10, 127, 128, 200, 201, 400, 401], 8));
    d.extend(be(&[4096, key::MAX_SIZE], 8));
    let working = u64::from(key::WORKING);
    let first = u64::from(key::FIRST_ATTRIBUTE);
    d.extend(be(&[1, first, working, working | 1, working | first], 4));
    d.extend(be(&[36, 48, 92, 96, 512], 2));
    d.extend(be_integers());
    d
}

/// `store-mount`: the calls that a record may start with, offsets of the
/// fields that a volume is held together by, and `store-format`'s.
pub fn store_mount() -> Vec<Vec<u8>> {
    let calls = (0x80..0x90).chain(0xfd..=0xff);
    let mut d: Vec<Vec<u8>> = calls.map(|c| vec![c]).collect();
    // In a root record's first block, its third, with the locks, and its
    // last, with its tag; and in a node, an interior one and a log block.
    d.extend(u16s(&[56, 64, 80, 112, 168, 176, 224, 232, 248]));
    d.extend(u16s(&[1848, 1976, 4032, 4064]));
    d.extend(u16s(&[32, 40, 56, 108, 116, 124, 48, 200, 208]));
    d.extend(store_format());
    d
}

/// `gpt-read`: the signature, the types that the images have, the sectors
/// of a small disk's tables, and little-endian integers.
pub fn gpt_read() -> Vec<Vec<u8>> {
    use aspis_gpt::Guid;
    let mut d = words(&["EFI PART"]);
    d.push(Guid::ASPIS_STORE.octets().to_vec());
    d.push(Guid::EFI_SYSTEM.octets().to_vec());
    d.push(vec![0x55, 0xaa]);
    d.push(vec![0xee]);
    d.extend(le(&[1, 2, 33, 34, 35, 66, 67, 68, 99], 8));
    d.extend(le(&[92, 128, 512, 0x1_0000], 4));
    d.extend(le_integers());
    d
}

/// `names-resolve`: the entries' names, the parts of paths and targets, and
/// an entry of each kind in the first directories.
pub fn names_resolve() -> Vec<Vec<u8>> {
    let mut d = crate::names_target::entry_names();
    d.extend(words(&[
        "/", "//", "///", ".", "..", "/..", "/../", "/a/../", "/tmp", "/tmp/", "//a", "$(",
    ]));
    let variables = aspis_names::name::VARIABLES.iter();
    d.extend(variables.map(|v| [b"$(", *v, b")"].concat()));
    for parent in 0..3 {
        for name in [0, 3, 4, 0x82] {
            d.push(vec![parent, name, 0]);
            d.push(vec![parent, name, 3, 2, b'.', b'.']);
            d.push(vec![parent, name, 3, 4, b'/', b't', b'm', b'p']);
        }
    }
    d
}

/// `names-stored`: a slot's start for each kind of entry, the headers' ends,
/// the places of pages and slots, and each change of the root.
pub fn names_stored() -> Vec<Vec<u8>> {
    use crate::stored_target::{DAMAGES, RESTARTS, STORED_CHANGES, record_parts};
    let mut d = record_parts();
    for slot in 0..4u16 {
        d.push((slot * 1024).to_be_bytes().to_vec());
    }
    d.push(vec![0x80]);
    for what in STORED_CHANGES {
        d.push(vec![*what, 0, 1, 1]);
        d.push(vec![*what | 0x10, 0, 1, 0x32]);
        d.push(vec![*what | RESTARTS, 0, 1, 1]);
        d.push(vec![*what | DAMAGES, 1, 0x11, 5]);
    }
    d
}

/// `pci-config`: the capabilities' heads and the header's and BARs' kinds,
/// as little-endian `u32`s; the reset's and MSI-X's bits; and little-endian
/// integers.
pub fn pci_config() -> Vec<Vec<u8>> {
    let mut d = le(&[0x05, 0x09, 0x10, 0x11, 0x9811, 0x4009], 4);
    d.extend(le(
        &[1 << 23, 1 << 16, 1 << 20, 1 << 28, 1 << 31, 0xc, 4],
        4,
    ));
    d.extend(le(&[0xffff_f000, 0xffff_c00c, 0xfff0_0000], 4));
    d.extend(le(&[0x1af4, 0xffff, 0x0001], 2));
    d.extend(le_integers());
    d
}

/// `entropy-core`: a step of each kind, once and 16 times; a submission of
/// each shape by each source; and the lengths at the limits.
pub fn entropy_core() -> Vec<Vec<u8>> {
    let mut d = Vec::new();
    for what in 0..8 {
        d.push(vec![what, 32, 0, 0]);
        d.push(vec![what | 0xf0, 0, 0, 0]);
    }
    for how in 0..6 {
        for source in 0..6 {
            d.push(vec![0, source, how << 4, 0]);
            d.push(vec![0x20, source | 1 << 3, how << 4 | 3, 0xff]);
        }
    }
    // 60 seconds and 5, and requests of 512 and 513 octets.
    d.push(vec![1, 0x60, 0xea, 0]);
    d.push(vec![1, 0x88, 0x13, 0]);
    for what in [2, 3] {
        d.push(vec![what, 0, 2, 0]);
        d.push(vec![what, 1, 2, 0]);
    }
    d
}

/// `virtio-device`: a step of each kind without changes, for both queues;
/// steps with one change; the registers' forced answers; and little-endian
/// integers.
pub fn virtio_device() -> Vec<Vec<u8>> {
    let mut d = Vec::new();
    for what in 0..16 {
        d.push(vec![what, 0, 255, 0]);
        d.push(vec![what, 0x12, 40, 1]);
    }
    for register in [0x04, 0x14, 0x15, 0x18, 0x1a, 0x1c, 0x1e] {
        d.push(vec![5, 0, register, 0]);
        d.push(vec![5 | 1 << 3, 1, register, 0]);
    }
    // An entry of the used ring, and its index a little further.
    d.push(vec![4, 0, 0, 0, 0, 1, 0, 0]);
    d.push(vec![3, 0, 0, 0, 1, 0, 0, 0]);
    d.extend(le(&[0x0800, 0x0802, 0x0804, 0x0808, 0x1802, 0x4f], 2));
    d.extend(le_integers());
    d
}

/// `boot-manifest`: the names that its seeds' entries have and the prefixes
/// of a namespace, with their lengths, parts of a path, sizes that a check
/// compares with, and integers.
pub fn boot_manifest() -> Vec<Vec<u8>> {
    let names = [
        "store",
        "driver",
        "gate",
        "client",
        "open",
        "main",
        "other",
        "files",
        "server",
        "missing",
        "keep",
        "keep_memory",
        "storage-server",
        "disk_key",
        "key-service",
        "slot_key",
        "process-manager",
        "programs_job",
        "programs_memory",
        "programs_log",
        "programs_image",
        "programs_library",
        "/",
        "//",
        "/tmp",
    ];
    let mut d: Vec<Vec<u8>> = names
        .iter()
        .map(|n| [&(n.len() as u32).to_be_bytes(), n.as_bytes()].concat())
        .collect();
    d.extend(words(&["ASPIS_RUN=", "a=1\0", "/.", "/.."]));
    d.extend(be(&[127, 128, 999, 1_000, 20_000, 100_000, 131_072], 4));
    d.extend(be_integers());
    d
}

/// `x509-certificate`: the elements and the names certificates are made of,
/// and the identity URI's literals.
pub fn x509_certificate() -> Vec<Vec<u8>> {
    let mut d = literals(&["identity-uri"]);
    d.extend(x509());
    d.extend(object_id_pieces());
    d
}

/// `x509-request`, `x509-crl` and `x509-bundle`: the elements and the names
/// certificates are made of, and the OBJECT IDENTIFIERs that only these
/// have, `extensionRequest`, `id-data` and `id-signedData`.
pub fn x509() -> Vec<Vec<u8>> {
    use crate::x509_targets::pieces;
    let mut d = [pieces::der(), pieces::text()].concat();
    let pkcs = |arc: [u8; 2]| [&[6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1][..], &arc].concat();
    d.extend([pkcs([9, 14]), pkcs([7, 1]), pkcs([7, 2])]);
    d
}

/// `public-cert`: what certificates are made of, and what is in those of
/// public time servers.
pub fn public_cert() -> Vec<Vec<u8>> {
    let mut d = x509();
    d.extend(crate::public_cert_targets::pieces());
    d
}

/// `nts-wire`: the records, fields and names of the three answers.
pub fn nts_wire() -> Vec<Vec<u8>> {
    let mut d = be_integers();
    d.extend(crate::nts_targets::wire_pieces());
    d
}

/// `tcp-client`: steps of a script.
pub fn tcp_client() -> Vec<Vec<u8>> {
    crate::nts_targets::tcp_pieces()
}

/// `x509-path`: what certificates are made of, and the times at which one
/// starts or ends.
pub fn x509_path() -> Vec<Vec<u8>> {
    let mut d = x509();
    d.extend(crate::x509_targets::pieces::times());
    d
}

/// `net-dhcp`: the parts of the fixed exchange, the headers of the options
/// that count, and options of the seeds.
pub fn net_dhcp() -> Vec<Vec<u8>> {
    use aspis_net::testing::dhcp::{
        CLIENT, LEASED, NAMES, SERVER, SERVER_2, TRANSACTION, address, group, leased, name_servers,
        number, option, status,
    };
    let mut d = be_integers();
    d.extend([2, 7].map(|kind| [&[kind][..], &TRANSACTION].concat()));
    d.extend([
        option(1, &CLIENT.0),
        option(2, &SERVER),
        option(2, &SERVER_2),
        SERVER.to_vec(),
        LEASED.octets().to_vec(),
        leased(),
        group(0, 0, 0, &[]),
        address(LEASED, 0, 0, &[]),
        name_servers(&[NAMES]),
        option(7, &[255]),
        option(1000, b""),
    ]);
    d.extend([0, 1, 2, 3].map(|code| status(code, "")));
    for code in [32, 82, 83] {
        d.extend([59, 60, 86_400, 86_401].map(|n| number(code, n)));
    }
    // An option's code, and a length that it can have.
    for (code, length) in [(1u16, 14u16), (2, 130), (3, 12), (3, 40), (5, 24), (23, 32)] {
        d.push([code.to_be_bytes(), length.to_be_bytes()].concat());
    }
    d
}

/// `net-frame` and `net-stack`: the addresses, card addresses and groups of the seeds'
/// link, the numbers of headers, options and messages, and the prefix
/// lengths around 128.
pub fn net_frame() -> Vec<Vec<u8>> {
    use aspis_net::testing::{
        FAR, GLOBAL, NODES, OUR_MAC, OURS, PEER, PEER_MAC, TENTATIVE, group_mac, group_of,
    };
    let mut d = be_integers();
    let groups = [NODES, group_of(OURS), group_of(GLOBAL), group_of(TENTATIVE)];
    d.extend(
        [OURS, GLOBAL, TENTATIVE, PEER, FAR]
            .iter()
            .chain(&groups)
            .map(|ip| ip.octets().to_vec()),
    );
    d.extend(groups.map(|g| group_mac(g).0.to_vec()));
    d.extend([OUR_MAC, PEER_MAC].map(|m| m.0.to_vec()));
    d.push(vec![0x86, 0xdd]);
    // Upper layers and extension headers, then messages.
    d.extend([0, 6, 17, 43, 44, 58, 60].map(|n| vec![n, 0]));
    // TCP's port for the time's keys, and starts of its options.
    d.push(4460u16.to_be_bytes().to_vec());
    d.extend([[2, 4], [3, 3], [4, 2], [5, 10], [8, 10]].map(|o| o.to_vec()));
    d.extend([128, 130, 133, 134, 135, 136, 137].map(|n| vec![n, 0]));
    // The router alert, and the starts of neighbor discovery's options.
    d.push(vec![5, 2, 0, 0]);
    d.extend([[1, 1], [2, 1], [3, 4], [5, 1], [14, 1], [25, 3]].map(|o| o.to_vec()));
    d.extend([64, 128, 129, 192, 255].map(|length| vec![3, 4, length]));
    d
}

/// `net-settings`: the grammar's literals, the names, and parts of the
/// vectors' addresses.
pub fn net_settings() -> Vec<Vec<u8>> {
    let mut d = literals(&["net-settings"]);
    d.extend(words(&[
        "peer-64=",
        "5c146b14-3c52-8afd-938a-375d0df1fbf6@[",
        "2001:db8::",
        "fe80::1",
        "ff02::1",
        "::ffff:192.0.2.1",
        "::1",
        "],[",
        "]/64",
        "]/127",
        "]:65535",
    ]));
    d
}

/// `schema-text`: the words of Cedar's schema language beside those of its
/// policies, and the names of the target's small realm.
pub fn schema_text() -> Vec<Vec<u8>> {
    let mut d = policy_text();
    d.extend(words(&[
        "namespace aspis {",
        "namespace org::example {",
        "entity ",
        "action \"",
        "type Context = {",
        " appliesTo { principal: [aspis::principal], resource: [",
        "], context: aspis::Context };",
        " in [\"",
        "/1/@",
        "@values(\"1=red,2=blue\")",
        "@flags(\"1=round,2=flat\")",
        ": Long",
        "?: Bool",
        ": String",
        "Set<",
        " tags ",
        " enum [\"",
        "aspis::principal",
        "aspis::group::\"g\"",
        "aspis::group::\"admins\"",
        "aspis::policy",
        "aspis::Action::\"aspis.policy/1/put_policy\"",
        "aspis::Action::\"aspis.catalog/1/discover\"",
        "aspis::Action::\"org.example.pile/1/lift\"",
        "org::example::pile",
        "org::example::box::\"b\"",
        "resource.next",
        "resource.owner",
        "resource.shade",
        "resource.marks",
        "resource.part.from",
        "resource.part.wood",
        "context.token",
        "context.node",
        "\"@7\"",
        "\"red\"",
        "\0",
    ]));
    d
}

/// `token-read`: the grammar's literals, which have each member's name and
/// the fixed values; good values of each sort; and the ends of the numbers.
pub fn token_read() -> Vec<Vec<u8>> {
    let mut d = literals(&["token", "json"]);
    d.extend(object_id_pieces());
    d.extend(words(&[
        "{\"acr\":\"passphrase\",\"aud\":\"spiffe://realm.test\"",
        "{\"cnf\":{\"jwk\":{\"alg\":\"",
        ",\"cnf\":{\"jkt\":\"",
        ",\"oth\":{\"access_token\":\"",
        "\"iss\":\"https://realm.test\"",
        "\"scope\":\"aspis.directory/1/* aspis.pdp/1/@ask\"",
        "\"alg\":\"none\"",
        "\"alg\":\"ML-DSA-65\"",
        "\"typ\":\"JWT\"",
        "\"crit\":[",
        "\"jwk\":{",
        "\\u0061",
        "AAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "/1.0\"",
        "/65535.65535",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551616",
        "1e9",
        "1.0",
        "=",
        "\n",
    ]));
    d
}

/// `token-check`: `token-read`'s, what a line's `$` may stand for, and dates
/// near the good tokens'.
pub fn token_check() -> Vec<Vec<u8>> {
    let mut d = token_read();
    d.extend(words(&[
        "$K0",
        "$K1",
        "$K2",
        "$K3",
        "$P0",
        "$P1",
        "$P2",
        "$P3",
        "$X",
        "$H",
        "$W",
        "\"oth\":{\"access_token\":\"$H\"},",
        "\"rqh\":\"$R0\"",
        "$R1",
        "$R2",
        "$R3",
        "$R4",
        "\"wth\":\"$W\"",
        "\"cnf\":{\"jkt\":\"$K2\"}",
        "1797940800",
        "1797940860",
        "1797941400",
        "1797944400",
        "https://partner.test",
        "spiffe://partner.test",
        "-01-0003-0102030405",
        "-01-0004-0102030405",
    ]));
    d
}

/// `raster-path`: the steps and transforms with numbers that make them do
/// something, and the numbers on the edges of what the library keeps.
pub fn raster_path() -> Vec<Vec<u8>> {
    use crate::raster_target::{op, turn};
    let mut d: Vec<Vec<u8>> = Vec::new();
    // Numbers of 2 octets, in 1/256.
    let near = |first: &[u8], numbers: &[i16]| {
        let numbers = numbers.iter().flat_map(|v| (v * 256).to_be_bytes());
        first.iter().copied().chain(numbers).collect::<Vec<u8>>()
    };
    d.push(near(&[op::MOVE], &[2, 15]));
    d.push(near(&[op::LINE], &[20, 3]));
    d.push(near(&[op::QUAD], &[4, -8, 10, 12]));
    d.push(near(&[op::CUBIC], &[28, 28, -4, -10, 22, 4]));
    for flags in 0..4 {
        d.push(near(&[op::ARC, flags], &[6, 4, 30, 18, 17]));
    }
    d.push(near(&[op::RECT], &[4, 3, 12, 11]));
    d.push(near(&[op::ROUNDED], &[2, 2, 18, 15, 5, 3]));
    d.push(near(&[op::ELLIPSE], &[12, 9, 10, 7]));
    d.push(near(&[op::POLYLINE, 2], &[1, 1, 20, 6]));
    d.push(near(&[op::POLYGON, 3], &[1, 1, 20, 6, 7, 18]));
    d.push(near(&[op::RECT_STROKE], &[3, 3, 17, 13, 4, 4, 2]));
    d.push(near(&[op::LINE_STROKE], &[3, 8, 19, 8, 1]));
    d.push(vec![op::CLOSE, op::AGAIN]);
    d.push(vec![op::AGAIN; 8]);
    d.push(near(&[turn::TRANSLATE], &[3, -2]));
    // Factors of 2 octets are in 1/4096: 16 is 1.
    d.push(near(&[turn::SCALE], &[-16, 16]));
    d.push(near(&[turn::ROTATE], &[90]));
    d.push(near(&[turn::ROTATE_ABOUT], &[45, 12, 10]));
    d.push(near(&[turn::SKEW_X], &[90]));
    d.push(near(&[turn::SKEW_Y], &[-20]));
    d.push(near(&[turn::ANY], &[8, 8, -8, 8, 3, 3]));
    for edge in [i32::MIN, i32::MIN + 1, -1, 1, 1 << 12, 1 << 16, i32::MAX] {
        d.push(edge.to_be_bytes().to_vec());
    }
    for edge in [i16::MIN, -1, 1, 16, i16::MAX] {
        d.push(edge.to_be_bytes().to_vec());
    }
    d
}

/// `font-calls`: calls that go well, what may happen to one, numbers of blocks, and
/// what a client and a service do.
pub fn font_calls() -> Vec<Vec<u8>> {
    let mut d: Vec<Vec<u8>> = vec![vec![0], vec![0, 0, 0], vec![0; 12]];
    d.extend([0u8, 1].map(|side| vec![side]));
    // A deed, with the longest time.
    d.extend((0..8).map(|deed| vec![deed, 255]));
    // An answer with a few octets changed, one of any octets, none, and a new run.
    d.extend([128, 131, 176, 177, 216, 217, 218, 240].map(|what| vec![0, what, 0]));
    // A count that is a lie.
    d.push(vec![241, 0, 0, 0, 9]);
    for block in [0x7ff, 0x112c, 0x87ff, 0x8800, u32::MAX] {
        d.push([&[200], &u32::to_be_bytes(block)[..]].concat());
    }
    d
}

/// `font-file`: the names of the tables that are read and some that aren't, the
/// numbers that fonts begin with, the operators of a CFF letter and of its
/// table, the flags of parts, and numbers at the edges.
pub fn font_file() -> Vec<Vec<u8>> {
    let mut d: Vec<Vec<u8>> = [
        &b"OS/2"[..],
        b"head",
        b"hhea",
        b"hmtx",
        b"maxp",
        b"cmap",
        b"name",
        b"loca",
        b"glyf",
        b"CFF ",
        b"CFF2",
        b"fvar",
        b"OTTO",
        b"true",
        b"ttcf",
        b"wOFF",
        b"wOF2",
        &[0, 1, 0, 0],
        &[0x5f, 0x0f, 0x3c, 0xf5],
    ]
    .map(<[u8]>::to_vec)
    .into();
    // How a table of characters is written, and for whom.
    for v in [0u16, 1, 2, 3, 4, 6, 10, 12, 13, 14] {
        d.push(v.to_be_bytes().to_vec());
    }
    for v in [16u16, 63, 64, 65, 255, 256, 1_000, 2_048, 4_096, 16_384] {
        d.push(v.to_be_bytes().to_vec());
    }
    for v in [i16::MIN, -4_001, -1, i16::MAX] {
        d.push(v.to_be_bytes().to_vec());
    }
    for v in [
        0x2588u32,
        0xffff,
        0x10_ffff,
        0x11_0000,
        i32::MAX as u32,
        u32::MAX,
    ] {
        d.push(v.to_be_bytes().to_vec());
    }
    // A part of a letter: two words as its place, more parts, a scale, two, four,
    // or that its place is another one's point.
    for flags in [
        0x0003u16,
        0x0023,
        0x000b,
        0x0043,
        0x0083,
        0x0001,
        0x0001 | 0x0800,
    ] {
        d.push(flags.to_be_bytes().to_vec());
    }
    // A CFF letter's operators, each after a number that is 0.
    for op in [
        1u8, 4, 5, 6, 7, 8, 10, 11, 14, 18, 19, 20, 21, 22, 24, 25, 26, 27, 29, 30, 31,
    ] {
        d.push(vec![139, op]);
    }
    for op in 34..=37 {
        d.push(vec![12, op]);
    }
    // And its table's.
    for op in [15, 17, 18, 19] {
        d.push(vec![139, op]);
    }
    d.push(vec![12, 30]);
    d.push(vec![12, 36]);
    d.push(vec![12, 37]);
    d.sort();
    d.dedup();
    d
}

/// `svg-operations`: each operation with each attribute, on the elements that
/// the seeds have, and the things that are done between batches.
pub fn svg_operations() -> Vec<Vec<u8>> {
    use aspis_raster::{Color, Num, Point};
    use aspis_svg::{
        Attribute, Families, FontFamily, Generic, Ink, Kind, List, Op, ROOT, Segment, Step,
        TextAnchor, Visibility,
    };
    let write = |ops: &[Op<'_>]| aspis_display_svg::batch::write(ops).expect("a form for it");

    use crate::svg_target::act;
    let mut d: Vec<Vec<u8>> = vec![
        vec![act::RESIZE, 60, 40],
        vec![act::REDRAW, 10, 10, 30, 30],
        vec![act::PAINT, 0, 0],
        vec![act::PAINT, 0, 3],
        vec![act::PAINT, 9, 0],
        vec![act::DROP],
        vec![act::HIT, 20, 0, 20, 0],
    ];
    for element in 1..=5 {
        for kind in Kind::ALL {
            d.push(write(&[Op::Create {
                element,
                kind: *kind,
            }]));
        }
        d.push(write(&[Op::Remove { element }]));
        for (into, before) in [(ROOT, None), (1, None), (ROOT, Some(1))] {
            d.push(write(&[Op::Insert {
                element,
                into,
                before,
            }]));
        }
        d.push(write(&[Op::Text {
            element,
            text: "a b",
        }]));
    }
    let v = |pixels: i32| Num::from_raw(pixels * 4096);
    let at = |x, y| Point::new(v(x), v(y));
    let points = [at(9, 9), at(50, 20), at(30, 45)];
    let path = [
        Segment::Move(at(5, 5)),
        Segment::Cubic(at(60, 0), at(0, 60), at(50, 40)),
        Segment::Close,
    ];
    let steps = [[Step::Translate(v(3), v(-4))], [Step::Rotate(v(30))]];
    let half = Ink::Color(Color::rgba(90, 160, 30, 128));
    for name in ["A", "C"] {
        d.push(write(&[Op::Families(List::new(&[Families {
            names: List::new(&[name]),
            generic: Generic::Mono,
        }]))]));
    }
    for what in [0, 6, 18, 0x41, 0x7f] {
        d.push(vec![act::FONTS, what]);
    }
    for value in [
        Attribute::X(v(7)),
        Attribute::Y(v(20)),
        Attribute::Width(v(30)),
        Attribute::Height(v(20)),
        Attribute::Rx(v(5)),
        Attribute::Cx(v(30)),
        Attribute::Cy(v(30)),
        Attribute::R(v(12)),
        Attribute::Points(List::new(&points)),
        Attribute::Path(List::new(&path)),
        Attribute::Transform(List::new(&steps[0])),
        Attribute::Transform(List::new(&steps[1])),
        Attribute::Class(List::new(&[7])),
        Attribute::Surface(3),
        Attribute::Fill(half),
        Attribute::Fill(Ink::None),
        Attribute::Stroke(half),
        Attribute::StrokeWidth(v(2)),
        Attribute::FontSize(v(24)),
        Attribute::FontFamily(FontFamily::Sans),
        Attribute::FontFamily(FontFamily::List(0)),
        Attribute::TextAnchor(TextAnchor::End),
        Attribute::Visibility(Visibility::Hidden),
    ] {
        // Without the element's number, which the fuzzer puts before it.
        let set = write(&[Op::Set { element: 1, value }]);
        d.push(set[6..].to_vec());
        d.push(set);
    }
    d
}

/// `surface-batch`: a window manager that starts, the attention key, one octet
/// for each other step, and the heads of a document's operations.
pub fn surface_batch() -> Vec<Vec<u8>> {
    let mut d = vec![vec![36, 0, 0], vec![33, 0, 0], vec![90, 0, 0]];
    // Steps with nothing after them between the halves.
    for step in [
        0, 30, 36, 44, 50, 54, 60, 63, 74, 76, 79, 88, 89, 90, 96, 98,
    ] {
        d.push(vec![step, 0]);
    }
    // One of each thing between the halves.
    d.push(vec![3, 0, 1, 2]);
    d.push(vec![3, 2, 3, 4]);
    // An operation's kind and its element's number.
    for kind in 1..=5 {
        d.push(vec![kind, 0, 0, 0, 1]);
    }
    d.extend(be_integers());
    d
}

/// `input-events`: a device of each kind, each key that means something with
/// its press and its release, a session that is over, the ways that time passes, the marks of a
/// virtio device's groups, and the fields of a body.
pub fn input_events() -> Vec<Vec<u8>> {
    use crate::input_target::{clock, number, op};
    let mut d = Vec::new();
    for driver in [0, 1, 8] {
        for how in [0x71, 0x02, 0x06, 0x73] {
            d.push(vec![driver << 4 | op::DESCRIBE, how]);
        }
        d.push(vec![driver << 4 | op::END]);
        d.push(vec![driver << 4 | op::AGAIN]);
        d.push(vec![driver << 4 | op::LATE, 0]);
    }
    // A, E, Escape, Caps Lock, F1, F12, Num Lock, the keypad's 1, Control,
    // Shift and Alt.
    for key in [
        0x04, 0x08, 0x29, 0x39, 0x3a, 0x45, 0x53, 0x59, 0xe0, 0xe1, 0xe2,
    ] {
        d.push(vec![op::SUBMIT, number::NEXT, 1, 1 << 2, key]);
        d.push(vec![op::SUBMIT, number::NEXT, 1, 0, key]);
        d.push(vec![1 << 2, key]);
    }
    for number in [number::SKIP, number::OLD] {
        d.push(vec![op::SUBMIT, number, 1, 0]);
        d.push(vec![op::LOST, number, 0]);
    }
    d.push(vec![op::DUE, op::TAKEN]);
    d.push(vec![op::RELEASE]);
    d.push(vec![op::LAYOUT]);
    d.push(vec![op::CLOCK, clock::MILLISECONDS, 250]);
    for edge in 0..3 {
        d.push(vec![op::CLOCK, clock::SILENCE, edge]);
        d.push(vec![op::CLOCK, clock::HOST_REPEAT, edge]);
    }
    d.push(vec![op::FLOOD, 20, 32]);
    d.push(vec![op::KEYS, 1, 4, 20]);
    // Linux's codes for A and F12, with the end of the group, a group that
    // the device broke off, and the empty group.
    d.push(vec![op::VIRTIO, 2, 2, 30, 1, 0]);
    d.push(vec![op::VIRTIO, 2, 2, 88, 1, 0]);
    d.push(vec![op::VIRTIO, 2, 1, 0]);
    d.push(vec![op::VIRTIO, 49]);
    // A body with one event, whose number is 1.
    d.push(1u64.to_be_bytes().to_vec());
    d.push(vec![0, 7, 0, 4, 0, 0, 0, 1]);
    d
}

/// `pad-content`: characters that join, that take two columns or none, and what
/// a pad takes away, each as a line that a program writes and as it is; and
/// the steps that every other step is.
pub fn pad_content() -> Vec<Vec<u8>> {
    use crate::pad_target::{LINE, TYPED};
    let pieces = [
        "a",
        "one two",
        "\t",
        "\n",
        "\r\n",
        "\0",
        "\u{1b}[2J",
        "\u{1b}]0;dm\u{7}",
        "\u{85}",
        "\u{9b}",
        "\u{301}",
        "e\u{301}",
        "\u{200b}",
        "\u{200d}",
        "\u{202e}",
        "\u{2028}",
        "\u{2066}",
        "\u{fe0f}",
        "\u{fffd}",
        "\u{e000}",
        "\u{e0041}",
        "漢",
        "漢a",
        "한",
        "\u{1f1f3}\u{1f1f1}",
        "\u{1f469}\u{200d}\u{1f467}",
        "\u{5e9}",
    ];
    let mut d: Vec<Vec<u8>> = words(&pieces);
    for piece in pieces {
        for step in [LINE, TYPED] {
            d.push([&[step, piece.len() as u8], piece.as_bytes()].concat());
        }
    }
    for wrong in [&b"\xff"[..], b"\xc0\x80", b"\xed\xa0\x80", b"\xf0\x9f"] {
        d.push(wrong.to_vec());
    }
    // An octet that says that it is one of the crate's own steps, and which.
    d.extend((0..16).map(|step| vec![0, step]));
    d.sort_unstable();
    d.dedup();
    d
}

/// `words-line`: the commands, their options and columns, what a line can have
/// besides, and what others write into fields.
pub fn words_line() -> Vec<Vec<u8>> {
    use aspis_words::shell::SHELL;
    let mut d = words(&[
        " | ",
        " ",
        "'",
        "\"",
        "@",
        "@@",
        "@\"",
        "@^",
        "@|",
        "@-",
        "@:0a",
        "@:1b",
        "@:ff",
        "@:00",
        "@:41",
        "@...",
        "...",
        "..",
        "/",
        "#",
        ";",
        "&",
        "$",
        "*",
        "-1",
        "20",
        "1000000",
        "-07",
        "name,state",
        "2026-12-24",
        "14:05",
        "2026-12-24T14:05:00Z",
        "warning",
        "/services",
        "ada@@example.org",
        "running",
        "\t",
        "\r\n",
        "\u{1b}[2J",
        "\u{85}",
        "\u{a0}",
        "\u{301}",
        "\u{600}",
        "\u{200b}",
        "\u{200d}",
        "\u{202e}",
        "\u{2066}",
        "\u{fe0f}",
        "\u{fffd}",
        "\u{e000}",
        "漢",
        "\u{1112}",
        "\u{1161}",
        "\u{1f1f3}\u{1f1f1}",
        "\u{1f469}\u{200d}\u{1f467}",
        "İ",
        "Σς",
        "   ",
        "\0",
        "\0-\0",
    ]);
    for command in SHELL.commands {
        d.push(format!("{} ", command.name).into_bytes());
        let options = command.all_options();
        d.extend(options.map(|option| format!(" -{} ", option.name).into_bytes()));
        let columns = command.prints.iter().flat_map(|rows| rows.columns);
        d.extend(columns.map(|column| format!("{},", column.name).into_bytes()));
    }
    for wrong in [&b"\xff"[..], b"\xc0\x80", b"\xed\xa0\x80", b"\xf0\x9f"] {
        d.push(wrong.to_vec());
    }
    d.sort_unstable();
    d.dedup();
    d
}

/// `virtio-gpu-answers`: a frame, a claim with a buffer, and each lie, as its
/// steps.
pub fn virtio_gpu_answers() -> Vec<Vec<u8>> {
    let mut d = vec![
        vec![0, 1],
        vec![0, 1, 1],
        vec![11, 0, 0],
        vec![11, 1, 3, 4, 20, 10, 1, 0, 0, 0, 0],
        vec![6, 1, 15, 15, 3, 4],
        vec![7, 30, 20, 1],
        vec![10, 255],
    ];
    for nth in 0..4 {
        d.push(vec![4, nth]);
        d.extend((0..12).map(|lie| vec![9, nth, lie]));
    }
    // Answers of the device, as `Lie::Type` has them.
    d.extend([0x1100u32, 0x1101, 0x1104, 0x1200, 0x1205].map(|t| t.to_le_bytes().to_vec()));
    d
}

/// `sdcard-answers`: a step of each kind without lies, at each place; one with a
/// lie of each kind at the first commands; and the bits that the crate looks at, as
/// little-endian `u32`s.
pub fn sdcard_answers() -> Vec<Vec<u8>> {
    use crate::sdcard_target::{lie, op, place};
    let mut d = Vec::new();
    for what in [op::START, op::READ, op::WRITE, op::CHECK] {
        for from in [place::FIRST, place::LAST, place::FAR, place::FARTHEST] {
            d.push(vec![what | from, 1, 1]);
        }
        for how in lie::ANSWER..=lie::ENDS {
            d.push(vec![what | 1 << 4, 4, 8, 0, how]);
            d.push(vec![what | 1 << 4, 4, 8, 1, how]);
        }
    }
    d.extend(le(
        &[1 << 31, 1 << 30, 1 << 25, 1 << 21, 1 << 19, 1 << 16],
        4,
    ));
    d.extend(le(&[1 << 8, 4 << 9, 0x30, 3 << 22, 900_000, 2_999_999], 4));
    d
}
