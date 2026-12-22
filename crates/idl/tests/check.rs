// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The checker's rules, one case or more each, table-driven
//! (docs/design/call-language.md, "The IDL"; the C07 plan's checker
//! list). Every negative case names the diagnostic code it must give.

mod common;

use idl::{Code, layout};

/// An interface `org.example.t`, version 1.1, around `body`.
fn iface(body: &str) -> String {
    format!(
        "edition 2026;\n[id(org.example.t), object_id(reserved(1)), version(1.1)]\ninterface t {{\n{body}\n}}\n"
    )
}

/// The same, with other header attributes.
fn iface_with(header: &str, body: &str) -> String {
    format!("edition 2026;\n[{header}]\ninterface t {{\n{body}\n}}\n")
}

fn codes(src: &str) -> Vec<Code> {
    match common::check(src.as_bytes()) {
        Ok(_) => Vec::new(),
        Err(d) => d.into_iter().map(|d| d.code).collect(),
    }
}

#[track_caller]
fn refused(src: &str, code: Code) {
    let got = codes(src);
    assert!(
        got.contains(&code),
        "expected {code:?}, got {got:?} for:\n{src}"
    );
}

#[track_caller]
fn accepted(src: &str) -> idl::Checked {
    match common::check(src.as_bytes()) {
        Ok(c) => c,
        Err(d) => panic!("refused:\n{src}\n{d:#?}"),
    }
}

#[test]
fn a_minimal_interface_passes() {
    accepted(&iface(""));
    accepted(&iface("@1 m(a: u8) -> u8;"));
}

#[test]
fn header() {
    let body = "";
    refused(
        &iface_with("object_id(reserved(1)), version(1.0)", body),
        Code::Header,
    );
    refused(
        &iface_with("id(org.example.t), object_id(reserved(1))", body),
        Code::Header,
    );
    refused(
        &iface_with("id(org.example.t), version(1.0)", body),
        Code::Header,
    );
    refused(
        &iface_with(
            "id(org.example.u), object_id(reserved(1)), version(1.0)",
            body,
        ),
        Code::Header,
    );
    refused(
        &iface_with("id(t), object_id(reserved(1)), version(1.0)", body),
        Code::Attribute,
    );
    // reserved(n) takes an interface number, 0x0001 to 0x0fff, of ADR
    // 0070's well-known table (rule 5); so n is below 2^16.
    let object_id = |id: &str| {
        iface_with(
            &format!("id(org.example.t), object_id({id}), version(1.0)"),
            body,
        )
    };
    for n in [
        "-1",
        "0",
        "0x1000",
        "0x8000",
        "0xffff",
        "65536",
        "0x10000000000000000",
    ] {
        refused(&object_id(&format!("reserved({n})")), Code::Header);
    }
    for n in ["1", "0x0fff", "0x0122"] {
        accepted(&object_id(&format!("reserved({n})")));
    }
    // An ID in its text form (ADR 0070, rule 2): a minted interface ID
    // passes. A well-known number is written reserved(n); the authority is
    // a version 8 UUID; the version is 1; the class is interface.
    let auth = "0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90";
    accepted(&object_id(&format!(
        "{auth}-0000000000010000-01-0006-0102030405"
    )));
    for id in [
        format!("{auth}-000000000000ffff-01-0006-0102030405"),
        "ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000000201-01-0006-0000000000".into(),
        "00000000-0000-0000-0000-000000000000-0000000000010000-01-0006-0102030405".into(),
        "0e8a3c1f-5b7d-4e2a-9c4f-6d1b3a5e7c90-0000000000010000-01-0006-0102030405".into(),
        "0e8a3c1f-5b7d-8e2a-5c4f-6d1b3a5e7c90-0000000000010000-01-0006-0102030405".into(),
        "0e8a3c1f-5b7d-8e2a-dc4f-6d1b3a5e7c90-0000000000010000-01-0006-0102030405".into(),
        format!("{auth}-0000000000010000-02-0006-0102030405"),
        format!("{auth}-0000000000010000-01-0007-0102030405"),
        format!("{auth}-0000000000010000-01-0000-0102030405"),
    ] {
        refused(&object_id(&id), Code::Header);
    }
    refused(
        &iface("[type(org.example.thing)] object widget { a: u8 }"),
        Code::Header,
    );
    refused(&iface("object widget { a: u8 }"), Code::Header);
    // The interfaces the kernel calls are [local], never [kernel].
    let pager = |h: &str| {
        format!(
            "edition 2026;\n[id(aspis.kernel.pager), object_id(reserved(9)), version(1.0){h}]\ninterface pager {{}}\n"
        )
    };
    refused(&pager(", kernel"), Code::Header);
    refused(&pager(""), Code::Header);
    accepted(&pager(", local"));
}

#[test]
fn numbers() {
    refused(&iface("@65280 m();"), Code::Number);
    refused(&iface("@1 m();\n@1 n();"), Code::Number);
    refused(&iface("reserved @1;\n@1 m();"), Code::Number);
    refused(&iface("union u { @1 a: u8, @1 b: u16 }"), Code::Number);
    refused(&iface("union u { @1 a: u8, reserved @1 }"), Code::Number);
    refused(&iface("enum e: u8 { a = 256 }"), Code::Number);
    refused(&iface("enum e: u8 { a = -1 }"), Code::Number);
    refused(&iface("enum e: u8 { a = 1, reserved 1 }"), Code::Number);
    refused(&iface("flags f: u8 { a = 3 }"), Code::Number);
    refused(&iface("flags f: u8 { a = 0 }"), Code::Number);
    refused(&iface("error e = 0;"), Code::Number);
    refused(&iface("error e = 65536;"), Code::Number);
    refused(&iface("error e = 1;\nerror f = 1;"), Code::Number);
    refused(&iface("const c: u8 = 300;"), Code::Number);
    refused(&iface("const c: i8 = -129;"), Code::Number);
    refused(&iface("const c: u64 = 0x10000000000000000;"), Code::Number);
    refused(&iface("struct s { @2 a: u8 }"), Code::Number);
    accepted(&iface(
        "struct s { @1 a: u8, b: u8, @3 c: u8 }\n@65279 m();\nflags f: u64 { a = 0x8000000000000000 }",
    ));
}

#[test]
fn names() {
    refused(
        &iface("struct s { a: u8 }\nunion s { @1 a: u8 }"),
        Code::Duplicate,
    );
    refused(
        &iface("struct foo_1 { a: u8 }\nstruct foo1 { a: u8 }"),
        Code::Duplicate,
    );
    refused(&iface("error e_2 = 1;\nerror e2 = 2;"), Code::Duplicate);
    refused(&iface("struct s { a: u8, a: u16 }"), Code::Duplicate);
    refused(
        &iface("union u { @1 a_1: u8, @2 a1: u16 }"),
        Code::Duplicate,
    );
    refused(&iface("enum e: u8 { v_2 = 1, v2 = 2 }"), Code::Duplicate);
    refused(&iface("@1 m();\n@2 m();"), Code::Duplicate);
    refused(
        &iface("const c: u8 = 1;\nconst c: u8 = 2;"),
        Code::Duplicate,
    );
    refused(&iface("@1 m(a: u8, a: u8);"), Code::Duplicate);
    refused(
        "edition 2026;\nuse org.example.base/1.0.{point};\n[id(org.example.t), object_id(reserved(1)), version(1.0)]\ninterface t { struct point { a: u8 } }\n",
        Code::Duplicate,
    );
    // A struct, an error and a method may share a name: their Rust names
    // live apart.
    accepted(&iface(
        "struct thing { a: u8 }\nerror thing = 1;\n@1 thing();",
    ));
    // Helper words are ordinary member names.
    accepted(&iface(
        "struct s { tail: u8, opt: u8, unknown: u8, unknown_tag: u8 }\nunion u { @1 unknown: u8 }",
    ));
}

#[test]
fn attributes() {
    refused(&iface("[frozen] struct s { a: u8 }"), Code::Attribute);
    refused(&iface("[closed] error e = 1;"), Code::Attribute);
    refused(
        &iface("[closed, closed] struct s { a: u8 }"),
        Code::Attribute,
    );
    refused(&iface("[since(1)] struct s { a: u8 }"), Code::Attribute);
    refused(&iface("[closed(1)] struct s { a: u8 }"), Code::Attribute);
    refused(&iface("[retry(soon)] error e = 1;"), Code::Attribute);
    refused(&iface("[requires(read)] @1 m();"), Code::Attribute);
    refused(&iface("[static] @1 m();"), Code::Attribute);
    refused(&iface("[oneway] @1 m();"), Code::Attribute);
    refused(
        &iface_with(
            "id(org.example.t), object_id(reserved(1)), version(1.0), local",
            "[oneway] @1 m() -> u8;",
        ),
        Code::Attribute,
    );
    refused(
        &iface_with(
            "id(org.example.t), object_id(reserved(1)), version(1.0), local",
            "error e = 1;\n[oneway] @1 m() error(e);",
        ),
        Code::Attribute,
    );
    refused(&iface("[lossy] @1 m();"), Code::Attribute);
    refused(
        &iface("struct i { a: u8 }\n[lossy, coalescing] @1 m(after: u64?) -> stream<i>;"),
        Code::Attribute,
    );
    refused(
        &iface("struct s { [format(json)] a: u32 }"),
        Code::Attribute,
    );
    refused(
        &iface("struct s { [format(xml)] a: string<8> }"),
        Code::Attribute,
    );
    refused(&iface("struct s { [closed] a: u8 }"), Code::Attribute);
    refused(&iface("[group(g, g)] @1 m();"), Code::Attribute);
    refused(
        &iface_with(
            "id(org.example.t), object_id(reserved(1)), version(1.0), groups(g, g)",
            "[group(g)] @1 m();",
        ),
        Code::Attribute,
    );
    accepted(&iface_with(
        "id(org.example.t), object_id(reserved(1)), version(1.0), local",
        "[oneway] @1 m(a: u8);",
    ));
    accepted(&iface_with(
        "id(aspis.kernel.t), object_id(reserved(1)), version(1.0), kernel",
        "[requires(read, write), readonly] @1 m(s: slot<aspis.kernel.eventcount/1, read>);\n[static] @2 n();",
    ));
}

#[test]
fn since() {
    refused(&iface("[since(2.0)] struct s { a: u8 }"), Code::Since);
    refused(&iface("[since(1.2)] struct s { a: u8 }"), Code::Since);
    refused(&iface("[deprecated(1.2)] struct s { a: u8 }"), Code::Since);
    refused(
        &iface("struct s { a: u8, [since(1.1)] b: u8 }"),
        Code::Since,
    );
    refused(
        &iface("struct s { [since(1.1)] a: u8?, b: u8 }"),
        Code::Since,
    );
    refused(
        &iface("[closed] struct s { a: u8, [since(1.1)] b: u8? }"),
        Code::Since,
    );
    refused(
        &iface("[closed] enum e: u8 { a = 1, [since(1.1)] b = 2 }"),
        Code::Since,
    );
    refused(
        &iface("[closed] union u { @1 a: u8, [since(1.1)] @2 b: u8 }"),
        Code::Since,
    );
    refused(
        &iface("[since(1.1), deprecated(1.0)] struct s { a: u8 }"),
        Code::Since,
    );
    refused(
        &iface("[since(1.1)] struct s { [since(1.0)] a: u8 }"),
        Code::Since,
    );
    refused(
        &iface("[since(1.1)] struct s { a: u8 }\n@1 m(x: s);"),
        Code::Since,
    );
    refused(
        &iface("[since(1.1)] const n: u32 = 4;\nstruct s { a: string<n> }"),
        Code::Since,
    );
    refused(&iface("@1 m(a: u8, [since(1.1)] b: u8);"), Code::Since);
    // An error list may name a newer error: projection drops it.
    accepted(&iface("[since(1.1)] error e = 1;\n@1 m() error(e);"));
    accepted(&iface(
        "struct s { a: u8, [since(1.1)] b: u8? }\n[since(1.1)] enum e: u8 { a = 1 }\nenum f: u8 { a = 1, [since(1.1)] b = 2 }",
    ));
}

/// The plan critic's case: a struct new in 1.1 may have required fields and
/// a capability, since its fields aren't newer than it is.
#[test]
fn a_new_struct_takes_required_fields_and_a_capability() {
    let c = accepted(&iface(
        "[since(1.1)] struct later { a: u8, b: cap<org.example.base/1> }\n[since(1.1)] @1 m(x: later) -> later;",
    ));
    assert_eq!(c.layout.methods[0].request.caps, 1);
    assert_eq!(c.layout.methods[0].reply.unwrap().caps, 1);
    // But a field added to it later may hold none.
    refused(
        &iface_with(
            "id(org.example.t), object_id(reserved(1)), version(1.2)",
            "[since(1.1)] struct later { a: u8, [since(1.2)] b: cap<org.example.base/1>? }",
        ),
        Code::Capability,
    );
}

#[test]
fn types() {
    refused(&iface("struct s { a: nothing }"), Code::Reference);
    refused(
        &iface("[type(org.example.w)] object w { a: u8 }\nstruct s { a: w }"),
        Code::Reference,
    );
    refused(
        &iface("const c: u8 = 1;\nstruct s { a: c }"),
        Code::Reference,
    );
    refused(
        &iface("struct s { a: org.example.base/1.point }"),
        Code::Reference,
    );
    refused(&iface("struct s { a: s? }"), Code::Type);
    refused(
        &iface("struct s { a: seq<r, 2> }\nunion r { @1 x: s }"),
        Code::Type,
    );
    refused(&iface("alias a = b;\nalias b = a;"), Code::Type);
    refused(&iface("struct s { a: string<0> }"), Code::Type);
    refused(&iface("struct s { a: string<4294967296> }"), Code::Type);
    refused(&iface("struct s { a: array<u8, 65536> }"), Code::Type);
    refused(&iface("struct s { a: bytes<missing> }"), Code::Reference);
    refused(
        &iface("const n: i8 = -1;\nstruct s { a: bytes<n> }"),
        Code::Type,
    );
    refused(
        &iface("struct o { a: u8 }\n[closed] struct s { a: o }"),
        Code::Type,
    );
    refused(
        &iface("union o { @1 a: u8 }\n[closed] union s { @1 a: seq<o, 2> }"),
        Code::Type,
    );
    refused(&iface("alias a = u8?;"), Code::Type);
    refused(&iface("enum e: u64 { a = 1 }"), Code::Type);
    refused(&iface("[closed] union u {}"), Code::Type);
    // A closed enum needs a value, as a closed union needs an arm: a
    // reserved value is none. An open one may have none yet, and closed
    // flags with no bits have one value, the empty set.
    refused(&iface("[closed] enum e: u8 {}"), Code::Type);
    refused(&iface("[closed] enum e: u8 { reserved 1 }"), Code::Type);
    accepted(&iface("[closed] enum e: u8 { reserved 1, a = 2 }"));
    accepted(&iface("enum e: u8 { reserved 1 }\n@1 m(x: e) -> e;"));
    accepted(&iface(
        "[closed] flags f: u8 { reserved 1 }\n@1 m(x: f) -> f;",
    ));
    accepted(&iface("[closed] flags f: u16 {}"));
    refused(
        &iface("[type(org.example.w)] object w { a: f64 }"),
        Code::Type,
    );
    refused(
        &iface("[type(org.example.w)] object w { a: bytes<4> }"),
        Code::Type,
    );
    // Open enums and flags may sit in a closed type.
    accepted(&iface(
        "enum e: u8 { a = 1 }\nflags f: u16 { a = 1 }\n[closed] struct s { a: e, b: f, c: array<s2, 2> }\n[closed] struct s2 { x: u8 }",
    ));
}

#[test]
fn capabilities() {
    refused(
        &iface("struct s { a: seq<cap<org.example.base/1>, 2> }"),
        Code::Capability,
    );
    refused(
        &iface("struct c { x: cap<org.example.base/1> }\nstruct s { a: array<c, 2> }"),
        Code::Capability,
    );
    refused(
        &iface("error e = 1 { c: cap<org.example.base/1> };"),
        Code::Capability,
    );
    refused(
        &iface("struct s { a: u8, [since(1.1)] c: cap<org.example.base/1>? }"),
        Code::Capability,
    );
    refused(
        &iface("union u { @1 a: u8, [since(1.1)] @2 c: cap<org.example.base/1> }"),
        Code::Capability,
    );
    let cap = "cap<org.example.base/1>";
    refused(
        &iface(&format!("@1 m(a: {cap}, b: {cap}, c: {cap}, d: {cap}?);")),
        Code::Capability,
    );
    refused(
        &iface(&format!(
            "@1 m() -> (a: {cap}, b: {cap}, c: {cap}, d: {cap}?);"
        )),
        Code::Capability,
    );
    refused(
        &iface(&format!(
            "union u {{ @1 a: {cap}, @2 b: u8 }}\n@1 m(a: {cap}, b: {cap}, c: {cap}, d: u);"
        )),
        Code::Capability,
    );
    // A body that may spill carries at most 2.
    refused(
        &iface(&format!(
            "@1 m(a: {cap}, b: {cap}, c: {cap}, d: bytes<1024>);"
        )),
        Code::Capability,
    );
    accepted(&iface(&format!(
        "@1 m(a: {cap}, b: {cap}, d: bytes<1024>);"
    )));
    refused(
        &iface("@1 m(a: cap<org.example.base/1, read>);"),
        Code::Capability,
    );
    refused(
        &iface("@1 m(a: cap<aspis.kernel.eventcount/1, read, immutable>);"),
        Code::Capability,
    );
    refused(
        &iface("@1 m(a: cap<aspis.kernel.memory/1, read, read>);"),
        Code::Capability,
    );
    refused(
        &iface("@1 m(a: slot<aspis.kernel.eventcount/1, read>);"),
        Code::Capability,
    );
    refused(
        &iface(&format!(
            "struct i {{ c: {cap}? }}\n@1 m(after: u64?) -> stream<i>;"
        )),
        Code::Capability,
    );
    // A session whose interface the call names counts as any capability
    // does, and takes no element, error or stream item either.
    let c = accepted(&iface(
        "@1 m(i: id) -> (s: cap<session>, t: cap<session>?, u: cap<session>);",
    ));
    let m = &c.layout.methods[0];
    assert_eq!((m.request.caps, m.reply.unwrap().caps), (0, 3));
    assert!(!m.local);
    for bad in [
        "@1 m() -> (a: cap<session>, b: cap<session>, c: cap<session>, d: cap<session>);",
        "struct s { a: seq<cap<session>, 2> }",
        "error e = 1 { c: cap<session> };",
        "struct i { c: cap<session> }\n@1 m(after: u64?) -> stream<i>;",
        "struct s { a: u8, [since(1.1)] c: cap<session>? }",
    ] {
        refused(&iface(bad), Code::Capability);
    }
    refused(
        &iface_with(
            "id(aspis.kernel.t), object_id(reserved(1)), version(1.0), kernel",
            "@1 m(a: cap<session>);",
        ),
        Code::Capability,
    );
    // A [kernel] interface skips the spill rule: its slots are words.
    accepted(&iface_with(
        "id(aspis.kernel.t), object_id(reserved(1)), version(1.0), kernel",
        "@1 m(a: slot<aspis.kernel.memory/1, read>, b: slot<aspis.kernel.memory/1, read>, c: slot<aspis.kernel.memory/1, read>, d: bytes<512>);",
    ));
}

/// An interface `aspis.kernel.t`, `[kernel]`, around `body`.
fn kernel(body: &str) -> String {
    iface_with(
        "id(aspis.kernel.t), object_id(reserved(1)), version(1.0), kernel",
        body,
    )
}

/// References to the kernel's objects are checked against ADR 0070's
/// table, with no file loaded (docs/design/call-language.md,
/// "Capability types").
#[test]
fn kernel_object_references() {
    // Every bound kernel object, at major 1, with no `use` line.
    accepted(&iface(
        "@1 m(a: cap<aspis.kernel.log_ring/1, read>, b: cap<aspis.kernel.job_memory/1>);",
    ));
    accepted(&kernel(
        "@1 m(a: slot<aspis.kernel.its_device/1>, b: slot<aspis.kernel.boot_framebuffer/1, read>);",
    ));
    // A name the table doesn't bind, and a major other than 1.
    refused(
        &iface("@1 m(a: cap<aspis.kernel.nope/1, read>);"),
        Code::Reference,
    );
    refused(
        &kernel("@1 m(a: slot<aspis.kernel.thread/2>);"),
        Code::Reference,
    );
    // The clock names no object.
    refused(
        &kernel("@1 m(a: slot<aspis.kernel.clock/1>);"),
        Code::Capability,
    );
    refused(
        &iface("@1 m(a: cap<aspis.kernel.clock/1>);"),
        Code::Capability,
    );
    // A [kernel] interface takes slots, never capabilities.
    refused(
        &kernel("@1 m(a: cap<aspis.kernel.eventcount/1, read>);"),
        Code::Capability,
    );
    // A transferred endpoint is a session, cap<I/M>, anywhere.
    refused(
        &iface("@1 m(a: cap<aspis.kernel.endpoint/1, write>);"),
        Code::Capability,
    );
    accepted(&kernel("@1 m(a: slot<aspis.kernel.endpoint/1, write>);"));
}

/// The `[kernel]` ABI's shape rules (kernel specification, "The private
/// ABI").
#[test]
fn kernel_abi_shapes() {
    // Imports, and closed enums, have no place in the private ABI.
    refused(
        &format!(
            "edition 2026;\nuse org.example.base/1.0.{{point}};\n{}",
            kernel("").trim_start_matches("edition 2026;\n")
        ),
        Code::Import,
    );
    refused(&kernel("[closed] enum e: u8 { a = 0 }"), Code::Type);
    // [static] names no object, so it requires no right.
    refused(&kernel("[static, requires(read)] @1 m();"), Code::Attribute);
    accepted(&kernel("[static] @1 m(a: u64) -> u64;"));
    // Optionals: a deadline, a slot, or `after` on a stream.
    accepted(&kernel("@1 m(deadline: u64?) -> u64;"));
    accepted(&kernel("@1 m(a: slot<aspis.kernel.memory/1>?);"));
    refused(&kernel("@1 m(limit: u64?);"), Code::Type);
    refused(&kernel("@1 m(deadline: u32?);"), Code::Type);
    // A kernel stream, with `after: u64?`.
    accepted(&kernel(
        "[closed] struct r { a: u64, t: string<64> }\n[lossy] @1 read(after: u64?) -> stream<r>;",
    ));
    // Small structs flatten into words; at most one other value each way
    // travels in the IPC buffer.
    accepted(&kernel(
        "[closed] struct p { a: u64, b: u8, c: bool }\n@1 m(x: p, y: seq<u64, 8>) -> (z: seq<p, 4>, n: u64);",
    ));
    refused(&kernel("@1 m(x: seq<u64, 8>, y: bytes<16>);"), Code::Type);
    refused(
        &kernel("@1 m() -> (x: seq<u64, 8>, y: string<16>);"),
        Code::Type,
    );
    // A buffer-borne value fits the IPC buffer's 928 octets.
    accepted(&kernel("@1 m(x: seq<u64, 115>);"));
    refused(&kernel("@1 m(x: seq<u64, 116>);"), Code::Size);
    refused(&kernel("@1 m() -> bytes<1024>;"), Code::Size);
}

/// What never travels in a `[kernel]` call: floats, IDs, UUIDs, unions,
/// and, in a buffer-borne struct, a float, an ID or an optional integer.
#[test]
fn kernel_abi_refuses_what_the_kernel_cant_read() {
    for p in ["a: f64", "a: f32", "a: id", "a: uuid"] {
        refused(&kernel(&format!("@1 m({p});")), Code::Type);
    }
    refused(
        &kernel("union v { @1 a: u64, @2 b: u8 }\n@1 m(x: v);"),
        Code::Type,
    );
    // A struct too large to flatten travels in the buffer, field by field.
    for f in ["f: f64", "f: id", "f: u64?", "f: string<8>?"] {
        refused(
            &kernel(&format!(
                "[closed] struct p {{ a: u64, b: u64, c: u64, d: u64, e: u64, g: u64, h: u64, i: u64, {f} }}\n@1 m(x: seq<p, 2>);"
            )),
            Code::Type,
        );
    }
    accepted(&kernel(
        "[closed] struct p { a: u64, b: string<8> }\n@1 m(x: seq<p, 2>);",
    ));
    // A stream's item holds no union.
    refused(
        &kernel(
            "union v { @1 a: u64 }\n[closed] struct r { v: v, t: string<64> }\n[lossy] @1 read(after: u64?) -> stream<r>;",
        ),
        Code::Type,
    );
}

/// A kernel stream method's shape: only `after: u64?` in, only the stream
/// out, and an item that ends in a string or bytes; no two words of `In`
/// or `Out` share a name.
#[test]
fn kernel_streams_and_word_names() {
    let item = "[closed] struct r { a: u64, t: string<64> }\n";
    refused(
        &kernel(&format!("{item}[lossy] @1 read() -> stream<r>;")),
        Code::Stream,
    );
    refused(
        &kernel(&format!(
            "{item}[lossy] @1 read(after: u64?, n: u64) -> stream<r>;"
        )),
        Code::Type,
    );
    refused(
        &kernel(&format!(
            "{item}[lossy] @1 read(after: u64?) -> (n: u64) stream<r>;"
        )),
        Code::Type,
    );
    refused(
        &kernel(
            "[closed] struct r { t: string<64>, a: u64 }\n[lossy] @1 read(after: u64?) -> stream<r>;",
        ),
        Code::Type,
    );
    // Words that collide: a flattened field with a parameter, and a
    // result with an error's detail word.
    refused(
        &kernel("[closed] struct p { b: u64 }\n@1 m(a: p, a_b: u64);"),
        Code::Type,
    );
    refused(
        &kernel("error e = 7 { n: u8? };\n@1 m() -> (e_n: u64) error(e);"),
        Code::Type,
    );
    accepted(&kernel(
        "error e = 7 { n: u8? };\n@1 m() -> (n: u64) error(e);",
    ));
    // A stream is read from an object's capability, never [static].
    refused(
        &kernel(&format!(
            "{item}[static, lossy] @1 read(after: u64?) -> stream<r>;"
        )),
        Code::Attribute,
    );
    // Every piece repeats the item's other fields and its last field's
    // length word: 8 + 920 + 8 octets, past the 928 of a piece; 8 + 912 +
    // 8 leaves no word of octets; 8 + 904 + 8 leaves one.
    refused(
        &kernel(
            "[closed] struct r { a: bytes<920>, t: string<64> }\n[lossy] @1 read(after: u64?) -> stream<r>;",
        ),
        Code::Size,
    );
    refused(
        &kernel(
            "[closed] struct r { a: bytes<912>, t: string<64> }\n[lossy] @1 read(after: u64?) -> stream<r>;",
        ),
        Code::Size,
    );
    accepted(&kernel(
        "[closed] struct r { a: bytes<904>, t: string<64> }\n[lossy] @1 read(after: u64?) -> stream<r>;",
    ));
    // A stream's errors may carry detail fields, which its refusals read.
    accepted(&kernel(&format!(
        "error e = 7 {{ n: u64?, b: bool }};\n{item}[lossy] @1 read(after: u64?) -> stream<r> error(e);"
    )));
}

/// An array longer than 32 elements has no derived `Default` in Rust, so
/// it is a struct's field, a parameter or a result, never a sequence's or
/// an array's element.
#[test]
fn kernel_long_arrays() {
    accepted(&kernel(
        "[closed] struct s { a: u64, b: array<u8, 40> }\n@1 m(x: s) -> (a: array<u8, 64>, n: u64);",
    ));
    refused(&kernel("@1 m() -> seq<array<u8, 40>, 2>;"), Code::Type);
    refused(
        &kernel("[closed] struct s { a: u64, b: array<array<u8, 40>, 2> }\n@1 m(x: s);"),
        Code::Type,
    );
    refused(
        &kernel(
            "alias big = array<u8, 33>;\n[closed] struct s { a: u64, b: seq<big, 2> }\n@1 m() -> s;",
        ),
        Code::Type,
    );
    accepted(&kernel("@1 m() -> seq<array<u8, 32>, 2>;"));
    // Outside [kernel] interfaces the bindings are views, with no Default.
    accepted(&iface("@1 m() -> seq<array<u8, 40>, 2>;"));
}

/// K28's regions: a message and receive slots go in a request, a delivery
/// in a reply, each once, never beside a buffer-borne value, and each with
/// K28's fields.
#[test]
fn kernel_regions() {
    let message = "[closed] struct message { label: u64, data: bytes<960>, caps: seq<u64, 3> }\n";
    let delivery = "[closed] struct delivery { label: u64, data: bytes<960>, transferred: u8, unwrapped: u8, badges: seq<u64, 3>, advance: bool, badge: u64 }\n";
    let slots = "[closed] struct slot_name { cnode: u64, index: u64, depth: u8 }\n";
    accepted(&kernel(&format!(
        "{message}{delivery}{slots}@1 call(msg: message, receive: seq<slot_name, 3>) -> delivery;"
    )));
    // The wrong way.
    refused(&kernel(&format!("{message}@1 m() -> message;")), Code::Type);
    refused(
        &kernel(&format!("{delivery}@1 m(d: delivery);")),
        Code::Type,
    );
    refused(
        &kernel(&format!("{slots}@1 m() -> seq<slot_name, 3>;")),
        Code::Type,
    );
    // Twice, or beside a buffer-borne value.
    refused(
        &kernel(&format!("{message}@1 m(a: message, b: message);")),
        Code::Type,
    );
    refused(
        &kernel(&format!("{message}@1 m(a: message, b: seq<u64, 4>);")),
        Code::Type,
    );
    // Not K28's fields, or not three slots.
    refused(
        &kernel(
            "[closed] struct message { label: u64, data: bytes<64> , extra: u64 }\n@1 m(a: message);",
        ),
        Code::Type,
    );
    refused(
        &kernel(&format!("{slots}@1 m(r: seq<slot_name, 2>);")),
        Code::Type,
    );
}

/// A `[kernel]` method's errors: each detail field is one word, and each
/// code fits the library's 64-bit mask.
#[test]
fn kernel_error_details_and_codes() {
    accepted(&kernel(
        "error e = 7 { a: u64, b: u8?, c: bool };\n@1 m() error(e);",
    ));
    refused(
        &kernel("error e = 7 { a: string<8> };\n@1 m() error(e);"),
        Code::Type,
    );
    refused(
        &kernel("error e = 7 { a: seq<u64, 2> };\n@1 m() error(e);"),
        Code::Type,
    );
    accepted(&kernel("error e = 63;\n@1 m() error(e);"));
    refused(&kernel("error e = 64;\n@1 m() error(e);"), Code::Type);
}

/// A `[kernel]` method's request and reply layouts freeze with it: a
/// later minor can't grow them, since the library a newer kernel carries
/// is called by programs built against the older minor (kernel
/// specification, "The entry table").
#[test]
fn kernel_layouts_freeze_with_their_method() {
    let at_1_1 = |body: &str| {
        iface_with(
            "id(aspis.kernel.t), object_id(reserved(1)), version(1.1), kernel",
            body,
        )
    };
    // Structs are closed, wherever they travel.
    refused(&kernel("struct p { a: u64 }\n@1 m(x: p);"), Code::Type);
    refused(
        &kernel("struct p { a: u64 }\n@1 m() -> seq<p, 4>;"),
        Code::Type,
    );
    accepted(&kernel("[closed] struct p { a: u64 }\n@1 m(x: p);"));
    // No parameter or result newer than its method.
    refused(
        &at_1_1("@1 m(a: u64, [since(1.1)] deadline: u64?);"),
        Code::Since,
    );
    refused(
        &at_1_1("@1 m() -> (a: u64, [since(1.1)] b: slot<aspis.kernel.memory/1>?);"),
        Code::Since,
    );
    accepted(&at_1_1("[since(1.1)] @2 n(deadline: u64?) -> u64;"));
    // An error with detail fields joins no older method, and gains no
    // field.
    refused(
        &at_1_1("[since(1.1)] error e = 7 { b: u8? };\n@1 m() error(e);"),
        Code::Since,
    );
    accepted(&at_1_1("[since(1.1)] error e = 7;\n@1 m() error(e);"));
    accepted(&at_1_1(
        "[since(1.1)] error e = 7 { b: u8? };\n[since(1.1)] @1 m() error(e);",
    ));
    refused(
        &at_1_1("error e = 7 { a: u8?, [since(1.1)] b: u8? };\n@1 m() error(e);"),
        Code::Since,
    );
}

/// Capabilities to the interfaces the kernel calls are session
/// capabilities: no qualifiers, and they don't make a method local.
#[test]
fn the_interfaces_the_kernel_calls_are_sessions() {
    refused(
        &iface("@1 m(p: cap<aspis.kernel.pager/1, read>);"),
        Code::Capability,
    );
    let c = accepted(&iface(
        "@1 m(p: cap<aspis.kernel.pager/1>, f: cap<aspis.kernel.fault/1>?);",
    ));
    assert!(!c.layout.methods[0].local);
    let c = accepted(&iface("@1 m(e: cap<aspis.kernel.eventcount/1, read>);"));
    assert!(c.layout.methods[0].local && c.layout.methods[0].local_inferred);
    let c = accepted(&iface(
        "@1 m(e: cap<aspis.kernel.memory/1, read, immutable>);",
    ));
    assert!(!c.layout.methods[0].local);
}

#[test]
fn sizes() {
    refused(&iface("@1 m(a: bytes<4294967295>);"), Code::Size);
    refused(&iface("@1 m() -> bytes<4294967295>;"), Code::Size);
    refused(
        &iface("struct i { a: bytes<16777200> }\n@1 m(after: u64?) -> stream<i>;"),
        Code::Size,
    );
    // An error's detail is at most 708 octets: 4 for its tail count, then
    // a string's 4-octet length and 700 octets.
    accepted(&iface("error e = 1 { a: string<700> };"));
    refused(&iface("error e = 1 { a: string<701> };"), Code::Size);
}

/// A stream method's opening reply carries 12 more octets, which count for
/// spilling.
#[test]
fn an_opening_reply_counts_its_stream_id_and_start() {
    let cap = "cap<org.example.base/1>";
    // 4 (tail count) + 3 capabilities + 4 + 941 octets = 952: no spill.
    let reply = format!("(a: {cap}, b: {cap}, c: {cap}, d: bytes<941>)");
    let c = accepted(&iface(&format!("@1 m() -> {reply};")));
    assert_eq!(c.layout.methods[0].reply.unwrap().max, 952);
    // The same reply opening a stream: 964, so it may spill.
    refused(
        &iface(&format!(
            "struct i {{ a: u8 }}\n@1 m(after: u64?) -> {reply} stream<i>;"
        )),
        Code::Capability,
    );
    let c = accepted(&iface(
        "struct i { a: u8 }\n[lossy] @1 m(after: u64?) -> stream<i>;",
    ));
    let s = c.layout.methods[0].stream.unwrap();
    assert_eq!(
        (s.item_max, s.entry_max, s.kind),
        (5, 18, layout::StreamKind::Lossy)
    );
    assert_eq!(c.layout.methods[0].reply.unwrap().max, 16);
}

#[test]
fn streams() {
    refused(
        &iface("struct i { a: u8 }\n@1 m() -> stream<i>;"),
        Code::Stream,
    );
    refused(
        &iface("struct i { a: u8 }\n@1 m(after: u32?) -> stream<i>;"),
        Code::Stream,
    );
    refused(
        &iface("struct i { a: u8 }\n@1 m(after: u64) -> stream<i>;"),
        Code::Stream,
    );
    refused(
        &iface("union i { @1 a: u8 }\n@1 m(after: u64?) -> stream<i>;"),
        Code::Stream,
    );
    refused(
        &iface("@1 m(after: u64?) -> stream<nothing>;"),
        Code::Reference,
    );
}

/// A stream method's `after: u64?` and its item type are as old as the
/// method, so every minor that has the method can resume it and name its
/// item. Found by C71's `idl-front-end` coverage review: such a file
/// checked, and its projection to 1.0 didn't.
#[test]
fn a_stream_resumes_and_names_its_item_at_every_minor() {
    refused(
        &iface("struct i { a: u8 }\n@1 m([since(1.1)] after: u64?) -> stream<i>;"),
        Code::Since,
    );
    refused(
        &iface("[since(1.1)] struct i { a: u8 }\n@1 m(after: u64?) -> stream<i>;"),
        Code::Since,
    );
    refused(
        &iface("[since(1.1)] struct i { a: u8 }\n@1 m([since(1.1)] after: u64?) -> stream<i>;"),
        Code::Since,
    );
    // A stream method added in 1.1 may take both from 1.1.
    accepted(&iface(
        "[since(1.1)] struct i { a: u8 }\n[since(1.1)] @1 m([since(1.1)] after: u64?) -> stream<i>;",
    ));
    accepted(&iface(
        "[since(1.1)] struct i { a: u8 }\n[since(1.1)] @1 m(after: u64?) -> stream<i>;",
    ));
    // The item's fields may still grow, and other parameters may be newer.
    accepted(&iface(
        "struct i { a: u8, [since(1.1)] b: u8? }\n@1 m(after: u64?, [since(1.1)] k: u8?) -> stream<i>;",
    ));
    // An imported item is the `use` line's minor at every minor of the
    // importer, even one its own interface added later.
    accepted(
        "edition 2026;\nuse org.example.base/1.1.{extra};\n[id(org.example.t), object_id(reserved(1)), version(1.1)]\ninterface t {\n@1 m(after: u64?) -> stream<extra>;\n}\n",
    );
}

#[test]
fn groups_and_error_lists() {
    let h = "id(org.example.t), object_id(reserved(1)), version(1.0), groups(read)";
    refused(&iface_with(h, "[group(write)] @1 m();"), Code::Group);
    refused(&iface_with(h, "@1 m();"), Code::Group);
    accepted(&iface_with(h, "[group(read)] @1 m();"));
    refused(&iface("@1 m() error(deadline_passed);"), Code::ErrorList);
    refused(&iface("error e = 1;\n@1 m() error(e, e);"), Code::ErrorList);
}

#[test]
fn imports() {
    let with_use = |u: &str, body: &str| {
        format!(
            "edition 2026;\nuse {u};\n[id(org.example.t), object_id(reserved(1)), version(1.0)]\ninterface t {{\n{body}\n}}\n"
        )
    };
    refused(&with_use("org.example.missing/1.{x}", ""), Code::Import);
    refused(&with_use("org.example.base/1.0.{extra}", ""), Code::Import);
    refused(&with_use("org.example.base/1.5.{point}", ""), Code::Import);
    refused(&with_use("org.example.base/2.{point}", ""), Code::Import);
    // An import at 1.1 sees 1.1's types.
    let c = accepted(&with_use(
        "org.example.base/1.1.{extra, point}",
        "@1 m(e: extra, p: point, q: org.example.base/1.point);",
    ));
    // point at 1.1: 4 + 4 + 4 (tail count) + 10 (z, a tail field).
    let req = c.layout.methods[0].request;
    assert_eq!(req.max, 4 + (1 + 1 + 4) + (8 + 4 + 10) * 2);
    // The same import at 1.0 doesn't have z.
    let c = accepted(&with_use("org.example.base/1.{point}", "@1 m(p: point);"));
    assert_eq!(c.layout.methods[0].request.max, 4 + 12);
}

/// Every `use` line's names are checked, also a second line for an
/// interface, major and minor that an earlier line loaded. Found by C71's
/// `idl-front-end` coverage review: the second line's names went
/// unchecked.
#[test]
fn every_use_line_names_types_its_interface_declares() {
    let with_uses = |uses: &[&str], body: &str| {
        let lines: String = uses.iter().map(|u| format!("use {u};\n")).collect();
        format!(
            "edition 2026;\n{lines}[id(org.example.t), object_id(reserved(1)), version(1.0)]\ninterface t {{\n{body}\n}}\n"
        )
    };
    let message = |src: &str| match common::check(src.as_bytes()) {
        Ok(_) => panic!("accepted:\n{src}"),
        Err(d) => {
            assert_eq!(d.len(), 1, "{d:?}");
            assert_eq!(d[0].code, Code::Import, "{d:?}");
            d[0].message.clone()
        }
    };
    let alone = message(&with_uses(&["org.example.base/1.0.{nosuch}"], ""));
    for minor in ["1.0", "1"] {
        let second = message(&with_uses(
            &[
                "org.example.base/1.0.{point}",
                &format!("org.example.base/{minor}.{{nosuch}}"),
            ],
            "struct s { a: point }",
        ));
        assert_eq!(second, alone);
    }
    // A third line, after a good second one.
    refused(
        &with_uses(
            &[
                "org.example.base/1.{point}",
                "org.example.base/1.{pair}",
                "org.example.base/1.{extra}",
            ],
            "",
        ),
        Code::Import,
    );
    // Two lines that name different types of one minor are fine.
    accepted(&with_uses(
        &["org.example.base/1.0.{point}", "org.example.base/1.{pair}"],
        "struct s { a: point, b: pair }",
    ));
}

#[test]
fn every_repository_file_passes() {
    for p in common::idl_files() {
        common::check_file(&p);
    }
}

#[test]
fn the_catalog_derives_what_the_note_says() {
    let c = common::check_file(&common::repo().join("interfaces/aspis/catalog/v1.idl"));
    let register = c
        .layout
        .methods
        .iter()
        .find(|m| m.name == "register")
        .unwrap();
    // "Its worst case is over 704 octets ... so the request may spill: at
    // most 2 capabilities, and it uses 1. It needs the grant right."
    assert!(register.request.may_spill && register.request.caps == 1);
    assert!(!register.local);
    assert!(c.layout.session_rights.grant && c.layout.session_rights.grant_reply);
    let watch = c.layout.methods.iter().find(|m| m.name == "watch").unwrap();
    assert_eq!(watch.stream.unwrap().kind, layout::StreamKind::Lossless);
    // change: 41-octet head, a 4-octet tail count, and publisher's 38.
    assert_eq!(watch.stream.unwrap().item_max, 41 + 4 + 38);
}

/// "Rights a session needs": grant when a request sends a capability, its
/// own or a spilled body's memory object, and only then.
#[test]
fn a_session_needs_grant_to_send_a_capability_or_a_spilled_body() {
    let grant = |c: &idl::Checked| {
        let r = c.layout.session_rights;
        assert!(r.write && r.grant_reply);
        r.grant
    };
    assert!(grant(&accepted(&iface("@1 m(a: cap<session>);"))));
    // The body's head and empty tail, then a byte string: 704 octets stay
    // inline, and one more may spill.
    for (n, spills) in [(696, false), (697, true)] {
        let c = accepted(&iface(&format!("@1 m(a: bytes<{n}>);")));
        assert_eq!(c.layout.methods[0].request.max, n + 8);
        assert_eq!(c.layout.methods[0].request.may_spill, spills);
        assert_eq!(grant(&c), spills, "{n}");
    }
    // A reply's capabilities and spilled body need the server's grant, on
    // what it receives and replies on, never the session's.
    let c = accepted(&iface("@1 m() -> (a: cap<session>, b: bytes<4096>);"));
    assert!(c.layout.methods[0].reply.unwrap().may_spill);
    assert!(!grant(&c));
    // A [kernel] interface's calls send no message, so nothing spills.
    let c = accepted(&iface_with(
        "id(aspis.kernel.t), object_id(reserved(1)), version(1.0), kernel",
        "@1 m(d: bytes<900>);",
    ));
    assert!(c.layout.methods[0].request.may_spill);
    assert!(!grant(&c));
}

/// A manager of an older minor gives its sessions no grant when nothing of
/// that minor needs it, so the metadata says from which minor one does.
#[test]
fn the_minor_from_which_a_session_needs_grant() {
    let since = |body: &str| {
        accepted(&iface_with(
            "id(org.example.t), object_id(0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-00000000000100d1-01-0006-d1d1d1d1d1), version(1.5)",
            body,
        ))
        .grant_since()
    };
    assert_eq!(since("@1 m(a: u32);"), None);
    assert_eq!(since("@1 m(a: cap<session>);"), Some(0));
    assert_eq!(
        since("@1 m(a: u32); [since(1.3)] @2 n(a: cap<session>);"),
        Some(3)
    );
    // A field, an arm of a union it uses, or a later method's: whichever
    // minor first lets a request spill.
    assert_eq!(since("@1 m(a: u32, [since(1.2)] b: bytes<700>?);"), Some(2));
    assert_eq!(
        since("union u { @1 a: u32, [since(1.4)] @2 b: bytes<700> } @1 m(a: u);"),
        Some(4)
    );
    assert_eq!(
        since("@1 m([since(1.5)] b: bytes<700>?); [since(1.1)] @2 n(a: bytes<700>);"),
        Some(1)
    );
}

/// The whole front end, on mutations of every file: errors, never a panic
/// (ADR 0068, rule 5). Overflow checks are on in test builds.
#[test]
fn mutations_never_panic() {
    const OCTETS: &[u8] = b" \n@<>{}[](),.:;=?-_0123456789axz";
    const WORDS: &[&str] = &[
        "closed",
        "since(1.1)",
        "since(1.9)",
        "0xffffffffffffffffffff",
        "4294967295",
        "65535",
        "?",
        "u64",
        "cap<a.b/1>",
        "cap<session>",
        "seq<u8, 99999999999>",
        "-1",
        "reserved",
        "stream<x>",
        "[oneway]",
        "error",
        "struct",
    ];
    let mut rng = common::Rng(0x0063_6865_636b);
    for p in common::idl_files() {
        let src = std::fs::read(&p).unwrap();
        for _ in 0..300 {
            let mut m = src.clone();
            let at = rng.below(m.len());
            match rng.below(3) {
                0 => m[at] = OCTETS[rng.below(OCTETS.len())],
                1 => {
                    let w = WORDS[rng.below(WORDS.len())].as_bytes();
                    m.splice(at..at, w.iter().copied());
                }
                _ => {
                    let end = (at + 1 + rng.below(40)).min(m.len());
                    m.drain(at..end);
                }
            }
            if let Ok(c) = common::check(&m) {
                // What passes projects and canonicalizes too.
                for minor in 0..=c.unit().version.minor {
                    let canon = idl::canon::canonical(&idl::project::project(c.file(), minor));
                    assert!(common::check(canon.as_bytes()).is_ok(), "{canon}");
                }
            }
        }
    }
}

/// A sequence's or an array's element encodes to at least one octet, so a
/// decoder's work follows the input's length, not a count the sender
/// picks.
#[test]
fn elements_take_at_least_one_octet() {
    for body in [
        "[closed] struct empty {}\n@1 take(xs: seq<empty, 4000000000>) -> u64;",
        "[closed] struct empty {}\n[closed] struct two { a: empty, b: empty }\nstruct s { xs: seq<two, 8> }",
        "[closed] struct empty {}\nalias many = array<empty, 4>;",
        "struct s { xs: seq<array<u8, 0>, 8> }",
    ] {
        refused(&iface(body), Code::Type);
    }
    // An optional empty element takes its presence octet; an open empty
    // struct takes its tail count.
    accepted(&iface(
        "[closed] struct empty {}\nstruct open_empty {}\nstruct s { a: seq<empty?, 8>, b: seq<open_empty, 8> }",
    ));
}

/// A chain of `n` structs, each the field of the next, ending in `u8`: the
/// last, `t{n-1}`, is `n` deep.
fn chain(n: usize, open: bool) -> String {
    let attr = if open { "" } else { "[closed] " };
    let mut body = format!("{attr}struct t0 {{ a: u8 }}\n");
    for i in 1..n {
        body += &format!("{attr}struct t{i} {{ a: t{} }}\n", i - 1);
    }
    body
}

/// Value depth is bounded through named types, not only within one type
/// expression ("Types", Limits): each value walker recurses once a level.
#[test]
fn values_nest_at_most_32_deep_through_named_types() {
    // 32 structs: t31 is 32 deep, and a method can't use it whole.
    accepted(&iface(&chain(32, true)));
    let c = accepted(&iface(&(chain(31, true) + "@1 m(a: t30) -> t30;")));
    assert_eq!(c.layout.methods.len(), 1);
    refused(&iface(&chain(33, true)), Code::Limit);
    refused(&iface(&(chain(32, true) + "@1 m(a: t31);")), Code::Limit);
    refused(
        &iface(&(chain(32, false) + "@1 m() -> (a: t31);")),
        Code::Limit,
    );
    // Through aliases and sequences too.
    let mut aliases = String::from("struct t0 { a: u8 }\n");
    for i in 1..40 {
        aliases += &format!("alias t{i} = t{};\n", i - 1);
    }
    refused(&iface(&aliases), Code::Limit);
    // u is 30 deep: its field `b: t28` is a level over t28's 29.
    let seqs = "alias s = seq<seq<seq<u8, 2>, 2>, 2>;\n".to_string()
        + &chain(29, true)
        + "struct u { a: s, b: t28 }\n";
    accepted(&iface(&(seqs.clone() + "union w { @1 a: seq<u, 2> }")));
    refused(
        &iface(&(seqs + "union w { @1 a: seq<seq<u, 2>, 2> }")),
        Code::Limit,
    );
    // An error's detail too.
    refused(
        &iface(&(chain(32, true) + "error e = 1 { a: t31 };")),
        Code::Limit,
    );
    // A chain far past the limit is refused without a deep stack.
    let long = std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(|| codes(&iface(&chain(4000, false))))
        .unwrap()
        .join()
        .unwrap();
    assert!(long.contains(&Code::Limit), "{long:?}");
}

/// Every declared type is the top of its own rule, so its worst case is
/// bounded even when no method uses it.
#[test]
fn every_declared_type_fits_a_message() {
    // 2^20 × 16 octets: no message could hold it.
    refused(
        &iface("alias big = array<array<u8, 4096>, 4096>;\nalias huge = array<big, 2>;"),
        Code::Size,
    );
    accepted(&iface("alias big = array<array<u8, 4000>, 4000>;"));
    let mut doubling = String::from("[closed] struct t0 { a: u8, b: u8 }\n");
    for i in 1..26 {
        doubling += &format!("[closed] struct t{i} {{ a: t{}, b: t{} }}\n", i - 1, i - 1);
    }
    refused(&iface(&doubling), Code::Size);
}

/// `[nonzero]` stands on a field, parameter, named result or error-detail
/// field whose type is written as an integer, optional or not, and
/// nowhere else: not on an object attribute, which has no wire or text
/// grammar (docs/design/call-language.md, "Attributes").
#[test]
fn nonzero_stands_on_integer_fields() {
    accepted(&iface(
        "struct s { [nonzero] a: u8, [nonzero] b: i64?, [sensitive, nonzero] c: u32? }
         [closed] struct k { [nonzero] a: u16, [nonzero] b: i8? }
         [type(org.example.o)] object o { n: u64 }
         error e = 1 { [nonzero] n: u32 };
         @1 m([nonzero] a: u16, b: k) -> ([nonzero] r: u32, [nonzero] s: u8?) error(e);",
    ));
    for body in [
        "struct s { [nonzero] a: string<4> }",
        "struct s { [nonzero] a: bool }",
        "struct s { [nonzero] a: f32 }",
        "struct s { [nonzero] a: id }",
        "struct s { [nonzero] a: seq<u8, 4> }",
        // An alias, an enum or flags: only an integer written in the field.
        "alias n = u8;\nstruct s { [nonzero] a: n }",
        "enum e: u8 { a = 1 }\nstruct s { [nonzero] a: e }",
        // Not on an arm, a type, a value or a method; no arguments.
        "union u { [nonzero] @1 a: u8 }",
        "[nonzero] struct s { a: u8 }",
        "enum e: u8 { [nonzero] a = 1 }",
        "[nonzero] @1 m(a: u8);",
        "struct s { [nonzero(1)] a: u8 }",
        "struct s { [nonzero, nonzero] a: u8 }",
        // Not on an object attribute, optional or not.
        "[type(org.example.o)] object o { [nonzero] n: u64 }",
        "[type(org.example.o)] object o { a: u8, [nonzero] n: u32? }",
    ] {
        refused(&iface(body), Code::Attribute);
    }
}

/// A major has at most 1,024 minors: `version(M.m)` names m up to 1,023
/// (`idl::Limits::minor`), checked with `Code::Limit`.
#[test]
fn a_major_has_at_most_1024_minors() {
    let header = |v: &str| format!("id(org.example.t), object_id(reserved(1)), version({v})");
    accepted(&iface_with(&header("1.1023"), ""));
    accepted(&iface_with(&header("0.1023"), ""));
    assert_eq!(idl::MAX_MINOR, 1023);
    assert_eq!(idl::Limits::default().minor, idl::MAX_MINOR);
    for v in ["1.1024", "1.65535", "2.4000"] {
        assert_eq!(codes(&iface_with(&header(v), "")), [Code::Limit], "{v}");
    }
    // A catalog may run with a lower limit.
    let low = idl::Limits {
        minor: 3,
        ..idl::Limits::default()
    };
    let mut none = |_: &idl_rt::names::InterfaceRef<'_>| None;
    let src = iface_with(&header("1.4"), "");
    let d = idl::check(src.as_bytes(), &mut none, &low).unwrap_err();
    assert_eq!(d[0].code, Code::Limit);
    let src = iface_with(&header("1.3"), "");
    assert!(idl::check(src.as_bytes(), &mut none, &low).is_ok());
}

/// A file's canonical form at every minor fits the source limit, so a
/// stored form checks again under the limits its file did: the checker
/// refuses a file within the limit whose canonical form is over it, with
/// `Code::Limit`. The form writes out every position and space, so
/// `f0:u8,` becomes `@1 f0: u8, `.
#[test]
fn a_canonical_form_over_the_source_limit_is_refused() {
    let mut none = |_: &idl_rt::names::InterfaceRef<'_>| None;
    let small = |source: usize| idl::Limits {
        source,
        ..idl::Limits::default()
    };
    // Structs of 26 fields, written without spaces, to about 3 KiB.
    let mut body = String::new();
    let mut k = 0;
    while body.len() < 3000 {
        body += &format!("struct s{k}{{");
        for f in 'a'..='z' {
            body += &format!("{f}:u8,");
        }
        body += "}\n";
        k += 1;
    }
    let src = iface(&body);
    let c = idl::check(src.as_bytes(), &mut none, &small(1 << 20)).unwrap();
    let canon = idl::generate::canonical(&c, 1).len();
    assert!(canon > src.len() + 1000, "{canon} {}", src.len());
    // The form at exactly the limit is accepted, and one octet over it
    // refused, though the file itself is well within it.
    assert!(idl::check(src.as_bytes(), &mut none, &small(canon)).is_ok());
    let d = idl::check(src.as_bytes(), &mut none, &small(canon - 1)).unwrap_err();
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(d[0].code, Code::Limit);
    assert!(d[0].message.contains("canonical form of 1.1"), "{}", d[0]);
    // A 4 KiB limit: the file just inside it is refused.
    let mut f = src.clone().into_bytes();
    assert!(f.len() < 4096);
    let end = f.len() - 3;
    f.splice(end..end, core::iter::repeat_n(b' ', 4096 - f.len()));
    assert_eq!(f.len(), 4096);
    let d = idl::check(&f, &mut none, &small(4096)).unwrap_err();
    assert_eq!(d.iter().map(|d| d.code).collect::<Vec<_>>(), [Code::Limit]);
    // A file just inside it whose form fits, since comments and docs
    // leave it, is accepted.
    let mut f = iface(&format!("/// {}\nstruct s {{ a: u8 }}", "x".repeat(3900))).into_bytes();
    let end = f.len() - 3;
    f.splice(end..end, core::iter::repeat_n(b' ', 4096 - f.len()));
    assert_eq!(f.len(), 4096);
    let c = idl::check(&f, &mut none, &small(4096)).unwrap();
    assert!(idl::generate::canonical(&c, 1).len() < 4096);
}

/// The checker bounds every minor's canonical form by the one at the
/// file's version: projecting to a higher minor only keeps more, so no
/// earlier minor's form is longer. Held here over every IDL file, and a
/// file in which each kind of item, mark and import arrives in a later
/// minor.
#[test]
fn no_minor_has_a_longer_canonical_form_than_the_version() {
    let mut files: Vec<Vec<u8>> = common::idl_files()
        .iter()
        .map(|p| std::fs::read(p).unwrap())
        .collect();
    files.push(
        "edition 2026;
use org.example.base/1.{point, pair};
[id(org.example.t), object_id(reserved(1)), version(1.12), groups(read, write)]
interface t {
const n: u32 = 4;
struct s { a: u8, [since(1.2)] b: u16?, [since(1.11)] c: point? }
union u { @1 a: u8, [since(1.3)] @2 b: string<n> }
enum e: u8 { a = 1, [since(1.4)] b = 2, [deprecated(1.5)] c = 3 }
flags f: u8 { a = 1, [since(1.4)] b = 2 }
error bad = 1;
[since(1.6)] error worse = 2 { [since(1.7)] why: u8? };
[group(read)] @1 get(a: s) -> u8 error(bad, worse);
[since(1.8), group(write)] @2 put(a: u8, [since(1.9)] b: u8?);
@3 later() -> ([since(1.9)] result: u8?);
@4 one() -> (result: u8, [since(1.12)] x: u8?);
[deprecated(1.11)] @5 old();
[since(1.12)] struct t { a: pair }
}
"
        .into(),
    );
    for src in &files {
        let c = match common::check(src) {
            Ok(c) => c,
            Err(d) => panic!("{d:#?}\n{}", String::from_utf8_lossy(src)),
        };
        let v = c.unit().version.minor;
        let top = idl::generate::canonical(&c, v).len();
        for m in 0..v {
            let n = idl::generate::canonical(&c, m).len();
            assert!(n <= top, "{}: minor {m}: {n} > {top}", c.unit().name);
        }
    }
}

/// `implements(...)` names interface majors, on an object type alone (ADR
/// 0085, rule 2).
#[test]
fn implements_names_majors() {
    let on = |attr: &str| iface(&format!("[type(org.example.o){attr}] object o {{ a: u8 }}"));
    accepted(&on(", implements(org.example.t/1)"));
    // Two majors of one interface are two entries. An interface that isn't
    // there is the schema join's to refuse, not this file's.
    accepted(&on(
        ", implements(org.example.t/1, org.example.t/2, org.no.such/7)",
    ));
    for bad in [
        // A minor, a bare name, the same major twice, and nothing.
        ", implements(org.example.t/1.0)",
        ", implements(org.example.t/1.1)",
        ", implements(org.example.t)",
        ", implements(t)",
        ", implements(1.0)",
        ", implements(org.example.t/1, org.example.t/1)",
        ", implements",
        ", implements(org.example.t/1), implements(org.example.u/1)",
    ] {
        refused(&on(bad), Code::Attribute);
    }
    refused(&on(", implements()"), Code::Syntax);
    // An interface-ref is no argument of another attribute.
    refused(&on(", parents(org.example.t/1)"), Code::Attribute);
    for bad in [
        "[implements(org.example.t/1)] struct s { a: u8 }",
        "[implements(org.example.t/1)] @1 m();",
        "struct s { [implements(org.example.t/1)] a: u8 }",
        "[implements(org.example.t/1)] alias a = u8;",
    ] {
        refused(&iface(bad), Code::Attribute);
    }
    refused(
        &iface_with(
            "id(org.example.t), object_id(reserved(1)), version(1.0), implements(org.example.t/1)",
            "",
        ),
        Code::Attribute,
    );
}

/// `[entity(type)]` stands on an object type's own attribute whose type is
/// `id` or a sequence of IDs, through aliases, and nowhere else (ADR 0085,
/// rule 2).
#[test]
fn entity_stands_on_an_objects_ids() {
    let on = |ty: &str| {
        iface(&format!(
            "alias one = id;\nalias two = one;\nalias many = seq<two, 4>;\nalias n = u64;\n\
             struct s {{ i: id }}\n\
             [type(org.example.o)] object o {{ [entity(aspis.principal)] a: {ty} }}"
        ))
    };
    for ty in [
        "id",
        "id?",
        "seq<id, 4>",
        "seq<id, 4>?",
        "two",
        "two?",
        "seq<two, 4>",
        "many",
        "many?",
    ] {
        accepted(&on(ty));
    }
    for ty in [
        "u64",
        "uuid",
        "string<72>",
        "n",
        "s",
        "seq<u64, 4>",
        "seq<seq<id, 4>, 4>",
        "seq<many, 4>",
        "seq<id?, 4>",
    ] {
        refused(&on(ty), Code::Attribute);
    }
    for bad in [
        // Not on a parameter, a result, a nested struct's field, an
        // error's detail, an arm or a type.
        "@1 m([entity(aspis.principal)] a: id);",
        "@1 m() -> ([entity(aspis.principal)] a: id);",
        "struct s { [entity(aspis.principal)] a: id }",
        "error e = 1 { [entity(aspis.principal)] a: id };",
        "union u { [entity(aspis.principal)] @1 a: id }",
        "[type(org.example.o), entity(aspis.principal)] object o { a: id }",
        // One dotted name, once.
        "[type(org.example.o)] object o { [entity] a: id }",
        "[type(org.example.o)] object o { [entity(principal)] a: id }",
        "[type(org.example.o)] object o { [entity(aspis.principal/1)] a: id }",
        "[type(org.example.o)] object o { [entity(aspis.principal, aspis.group)] a: id }",
        "[type(org.example.o)] object o { [entity(a.b), entity(a.c)] a: id }",
    ] {
        refused(&iface(bad), Code::Attribute);
    }
}

/// An object's own attribute takes `since`, `deprecated` and `entity`, and
/// nothing a wire field takes besides (ADR 0067, rule 5).
#[test]
fn an_objects_attribute_takes_three_attributes() {
    accepted(&iface(
        "[type(org.example.o)] object o { a: u8, [since(1.1), deprecated(1.1), entity(aspis.group)] b: id? }",
    ));
    for (attr, ty) in [
        ("sensitive", "string<4>"),
        ("nonzero", "u32"),
        ("format(json)", "string<4>"),
        ("closed", "u8"),
        ("readonly", "u8"),
    ] {
        refused(
            &iface(&format!(
                "[type(org.example.o)] object o {{ [{attr}] a: {ty} }}"
            )),
            Code::Attribute,
        );
    }
}

/// Checks `src` with one import, `org.example.lib/1`, whose body is `lib`.
fn with_lib(lib: &str, src: &str) -> Result<idl::Checked, Vec<idl::Diagnostic>> {
    let lib = format!(
        "edition 2026;\n[id(org.example.lib), object_id(reserved(2)), version(1.0)]\ninterface lib {{\n{lib}\n}}\n"
    );
    idl::check(
        src.as_bytes(),
        &mut |r: &idl_rt::names::InterfaceRef<'_>| {
            (r.name == "org.example.lib" && r.major == 1).then(|| lib.clone().into_bytes())
        },
        &idl::Limits::default(),
    )
}

/// What Cedar can't hold is refused in an object's attribute wherever it
/// sits: written there, behind an alias, in a struct, in a sequence of
/// structs, and through an import; and the diagnostic, on the attribute,
/// names it (ADR 0085, rule 3).
#[test]
fn what_cedar_cant_hold_is_refused_wherever_it_sits() {
    let object = |ty: &str| format!("[type(org.example.o)] object o {{ ok: u8, bad: {ty} }}");
    let mut imported = 0;
    // The declaration it needs, its type, and what the diagnostic calls it.
    for (decl, ty, what) in [
        ("", "f32", "a float"),
        ("", "f64", "a float"),
        ("", "bytes<4>", "bytes"),
        ("", "array<u8, 2>", "an array"),
        ("", "seq<array<id, 2>, 2>", "an array"),
        ("", "seq<u8?, 2>", "a sequence of optional elements"),
        ("", "cap<org.example.base/1>", "a capability"),
        ("", "cap<session>", "a capability"),
        ("union u { @1 a: u8 }", "u", "a union, 'u'"),
        ("[closed] union u { @1 a: u8 }", "u", "a union, 'u'"),
        (
            "struct hidden { [sensitive] s: string<4> }",
            "hidden",
            "a [sensitive] field, 's' of struct 'hidden'",
        ),
    ] {
        // Each case: the declarations beside the object, and its type.
        let alias = format!("{decl}\nalias al = {ty};\nalias al2 = al;");
        let nested = format!(
            "{decl}\nalias al = {ty};\nstruct inner {{ a: u8, x: al? }}\nstruct outer {{ i: inner }}"
        );
        for (decls, ty) in [
            (decl, ty.to_string()),
            (decl, format!("{ty}?")),
            (&alias, "al2".into()),
            (&nested, "inner".into()),
            (&nested, "outer?".into()),
            (&nested, "seq<outer, 3>".into()),
        ] {
            // A capability in a sequence is refused as an element too.
            let check = |r: Result<idl::Checked, Vec<idl::Diagnostic>>, src: &str| {
                let d = r.err().unwrap_or_else(|| panic!("accepted:\n{src}"));
                assert!(
                    d.iter().any(|d| d.code == Code::Type
                        && d.message.contains("attribute 'bad' of object 'o'")
                        && d.message.contains(what)
                        && src[d.span.start as usize..].starts_with("bad: ")),
                    "no {what:?}:\n{src}\n{d:#?}"
                );
            };
            let src = iface(&format!("{decls}\n{}", object(&ty)));
            check(common::check(src.as_bytes()), &src);
            // The same, with the declarations imported.
            let name = ty
                .trim_end_matches('?')
                .trim_start_matches("seq<")
                .trim_end_matches(", 3>");
            if !decls.contains(&format!(" {name} ")) {
                continue;
            }
            let src = format!(
                "edition 2026;\nuse org.example.lib/1.{{{name}}};\n\
                 [id(org.example.t), object_id(reserved(1)), version(1.0)]\n\
                 interface t {{\n{}\n}}\n",
                object(&ty)
            );
            check(with_lib(decls, &src), &src);
            imported += 1;
        }
    }
    // An alias and three of structs for every case, and each declared type.
    assert_eq!(imported, 11 * 4 + 3 * 2);
    // A slot stands only in a [kernel] interface, which imports nothing.
    let kernel = |body: &str| {
        iface_with(
            "id(aspis.kernel.t), object_id(reserved(1)), version(1.0), kernel",
            body,
        )
    };
    let slot = "slot<aspis.kernel.memory/1>";
    for body in [
        object(slot),
        format!("alias al = {slot};\n{}", object("al")),
        format!("[closed] struct s {{ x: {slot} }}\n{}", object("s")),
    ] {
        let d = common::check(kernel(&body).as_bytes()).unwrap_err();
        assert!(
            d.iter()
                .any(|d| d.code == Code::Type && d.message.contains("a slot")),
            "{body}\n{d:#?}"
        );
    }
}

/// What Cedar can hold is accepted, nested and imported alike.
#[test]
fn what_cedar_can_hold_is_accepted() {
    let decls = "enum e: u16 { a = 1 }
        flags f: u64 { a = 1 }
        alias al = string<8>;
        struct inner { a: i8?, b: seq<al, 4>, [nonzero] c: u64, [format(json)] d: string<8> }
        struct outer { i: inner, n: seq<seq<inner, 2>, 2>?, e: e, f: f }";
    let object = "[type(org.example.o)] object o {
        b: bool, i: i64, u: u64, s: string<4>, d: id, w: uuid, o: outer, q: seq<outer, 2>?, r: seq<u8, 3>
    }";
    accepted(&iface(&format!("{decls}\n{object}")));
    let src = format!(
        "edition 2026;\nuse org.example.lib/1.{{outer}};\n\
         [id(org.example.t), object_id(reserved(1)), version(1.0)]\n\
         interface t {{\n{object}\n}}\n"
    );
    with_lib(decls, &src).unwrap_or_else(|d| panic!("{d:#?}"));
}

/// `n` fields or attributes of one type.
fn many(n: usize, ty: &str) -> String {
    (0..n).map(|i| format!("a{i}: {ty}, ")).collect()
}

/// The walks of an attribute's type pass each declared type once. Structs
/// that each hold the one before 64 times have 2^42 paths, and no octets,
/// so no size limit stops them; and so have 31 that hold it twice.
#[test]
fn an_attributes_walk_is_linear() {
    let object = |width: usize, n: usize| {
        let mut s = String::from("[closed] struct t0 {}\n");
        for i in 1..n {
            let fields = many(width, &format!("t{}", i - 1));
            s += &format!("[closed] struct t{i} {{ {fields} }}\n");
        }
        let attrs = many(63, &format!("t{}", n - 1));
        iface(&format!("{s}[type(org.example.o)] object o {{ {attrs} }}"))
    };
    accepted(&object(64, 8));
    // Too deep for a request, and, past 32, for any value.
    refused(&object(2, 31), Code::Limit);
    refused(&object(2, 40), Code::Limit);
}

/// An object that no manager could ever ask about is refused: over 63
/// attributes, since a request holds 64 members and the parents are one, a
/// struct of over 64 fields, or attributes that nest over 8 deep (ADR 0085,
/// rule 6). `fuzz/cedar` checks the numbers with the library that writes
/// the requests.
#[test]
fn an_object_that_fits_no_request_is_refused() {
    let object = |ty: &str| format!("[type(org.example.o)] object o {{ ok: u8, bad: {ty} }}");
    let limit = |src: &str, what: &str| {
        let d = common::check(src.as_bytes()).expect_err(src);
        assert_eq!(d.len(), 1, "{src}\n{d:#?}");
        assert_eq!(d[0].code, Code::Limit);
        assert!(d[0].message.contains(what), "{d:#?}");
        src[d[0].span.start as usize..].to_string()
    };
    let of = |n: usize| {
        iface(&format!(
            "[type(org.example.o)] object o {{ {} }}",
            many(n, "u8")
        ))
    };
    accepted(&of(63));
    assert!(limit(&of(64), "has 64 attributes, over 63").starts_with("a63: "));
    // One that a minor adds counts too.
    let grown = of(63)
        .replace("version(1.0)", "version(1.1)")
        .replace("a62: u8, ", "a62: u8, [since(1.1)] a63: u8?");
    limit(&grown, "has 64 attributes");

    let wide = |n: usize| {
        format!(
            "struct wide {{ {} }}\nalias al = seq<wide, 2>;\nstruct outer {{ x: al? }}\n",
            many(n, "u8")
        )
    };
    for ty in ["wide", "al?", "outer", "seq<outer, 2>"] {
        accepted(&iface(&format!("{}{}", wide(64), object(ty))));
        let src = iface(&format!("{}{}", wide(65), object(ty)));
        let at = limit(&src, "holds struct 'wide', of over 64 fields");
        assert!(at.starts_with("bad: "));
    }
    // A struct that no object holds may be as wide as it likes.
    accepted(&iface(&format!("{}{}", wide(65), object("u8"))));

    // A struct is a level and a sequence is one. An alias, an enum and
    // flags are none, though flags are an array in a request.
    let nest = |n: usize, leaf: &str| {
        let mut s = String::from("flags f: u8 { x = 1 }\nalias al = f;\n");
        s += &format!("struct t1 {{ l: {leaf} }}\n");
        for i in 2..=n {
            s += &format!(
                "alias v{i} = t{};\nstruct t{i} {{ a: u8, b: v{i}? }}\n",
                i - 1
            );
        }
        s
    };
    for leaf in ["u8", "al", "id"] {
        accepted(&iface(&format!("{}{}", nest(8, leaf), object("t8"))));
        accepted(&iface(&format!(
            "{}{}",
            nest(7, leaf),
            object("seq<t7, 2>")
        )));
    }
    for (decls, ty) in [
        (nest(9, "u8"), "t9"),
        (nest(9, "u8") + "alias top = t9;\n", "top"),
        (nest(8, "u8"), "seq<t8, 2>"),
        (nest(8, "seq<u8, 2>"), "t8?"),
        (nest(7, "u8"), "seq<seq<t7, 1>, 1>"),
    ] {
        let src = iface(&format!("{decls}{}", object(ty)));
        let at = limit(&src, "nests 9 structs and sequences, over 8");
        assert!(at.starts_with("bad: "));
        // Imported, it is the same.
        let name = ty.trim_end_matches('?');
        if !name.contains('<') {
            let src = format!(
                "edition 2026;\nuse org.example.lib/1.{{{name}}};\n\
                 [id(org.example.t), object_id(reserved(1)), version(1.0)]\n\
                 interface t {{\n{}\n}}\n",
                object(ty)
            );
            let d = with_lib(&decls, &src).unwrap_err();
            assert!(d.iter().any(|d| d.message.contains("nests 9")), "{d:#?}");
        }
    }
}
