// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `idlc` end to end (ADR 0067, rule 7; docs/design/call-language.md,
//! "The lock and the canonical form"): the repository's files check; an
//! edited published minor, a bad lock and a stale generated file fail;
//! `lock` publishes once; `check --write` makes a new file's lock and
//! generated files; `schema` checks and writes a root's Cedar schema
//! fragments (ADR 0085, rule 1).

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Runs idlc; returns whether it succeeded, and its output.
fn idlc(args: &[&str], roots: &[&Path]) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_idlc"));
    cmd.arg(args[0]);
    for r in roots {
        cmd.arg("--root").arg(r);
    }
    cmd.arg("--grammars").arg(repo().join("grammars"));
    cmd.args(&args[1..]);
    let out = cmd.output().unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.success(), text)
}

/// A fresh copy of the catalog example under a root of its own.
fn catalog_copy(name: &str) -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    let dir = root.join("aspis/catalog");
    fs::create_dir_all(&dir).unwrap();
    for e in fs::read_dir(repo().join("interfaces/aspis/catalog")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), dir.join(e.file_name())).unwrap();
    }
    (root, dir.join("v1.idl"))
}

#[test]
fn the_repositorys_files_check() {
    let roots = [
        repo().join("interfaces"),
        repo().join("crates/idl/tests/data/interfaces"),
    ];
    let roots: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    let (ok, out) = idlc(&["check"], &roots);
    assert!(ok, "{out}");
    assert!(
        out.contains("ok   ") && out.contains("org.example.kinds/1.2"),
        "{out}"
    );
}

#[test]
fn an_edited_published_minor_fails() {
    let (root, idl) = catalog_copy("edited");
    let src = fs::read_to_string(&idl).unwrap();
    // withdrawn is in 1.0, which the lock publishes.
    fs::write(&idl, src.replace("withdrawn = 2", "retired = 2")).unwrap();
    let (ok, out) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(!ok);
    assert!(out.contains("a published minor changed"), "{out}");
}

#[test]
fn bad_locks_fail() {
    let (root, idl) = catalog_copy("locks");
    let lock = idl.with_extension("idl.lock");
    let text = fs::read_to_string(&lock).unwrap();
    // A gap: minor 1 without minor 0.
    fs::write(&lock, text.replace("1.0 sha3-256", "1.1 sha3-256")).unwrap();
    let (ok, out) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(!ok);
    assert!(out.contains("expected minor 1.0"), "{out}");
    // Nothing published, so the version can only be 1.0.
    let empty: String = text
        .lines()
        .filter(|l| l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(&lock, empty).unwrap();
    let (ok, out) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(!ok);
    assert!(
        out.contains("the version is the newest published minor"),
        "{out}"
    );
}

#[test]
fn a_stale_generated_file_fails() {
    let (root, idl) = catalog_copy("stale");
    let dir = idl.parent().unwrap();
    fs::write(dir.join("v1.5.abnf"), "x = %x00\n").unwrap();
    let (ok, out) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(!ok);
    assert!(
        out.contains("v1.5.abnf: error: a generated file for no minor"),
        "{out}"
    );
    // An edited generated file fails too.
    fs::remove_file(dir.join("v1.5.abnf")).unwrap();
    let g = dir.join("v1.1.vectors");
    let text = fs::read_to_string(&g).unwrap();
    fs::write(&g, text.replacen("ok@", "err@", 1)).unwrap();
    let (ok, out) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(!ok);
    assert!(out.contains("differs from what idlc generates"), "{out}");
}

#[test]
fn lock_publishes_once() {
    let (root, idl) = catalog_copy("publish");
    let lock = idl.with_extension("idl.lock");
    let before = fs::read_to_string(&lock).unwrap();
    let (ok, out) = idlc(&["lock", idl.to_str().unwrap()], &[&root]);
    assert!(ok, "{out}");
    assert!(out.contains("published 1.1"), "{out}");
    let after = fs::read_to_string(&lock).unwrap();
    assert!(after.starts_with(&before) && after.lines().count() == before.lines().count() + 1);
    let (ok, out) = idlc(&["lock", idl.to_str().unwrap()], &[&root]);
    assert!(ok, "{out}");
    assert!(out.contains("already published"), "{out}");
    assert_eq!(fs::read_to_string(&lock).unwrap(), after);
    // The published hash is the canonical form's.
    let (ok, canon) = idlc(&["canon", idl.to_str().unwrap(), "1"], &[&root]);
    assert!(ok && canon.starts_with("edition 2026;\n"), "{canon}");
}

/// A method the newest minor adds to a group an earlier minor has is
/// printed, by `check` and by `lock`, and fails neither (ADR 0085, rule 5).
#[test]
fn a_group_that_grows_is_noted() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("widened");
    let _ = fs::remove_dir_all(&root);
    let dir = root.join("org/example/grow");
    fs::create_dir_all(&dir).unwrap();
    let idl = dir.join("v1.idl");
    let write = |minor: u16, more: &str| {
        let text = format!(
            "// SPDX-FileCopyrightText: 2026 Example\n// SPDX-License-Identifier: Apache-2.0\n\
             edition 2026;\n\
             [id(org.example.grow), object_id(0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-00000000000100d2-01-0006-0000000000), version(1.{minor}), groups(read)]\n\
             interface grow {{\n    [group(read)] @1 one() -> u8;\n{more}}}\n"
        );
        fs::write(&idl, text).unwrap();
    };
    let path = idl.to_str().unwrap();
    let run = |args: &[&str]| {
        let (ok, out) = idlc(args, &[&root]);
        assert!(ok, "{out}");
        out
    };
    write(0, "");
    assert!(!run(&["check", "--write", path]).contains("note:"));
    assert!(!run(&["lock", path]).contains("note:"));
    let two = "    [since(1.1), group(read)] @2 two() -> u8;\n    [since(1.1)] @3 three();\n";
    write(1, two);
    let note =
        format!("{path}: note: 1.1 adds two to @read: every grant of that group covers it\n");
    for args in [
        &["check", "--write", path][..],
        &["check", path],
        &["lock", path],
    ] {
        let out = run(args);
        assert_eq!(out.matches("note:").count(), 1, "{out}");
        assert!(out.contains(&note), "{out}");
    }
    // It is the newest minor's: 1.2 adds nothing to the group.
    write(2, &format!("{two}    [since(1.2)] @4 four();\n"));
    assert!(!run(&["check", "--write", path]).contains("note:"));
}

#[test]
fn check_write_makes_a_new_files_lock_and_grammars() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("new");
    let _ = fs::remove_dir_all(&root);
    let dir = root.join("org/example/tiny");
    fs::create_dir_all(&dir).unwrap();
    let idl = dir.join("v1.idl");
    fs::write(
        &idl,
        "// SPDX-FileCopyrightText: 2026 Example\n// SPDX-License-Identifier: Apache-2.0\n\
         edition 2026;\n\
         [id(org.example.tiny), object_id(0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-00000000000100d1-01-0006-0000000000), version(1.0)]\n\
         interface tiny {\n    @1 echo(x: string<8>) -> string<8>;\n}\n",
    )
    .unwrap();
    let (ok, _) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(!ok, "no lock yet");
    let (ok, out) = idlc(&["check", "--write", idl.to_str().unwrap()], &[&root]);
    assert!(ok, "{out}");
    let (ok, out) = idlc(&["check", idl.to_str().unwrap()], &[&root]);
    assert!(ok, "{out}");
    // The generated files carry the IDL file's own notice.
    let g = fs::read_to_string(dir.join("v1.0.abnf")).unwrap();
    assert!(g.starts_with(
        "; SPDX-FileCopyrightText: 2026 Example\n; SPDX-License-Identifier: Apache-2.0\n; uses: core\n"
    ));
    assert!(dir.join("v1.0.text.vectors").exists() && dir.join("v1.idl.lock").exists());
    // A walk of the root finds the file when none is named.
    let (ok, out) = idlc(&["build"], &[&root]);
    assert!(ok && out.contains("org.example.tiny/1.0"), "{out}");
}

/// `x.v1` and `x` major 1 would share the Rust module `x::v1`: each is
/// refused while the other is under the roots.
#[test]
fn a_module_path_clash_fails() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("clash");
    let _ = fs::remove_dir_all(&root);
    let tiny = |name: &str, last: &str, id: &str| {
        format!(
            "// SPDX-FileCopyrightText: 2026 Example\n// SPDX-License-Identifier: Apache-2.0\n\
             edition 2026;\n\
             [id({name}), object_id({id}), version(1.0)]\n\
             interface {last} {{\n    @1 echo(x: string<8>) -> string<8>;\n}}\n"
        )
    };
    // Minted interface IDs, in the text form (ADR 0070, rule 2).
    let id = |b: &str| {
        format!("0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-00000000000100{b}-01-0006-0000000000")
    };
    let parent = root.join("org/example/v1.idl");
    let child = root.join("org/example/v1/v1.idl");
    fs::create_dir_all(child.parent().unwrap()).unwrap();
    fs::write(&parent, tiny("org.example", "example", &id("e1"))).unwrap();
    fs::write(&child, tiny("org.example.v1", "v1", &id("e2"))).unwrap();
    for f in [&parent, &child] {
        let (ok, out) = idlc(&["build", f.to_str().unwrap()], &[&root]);
        assert!(!ok, "{out}");
        assert!(out.contains("rename one"), "{out}");
    }
    // Alone, each is fine.
    fs::remove_file(&parent).unwrap();
    let (ok, out) = idlc(&["build", "--write", child.to_str().unwrap()], &[&root]);
    assert!(ok, "{out}");
}

/// A root of its own with two interfaces: `org.example.a`, which has a
/// method and a type, and `org.example.b`, whose type implements `a` too.
/// Returns the root and both IDL files.
fn schema_root(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    let mut files = Vec::new();
    for (last, n, body) in [
        (
            "a",
            "a1",
            "    [type(org.example.box), implements(org.example.a/1)]\n    object box {\n        size: u32,\n    }\n    @1 open();\n",
        ),
        (
            "b",
            "b1",
            "    [type(org.example.lid), parents(org.example.box), implements(org.example.a/1)]\n    object lid {\n    }\n",
        ),
    ] {
        let dir = root.join("org/example").join(last);
        fs::create_dir_all(&dir).unwrap();
        let idl = dir.join("v1.idl");
        fs::write(
            &idl,
            format!(
                "// SPDX-FileCopyrightText: 2026 Example\n// SPDX-License-Identifier: Apache-2.0\n\
                 edition 2026;\n\
                 [id(org.example.{last}), object_id(0e8a3c1f-5b7d-8e2a-9c4f-6d1b3a5e7c90-00000000000100{n}-01-0006-0000000000), version(1.0)]\n\
                 interface {last} {{\n{body}}}\n"
            ),
        )
        .unwrap();
        files.push(idl);
    }
    let b = files.pop().unwrap();
    (root, files.pop().unwrap(), b)
}

/// `idlc schema`: a missing fragment fails, `--write` makes it, and then a
/// check passes, until a fragment, or another file's type, changes.
#[test]
fn schema_writes_and_checks_fragments() {
    let (root, a, b) = schema_root("schema");
    let (sa, sb) = (
        a.with_extension("cedarschema"),
        b.with_extension("cedarschema"),
    );
    let run = |args: &[&str]| idlc(args, &[&root]);

    let (ok, out) = run(&["schema"]);
    assert!(!ok, "{out}");
    assert_eq!(out.matches("v1.cedarschema: error: missing").count(), 2);
    assert!(!sa.exists());
    let (ok, out) = run(&["schema", "--write"]);
    assert!(ok, "{out}");
    let (ok, out) = run(&["schema"]);
    assert!(ok && out.contains(": 2 Cedar schema fragments"), "{out}");
    // The IDL file's notice and what made it, as comments, then the text,
    // which lists both files' types.
    let text = fs::read_to_string(&sa).unwrap();
    assert!(
        text.starts_with(
            "// SPDX-FileCopyrightText: 2026 Example\n// SPDX-License-Identifier: Apache-2.0\n//\n\
             // org.example.a/1.0: the Cedar schema fragment, generated by idlc from v1.idl\n"
        ),
        "{text}"
    );
    assert!(text.contains("\n\nnamespace aspis {\n"), "{text}");
    assert!(
        text.contains("resource: [org::example::box, org::example::lid],"),
        "{text}"
    );

    // An edited fragment fails, however small the change, and so do a
    // cut one and a missing one; each is written back.
    let other = fs::read_to_string(&sb).unwrap();
    for bad in [
        Some(text.replace("Long", "String")),
        Some(text[..text.len() - 1].to_string()),
        Some(format!("{text}\n")),
        None,
    ] {
        match &bad {
            Some(t) => fs::write(&sa, t).unwrap(),
            None => fs::remove_file(&sa).unwrap(),
        }
        let (ok, out) = run(&["schema"]);
        assert!(!ok, "{out}");
        let want = if bad.is_some() {
            "v1.cedarschema: error: differs from what idlc generates"
        } else {
            "v1.cedarschema: error: missing"
        };
        assert_eq!(out.matches("error:").count(), 1, "{out}");
        assert!(out.contains(want), "{out}");
        // A check writes nothing.
        assert_eq!(fs::read_to_string(&sa).ok(), bad);
        assert!(run(&["schema", "--write"]).0);
        assert_eq!(fs::read_to_string(&sa).unwrap(), text);
        assert_eq!(fs::read_to_string(&sb).unwrap(), other);
    }

    // A type that stops implementing the interface makes the interface's
    // fragment stale, though its own file didn't change.
    let src = fs::read_to_string(&b).unwrap();
    fs::write(&b, src.replace(", implements(org.example.a/1)", "")).unwrap();
    let (ok, out) = run(&["schema"]);
    assert!(!ok, "{out}");
    assert!(
        out.contains(&format!("{}: error: differs", sa.display())),
        "{out}"
    );
    assert!(run(&["schema", "--write"]).0);
    let after = fs::read_to_string(&sa).unwrap();
    assert!(after.contains("resource: [org::example::box],"), "{after}");
    // `idlc check` has nothing to say of a fragment.
    let (ok, out) = run(&["build", "--write"]);
    assert!(ok, "{out}");
    let (ok, out) = run(&["build"]);
    assert!(ok, "{out}");
}

/// A fragment that no IDL file gives fails the check, and `--write`
/// removes it when idlc could have written it.
#[test]
fn schema_refuses_leftover_fragments() {
    let (root, a, _) = schema_root("schema-leftover");
    let run = |args: &[&str]| idlc(args, &[&root]);
    assert!(run(&["schema", "--write"]).0);
    let dir = a.parent().unwrap();
    let old = dir.join("v2.cedarschema");
    let hand = dir.join("notes.cedarschema");
    // iCloud's copies are skipped.
    fs::write(dir.join("v1 2.cedarschema"), "x").unwrap();
    fs::write(&old, "").unwrap();
    let (ok, out) = run(&["schema"]);
    assert!(!ok);
    assert!(
        out.contains("v2.cedarschema: error: a Cedar schema fragment of no IDL file"),
        "{out}"
    );
    assert!(run(&["schema", "--write"]).0);
    assert!(!old.exists());
    // One idlc never writes is left for a person to remove.
    fs::write(&hand, "").unwrap();
    for args in [&["schema"][..], &["schema", "--write"]] {
        let (ok, out) = run(args);
        assert!(!ok && out.contains("notes.cedarschema: error:"), "{out}");
        assert!(hand.exists());
    }
}

/// A set that can't be joined fails, names the file at fault, and writes
/// nothing; only the first root is joined; and `schema` takes no file.
#[test]
fn schema_reports_what_it_cant_join() {
    let (root, a, b) = schema_root("schema-bad");
    let src = fs::read_to_string(&b).unwrap();
    fs::write(&b, src.replace("parents(org.example.box)", "parents(x.y)")).unwrap();
    let (ok, out) = idlc(&["schema", "--write"], &[&root]);
    assert!(!ok);
    assert!(
        out.contains(&format!(
            "{}: error: org.example.b/1: type org.example.lid's parent x.y is declared nowhere in the set",
            b.display()
        )),
        "{out}"
    );
    assert!(!a.with_extension("cedarschema").exists());

    // The second root only resolves imports, whatever is in it.
    let (good, ga, _) = schema_root("schema-good");
    let (ok, out) = idlc(&["schema", "--write"], &[&good, &root]);
    assert!(ok, "{out}");
    assert!(ga.with_extension("cedarschema").exists());
    assert!(!a.with_extension("cedarschema").exists());

    // A file that doesn't check, an empty root, and a file's name.
    fs::write(&b, "edition 2026;\n").unwrap();
    assert!(!idlc(&["schema"], &[&root]).0);
    let empty = root.join("none");
    fs::create_dir_all(&empty).unwrap();
    let (ok, out) = idlc(&["schema"], &[&empty]);
    assert!(!ok && out.contains("no IDL files under this root"), "{out}");
    let (ok, out) = idlc(&["schema", ga.to_str().unwrap()], &[&good]);
    assert!(!ok && out.contains("usage:"), "{out}");
}
