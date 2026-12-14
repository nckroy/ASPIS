// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The `[kernel]` conformance corpus, `tests/data/kernel/` (ADR 0059,
//! rule 5; ADR 0067, rule 10; `idl::kernel`):
//!
//! - every file in `ok/` checks clean, and the Rust back end generates its
//!   bindings, at its version and each earlier minor, and its ABI module.
//!   idl-fixtures compiles the bindings (`idl_fixtures::conformance`) and
//!   tests their word codecs; aspis-rt compiles the ABI modules with their
//!   glue and calls some of it. So a shape the checker takes in a
//!   `[kernel]` interface is one the back end generates code for that
//!   builds;
//! - every file in `bad/` is a shape the back end can't generate, which
//!   the checker refuses with each message its `// expect:` lines name.

mod common;

use std::{
    fs,
    path::{Path, PathBuf},
};

use idl::{Limits, rust::Flavor};
use idl_rt::names::InterfaceRef;

fn corpus(dir: &str) -> Vec<PathBuf> {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/kernel")
        .join(dir);
    let mut out: Vec<PathBuf> = fs::read_dir(&d)
        .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
        .flatten()
        .map(|e| e.path())
        // iCloud's conflict copies have a space in their names.
        .filter(|p| {
            p.extension().is_some_and(|x| x == "idl")
                && !p
                    .to_string_lossy()
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .contains(' ')
        })
        .collect();
    out.sort();
    out
}

fn check(src: &[u8]) -> Result<idl::Checked, Vec<idl::Diagnostic>> {
    idl::check(src, &mut |_: &InterfaceRef<'_>| None, &Limits::default())
}

#[test]
fn every_accepted_shape_generates() {
    let files = corpus("ok");
    assert!(files.len() >= 6, "the corpus has {} files", files.len());
    for f in files {
        let src = fs::read(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let c = check(&src).unwrap_or_else(|d| panic!("{}: {d:#?}", f.display()));
        let unit = c.unit();
        assert!(unit.is_kernel(), "{}: not [kernel]", f.display());
        let label = unit.name.rsplit('.').next().unwrap_or_default().to_string();
        let file = f.file_stem().unwrap_or_default().to_string_lossy();
        assert_eq!(label, file, "{}: named for its file", f.display());
        // An interface with no methods has no `Calls` and no glue.
        let methods = unit
            .members()
            .iter()
            .any(|m| matches!(m.kind, idl::ast::MemberKind::Method(_)));
        let code = idl::rust::generate(&c, Flavor::Crate, "v1", "x.idl", &[]);
        assert_eq!(code.contains("pub trait Calls"), methods, "{}", f.display());
        let abi = idl::rust::abi(&c, "x.idl", &[]);
        assert!(
            abi.contains(&format!("pub mod {label}_v1 {{")),
            "{}",
            f.display()
        );
        assert_eq!(abi.contains("mod glue_ {"), methods, "{}", f.display());
        for m in 0..unit.version.minor {
            let p = c.project(m);
            let _ = idl::rust::generate(&p, Flavor::Crate, "v1", "x.idl", &[]);
        }
    }
}

#[test]
fn every_refused_shape_is_refused_with_its_message() {
    let files = corpus("bad");
    assert!(files.len() >= 20, "the corpus has {} files", files.len());
    for f in files {
        let text = fs::read_to_string(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let expects: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("// expect: "))
            .collect();
        assert!(!expects.is_empty(), "{}: no `// expect:` line", f.display());
        let d = match check(text.as_bytes()) {
            Ok(_) => panic!("{}: accepted", f.display()),
            Err(d) => d,
        };
        for e in expects {
            assert!(
                d.iter().any(|x| x.message.contains(e)),
                "{}: no diagnostic says {e:?}; got {d:#?}",
                f.display()
            );
        }
        // Nothing else is wrong with it: each diagnostic is one of those
        // the file expects, so the fixture tests only its own shape.
        for x in &d {
            assert!(
                text.lines()
                    .filter_map(|l| l.strip_prefix("// expect: "))
                    .any(|e| x.message.contains(e)),
                "{}: an unexpected diagnostic {x:?}",
                f.display()
            );
        }
    }
}

/// The corpus's interfaces are their own: no file of it is under an
/// interface root, which xtask's checks, the fuzz gate and idl-fixtures'
/// main tree walk.
#[test]
fn the_corpus_is_under_no_interface_root() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/kernel");
    for r in common::roots() {
        assert!(!corpus.starts_with(&r), "{}", r.display());
    }
}

/// A `[kernel]` interface whose method takes `s0`, each `s<i>` naming
/// `s<i+1>` in `fan` fields, down to `s<depth>`, whose fields are `leaf`.
fn struct_dag(fan: usize, depth: usize, leaf: &str) -> String {
    let mut s = String::from(
        "edition 2026;\n[id(org.example.kc.dag), object_id(reserved(0x0f10)), version(1.0), kernel]\ninterface dag {\n",
    );
    for i in 0..depth {
        let fields: Vec<String> = (0..fan).map(|f| format!("f{f}: s{}", i + 1)).collect();
        s.push_str(&format!(
            "    [closed] struct s{i} {{ {} }}\n",
            fields.join(", ")
        ));
    }
    s.push_str(&format!("    [closed] struct s{depth} {{ {leaf} }}\n"));
    s.push_str("    @1 m(a: s0);\n    @2 n() -> s0;\n}\n");
    s
}

/// The checker's and the back end's walks of a struct-typed value visit
/// each named struct once at each depth, not each of its paths: a DAG of
/// structs `fan` wide and `depth` deep has `fan` to the `depth` paths
/// (`idl::kernel`'s `Walk`; the fuzz regression
/// `idl-front-end/kernel-struct-fan-out`). Before, fan-out 2 at depth 22
/// took seconds, and each level doubled it.
#[test]
fn struct_dags_take_polynomial_time() {
    let bound = std::time::Duration::from_secs(1);
    // Fan-out 2 as deep as the nesting limit allows, with an empty leaf,
    // which the checker takes and the back end generates; fan-out 256,
    // three deep, with a leaf of bytes, over the IPC buffer.
    for (fan, depth, leaf, accepted) in [(2, 31, "", true), (256, 3, "x: bytes<1>", false)] {
        let src = struct_dag(fan, depth, leaf);
        let start = std::time::Instant::now();
        let r = check(src.as_bytes());
        match (&r, accepted) {
            (Ok(c), true) => {
                let _ = idl::rust::generate(c, Flavor::Crate, "v1", "x.idl", &[]);
                let _ = idl::rust::abi(c, "x.idl", &[]);
            }
            (Err(d), false) => assert!(
                d.iter()
                    .any(|x| x.message.contains("of the IPC buffer, over the 928")),
                "fan {fan}, depth {depth}: {d:#?}"
            ),
            _ => panic!("fan {fan}, depth {depth}: {:?}", r.err()),
        }
        let took = start.elapsed();
        assert!(took < bound, "fan {fan}, depth {depth}: {took:?}");
        eprintln!("fan {fan}, depth {depth}: {took:?}");
    }
}

/// The walks' memo serves a whole check and a whole back-end pass, not
/// one parameter: a struct of 4096 empty structs, which the checker takes
/// as a buffer-borne value, carried by 4000 methods, half as a parameter
/// and half as a result, is walked once, not once for each method in each
/// of the passes that classify it (`idl::kernel::Memo`). With a memo per
/// parameter, the fuzz binary took 21 s on such a file.
#[test]
fn a_wide_struct_many_methods_carry_is_walked_once() {
    let bound = std::time::Duration::from_secs(1);
    let mut src = String::from(
        "edition 2026;\n[id(org.example.kc.wide), object_id(reserved(0x0f10)), version(1.0), kernel]\ninterface wide {\n    [closed] struct e {}\n",
    );
    let fields: Vec<String> = (0..4096).map(|f| format!("f{f}: e")).collect();
    src.push_str(&format!(
        "    [closed] struct w {{ {} }}\n",
        fields.join(", ")
    ));
    for i in 1..=4000 {
        if i % 2 == 0 {
            src.push_str(&format!("    @{i} m{i}(a: w);\n"));
        } else {
            src.push_str(&format!("    @{i} m{i}() -> w;\n"));
        }
    }
    src.push_str("}\n");
    let start = std::time::Instant::now();
    let c = check(src.as_bytes()).unwrap_or_else(|d| panic!("{d:#?}"));
    let _ = idl::rust::generate(&c, Flavor::Crate, "v1", "x.idl", &[]);
    let _ = idl::rust::abi(&c, "x.idl", &[]);
    let took = start.elapsed();
    assert!(took < bound, "{took:?}");
    eprintln!("4096 fields, 4000 methods: {took:?}");
}
