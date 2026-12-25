// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The coverage report's generated code (`cli/generated.rs`, the
//! `fuzz-gate` binary's module, included here): which rows count which
//! generated files and modules, that the table of generated files is the
//! crates' `include!`s, and how a module's lines, regions and functions
//! are cut from `llvm-cov`'s output.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{root, tracked};
use fuzz_gate::{TARGETS, crypto_repo::vectors::json, harness::Coverage};

#[path = "../src/cli/generated.rs"]
#[allow(dead_code)]
mod generated;

use generated::{GENERATED, Part, WITHOUT_CODE};

#[test]
fn rows_count_the_generated_code_they_fuzz() {
    let parts = |name: &str| generated::parts(fuzz_gate::target(name).unwrap());
    let interfaces = &GENERATED[0];
    assert_eq!(interfaces.file, "interfaces.rs");
    // idl-decode and idl-generated fuzz every generated module: each
    // generated file, whole.
    for name in ["idl-decode", "idl-generated"] {
        let p = parts(name);
        assert_eq!(p.len(), GENERATED.len(), "{name}");
        for (p, g) in p.iter().zip(GENERATED) {
            assert_eq!(*p, Part::Whole(g), "{name}");
        }
    }
    // A kernel row, its own module's word codec.
    let kernel: Vec<_> = TARGETS
        .iter()
        .filter(|t| t.name.starts_with("idl-kernel-"))
        .collect();
    assert!(!kernel.is_empty());
    for t in kernel {
        let object = t.name["idl-kernel-".len()..].replace('-', "_");
        let p = generated::parts(t);
        let [Part::Module { file, path }] = p.as_slice() else {
            panic!("{}: {p:?}", t.name);
        };
        assert_eq!(*file, interfaces, "{}", t.name);
        assert_eq!(*path, ["aspis", "kernel", object.as_str()], "{}", t.name);
        assert_eq!(
            p[0].label(),
            format!(
                "`aspis-interfaces`'s generated `aspis::kernel::{object}::{{plain, buffer, fuzz}}`"
            )
        );
    }
    assert_eq!(
        parts("idl-kernel-job-memory")[0].slug(),
        "aspis-interfaces-aspis-kernel-job-memory"
    );
    assert_eq!(
        Part::Whole(interfaces).slug(),
        "aspis-interfaces-interfaces"
    );
    // C18's runtime calls and serves through the interfaces' bindings, C19's
    // manifest is decoded by one, and C18's other three targets read through
    // every binding.
    for name in ["call-server", "call-client", "boot-manifest"] {
        assert_eq!(parts(name), [Part::Whole(interfaces)], "{name}");
    }
    // C27's records are read through their own interface's binding.
    assert_eq!(parts("tree-record"), [Part::Whole(interfaces)]);
    // And so are C25's.
    assert_eq!(parts("key-record"), [Part::Whole(interfaces)]);
    // The authorization service's log is read through the audit log's.
    assert_eq!(parts("authz-state"), [Part::Whole(interfaces)]);
    // A crash copy's head has an interface of its own.
    assert_eq!(parts("crash-copy"), [Part::Whole(interfaces)]);
    // And so does a server's log record.
    assert_eq!(parts("log-ring"), [Part::Whole(interfaces)]);
    assert_eq!(parts("log-kept"), [Part::Whole(interfaces)]);
    // The other network server binds, and so do the managers behind it.
    assert_eq!(parts("rpc-peer"), [Part::Whole(interfaces)]);
    // A node's certificates are asked for through the CA's.
    assert_eq!(parts("ca-request"), [Part::Whole(interfaces)]);
    for name in ["call-envelope", "call-text", "idl-bind"] {
        assert_eq!(parts(name), parts("idl-decode"), "{name}");
    }
    // The front end and the names parser run no generated code, and the
    // other targets have none.
    let some = [
        "idl-decode",
        "idl-generated",
        "call-server",
        "call-client",
        "call-envelope",
        "call-text",
        "idl-bind",
        "boot-manifest",
        "tree-record",
        "key-record",
        "authz-state",
        "crash-copy",
        "rpc-peer",
        "log-ring",
        "log-kept",
        "ca-request",
    ];
    for t in TARGETS {
        if !t.name.starts_with("idl-kernel-") && !some.contains(&t.name) {
            assert_eq!(generated::parts(t), [], "{}", t.name);
        }
    }
}

/// The source files of the crates the table names, as `(path, text)`.
fn table_crate_sources() -> Vec<(String, String)> {
    let mut crates: BTreeSet<&str> = BTreeSet::new();
    for t in TARGETS {
        for p in t.paths.iter().chain(t.extra_paths) {
            if p.strip_prefix("crates/").is_some_and(|c| !c.contains('/')) {
                crates.insert(p);
            }
        }
    }
    let globs: Vec<String> = crates.iter().map(|c| format!("{c}/src/*.rs")).collect();
    let globs: Vec<&str> = globs.iter().map(String::as_str).collect();
    tracked(&globs)
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(root().join(&p)).unwrap();
            (p, text)
        })
        .collect()
}

#[test]
fn the_generated_files_are_the_crates_includes() {
    let needle = "include!(concat!(env!(\"OUT_DIR\"), \"/";
    let mut have = BTreeSet::new();
    for (path, text) in table_crate_sources() {
        let krate = path.split_once("/src/").unwrap().0.to_string();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(needle) {
            rest = &rest[at + needle.len()..];
            let end = rest.find('"').unwrap();
            have.insert((krate.clone(), rest[..end].to_string()));
        }
    }
    let want: BTreeSet<(String, String)> = GENERATED
        .iter()
        .map(|g| (g.krate, g.file))
        .chain(WITHOUT_CODE.iter().copied())
        .map(|(krate, file)| (krate.to_string(), file.to_string()))
        .collect();
    assert_eq!(have, want);
    for g in GENERATED {
        let manifest = std::fs::read_to_string(root().join(g.krate).join("Cargo.toml")).unwrap();
        assert!(
            manifest.contains(&format!("\nname = \"{}\"\n", g.package)),
            "{} isn't {}",
            g.krate,
            g.package
        );
    }
}

#[test]
fn generated_files_are_found_in_the_build() {
    let names: Vec<String> = [
        "/r/crates/idl/src/lib.rs",
        "/r/build/fuzz/target-coverage/h/release/build/aspis-interfaces/9767/out/interfaces.rs",
        "/r/build/fuzz/target-coverage/h/release/build/idl-fixtures-ba55/out/fixtures.rs",
        "/r/build/fuzz/target-coverage/h/release/build/idl-fixtures-ba55/out/conformance.rs",
        "/r/build/fuzz/target-coverage/h/release/build/other/1/out/interfaces.rs",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(generated::find(&names, &GENERATED[0]), Ok(names[1].clone()));
    assert_eq!(generated::find(&names, &GENERATED[1]), Ok(names[2].clone()));
    assert_eq!(generated::find(&names, &GENERATED[2]), Ok(names[3].clone()));
    assert!(generated::find(&names[..1], &GENERATED[0]).is_err());
    let twice = [names[1].clone(), names[1].replace("9767", "fb1e")];
    assert!(generated::find(&twice, &GENERATED[0]).is_err());
    let export = format!(
        r#"{{"data":[{{"files":[{{"filename":"{}","summary":{{}}}},{{"filename":"{}","summary":{{}}}}],"totals":{{}}}}],"type":"llvm.coverage.json.export","version":"3.1.0"}}"#,
        names[0], names[1]
    );
    assert_eq!(generated::export_filenames(&export), names[..2]);
}

/// A generated file as `crates/interfaces/build.rs` nests it, cut short.
const SRC: &str = "\
pub mod aspis {
pub mod catalog {
pub mod v1 {
    pub mod plain {
        pub fn a() {}
    }
}
}
pub mod kernel {
pub mod job {
// a comment
pub mod v1 {
    pub const NAME: &str = \"aspis.kernel.job\";
    pub mod types {
        pub struct T;
    }
    pub mod plain {
        pub fn decode() {
            let x = 1;
        }
    }
    pub mod buffer {
    }
    pub mod fuzz {
        pub fn words() {}
    }
}

}
pub mod log_ring {
pub mod v1 {
}
}
}
}
";

#[test]
fn modules_are_cut_by_their_lines() {
    assert_eq!(
        generated::module_lines(SRC, &["aspis", "kernel", "job"]),
        Some((10, 29))
    );
    assert_eq!(
        generated::module_lines(SRC, &["aspis", "kernel", "log_ring"]),
        Some((30, 33))
    );
    assert_eq!(
        generated::module_lines(SRC, &["aspis", "catalog"]),
        Some((2, 8))
    );
    assert_eq!(
        generated::module_lines(SRC, &["aspis", "kernel", "reply"]),
        None
    );
    // `catalog`'s `plain` isn't `job`'s.
    assert_eq!(
        generated::submodules(SRC, (10, 29)),
        [
            ("types".to_string(), 14, 16),
            ("plain".to_string(), 17, 21),
            ("buffer".to_string(), 22, 23),
            ("fuzz".to_string(), 24, 26),
        ]
    );
}

/// The cut works on what the generator writes, not only on [`SRC`]: the
/// embedded interfaces, put together as `crates/interfaces/build.rs` puts
/// them into `interfaces.rs` (`idl::rust::Tree`), give each `idl-kernel-`
/// row a module, and in it the word codec's submodules. A change to the
/// back end's nesting or indentation fails here, per change, and not
/// first as every kernel row's "not measured" in the nightly's coverage.
#[test]
fn modules_are_cut_from_the_generated_file() {
    let mut tree = idl::rust::Tree::default();
    for i in fuzz_gate::idl_repo::LOADED.iter() {
        if i.repo.name == "aspis.rpc" {
            continue;
        }
        let module = format!("v{}", i.repo.major);
        let code = idl::rust::generate(
            &i.checked,
            idl::rust::Flavor::Crate,
            &module,
            i.repo.path,
            &idl::generate::spdx_lines(i.repo.idl),
        );
        tree.add(i.repo.name, &module, code);
    }
    tree.add_line(
        "aspis",
        "/// The system errors: idl-rt's binding of `aspis.rpc`.\npub use ::idl_rt::rpc;",
    );
    tree.register("::idl_rt::rpc::v1");
    let src = tree.render();
    let mut rows = 0;
    for t in TARGETS.iter().filter(|t| t.name.starts_with("idl-kernel-")) {
        let p = generated::parts(t);
        let [Part::Module { path, .. }] = p.as_slice() else {
            panic!("{}: {p:?}", t.name);
        };
        let (lo, hi) = generated::module_lines(&src, path)
            .unwrap_or_else(|| panic!("{}: no module {}", t.name, path.join("::")));
        let subs = generated::submodules(&src, (lo, hi));
        let names: Vec<&str> = subs.iter().map(|(n, _, _)| n.as_str()).collect();
        for want in generated::WORD_CODEC {
            assert!(
                names.contains(want),
                "{}: {want} isn't in {names:?}",
                t.name
            );
        }
        // Each submodule is inside the module, and opens on its own line.
        for (n, a, b) in &subs {
            assert!(lo < *a && a < b && *b < hi, "{}: {n} at {a}-{b}", t.name);
            let open = src.lines().nth(a - 1).unwrap();
            assert_eq!(open, format!("    pub mod {n} {{"), "{}", t.name);
        }
        rows += 1;
    }
    assert!(rows > 0);
}

/// `llvm-cov show -show-line-counts` on SRC's job module: blank counts
/// aren't executable lines, and large counts are abbreviated.
const SHOW: &str = "    1|       |pub mod aspis {
   17|       |    pub mod plain {
   18|  1.20k|        pub fn decode() {
   19|      0|            let x = 1;
   20|  1.20k|        }
   21|       |    }
   25|      3|        pub fn words() {}
   26|       |    }
  a|b|c
";

/// `llvm-cov export` for SRC's file: `decode` with two instantiations,
/// one that ran and one that didn't, `words`, which never ran, and a
/// function of another file.
fn export(file: &str) -> String {
    format!(
        r#"{{"data":[{{"files":[],"functions":[
{{"count":1200,"filenames":["{file}"],"name":"decode::<A>","regions":[[18,25,20,10,1200,0,0,0],[19,13,19,22,0,0,0,0],[19,22,20,9,0,0,0,3]]}},
{{"count":0,"filenames":["{file}"],"name":"decode::<B>","regions":[[18,25,20,10,0,0,0,0],[19,13,19,22,0,0,0,0]]}},
{{"count":0,"filenames":["{file}"],"name":"words","regions":[[25,26,25,28,0,0,0,0]]}},
{{"count":5,"filenames":["/other.rs","{file}"],"name":"other","regions":[[18,1,18,9,5,0,0,0],[18,1,18,9,5,1,0,0]]}}
],"totals":{{}}}}]}}"#
    )
}

#[test]
fn a_module_counts_its_lines_regions_and_functions() {
    let lines = generated::line_counts(SHOW);
    assert_eq!(
        lines,
        BTreeMap::from([(18, true), (19, false), (20, true), (25, true)])
    );
    let file = "/b/out/interfaces.rs";
    let export = json::parse(&export(file));
    let plain = generated::count_slice(&lines, &export, file, &[(17, 21)]);
    assert_eq!(
        plain,
        generated::Slice {
            coverage: Coverage {
                regions: 2,
                regions_missed: 1,
                functions: 1,
                functions_missed: 0,
                lines: 3,
                lines_missed: 1,
            },
            uncovered_lines: vec![19],
            uncovered_regions: vec![(19, 13, 19, 22)],
        }
    );
    let both = generated::count_slice(&lines, &export, file, &[(17, 21), (24, 26)]);
    assert_eq!(
        both.coverage,
        Coverage {
            regions: 3,
            regions_missed: 2,
            functions: 2,
            functions_missed: 1,
            lines: 4,
            lines_missed: 1,
        }
    );
    // Nothing of the file outside the ranges.
    let none = generated::count_slice(&lines, &export, file, &[(1, 10)]);
    assert_eq!(none, generated::Slice::default());
    let subs = vec![
        ("plain".to_string(), 17, 21, plain),
        ("fuzz".to_string(), 24, 26, generated::Slice::default()),
    ];
    let report = generated::slice_report("aspis::kernel::job", SRC, &subs, &both);
    assert!(report.contains("counted (plain, buffer, fuzz): lines 3/4 (75.0 %), regions 1/3 (33.3 %), functions 1/2 (50.0 %)"), "{report}");
    assert!(report.contains("19\t[plain]\tlet x = 1;\n"), "{report}");
    assert!(
        report.contains("25:26-25:28\t[fuzz]\tpub fn words() {}\n"),
        "{report}"
    );
}

#[test]
fn table_rows() {
    let c = Coverage {
        regions: 4,
        regions_missed: 1,
        functions: 2,
        functions_missed: 0,
        lines: 10,
        lines_missed: 5,
    };
    assert_eq!(
        generated::table_row("idl-kernel-job", "`x`", &c),
        "| `idl-kernel-job` | `x` | 50.0 % (5/10) | 75.0 % (3/4) | 100.0 % (2/2) |\n"
    );
    assert!(generated::report_totals("no totals").is_err());
}
