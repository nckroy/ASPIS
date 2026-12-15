// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The golden cores: each case of `common::cases` must write exactly its
//! file in `tests/data/`. `CORE_DUMP_BLESS=1` rewrites the files instead,
//! after a deliberate change to the format; `fuzz/gate`'s cross-check then
//! parses the new files with the `object` crate, which is the independent
//! check that they are right.

mod common;

use std::env;
use std::fs;

#[test]
fn every_case_writes_its_golden_core() {
    let bless = env::var_os("CORE_DUMP_BLESS").is_some();
    for mut f in common::cases() {
        let (data, _) = common::write_core(&mut f).expect("the case writes");
        let path = common::data_dir().join(format!("{}.core", f.name));
        if bless {
            fs::write(&path, &data).expect("the golden file is written");
            continue;
        }
        let golden = fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: {e}; run with CORE_DUMP_BLESS=1", path.display()));
        assert!(
            golden == data,
            "{} differs from what the writer writes; run with CORE_DUMP_BLESS=1 after a deliberate change",
            path.display()
        );
    }
}

#[test]
fn the_golden_cores_are_what_the_cases_say() {
    use aspis_core_dump::read::Core;
    use aspis_core_dump::{PAGE, truncated};

    let two = fs::read(common::data_dir().join("two-threads.core")).expect("two-threads.core");
    let core = Core::parse(&two).expect("it parses");
    // The note, then text (one run), data (two runs: its middle page is
    // absent), the library, the stack below the stack pointer, then the
    // stack from it up; the device page isn't resident.
    assert_eq!(core.program_headers(), 7);
    let segments: Vec<(u64, u32, usize)> = core
        .segments()
        .map(|s| (s.address, s.flags, s.data.len() / PAGE))
        .collect();
    assert_eq!(
        segments,
        [
            (common::TEXT, 5, 2),
            (common::DATA, 6, 1),
            (common::DATA + 0x2000, 6, 1),
            (common::LIBRARY, 5, 1),
            (common::STACK, 6, 1),
            (common::STACK + 0x1000, 6, 2),
        ]
    );
    let t = core.truncation().expect("the truncation note");
    assert_eq!((t.flags, t.left_out, t.holes), (0, 0, 0));

    let cut = fs::read(common::data_dir().join("truncated.core")).expect("truncated.core");
    let core = Core::parse(&cut).expect("it parses");
    let segments: Vec<(u64, usize)> = core
        .segments()
        .map(|s| (s.address, s.data.len() / PAGE))
        .collect();
    // The faulting thread's stack, from its stack pointer's page up, then
    // the first text page.
    assert_eq!(segments, [(common::TEXT, 1), (common::STACK + 0x1000, 2)]);
    let t = core.truncation().expect("the truncation note");
    assert_eq!(t.flags, truncated::LIMIT);
    assert_eq!(t.left_out, 5);
    assert!(cut.len() as u64 <= common::truncated().limit);
}
