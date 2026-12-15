// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `cargo xtask symbolize`: names the addresses in a kernel panic's report,
//! or a user program's addresses, with functions, inlined frames, files
//! and lines from the ELF (Executable and Linkable Format) file's DWARF
//! debugging information (ADR 0061, rule 2; kernel specification K68).
//!
//! ```text
//! cargo xtask symbolize [--elf <file>] [<log> | -]
//! cargo xtask symbolize --elf <file> [--base <hex>] <address or offset>…
//! ```
//!
//! **A kernel log.** The panic path prints the kernel's build ID, `kernel
//! build <64 hex digits>`, the SHA3-256 digest of `kernel.elf`, and then
//! each frame as an offset from the kernel's start, such as
//! `#0  +0x0004048c kernel_main+0x4`. `symbolize` reads the log, from the
//! file or from standard input, finds the build ID, and picks the
//! `kernel.elf` in `build/production/` or `build/test/` whose digest it is.
//! `--elf` names the file instead, and `symbolize` warns when its digest
//! isn't the log's. A build covers its report from the `KERNEL PANIC`
//! line, which comes before the build ID and may hold offsets of its own,
//! so the lines before any report, such as a boot line's user-program
//! offsets, are named against no kernel. It echoes the log, and after each
//! line of a report that holds an offset (a `+0x…` word, not a symbol's
//! `name+0x…`), it prints the frames
//! at the ELF file's lowest load address plus the offset: the function,
//! each function inlined there, and the file and line, with the build's
//! remapped `/aspis/` prefix (ADR 0038, rule 1) mapped back to this
//! checkout. Offsets keep working when C78 randomizes the kernel's base.
//!
//! **A user program.** With `--elf` and addresses, `symbolize` names each
//! address in that file: a `+0x…` offset from the file's lowest load
//! address, or a `0x…` address, taken as the file's own unless `--base`
//! gives the address the file was loaded at.
//!
//! The DWARF reader is `addr2line`, over `gimli`'s `DwarfSections`, and
//! the ELF reader `object`, pinned to the fuzz workspace's version (ADR
//! 0068, rule 3). Names are demangled by `rustc-demangle`'s alternate form,
//! as the panic symbol table's are.

use std::{
    fs,
    io::Read as _,
    path::{Path, PathBuf},
};

use addr2line::gimli;
use object::{Object, ObjectSection, read::elf::ElfFile64};

use crate::{Flavor, fail, ksyms, root};

/// The words before a build ID in a panic report.
const BUILD_MARK: &str = "kernel build ";

/// `cargo xtask symbolize` (module docs).
pub fn run(args: &[String]) {
    let mut elf: Option<PathBuf> = None;
    let mut base: Option<u64> = None;
    let mut positional = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--elf" => elf = Some(it.next().unwrap_or_else(|| usage()).into()),
            "--base" => {
                let v = it.next().unwrap_or_else(|| usage());
                base = Some(parse_hex(v).unwrap_or_else(|| fail(format!("--base {v}: not hex"))));
            }
            "-" => positional.push(a.clone()),
            s if s.starts_with("--") => usage(),
            _ => positional.push(a.clone()),
        }
    }
    let addresses: Option<Vec<Address>> = if positional.is_empty() {
        None
    } else {
        positional.iter().map(|p| Address::parse(p)).collect()
    };
    if let Some(addresses) = addresses {
        let Some(elf) = elf else {
            fail("symbolize: naming addresses needs --elf <file>")
        };
        let data = read(&elf);
        let s = Symbolizer::new(&data).unwrap_or_else(|e| fail(format!("{}: {e}", elf.display())));
        for (arg, a) in positional.iter().zip(addresses) {
            println!("{arg}");
            for line in s.describe(a.in_file(s.base, base)) {
                println!("        {line}");
            }
        }
        return;
    }
    if base.is_some() {
        fail("symbolize: --base goes with addresses, not a log");
    }
    if positional.len() > 1 {
        usage();
    }
    let text = match positional.first().map(String::as_str) {
        None | Some("-") => {
            let mut t = Vec::new();
            std::io::stdin()
                .read_to_end(&mut t)
                .unwrap_or_else(|e| fail(format!("standard input: {e}")));
            String::from_utf8_lossy(&t).into_owned()
        }
        Some(path) => String::from_utf8_lossy(&read(Path::new(path))).into_owned(),
    };
    let out = log(&text, elf.as_deref());
    for w in &out.warnings {
        eprintln!("xtask: symbolize: {w}");
    }
    print!("{}", out.text);
}

fn usage() -> ! {
    fail(
        "usage: cargo xtask symbolize [--elf <file>] [<log> | -]\n       \
         cargo xtask symbolize --elf <file> [--base <hex>] <address or offset>…",
    )
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| fail(format!("{}: {e}", path.display())))
}

/// `0x`-prefixed or bare hex.
fn parse_hex(s: &str) -> Option<u64> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// An address on the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Address {
    /// `+0x…`: an offset from the file's lowest load address.
    Offset(u64),
    /// `0x…`: an address, the file's own or, with `--base`, where the file
    /// was loaded.
    Absolute(u64),
}

impl Address {
    fn parse(s: &str) -> Option<Self> {
        match s.strip_prefix('+') {
            Some(off) if off.starts_with("0x") => parse_hex(off).map(Self::Offset),
            Some(_) => None,
            None if s.starts_with("0x") => parse_hex(s).map(Self::Absolute),
            None => None,
        }
    }

    /// The address in the file, whose lowest load address is `file_base`;
    /// `loaded_at` is where the file was loaded, if it was moved.
    fn in_file(self, file_base: u64, loaded_at: Option<u64>) -> u64 {
        match (self, loaded_at) {
            (Self::Offset(o), _) => file_base.wrapping_add(o),
            (Self::Absolute(a), None) => a,
            (Self::Absolute(a), Some(b)) => a.wrapping_sub(b).wrapping_add(file_base),
        }
    }
}

/// The offsets in a log line: each word that starts `+0x` after a space,
/// or at the line's start, read as far as its hex digits go. A symbol's
/// `name+0x40` isn't one, nor is an absolute `0x…` address.
fn offsets(line: &str) -> Vec<u64> {
    line.split_whitespace()
        .filter_map(|w| w.strip_prefix("+0x"))
        .filter_map(|w| {
            let end = w.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(w.len());
            u64::from_str_radix(&w[..end], 16).ok()
        })
        .collect()
}

/// The build ID a panic report's own line names, `kernel build <64 hex
/// digits>` with nothing but white space after the digits, in lowercase.
/// So another line that only mentions a build, such as xtask's own
/// `xtask: kernel build ID <id> (… symbols, …)`, opens no report, and the
/// lines after it aren't named against that kernel.
fn build_id(line: &str) -> Option<String> {
    let at = line.find(BUILD_MARK)?;
    let rest = &line[at + BUILD_MARK.len()..];
    let id = rest.get(..64)?;
    (id.bytes().all(|c| c.is_ascii_hexdigit()) && rest[64..].trim().is_empty())
        .then(|| id.to_ascii_lowercase())
}

/// What [`log`] made of a log.
#[derive(Debug, Default)]
pub struct Output {
    /// The log, with each offset's frames after its line.
    pub text: String,
    /// What couldn't be done, for standard error.
    pub warnings: Vec<String>,
}

/// The kernel ELF file whose build ID, SHA3-256 of the file, is `id`,
/// among the builds in `build/`.
fn kernel_for(id: &str) -> Option<PathBuf> {
    [Flavor::Production, Flavor::Test]
        .into_iter()
        .map(|f| f.out().join("kernel.elf"))
        .find(|p| fs::read(p).is_ok_and(|d| ksyms::hex(&ksyms::build_id(&d)) == id))
}

/// The words that start a panic report, before its build ID.
const REPORT_MARK: &str = "KERNEL PANIC";

/// Symbolizes a kernel log (module docs): `elf` names the kernel ELF file,
/// or the build in `build/` whose digest the log names is used.
pub fn log(text: &str, elf: Option<&Path>) -> Output {
    log_with(text, elf, &kernel_for)
}

/// [`log`], with `resolve` finding the kernel ELF file of a build ID.
///
/// The panic path prints its `KERNEL PANIC:` line before the build ID,
/// and a kernel exception's message holds offsets (`ELR +0x…`). So the
/// builds are found first: each `kernel build` line's build covers the
/// lines from the `KERNEL PANIC` line just before it (after any earlier
/// report), or from the build line itself if there is none, up to the
/// next report. Lines before any report, such as a boot line's user
/// program offsets, are named against no kernel, unless `--elf` names
/// one. The log "names no kernel build" only if it has offsets and no
/// build line at all.
fn log_with(text: &str, elf: Option<&Path>, resolve: &dyn Fn(&str) -> Option<PathBuf>) -> Output {
    let mut out = Output::default();
    let lines: Vec<&str> = text.lines().collect();
    // The first pass: each report's first line and its build ID.
    let mut reports: Vec<(usize, String)> = Vec::new();
    let mut after_last = 0;
    for (i, line) in lines.iter().enumerate() {
        if let Some(id) = build_id(line) {
            let start = (after_last..i)
                .rev()
                .find(|&j| lines[j].contains(REPORT_MARK))
                .unwrap_or(i);
            reports.push((start, id));
            after_last = i + 1;
        }
    }
    // The ELF files the log needs, each read once, and, for each line, the
    // one its offsets are in.
    let mut elves: Vec<Vec<u8>> = Vec::new();
    let forced = match elf.map(|p| (p, fs::read(p))) {
        Some((_, Ok(d))) => {
            elves.push(d);
            Some(0)
        }
        Some((p, Err(e))) => {
            out.warnings.push(format!("{}: {e}", p.display()));
            None
        }
        None => None,
    };
    let forced_id = forced.map(|i| ksyms::hex(&ksyms::build_id(&elves[i])));
    if reports.is_empty() && elf.is_none() && lines.iter().any(|l| !offsets(l).is_empty()) {
        out.warnings
            .push("the log names no kernel build; name the kernel with --elf".into());
    }
    // The second pass: the ELF file for each line. Before any report, the
    // named one, if any.
    let mut by_line: Vec<Option<usize>> = Vec::with_capacity(lines.len());
    let mut current = forced;
    let mut next = reports.iter().peekable();
    for (i, line) in lines.iter().enumerate() {
        if let Some((_, id)) = next.next_if(|(start, _)| *start == i) {
            current = match (elf, &forced_id) {
                (Some(p), Some(fid)) => {
                    if fid != id {
                        out.warnings.push(format!(
                            "{} is build {fid}, but the log names build {id}: its frames may be wrong",
                            p.display()
                        ));
                    }
                    forced
                }
                (Some(_), None) => None,
                (None, _) => match resolve(id).and_then(|p| fs::read(p).ok()) {
                    Some(d) => {
                        elves.push(d);
                        Some(elves.len() - 1)
                    }
                    None => {
                        out.warnings.push(format!(
                            "no kernel.elf in {} has build {id}; name it with --elf",
                            crate::build_dir().display()
                        ));
                        None
                    }
                },
            };
        }
        by_line.push(if build_id(line).is_some() {
            None
        } else {
            current
        });
    }
    let symbolizers: Vec<Option<Symbolizer<'_>>> = elves
        .iter()
        .map(|d| Symbolizer::new(d).map_err(|e| out.warnings.push(e)).ok())
        .collect();
    for (line, elf) in lines.iter().zip(by_line) {
        out.text.push_str(line);
        out.text.push('\n');
        let Some(s) = elf.and_then(|i| symbolizers[i].as_ref()) else {
            continue;
        };
        for o in offsets(line) {
            for l in s.describe(s.base.wrapping_add(o)) {
                out.text.push_str("        ");
                out.text.push_str(&l);
                out.text.push('\n');
            }
        }
    }
    out
}

/// One frame at an address: a function, or a function inlined into the
/// one after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub function: Option<String>,
    pub file: Option<String>,
    pub line: Option<u32>,
}

/// An ELF file's DWARF, ready for lookups.
pub struct Symbolizer<'d> {
    ctx: addr2line::Context<gimli::EndianSlice<'d, gimli::RunTimeEndian>>,
    symbols: object::SymbolMap<object::SymbolMapName<'d>>,
    /// The file's lowest load address, which offsets count from.
    pub base: u64,
}

impl<'d> Symbolizer<'d> {
    pub fn new(data: &'d [u8]) -> Result<Self, String> {
        let file =
            ElfFile64::<'_, object::Endianness>::parse(data).map_err(|e| format!("ELF: {e}"))?;
        let endian = if file.is_little_endian() {
            gimli::RunTimeEndian::Little
        } else {
            gimli::RunTimeEndian::Big
        };
        let sections = gimli::DwarfSections::load(|id: gimli::SectionId| {
            Ok::<_, gimli::Error>(
                file.section_by_name(id.name())
                    .and_then(|s| s.data().ok())
                    .unwrap_or(&[]),
            )
        })
        .map_err(|e| format!("DWARF: {e}"))?;
        let dwarf = sections.borrow(|s| gimli::EndianSlice::new(s, endian));
        let ctx = addr2line::Context::from_dwarf(dwarf).map_err(|e| format!("DWARF: {e}"))?;
        Ok(Self {
            ctx,
            symbols: file.symbol_map(),
            base: ksyms::base(&file)?,
        })
    }

    /// The frames at `address`, innermost first: each function inlined
    /// there, then the function that holds them. Empty if the DWARF says
    /// nothing about the address.
    pub fn frames(&self, address: u64) -> Vec<Frame> {
        let mut out = Vec::new();
        let Ok(mut it) = self.ctx.find_frames(address).skip_all_loads() else {
            return out;
        };
        while let Ok(Some(f)) = it.next() {
            out.push(Frame {
                function: f
                    .function
                    .as_ref()
                    .and_then(|n| n.raw_name().ok())
                    .map(|n| demangle(&n)),
                file: f.location.as_ref().and_then(|l| l.file).map(local_path),
                line: f.location.as_ref().and_then(|l| l.line),
            });
        }
        out
    }

    /// The lines that describe `address`: its frames, or, without DWARF
    /// for it, the ELF symbol that holds it.
    pub fn describe(&self, address: u64) -> Vec<String> {
        let frames = self.frames(address);
        if frames.is_empty() {
            return vec![match self.symbols.containing(address) {
                Some(s) => format!(
                    "{}+{:#x} (no line information)",
                    demangle(s.name()),
                    address - s.address()
                ),
                None => format!("{address:#x}: no symbol"),
            }];
        }
        let last = frames.len() - 1;
        frames
            .into_iter()
            .enumerate()
            .map(|(i, f)| {
                let name = f.function.unwrap_or_else(|| "?".into());
                let at = match (f.file, f.line) {
                    (Some(file), Some(line)) => format!("{file}:{line}"),
                    (Some(file), None) => file,
                    _ => "?".into(),
                };
                if i == last {
                    format!("{name} at {at}")
                } else {
                    format!("{name} at {at}, inlined into")
                }
            })
            .collect()
    }
}

/// A demangled name, as the panic symbol table writes it: without the
/// legacy mangling's hash.
fn demangle(name: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(name))
}

/// A source path, with the build's `/aspis/` prefix (ADR 0038, rule 1)
/// mapped back to this checkout.
fn local_path(file: &str) -> String {
    match file.strip_prefix("/aspis/") {
        Some(rest) => root().join(rest).display().to_string(),
        None => file.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ksyms::fixture;
    use object::ObjectSymbol;

    /// The fixture's global symbol `name`, by address.
    fn address_of(data: &[u8], name: &str) -> u64 {
        let file = ElfFile64::<'_, object::Endianness>::parse(data).unwrap();
        file.symbols()
            .find(|s| s.name() == Ok(name))
            .unwrap_or_else(|| panic!("no {name}"))
            .address()
    }

    #[test]
    fn offsets_are_words_that_start_with_a_plus() {
        assert_eq!(offsets("  #0  +0x0004048c kernel_main+0x4"), [0x4048c]);
        assert_eq!(offsets("  elr +0x0001a2c0 foo+0x40"), [0x1a2c0]);
        assert_eq!(
            offsets("KERNEL PANIC: unexpected: ESR 0x96000045, ELR +0x1a2c0, FAR 0x0 (x.rs:3)"),
            [0x1a2c0]
        );
        assert_eq!(offsets("+0x10\r"), [0x10]);
        assert!(offsets("foo+0x40 0xffff800000040000 +0xzz +0x").is_empty());
    }

    #[test]
    fn a_build_id_is_found_in_a_line() {
        let id = "ab".repeat(32);
        assert_eq!(build_id(&format!("kernel build {id}")), Some(id.clone()));
        assert_eq!(
            build_id(&format!("\r[uart] kernel build {}\r", id.to_uppercase())),
            Some(id.clone())
        );
        assert_eq!(build_id("kernel build unknown"), None);
        assert_eq!(build_id(&format!("kernel build {}", &id[..60])), None);
        // A line that goes on after the digits is no report's.
        assert_eq!(
            build_id(&format!(
                "xtask: kernel build {id} (9 symbols, 1 KiB of table)"
            )),
            None
        );
        assert_eq!(build_id(&format!("kernel build {id}0")), None);
    }

    /// A log that holds xtask's own build line before the UART's boot
    /// lines, as `cargo xtask run 2>&1 | tee` writes it: the build line
    /// opens no report, so the boot line's user-program offset gets no
    /// frames, and the log names no build.
    #[test]
    fn xtasks_build_line_opens_no_report() {
        let path = fixture::elf();
        let data = fs::read(&path).unwrap();
        let id = ksyms::hex(&ksyms::build_id(&data));
        for build in [
            format!("xtask: kernel build {id} (9 symbols, 1 KiB of table)\n"),
            format!("xtask: kernel build ID {id} (9 symbols, 1 KiB of table)\n"),
        ] {
            let boot = "aspis stub: root server, 2 segments, entry +0x10\n";
            let text = format!("{build}{boot}");
            let resolve = |want: &str| (want == id).then(|| path.clone());
            let out = log_with(&text, None, &resolve);
            assert_eq!(out.text, text, "no frames under any line");
            assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
            assert!(out.warnings[0].contains("names no kernel build"));
        }
    }

    #[test]
    fn addresses_on_the_command_line() {
        assert_eq!(Address::parse("+0x40"), Some(Address::Offset(0x40)));
        assert_eq!(Address::parse("0x4040"), Some(Address::Absolute(0x4040)));
        assert_eq!(Address::parse("4040"), None);
        assert_eq!(Address::parse("+40"), None);
        assert_eq!(Address::parse("panic.log"), None);
        assert_eq!(Address::Offset(0x40).in_file(0x1000, None), 0x1040);
        assert_eq!(Address::Absolute(0x1040).in_file(0x1000, None), 0x1040);
        // Loaded at 0x40_0000, so 0x40_0040 is the file's 0x1040.
        assert_eq!(
            Address::Absolute(0x40_0040).in_file(0x1000, Some(0x40_0000)),
            0x1040
        );
    }

    /// The fixture's functions, by address, with their files and lines;
    /// a call site in `caller` names `caller`.
    #[test]
    fn the_fixtures_addresses_are_named() {
        let data = fs::read(fixture::elf()).unwrap();
        let s = Symbolizer::new(&data).unwrap();
        let leaf = address_of(&data, "fixture_leaf");
        let frames = s.frames(leaf);
        let last = frames.last().unwrap();
        assert_eq!(last.function.as_deref(), Some("fixture_leaf"));
        let file = last.file.as_deref().unwrap();
        // The remapped /aspis/ prefix is the checkout again.
        assert!(file.starts_with(&root().display().to_string()), "{file}");
        assert!(file.ends_with("fixture.rs"), "{file}");
        assert!(last.line.is_some());

        let start = address_of(&data, "_start");
        let lines = s.describe(start);
        assert!(lines.last().unwrap().starts_with("_start at "), "{lines:?}");
        // An address nothing holds.
        assert_eq!(s.describe(0x10), ["0x10: no symbol"]);
    }

    /// A log with the fixture's build ID and an offset into `caller`: the
    /// line is echoed, and the frames follow it.
    #[test]
    fn a_log_is_symbolized() {
        let path = fixture::elf();
        let data = fs::read(&path).unwrap();
        let s = Symbolizer::new(&data).unwrap();
        let id = ksyms::hex(&ksyms::build_id(&data));
        let caller = ElfFile64::<'_, object::Endianness>::parse(&data[..])
            .unwrap()
            .symbols()
            .find(|x| {
                x.name()
                    .is_ok_and(|n| demangle(n) == "ksyms_fixture::inner::caller")
            })
            .unwrap()
            .address();
        let off = caller + 4 - s.base;
        let text = format!(
            "KERNEL PANIC: forced (kernel/src/main.rs:1)\nkernel build {id}\n\
             backtrace, as offsets from the kernel's start:\n  #0  +0x{off:08x} caller+0x4\n"
        );
        let out = log(&text, Some(&path));
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert!(out.text.starts_with(&text), "{}", out.text);
        let extra = &out.text[text.len()..];
        assert!(
            extra.contains("ksyms_fixture::inner::caller at "),
            "{extra}"
        );
        assert!(extra.contains("fixture.rs:"), "{extra}");

        // A log of another build: still symbolized with the named file,
        // with a warning.
        let other = text.replace(&id, &"0".repeat(64));
        let out = log(&other, Some(&path));
        assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
        assert!(out.warnings[0].contains("may be wrong"));
        assert!(out.text.contains("ksyms_fixture::inner::caller at "));

        // A log that names no build, and no --elf: echoed, with a warning.
        let out = log("  #0  +0x00000010 x+0x0\n", None);
        assert_eq!(out.text, "  #0  +0x00000010 x+0x0\n");
        assert_eq!(out.warnings.len(), 1);
    }

    /// A whole log without `--elf`: a boot line's user-program offset
    /// before the report, then an exception's `KERNEL PANIC` line, whose
    /// `ELR +0x…` comes before the build ID. The build is found by its ID
    /// and covers the panic line; the boot line is named against nothing;
    /// and nothing warns.
    #[test]
    fn a_panic_line_before_its_build_id_is_symbolized() {
        let path = fixture::elf();
        let data = fs::read(&path).unwrap();
        let s = Symbolizer::new(&data).unwrap();
        let id = ksyms::hex(&ksyms::build_id(&data));
        let off = address_of(&data, "fixture_leaf") - s.base;
        let boot = "root server: loaded, entry +0x00000010\n";
        let panic = format!(
            "KERNEL PANIC: unexpected synchronous exception: ESR 0x96000045, \
             ELR +0x{off:08x}, FAR 0x0 (kernel/src/exceptions.rs:1)\n"
        );
        let text = format!("{boot}{panic}kernel build {id}\n");
        let resolve = |want: &str| (want == id).then(|| path.clone());
        let out = log_with(&text, None, &resolve);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        // The boot line is echoed with no frames under it.
        assert!(
            out.text.starts_with(&format!("{boot}{panic}")),
            "{}",
            out.text
        );
        // The panic line's ELR is named, before the build line.
        let after = &out.text[boot.len() + panic.len()..];
        let (frames, rest) = after.split_at(after.find("kernel build").unwrap());
        assert!(frames.contains("fixture_leaf at "), "{}", out.text);
        assert_eq!(rest, format!("kernel build {id}\n"));

        // A build nobody has: one warning, naming the build.
        let out = log_with(&text, None, &|_| None);
        assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
        assert!(out.warnings[0].contains(&id));
    }
}
