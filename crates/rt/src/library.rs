// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel interface library, as this process has it mapped (ADR 0059,
//! rules 3 and 5; kernel specification K59-K61).
//!
//! The library is per process: the creator maps its code at an address it
//! chooses (K60), and the startup block tells the runtime where (C17b),
//! which calls [`install`] once, before any call. `install` checks the
//! whole entry table with `aspis_kil_format::Table::read`, and keeps the
//! library's bytes and the versions it serves. Each call then finds its
//! function in the table without checking it again
//! (`aspis_kil_format::Table::trusted`):
//!
//! - an interface or major the library lacks is `aspis.rpc`'s
//!   `version_unsupported`, whose detail lists the majors it serves of the
//!   interface and the highest minor of each;
//! - a method past the entry's function count, or whose slot holds 0, is
//!   `no_such_method`, with the entry's highest minor as the session's.
//!
//! Neither makes a call (ADR 0065, rule 6; kernel specification K59).
//!
//! A library may carry any number of entries: every program links this
//! reader, and a later library stays readable by it while it carries the
//! majors the program uses (ADR 0059, rule 6; `aspis_kil_format`'s
//! "Extending the table"). The runtime records the versions of the first
//! [`MAX_ENTRIES`] only, for `version_unsupported`'s detail, which is
//! best-effort past them; calls look their entries up in the whole table.

use aspis_kil_format::{Error, HEADER_SIZE, Table, header};
use idl_rt::rpc::v1::types::VersionRange;

use crate::glue::Once;
use crate::kernel::Local;

/// The most entries whose versions the runtime records, for
/// `version_unsupported`'s detail (module docs). The library has 20 today,
/// one an interface major (the boot framebuffer's 21st has none until
/// C24); a library with more is installed all the same.
pub const MAX_ENTRIES: usize = 64;

/// Why [`install`] refused a library.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    /// The entry table is wrong.
    Table(Error),
    /// A library is installed already.
    Twice,
}

/// The installed library.
struct Installed {
    /// The library from its base to its code segment's end.
    bytes: &'static [u8],
    /// Each entry's interface, in the table's order.
    interfaces: [u16; MAX_ENTRIES],
    /// Each entry's major and highest minor, in the same order, so the
    /// majors of one interface are a run of it.
    served: [VersionRange; MAX_ENTRIES],
    count: usize,
}

static LIBRARY: Once<Installed> = Once::new();

/// Installs the library mapped at `base`, after checking its entry table.
///
/// # Safety
///
/// `base` is where the library's first page is mapped in this process,
/// readable from there to its code segment's end for the life of the
/// process, and unchanged: the creator maps it read-only (ADR 0059, rule
/// 3). On a host, any memory that holds a table, for tests.
#[allow(unsafe_code)]
pub unsafe fn install(base: *const u8) -> Result<(), InstallError> {
    if LIBRARY.get().is_some() {
        return Err(InstallError::Twice);
    }
    // SAFETY: the caller's promise: the library's first page is readable
    // at `base`, and the header is its first 32 octets.
    let head: &'static [u8] = unsafe { core::slice::from_raw_parts(base, HEADER_SIZE) };
    let h = header(head).map_err(InstallError::Table)?;
    // SAFETY: the caller's promise: readable to the code segment's end,
    // which the header gives, for the life of the process, unchanged.
    let bytes: &'static [u8] = unsafe { core::slice::from_raw_parts(base, h.code_end as usize) };
    let t = Table::read(bytes).map_err(InstallError::Table)?;
    let mut lib = Installed {
        bytes,
        interfaces: [0; MAX_ENTRIES],
        served: [const {
            VersionRange {
                major: 0,
                highest_minor: 0,
            }
        }; MAX_ENTRIES],
        count: 0,
    };
    // The first MAX_ENTRIES entries' versions; zip stops there.
    for (e, (i, s)) in t
        .entries()
        .zip(lib.interfaces.iter_mut().zip(lib.served.iter_mut()))
    {
        *i = e.interface;
        *s = VersionRange {
            major: e.major,
            highest_minor: e.minor,
        };
        lib.count += 1;
    }
    LIBRARY.set(lib).map_err(|_| InstallError::Twice)
}

/// Whether a library is installed.
pub fn installed() -> bool {
    LIBRARY.get().is_some()
}

/// The library's base, once installed.
pub fn base() -> Option<*const u8> {
    LIBRARY.get().map(|l| l.bytes.as_ptr())
}

/// The highest minor the library carries of `interface`'s `major`, if it
/// carries that major.
pub fn minor(interface: u16, major: u16) -> Option<u16> {
    let l = LIBRARY.get()?;
    Table::trusted(l.bytes)
        .ok()?
        .find(interface, major)
        .map(|e| e.minor)
}

/// The majors of `interface` the library serves, each with its highest
/// minor: `version_unsupported`'s detail. Empty when none is installed;
/// only those among the first [`MAX_ENTRIES`] entries (module docs).
pub(crate) fn served(interface: u16) -> &'static [VersionRange] {
    let Some(l) = LIBRARY.get() else {
        return &[];
    };
    let n = l.count.min(MAX_ENTRIES);
    let ifaces = l.interfaces.get(..n).unwrap_or(&[]);
    let start = ifaces.iter().position(|&i| i == interface);
    let end = ifaces.iter().rposition(|&i| i == interface);
    match (start, end) {
        (Some(s), Some(e)) => l.served.get(s..=e).unwrap_or(&[]),
        _ => &[],
    }
}

/// The address of `method`'s function in `interface`'s `major`: `Ok(None)`
/// when no library is installed, or why there is no function (module
/// docs).
pub(crate) fn function(
    interface: u16,
    major: u16,
    method: u16,
) -> Result<Option<*const u8>, Local> {
    let Some(l) = LIBRARY.get() else {
        return Ok(None);
    };
    let t = Table::trusted(l.bytes).map_err(|_| Local::VersionUnsupported { interface })?;
    let e = t
        .find(interface, major)
        .ok_or(Local::VersionUnsupported { interface })?;
    let f = t.function(&e, method).ok_or(Local::NoSuchMethod {
        method,
        minor: e.minor,
    })?;
    let at = usize::try_from(f).map_err(|_| Local::NoSuchMethod {
        method,
        minor: e.minor,
    })?;
    // The library's own pointer, so the function's keeps its provenance.
    Ok(Some(l.bytes.as_ptr().wrapping_add(at)))
}
