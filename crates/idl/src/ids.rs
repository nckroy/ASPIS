// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Interface object IDs, written `reserved(n)` or in the object ID text
//! form (ADR 0067, rule 2; ADR 0070, rules 2 and 5). The octets come from
//! `aspis-object-id`, the one implementation of ADR 0070 (rule 11).

use aspis_object_id::{ObjectId, well_known};

use crate::ast::IdLit;

/// The 32-octet object ID that `reserved(n)` stands for: the reserved
/// authority (the Max UUID), sequence n, version 1, class `interface` and
/// random 0 (ADR 0070, rules 4 to 6). None unless n is an interface
/// number, `0x0001` to `0x0fff` (rule 5); the checker refuses any other.
///
/// The canonical form keeps `reserved(n)`, not these octets, so the
/// reserved authority's value is in no lock: C07's interim octets (the
/// Nil UUID, class 0) became these with a regeneration, and no published
/// lock changed.
pub fn reserved(n: u64) -> Option<[u8; 32]> {
    let n = u16::try_from(n).ok()?;
    well_known::interface(n).map(|id| id.octets())
}

/// The octets an `id-lit` stands for, or None when `reserved(n)`'s n
/// isn't an interface number.
pub fn octets(lit: &IdLit) -> Option<[u8; 32]> {
    match lit {
        IdLit::Reserved(n) => n
            .value
            .and_then(|v| u64::try_from(v).ok())
            .and_then(reserved),
        IdLit::Text(id) => Some(id.octets()),
    }
}

/// Why a text-form `object_id` can't name an interface, or None when it
/// can (ADR 0070, rules 3 to 7). A well-known number under the reserved
/// authority is written `reserved(n)`; under any other authority no
/// interface takes a number below 2^16. Any other interface ID is minted,
/// under a version 8 authority, at version 1 and in class `interface`.
pub fn text_problem(id: &ObjectId) -> Option<&'static str> {
    use aspis_object_id::Class;
    if id.is_well_known() && id.authority() == well_known::RESERVED_AUTHORITY {
        Some(
            "its sequence number is below 2^16, a well-known number, which is written reserved(n) (ADR 0070, rule 5)",
        )
    } else if id.is_well_known() {
        Some(
            "its sequence number is below 2^16, which no minted ID uses, and only the reserved authority's well-known numbers name interfaces (ADR 0070, rules 5 and 7)",
        )
    } else if !id.authority().is_v8() {
        Some(
            "its authority isn't a version 8 UUID, as every authority but the reserved one is (ADR 0070, rules 4, 8 and 9)",
        )
    } else if id.version() != ObjectId::VERSION_1 {
        Some("its version isn't 1, the only version defined (ADR 0070, rule 1)")
    } else if id.class() != Class::INTERFACE {
        Some("its class isn't interface, 0x0006 (ADR 0070, rule 3)")
    } else {
        None
    }
}
