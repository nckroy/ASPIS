// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The key service's three interfaces can be served together by a server
//! that has no room for long answers in its reply cache (ADR 0071, rule 2).
//! So no answer with a key, a signature or a recovery key is ever kept there.

use aspis_call::limits::{
    Caching, Limits, Served, StartError, Tables, Timing, Worst, caching, check,
};
use aspis_interfaces::aspis::keys::{manage::v1 as manage, root::v1 as root, v1 as keys};
use idl_rt::meta::{InterfaceMeta, MethodMeta};

fn start(metas: [&'static InterfaceMeta; 3]) -> Result<(), StartError> {
    let limits = Limits {
        spilled_per_account: 0,
        ..Limits::DEFAULT
    };
    let served = metas.map(|meta| Served {
        meta,
        highest_minor: meta.minor,
    });
    let tables = Tables::for_limits(&limits).unwrap();
    check(&limits, &Timing::at(1_000_000_000), &tables, &served).map(|_| ())
}

/// `meta` with one method changed.
fn with(meta: &InterfaceMeta, number: u16, change: fn(&mut MethodMeta)) -> &'static InterfaceMeta {
    let mut methods = meta.methods.to_vec();
    change(methods.iter_mut().find(|m| m.number == number).unwrap());
    Box::leak(Box::new(InterfaceMeta {
        methods: Box::leak(methods.into_boxed_slice()),
        ..*meta
    }))
}

#[test]
fn the_three_interfaces_need_no_room_for_long_answers() {
    assert_eq!(start([&keys::META, &manage::META, &root::META]), Ok(()));
}

/// Without its mark, any method with a long answer keeps the server from
/// starting. So nobody drops one unnoticed.
#[test]
fn a_dropped_mark_keeps_the_server_from_starting() {
    let metas = [&keys::META, &manage::META, &root::META];
    let mut long = Vec::new();
    for (at, meta) in metas.iter().enumerate() {
        for m in meta.methods {
            let mut changed = metas;
            changed[at] = with(meta, m.number, |m| {
                m.idempotent = false;
                m.readonly = false;
            });
            let refused = StartError::ReplyNeverFits {
                interface: meta.name,
                method: m.number,
            };
            let spills = Worst::of(m).spilled > 0;
            let want = if spills { Err(refused) } else { Ok(()) };
            assert_eq!(start(changed), want, "{}.{}", meta.name, m.name);
            if spills {
                long.push(m.name);
            }
        }
    }
    let want = [
        // aspis.keys
        "sign",
        "public_key",
        // aspis.keys.manage
        "certify_node",
        "public_key",
        "request",
        "succession",
        // aspis.keys.root
        "make",
        "open",
        "sign",
        "sealed",
        "emergency",
    ];
    assert_eq!(long, want);
}

/// Every mark of the root key's ten methods, long answer or not: a recovery
/// key is short, and only its mark keeps it out of the cache.
#[test]
fn only_seals_empty_answer_is_kept() {
    let marks: Vec<_> = root::META
        .methods
        .iter()
        .map(|m| (m.name, m.idempotent, m.readonly))
        .collect();
    let (idempotent, readonly) = ((true, false), (false, true));
    let want = [
        ("make", idempotent),
        ("fill", idempotent),
        ("open", idempotent),
        ("sign", idempotent),
        ("seal", (false, false)),
        ("sealed", readonly),
        ("recovery", readonly),
        ("check", idempotent),
        ("end", idempotent),
        ("emergency", readonly),
    ];
    assert_eq!(marks, want.map(|(name, (i, r))| (name, i, r)));
    for m in root::META.methods {
        let kept = caching(m) == Caching::Answer;
        assert_eq!(kept, m.name == "seal", "{}", m.name);
        if kept {
            assert_eq!(Worst::of(m), Worst::default(), "and it is empty");
        }
    }
}
