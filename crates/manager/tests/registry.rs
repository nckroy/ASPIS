// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! `aspis.base/1`: `describe` says what the manager knows of an object, and
//! `supports` never says otherwise (ADR 0079, rule 1).

use aspis_call::session::Object;
use aspis_interfaces::aspis::base::v1::{
    Server, consts, errors,
    methods::{describe, supports},
    types::{InterfaceReq, InterfaceVersion},
};
use aspis_manager::registry::{Base, Info, Presents, Type};
use aspis_object_id::well_known;
use idl_rt::{
    channel::{Ctx, Fail, FailKind, SessionState},
    rpc::v1::errors::Error as RpcError,
    view::Unknown,
    wire::{DecodeCx, EncodeCx, Mode, Writer, decode_all},
};

/// One object with an ID, of these interfaces.
struct One {
    id: [u8; 32],
    interfaces: Vec<InterfaceVersion>,
    attributes: Vec<u8>,
}

impl Presents for One {
    fn info(&self, object: &Object) -> Option<Info<'_>> {
        (*object == Object::Id(self.id)).then_some(Info {
            object: self.id,
            ty: Some(Type {
                id: well_known::directory_type().octets(),
                attributes: Some(&self.attributes),
            }),
            publisher: Some([0xAA; 32]),
            catalog_entry: None,
            interfaces: &self.interfaces,
        })
    }
}

fn version(interface: u8, major: u16, highest_minor: u16) -> InterfaceVersion {
    InterfaceVersion {
        interface: [interface; 32],
        major,
        highest_minor,
    }
}

fn one(interfaces: Vec<InterfaceVersion>) -> One {
    One {
        id: well_known::reserved(well_known::NAME_SERVICE)
            .unwrap()
            .octets(),
        interfaces,
        attributes: vec![7; consts::MAX_ATTRIBUTES as usize],
    }
}

fn cx() -> Ctx<'static, u32> {
    Ctx {
        session: SessionState {
            minor: 0,
            remote: false,
        },
        caps: &[],
        badge: 1,
        request_id: [0; 16],
        deadline: None,
    }
}

fn describe() -> describe::Request<'static> {
    describe::Request {
        unknown_: Unknown::default(),
    }
}

fn ask(interface: u8, major: u16, min_minor: u16) -> supports::Request<'static> {
    supports::Request {
        req: InterfaceReq {
            interface: [interface; 32],
            major,
            min_minor,
        },
        unknown_: Unknown::default(),
    }
}

#[test]
fn describe_says_what_the_manager_knows() {
    let one = one((0..12).map(|i| version(i, 1, 3)).collect());
    let mut base = Base::<_, u32>::new(&one, Object::Id(one.id));
    let reply = base.describe(&cx(), describe()).unwrap();
    assert_eq!(reply.info.object, one.id);
    // The class comes from the ID: a node service's.
    assert_eq!(reply.info.class, aspis_object_id::Class::NODE_SERVICE.0);
    assert_eq!(
        reply.info.r#type,
        Some(well_known::directory_type().octets())
    );
    assert_eq!(reply.info.publisher, Some([0xAA; 32]));
    assert_eq!(reply.info.catalog_entry, None);
    assert_eq!(reply.info.attributes.as_deref(), Some(&one.attributes[..]));
    // The most interfaces and the longest attributes fit a message.
    let mut buf = [0; 952];
    let mut w = Writer::new(&mut buf);
    reply.encode(&mut w, &EncodeCx::ANY).unwrap();
    let n = w.len();
    let mut dcx = DecodeCx::new(0, Mode::Strict, 0);
    let back = decode_all(&buf[..n], &mut dcx, describe::Reply::decode).unwrap();
    assert!(back.info.interfaces.iter().eq(one.interfaces));
}

/// For every interface, major and minor there may be, `supports` says what
/// a client works out from `describe`.
#[test]
fn supports_agrees_with_describe() {
    let sets = [
        vec![],
        vec![version(1, 1, 0)],
        vec![version(1, 1, 3), version(1, 2, 0), version(2, 1, 1)],
        vec![version(3, 2, u16::MAX), version(2, 1, 1)],
    ];
    for set in sets {
        let one = one(set);
        for interface in 0..4 {
            for major in 0..4 {
                for min in [0, 1, 2, 3, 4, u16::MAX] {
                    let mut base = Base::<_, u32>::new(&one, Object::Id(one.id));
                    let info = base.describe(&cx(), describe()).unwrap().info;
                    let row = info
                        .interfaces
                        .iter()
                        .find(|v| v.interface == [interface; 32] && v.major == major);
                    let told = row.map(|v| v.highest_minor).filter(|m| *m >= min);
                    let mut base = Base::<_, u32>::new(&one, Object::Id(one.id));
                    let got = base.supports(&cx(), ask(interface, major, min)).unwrap();
                    assert_eq!(got.minor, told, "{interface} {major} {min}");
                }
            }
        }
    }
}

fn is_gone<T>(r: Result<T, Fail<'_, errors::Error<'_>>>) -> bool {
    matches!(
        r.err().map(|f| f.kind),
        Some(FailKind::Rpc(RpcError::NoSuchObject(_)))
    )
}

/// An object that isn't there any more, or that has no ID, has no answer.
#[test]
fn what_isnt_presented_isnt_described() {
    let one = one(vec![version(1, 1, 0)]);
    for object in [Object::Unnamed, Object::Id([9; 32])] {
        let mut base = Base::<_, u32>::new(&one, object);
        assert!(is_gone(base.describe(&cx(), describe())));
        let mut base = Base::<_, u32>::new(&one, object);
        assert!(is_gone(base.supports(&cx(), ask(1, 1, 0))));
    }
}
