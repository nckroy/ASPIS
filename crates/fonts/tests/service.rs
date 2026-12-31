// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis.font/1` answers, over a session of a real server.

mod common;
#[path = "common/served.rs"]
mod served;

use aspis_fonts::info::{BLOCK, Block, limits::BLOCK_OCTETS};
use aspis_interfaces::aspis::font::v1::{self as font, errors::Error, methods as m, types};
use aspis_session::{Binder, Session, Until, Want, testing::Thread};
use common::{Dot, Made, Shape, square};
use idl_rt::{
    channel::CallOptions,
    error::CallError,
    view::{Seq, Str, Unknown},
};
use served::{Site, digest};

type Client = font::Client<Session<'static, Thread>>;

fn u() -> Unknown<'static> {
    Unknown::default()
}

fn never() -> CallOptions {
    CallOptions::new(Until::Never.deadline())
}

fn bind(site: &Site) -> Client {
    let caller = site.caller();
    let mut binder = Binder::new(&caller, site.grant());
    let want = Want {
        groups: Some(&[Str::Borrowed("read")]),
        ..Want::all(&font::META, "test")
    };
    let channel = binder.bind(&want, Until::Never);
    font::Client {
        channel: channel.unwrap(),
    }
}

fn state(client: &mut Client) -> (u64, u8, bool, u8) {
    let got = client.state(&never(), m::state::Request { unknown_: u() });
    let got = got.unwrap();
    assert_eq!(
        (&*got.mono, &*got.sans),
        ("Noto Sans Mono", "Noto Sans Mono")
    );
    let fallbacks: Vec<_> = got.fallbacks.iter().map(|f| f.to_string()).collect();
    assert_eq!(fallbacks, ["Noto Sans Math", "Noto Sans Symbols"]);
    (got.generation, got.fonts, got.checking, got.refused)
}

fn chain(client: &mut Client, families: &[&str], generic: types::Generic, weight: u16) -> Vec<u32> {
    let families: Vec<Str<'_>> = families.iter().map(|f| (*f).into()).collect();
    let req = m::chain::Request {
        families: Seq::Slice(&families),
        generic,
        weight,
        unknown_: u(),
    };
    client.chain(&never(), req).unwrap().fonts.iter().collect()
}

fn code(e: &CallError<'_, Error<'_>>) -> u16 {
    e.app().expect("an error of the service's own").code()
}

/// All parts of a block's outlines.
fn block(client: &mut Client, serial: u32, block: u32) -> Vec<u8> {
    let mut octets = Vec::new();
    loop {
        let req = m::outlines::Request {
            serial,
            block,
            from: octets.len() as u32,
            unknown_: u(),
        };
        let got = client.outlines(&never(), req).unwrap();
        octets.extend_from_slice(&got.part);
        let length = got.length as usize;
        assert!(octets.len() <= length && length <= BLOCK_OCTETS);
        if octets.len() == length {
            return octets;
        }
        assert_eq!(got.part.len(), 800);
    }
}

fn bold() -> Made {
    Made {
        weight: 700,
        ..Made::plain("Noto Sans Mono")
    }
}

#[test]
fn fonts_are_there_as_they_pass_their_check() {
    let site = Site::new();
    let mut client = bind(&site);
    assert_eq!(state(&mut client), (1, 0, true, 0));
    assert!(chain(&mut client, &["Any"], types::Generic::MONO, 400).is_empty());

    let points = m::wait_points::Request { unknown_: u() };
    let mut points = client.wait_points(&never(), points).unwrap();
    let changed = points.caps.take(points.reply.changed).unwrap();
    use aspis_session::Kernel as _;
    assert_eq!(site.client.count(changed), Some(0));
    // Clients may read it, and no more.
    assert!(!site.client.advance(changed));

    let files = [
        Made::plain("Noto Sans Mono").file(),
        bold().file(),
        Made::with(
            "Noto Sans Math",
            vec![('\u{2200}', Shape::Dots(vec![square(0, 0, 9)]))],
        )
        .file(),
        Made::plain("Another").file(),
        Made::plain("One more").file(),
    ];
    let serials: Vec<_> = files.iter().map(|file| site.add(file)).collect();
    assert_eq!(serials, [1, 2, 3, 4, 5]);
    site.service.borrow_mut().refused();
    site.service.borrow_mut().checks(false);
    site.service.borrow_mut().checks(false);
    assert_eq!(site.client.count(changed), Some(7));
    assert_eq!(state(&mut client), (6, 5, false, 1));

    let list = |client: &mut Client, generation, from| {
        let req = m::list::Request {
            generation,
            from,
            unknown_: u(),
        };
        let got = client.list(&never(), req).map_err(|e| code(&e))?;
        let fonts: Vec<_> = got
            .fonts
            .iter()
            .map(|f| {
                let digest: Vec<u8> = f.digest.0.iter().collect();
                assert!(f.shipped);
                (f.serial, f.family.to_string(), f.weight, digest)
            })
            .collect();
        Ok::<_, u16>((fonts, got.more))
    };
    let (first, more) = list(&mut client, 6, 0).unwrap();
    assert!(more && first.len() == 4);
    assert_eq!(first[1].0, 2);
    assert_eq!((&*first[1].1, first[1].2), ("Noto Sans Mono", 700));
    assert_eq!(first[1].3, digest(&files[1]));
    let (last, more) = list(&mut client, 6, 4).unwrap();
    assert!(!more && last.len() == 1 && last[0].0 == 5);
    assert_eq!(list(&mut client, 6, 200).unwrap(), (vec![], false));
    assert_eq!(list(&mut client, 5, 0), Err(1), "changed");

    assert_eq!(chain(&mut client, &[], types::Generic::MONO, 400), [1, 3]);
    assert_eq!(
        chain(&mut client, &["another"], types::Generic(9), 700),
        [4, 2, 3]
    );
}

#[test]
fn widths_and_outlines_are_the_files() {
    let site = Site::new();
    let made = Made::plain("Noto Sans Mono");
    // The largest that a block may be: 32 letters of 4,096 places each.
    let many = |c: u32| {
        let dots: Vec<Dot> = (0..4_096_i32)
            .map(|i| ((i % 64) as i16, (i / 64 + c as i32) as i16, true))
            .collect();
        (char::from_u32(0x4000 + c).unwrap(), Shape::Dots(vec![dots]))
    };
    let large = Made::with("Large", (0..32).map(many).collect());
    let (file, large) = (made.file(), large.file());
    let (a, b) = (site.add(&file), site.add(&large));
    let mut client = bind(&site);

    let mut widths = |serial, block| {
        let req = m::widths::Request {
            serial,
            block,
            unknown_: u(),
        };
        let got = client.widths(&never(), req).map_err(|e| code(&e))?;
        Ok::<_, u16>((got.present, got.advances.0.iter().collect::<Vec<_>>()))
    };
    // U+007F isn't there.
    let (present, advances) = widths(a, 3).unwrap();
    assert_eq!(present, u32::MAX >> 1);
    assert_eq!(advances[..31], [500; 31]);
    assert_eq!(advances[31], 0);
    assert_eq!(widths(a, u32::MAX).unwrap(), (0, vec![0; 32]));
    assert_eq!(widths(7, 1), Err(2), "no font");

    let of = |site: &Site, serial, n| site.service.borrow().catalog().block(serial, n).unwrap();
    for n in [0, 1, 2, 3, 0x2588 / BLOCK, u32::MAX] {
        assert_eq!(block(&mut client, a, n), of(&site, a, n).to_vec());
    }
    let whole = block(&mut client, b, 0x4000 / BLOCK);
    assert_eq!(whole, of(&site, b, 0x4000 / BLOCK).to_vec());
    assert!(whole.len() > BLOCK_OCTETS / 3, "{}", whole.len());
    let about = site.service.borrow().catalog().fonts().list[1].about;
    assert!(Block::open(whole.into(), &about).is_ok());

    // Past the end there is nothing, and it is no error.
    for from in [100_000_000, u32::MAX] {
        let req = m::outlines::Request {
            serial: a,
            block: 1,
            from,
            unknown_: u(),
        };
        let got = client.outlines(&never(), req).unwrap();
        assert!(got.part.is_empty() && got.length > 0);
    }
    let req = m::outlines::Request {
        serial: 9,
        block: 1,
        from: 0,
        unknown_: u(),
    };
    assert_eq!(
        client.outlines(&never(), req).map_err(|e| code(&e)).err(),
        Some(2)
    );
}
