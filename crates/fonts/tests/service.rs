// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What `aspis.font/1` answers, over a session of a real server.

mod common;
#[path = "common/served.rs"]
mod served;

use aspis_fonts::{
    Checked,
    info::{BLOCK, Block, Name, limits::BLOCK_OCTETS},
    library::{File, Job, News, What},
};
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
    bind_for(site, "read")
}

fn bind_for(site: &Site, group: &'static str) -> Client {
    let caller = site.caller();
    let mut binder = Binder::new(&caller, site.grant());
    let want = Want {
        groups: Some(&[Str::Borrowed(group)]),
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
    site.service.borrow_mut().refused(1);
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

fn task(client: &mut Client, task: u32) -> Result<(u8, Option<u8>, Option<String>), u16> {
    let req = m::task::Request {
        task,
        unknown_: u(),
    };
    let got = client.task(&never(), req).map_err(|e| code(&e))?;
    let family = got.family.map(|f| f.to_string());
    Ok((got.progress.0, got.problem.map(|p| p.0), family))
}

fn load(client: &mut Client, file: &str) -> Result<u32, u16> {
    let req = m::load::Request {
        file: file.into(),
        by: None,
        at: Some(5),
        unknown_: u(),
    };
    let got = client.load(&never(), req).map_err(|e| code(&e))?;
    Ok(got.task)
}

const BUSY: u16 = 3;
const NO_TASK: u16 = 4;

#[test]
fn a_change_is_a_task_and_there_is_one_at_a_time() {
    let mut site = Site::new();
    let mut reader = bind(&site);
    let refused = m::load::Request {
        file: "a.ttf".into(),
        by: None,
        at: None,
        unknown_: u(),
    };
    let refused = reader.load(&never(), refused).unwrap_err();
    assert!(refused.app().is_none(), "the group says it: {refused:?}");

    let mut client = bind_for(&site, "change");
    assert_eq!(task(&mut client, 1 << 16), Err(NO_TASK));
    let first = load(&mut client, "a.ttf").unwrap();
    assert_eq!(first, (1 << 16) + 1);
    assert_eq!(task(&mut client, first), Ok((1, None, None)));
    assert_eq!(load(&mut client, "b.ttf"), Err(BUSY));
    {
        let mut service = site.service.borrow_mut();
        let [Job::Task(number, What::Load { file, at, .. })] = service.out.jobs[..] else {
            panic!("{:?}", service.out.jobs);
        };
        assert_eq!((number, file.as_str(), at), (first, "a.ttf", Some(5)));
        // Another task's end is none of its business.
        for (task, problem) in [(77, None), (first, Some(types::FontProblem::NO_ROOM))] {
            let family = Name::new("Any");
            service
                .hear(News::Ended {
                    task,
                    family,
                    problem,
                })
                .unwrap();
            assert_eq!(service.out.jobs.len(), 1);
        }
    }
    let over = Ok((3, Some(8), Some("Any".into())));
    assert_eq!(task(&mut client, first), over);
    // What can be no file's name fails at once, and nobody is asked.
    let second = load(&mut client, "A file").unwrap();
    assert_eq!(task(&mut client, second), Ok((3, Some(3), None)));
    assert_eq!(task(&mut client, first), Err(NO_TASK));
    site.service.borrow_mut().out.hears = false;
    assert_eq!(load(&mut client, "a.ttf"), Err(BUSY));
    assert_eq!(site.service.borrow().out.jobs.len(), 1);

    drop((reader, client));
    site.restart();
    let mut client = bind_for(&site, "change");
    assert_eq!(task(&mut client, second), Err(NO_TASK));
}

/// A font and the one that it replaces change places at once, and the chosen one
/// goes back when it is gone.
#[test]
fn fonts_come_and_go() {
    let site = Site::new();
    let mut client = bind(&site);
    site.add(&Made::plain("Noto Sans Mono").file());
    let hear = |news| site.service.borrow_mut().hear(news).unwrap();
    let passed = |file: &[u8], instead_of| News::Passed {
        file: File::Heap(file.into()),
        font: Box::new(Checked::new(file).unwrap()),
        digest: digest(file),
        shipped: false,
        instead_of,
    };
    let mono = |client: &mut Client| {
        let got = client.state(&never(), m::state::Request { unknown_: u() });
        let got = got.unwrap();
        let chosen = got.chosen.map(|c| c.to_string());
        (got.mono.to_string(), chosen, got.fonts)
    };
    let (one, two) = (Made::plain("Mine").file(), {
        let mut two = Made::plain("Mine");
        two.letters.pop();
        two.file()
    });
    hear(News::Chosen(Name::new("Mine")));
    let chosen = Some("Mine".to_string());
    assert_eq!(
        mono(&mut client),
        ("Noto Sans Mono".into(), chosen.clone(), 1)
    );
    hear(passed(&one, vec![]));
    assert_eq!(mono(&mut client), ("Mine".into(), chosen.clone(), 2));
    assert_eq!(
        chain(&mut client, &["Mine"], types::Generic::MONO, 400)[0],
        2
    );
    assert!(!block(&mut client, 2, 1).is_empty());
    hear(passed(&two, vec![digest(&one)]));
    assert_eq!(mono(&mut client), ("Mine".into(), chosen.clone(), 2));
    assert_eq!(
        chain(&mut client, &["Mine"], types::Generic::MONO, 400)[0],
        3
    );
    // Its outlines went with it.
    let old = m::outlines::Request {
        serial: 2,
        block: 1,
        from: 0,
        unknown_: u(),
    };
    assert_eq!(code(&client.outlines(&never(), old).unwrap_err()), 2);
    // No shipped one goes, whoever says so.
    let shipped = digest(&Made::plain("Noto Sans Mono").file());
    hear(News::Gone(vec![digest(&two), shipped]));
    assert_eq!(mono(&mut client), ("Noto Sans Mono".into(), chosen, 1));
}

#[test]
fn the_font_disk_is_read_anew_when_the_last_look_is_old() {
    let site = Site::new();
    let mut client = bind_for(&site, "change");
    let mut offers = |from| {
        let req = m::offers::Request {
            from,
            unknown_: u(),
        };
        let got = client.offers(&never(), req).unwrap();
        (got.disk.0, got.files.iter().count(), got.more)
    };
    let looks = || site.service.borrow().out.jobs.len();
    assert_eq!(offers(0), (2, 0, false));
    assert_eq!(offers(0), (2, 0, false));
    assert_eq!(looks(), 1, "one look at a time");
    let hear = |state| {
        let news = News::Disk(state, Vec::new());
        site.service.borrow_mut().hear(news).unwrap();
    };
    hear(types::DiskState::READY);
    assert_eq!((offers(0), offers(3)), ((3, 0, false), (3, 0, false)));
    assert_eq!(looks(), 1);
    use aspis_session::Kernel as _;
    assert!(site.client.sleep_until(site.client.now() + 2_001));
    assert_eq!((offers(3), looks()), ((3, 0, false), 1));
    assert_eq!((offers(0), looks()), ((2, 0, false), 2));
    hear(types::DiskState::NONE);
    assert_eq!(offers(0), (1, 0, false));
}
