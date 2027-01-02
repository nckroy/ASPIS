// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Every method of `aspis.node/1`: who may call it, what it asks of whom, and
//! what becomes of each answer and error.

mod common;

use aspis_interfaces::aspis::{
    kernel::log_ring::v1::types::Level as Rung,
    node::v1::{self as node, errors::Error, methods as m, types as t},
    root::v1::types as of_root,
};
use aspis_node_manager::{
    Told,
    behind::{FontWish, NotBegun, NotSet, NotShut, TOGETHER, WITHIN},
    serve::Did,
};
use aspis_session::{
    Session, Until,
    testing::{Fault, Thread},
};
use common::*;
use idl_rt::{channel::CallOptions, error::CallError};

type Client = node::Client<Session<'static, Thread>>;

/// How a call ended without an answer: the interface's error, or the name of
/// the system's.
#[derive(Clone, Debug, PartialEq)]
enum No {
    App(Error<'static>),
    Rpc(&'static str),
}

fn no(e: CallError<'_, Error<'_>>) -> No {
    match e.app() {
        Some(e) => No::App(idl_rt::view::IntoOwned::into_owned(e.clone())),
        None => No::Rpc(e.rpc().and_then(|e| e.name()).unwrap_or("?")),
    }
}

const NOT_GRANTED: No = No::Rpc("method_not_granted");

fn no_answer() -> No {
    No::App(Error::NoAnswer(node::errors::detail::NoAnswer {
        unknown_: u(),
    }))
}

fn date(seconds: i64, nanos: u32) -> t::Date {
    t::Date { seconds, nanos }
}

fn time(c: &mut Client) -> Result<m::time::Reply<'static>, No> {
    let r = c.time(&ASK, m::time::Request { unknown_: u() });
    let r = r.map_err(no)?;
    Ok(m::time::Reply { unknown_: u(), ..r })
}

fn clock(c: &mut Client) -> Result<m::clock::Reply<'static>, No> {
    let r = c.clock(&ASK, m::clock::Request { unknown_: u() });
    let r = r.map_err(no)?;
    Ok(m::clock::Reply { unknown_: u(), ..r })
}

fn set_time(c: &mut Client, seconds: i64, at: u64, go_back: bool) -> Result<u64, No> {
    let req = m::set_time::Request {
        time: date(seconds, 0),
        at,
        go_back,
        unknown_: u(),
    };
    c.set_time(&ASK, req).map(|r| r.number).map_err(no)
}

type Places = (bool, Vec<([u8; 16], u8)>, Vec<[u8; 16]>);

fn network(c: &mut Client) -> Result<Places, No> {
    let r = c.network(&ASK, m::network::Request { unknown_: u() });
    let r = r.map_err(no)?;
    let octets = |a: &t::Ip<'_>| -> [u8; 16] { a.iter().collect::<Vec<_>>().try_into().unwrap() };
    let own = r.addresses.iter().map(|a| (octets(&a.address), a.state.0));
    let dns = r.dns.iter().map(|a| octets(&a));
    Ok((r.link_up, own.collect(), dns.collect()))
}

fn servers(c: &mut Client, from: u16) -> Result<(Vec<t::Server<'static>>, Option<u16>), No> {
    let req = m::servers::Request {
        from,
        unknown_: u(),
    };
    let r = c.servers(&ASK, req).map_err(no)?;
    let own = idl_rt::view::IntoOwned::into_owned;
    Ok((r.servers.iter().map(own).collect(), r.next))
}

fn logs(c: &mut Client, last: u16) -> Result<usize, No> {
    let req = m::logs::Request {
        last,
        writer: None,
        level: None,
        since: None,
        from: None,
        unknown_: u(),
    };
    c.logs(&ASK, req).map(|r| r.lines.len()).map_err(no)
}

fn shutdown(c: &mut Client, kind: t::Kind) -> Result<(), No> {
    let req = m::shutdown::Request {
        kind,
        unknown_: u(),
    };
    c.shutdown(&ASK, req).map(drop).map_err(no)
}

type Fonts = (
    Vec<(String, bool, bool)>,
    Option<u8>,
    String,
    Option<String>,
);

fn fonts(c: &mut Client, from: u8) -> Result<Fonts, No> {
    let req = m::fonts::Request {
        from,
        unknown_: u(),
    };
    let r = c.fonts(&ASK, req).map_err(no)?;
    assert_eq!((r.refused, r.checking), (2, false));
    let font = |f: t::Font<'_>| (f.family.to_string(), f.italic, f.shipped);
    let windows = r.windows.to_string();
    let chosen = r.chosen.map(|c| c.to_string());
    Ok((r.fonts.iter().map(font).collect(), r.next, windows, chosen))
}

/// How the font disk is, its files with their lengths and whether each is loaded, and
/// whether there are more.
type OnDisk = (u8, Vec<(String, u32, bool)>, bool);

fn font_disk(c: &mut Client, from: u8) -> Result<OnDisk, No> {
    let req = m::font_disk::Request {
        from,
        unknown_: u(),
    };
    let r = c.font_disk(&ASK, req).map_err(no)?;
    let file = |f: t::Offer<'_>| (f.file.to_string(), f.octets, f.is_loaded);
    Ok((r.disk.0, r.files.iter().map(file).collect(), r.more))
}

fn load_font(c: &mut Client, file: &str) -> Result<u32, No> {
    let req = m::load_font::Request {
        file: file.into(),
        unknown_: u(),
    };
    c.load_font(&ASK, req).map(|r| r.task).map_err(no)
}

fn remove_font(c: &mut Client, family: &str) -> Result<u32, No> {
    let req = m::remove_font::Request {
        family: family.into(),
        unknown_: u(),
    };
    c.remove_font(&ASK, req).map(|r| r.task).map_err(no)
}

fn choose_font(c: &mut Client, family: Option<&str>) -> Result<u32, No> {
    let req = m::choose_font::Request {
        family: family.map(Into::into),
        unknown_: u(),
    };
    c.choose_font(&ASK, req).map(|r| r.task).map_err(no)
}

fn font_task(c: &mut Client, task: u32) -> Result<(u8, Option<u8>, Option<String>), No> {
    let req = m::font_task::Request {
        task,
        unknown_: u(),
    };
    let r = c.font_task(&ASK, req).map_err(no)?;
    let family = r.family.map(|f| f.to_string());
    Ok((r.progress.0, r.problem.map(|p| p.0), family))
}

/// Calls the method, and says only how it went.
type Call = fn(&mut Client) -> Result<(), No>;

/// Every method, with its group.
const METHODS: [(&str, &str, Call); 13] = [
    ("time", "time", |c| time(c).map(drop)),
    ("clock", "set_time", |c| clock(c).map(drop)),
    ("set_time", "set_time", |c| {
        set_time(c, START + 1, 1, false).map(drop)
    }),
    ("network", "network", |c| network(c).map(drop)),
    ("servers", "servers", |c| servers(c, 0).map(drop)),
    ("logs", "logs", |c| logs(c, 5).map(drop)),
    ("shutdown", "shutdown", |c| shutdown(c, t::Kind::Off)),
    ("fonts", "fonts", |c| fonts(c, 0).map(drop)),
    ("font_disk", "fonts", |c| font_disk(c, 0).map(drop)),
    ("load_font", "set_fonts", |c| {
        load_font(c, "a.ttf").map(drop)
    }),
    ("remove_font", "set_fonts", |c| {
        remove_font(c, "Mine").map(drop)
    }),
    ("choose_font", "set_fonts", |c| {
        choose_font(c, None).map(drop)
    }),
    ("font_task", "set_fonts", |c| font_task(c, 1).map(drop)),
];

/// The table above has every method that there is, so what follows holds for a
/// later one too.
#[test]
fn every_method_is_in_the_table() {
    let of = |m: &idl_rt::meta::MethodMeta| (m.name, m.groups.to_vec());
    let methods: Vec<_> = node::META.methods.iter().map(of).collect();
    let table: Vec<_> = METHODS.iter().map(|(n, g, _)| (*n, vec![*g])).collect();
    assert_eq!(methods, table);
}

/// **Each method answers with its group, and is refused without it, even with
/// all the others.** Nobody else hears of a refused one.
#[test]
fn every_method_needs_its_group() {
    let all: Vec<&str> = node::META.groups.to_vec();
    assert_eq!(all.len(), 8);
    for (name, group, call) in METHODS {
        let mut w = World::new();
        w.paper.write(None, Rung::INFO, "a line");
        let others: Vec<&str> = all.iter().copied().filter(|g| *g != group).collect();
        let mut without = w.may(&others);
        w.came();
        assert_eq!(call(&mut without), Err(NOT_GRANTED), "{name}");
        assert_eq!(w.came(), [""; 0], "{name}");
        assert_eq!(w.told(), [], "{name}");
        let mut with = w.may(&[group]);
        assert_eq!(call(&mut with), Ok(()), "{name}");
    }
}

/// A session has no more than its grant, whatever it asks for.
#[test]
fn a_bind_gives_only_what_the_grant_has() {
    let mut w = World::new();
    let reader = w.client(&["time"]);
    assert!(reader.bind(&["time"]).is_ok());
    for groups in [&["set_time"][..], &["time", "set_time"], &["shutdown"]] {
        assert_eq!(reader.bind(groups).err(), Some("bind_refused"));
    }
}

/// **Whoever may only read the time can't set it,** and doesn't even see what
/// one who sets it sees.
#[test]
fn a_reader_of_the_time_cant_set_it() {
    let mut w = World::new();
    let mut c = w.may(&["time"]);
    assert_eq!(set_time(&mut c, START, 0, false), Err(NOT_GRANTED));
    assert_eq!(set_time(&mut c, START, 0, true), Err(NOT_GRANTED));
    assert_eq!(clock(&mut c).err(), Some(NOT_GRANTED));
    assert_eq!(w.came(), [""; 0]);
    // The tests' node starts at the count 1000.
    w.node.pass(500);
    let is = time(&mut c).unwrap();
    assert_eq!(is.state, t::State::SYNCHRONIZED);
    assert_eq!(is.time, Some(date(START + 1, 500_000_000)));
    assert_eq!((is.uncertainty, is.floor), (Some(9), date(START, 0)));
    assert_eq!(w.came(), ["time.status"]);
    // Without a date it says so.
    w.script.borrow_mut().has_date = false;
    let is = time(&mut c).unwrap();
    assert_eq!(
        (is.state, is.time, is.uncertainty),
        (t::State::UNSET, None, None)
    );
}

#[test]
fn what_one_who_sets_the_clock_sees() {
    let mut w = World::new();
    let mut c = w.may(&["set_time"]);
    let is = clock(&mut c).unwrap();
    assert_eq!((is.time, is.at), (Some(date(START + 7, 8)), 7_000));
    assert_eq!((is.trusted, is.problem), (true, Some(t::Problem::JUMPED)));
    assert_eq!(is.store, t::StoreState::FAILING);
    assert_eq!((is.confirmed, is.durable), (5, 4));
    assert_eq!(w.came(), ["control.clock"]);
}

/// **Going back is a question of its own.** The first request is refused with
/// the floor, and nothing is sent again by itself. Only one that says
/// `go_back` lowers it.
#[test]
fn going_back_is_a_second_question() {
    use node::errors::detail::BeforeFloor;

    let mut w = World::new();
    w.script.borrow_mut().confirms = Confirms::BeforeFloor(START + 90);
    let mut c = w.may(&["set_time"]);
    let why = Error::BeforeFloor(BeforeFloor {
        floor: date(START + 90, 5),
        unknown_: u(),
    });
    let asked = |back| format!("control.confirm {} 40 {back}", START + 3);
    assert_eq!(set_time(&mut c, START + 3, 40, false), Err(No::App(why)));
    assert_eq!(w.came(), [asked(false)]);
    assert_eq!(set_time(&mut c, START + 3, 40, true), Ok(77));
    assert_eq!(w.came(), [asked(true)]);
    let did = |go_back, done| Did::SetTime {
        time: date(START + 3, 0),
        go_back,
        done,
    };
    let floor = NotSet::BeforeFloor(date(START + 90, 5));
    let told: Vec<_> = w.told().into_iter().map(|t| t.did).collect();
    assert_eq!(told, [did(false, Err(floor)), did(true, Ok(77))]);
}

/// Every error that the time service has for a person comes through, and any
/// other is no answer.
#[test]
fn the_time_services_errors_come_through() {
    use node::errors::detail as e;

    let mut w = World::new();
    let mut c = w.may(&["set_time"]);
    c.channel.set_auto_retries(0);
    let build = date(START - 1, 5);
    for (confirms, error) in [
        (
            Confirms::BeforeBuild(START - 1),
            Error::BeforeBuild(e::BeforeBuild {
                build,
                unknown_: u(),
            }),
        ),
        (
            Confirms::BadMoment,
            Error::BadMoment(e::BadMoment { unknown_: u() }),
        ),
        (
            Confirms::Loading,
            Error::Loading(e::Loading { unknown_: u() }),
        ),
        (
            Confirms::ClockMoved,
            Error::ClockMoved(e::ClockMoved { unknown_: u() }),
        ),
        (
            Confirms::Internal,
            Error::NoAnswer(e::NoAnswer { unknown_: u() }),
        ),
    ] {
        w.script.borrow_mut().confirms = confirms;
        let got = set_time(&mut c, START, 9, false);
        assert_eq!(got, Err(No::App(error)), "{confirms:?}");
        // It was asked for once.
        assert_eq!(w.came().len(), 1, "{confirms:?}");
        assert_eq!(w.told().len(), 1, "{confirms:?}");
    }
    // What is no date never gets that far.
    let req = m::set_time::Request {
        time: date(START, 1_000_000_000),
        at: 9,
        go_back: true,
        unknown_: u(),
    };
    let got = c.set_time(&ASK, req).map(drop).map_err(no);
    assert_eq!(got, Err(No::Rpc("malformed")));
    assert_eq!(w.came(), [""; 0]);
}

#[test]
fn where_the_node_is() {
    let mut w = World::new();
    let mut c = w.may(&["network"]);
    let is = (true, vec![(ADDRESS, 2)], vec![DNS]);
    assert_eq!(network(&mut c), Ok(is));
    assert_eq!(w.came(), ["udp.state"]);
}

/// The servers come in the order of the manifest, 15 at most at once, with
/// dates for counts.
#[test]
fn the_servers() {
    let mut w = World::new();
    let names: Vec<String> = (0..32).map(|n| format!("server-{n}")).collect();
    let mut entries: Vec<_> = names.iter().map(|n| Shown::named(n)).collect();
    entries[1] = Shown {
        note: Some("degraded, detail 4".into()),
        run: 3,
        ended: Some("fault 5".into()),
        ..Shown::named("server-1")
    };
    entries[2].since = None;
    // Later than the date that the node has.
    entries[3].since = Some(9_000);
    w.script.borrow_mut().entries = entries;
    w.node.pass(6_000);
    let mut c = w.may(&["servers"]);

    let (first, next) = servers(&mut c, 0).unwrap();
    assert_eq!((first.len(), next), (15, Some(15)));
    let (second, next) = servers(&mut c, 15).unwrap();
    assert_eq!((second.len(), next), (15, Some(30)));
    let (third, next) = servers(&mut c, 30).unwrap();
    assert_eq!((third.len(), next), (2, None));
    let all: Vec<_> = first.iter().chain(&second).chain(&third).collect();
    assert!(all.iter().map(|s| &*s.name).eq(&names));

    let one = &first[1];
    assert_eq!(one.kind, t::ServerKind::SERVER);
    assert_eq!(one.state, t::ServerState::RUNNING);
    assert_eq!(one.since, Some(date(START + 4, 0)));
    assert_eq!(one.note.as_deref(), Some("degraded, detail 4"));
    assert_eq!((one.run, one.restarts), (3, 2));
    assert_eq!(one.ended.as_deref(), Some("fault 5"));
    assert_eq!(first[2].since, None);
    assert_eq!(first[3].since, Some(date(START + 9, 0)));

    // Behind the last there is nothing.
    for from in [32, 33, u16::MAX] {
        assert_eq!(servers(&mut c, from), Ok((vec![], None)));
    }
    // Without a date there is no `since`, and with a dead time service too.
    w.script.borrow_mut().has_date = false;
    let (page, _) = servers(&mut c, 0).unwrap();
    assert!(page.iter().all(|s| s.since.is_none()));
}

/// Behind the servers come the programs, in an answer of their own if there is no
/// room. A process manager that gives no answer, or has ended, leaves the servers.
#[test]
fn the_programs() {
    let named = |what: &str, n: usize| -> Vec<Shown> {
        (0..n)
            .map(|n| Shown::named(&format!("{what}-{n}")))
            .collect()
    };
    for (of_servers, of_programs) in [(3, 2), (13, 4), (15, 1), (16, 4), (32, 5), (1, 0)] {
        let mut w = World::new();
        w.script.borrow_mut().entries = named("server", of_servers);
        w.script.borrow_mut().programs = Some(named("program", of_programs));
        let mut c = w.may(&["servers"]);
        let (mut all, mut next) = (Vec::new(), Some(0));
        for _ in 0..8 {
            let Some(from) = next else { break };
            let page = servers(&mut c, from).unwrap();
            all.extend(page.0);
            next = page.1;
        }
        assert_eq!(next, None);
        let want = named("server", of_servers).into_iter();
        let want: Vec<_> = want.chain(named("program", of_programs)).collect();
        assert!(
            all.iter()
                .map(|s| &*s.name)
                .eq(want.iter().map(|s| &*s.name))
        );
        let programs = all.iter().filter(|s| s.kind == t::ServerKind::PROGRAM);
        assert_eq!(programs.count(), of_programs);
    }
    let mut w = World::new();
    w.script.borrow_mut().entries = named("server", 4);
    w.script.borrow_mut().programs = None;
    let mut c = w.may(&["servers"]);
    let (page, next) = servers(&mut c, 0).unwrap();
    assert_eq!((page.len(), next), (4, None));
    // The next run of one that ended gives a new session.
    w.script.borrow_mut().programs = Some(named("program", 1));
    w.manager.kernel.fault([Fault::Exit]);
    assert_eq!(servers(&mut c, 0).unwrap().0.len(), 5);
}

/// The answer means that it began. The reason is always that somebody asked.
#[test]
fn a_shutdown() {
    let mut w = World::new();
    let mut c = w.may(&["shutdown"]);
    assert_eq!(shutdown(&mut c, t::Kind::Off), Ok(()));
    assert_eq!(shutdown(&mut c, t::Kind::Reset), Ok(()));
    assert_eq!(w.came(), ["root.shutdown Off", "root.shutdown Reset"]);
    let under_way = (of_root::Kind::Reset, of_root::Reason::POWER_KEY);
    w.script.borrow_mut().under_way = Some(under_way);
    let why = node::errors::detail::UnderWay {
        kind: t::Kind::Reset,
        reason: t::Reason::POWER_KEY,
        unknown_: u(),
    };
    let why = No::App(Error::UnderWay(why));
    assert_eq!(shutdown(&mut c, t::Kind::Off), Err(why));
    let runs = NotShut::UnderWay(t::Kind::Reset, t::Reason::POWER_KEY);
    let told: Vec<_> = w.told().into_iter().map(|t| t.did).collect();
    let want = [
        Did::Shutdown(t::Kind::Off, Ok(())),
        Did::Shutdown(t::Kind::Reset, Ok(())),
        Did::Shutdown(t::Kind::Off, Err(runs)),
    ];
    assert_eq!(told, want);
}

/// A restart of the time service or the IP server costs one new bind, and no
/// person hears of it. Even a time is set: a session that was gone before the
/// call did nothing.
#[test]
fn others_that_start_again() {
    let mut w = World::new();
    let mut c = w.may(&["time", "set_time", "network"]);
    assert!(time(&mut c).is_ok() && clock(&mut c).is_ok() && network(&mut c).is_ok());
    for _ in 0..3 {
        w.others_restart();
        w.came();
        assert!(time(&mut c).is_ok());
        assert_eq!(set_time(&mut c, START, 1, false), Ok(6));
        assert!(network(&mut c).is_ok());
        assert_eq!(w.came().len(), 3);
    }
}

/// **What changes something is done once.** If the time service dies in the
/// middle, nobody knows whether it set the clock, and the person hears that.
/// What only reads is asked for again. A shutdown is sent again as the same
/// request, which the root server doesn't do twice.
#[test]
fn others_that_die_in_the_middle() {
    let mut w = World::new();
    let mut c = w.may(&["time", "set_time", "shutdown"]);
    assert!(time(&mut c).is_ok() && clock(&mut c).is_ok());
    let dies = |w: &World| {
        w.came();
        w.manager.kernel.fault([Fault::Exit]);
    };
    dies(&w);
    assert!(time(&mut c).is_ok());
    assert_eq!(w.came(), ["time.status"; 2]);
    dies(&w);
    assert_eq!(set_time(&mut c, START, 1, false), Err(no_answer()));
    assert_eq!(w.came().len(), 1);
    dies(&w);
    assert_eq!(shutdown(&mut c, t::Kind::Off), Ok(()));
    assert_eq!(w.came().len(), 1);
}

/// Pages of the root server's that don't go on end the question.
#[test]
fn pages_that_go_nowhere() {
    let mut w = World::new();
    w.paper.write(Some(1), Rung::INFO, "a line");
    w.script.borrow_mut().is_stuck = true;
    let mut c = w.may(&["servers", "logs"]);
    let (page, next) = servers(&mut c, 0).unwrap();
    assert_eq!((page.len(), next), (3, None));
    assert_eq!(logs(&mut c, 9), Ok(1));
    let came = w.came();
    let asked = came.iter().filter(|c| c.starts_with("status")).count();
    assert_eq!(asked, 2, "{came:?}");
}

/// The root server's sessions came with the start. If one is ever gone, no
/// bind gives the next, and people hear that there is no answer.
#[test]
fn nothing_replaces_the_root_servers_sessions() {
    let mut w = World::new();
    let mut c = w.may(&["servers", "shutdown", "time"]);
    assert!(servers(&mut c, 0).is_ok());
    w.root_server_forgets();
    for _ in 0..2 {
        assert_eq!(servers(&mut c, 0).err(), Some(no_answer()));
        assert_eq!(shutdown(&mut c, t::Kind::Off), Err(no_answer()));
    }
    assert!(time(&mut c).is_ok());
    let told: Vec<_> = w.told().into_iter().map(|t| t.did).collect();
    let silent = Did::Shutdown(t::Kind::Off, Err(NotShut::NoAnswer));
    assert_eq!(told, [silent.clone(), silent]);
}

/// **A dead server holds nobody up for longer than its time,** and the next
/// request finds it again.
#[test]
fn others_that_dont_answer() {
    let mut w = World::new();
    let mut c = w.may(node::META.groups);
    assert!(time(&mut c).is_ok());
    w.others_stop();
    let within = WITHIN / 1_000_000;
    for (name, _, call) in METHODS {
        let began = w.node.now();
        assert_eq!(call(&mut c), Err(no_answer()), "{name}");
        let took = w.node.now() - began;
        // These ask for the date first.
        let most = if ["servers", "load_font"].contains(&name) {
            2 * within
        } else {
            within
        };
        assert!(took <= most, "{name}: {took} ms");
    }
    // A request that ends sooner is over sooner.
    let began = w.node.now();
    let by = CallOptions::new(Until::At(began + 500).deadline());
    assert!(c.time(&by, m::time::Request { unknown_: u() }).is_err());
    assert_eq!(w.node.now(), began + 500);
    w.others_go_on();
    for (name, _, call) in METHODS {
        assert_eq!(call(&mut c), Ok(()), "{name}");
    }
}

/// **Many slow answers are no longer than one request may take.** The root
/// server's take 2.5 s each, and the names of all servers come in more of them
/// than fit. What came stays, so whoever asks again has the log in the end.
#[test]
fn others_that_are_slow() {
    let mut w = World::new();
    let names: Vec<String> = (0..32).map(|n| format!("server-{n}")).collect();
    w.script.borrow_mut().entries = names.iter().map(|n| Shown::named(n)).collect();
    w.paper.write(Some(20), Rung::INFO, "a line");
    let mut c = w.may(&["servers", "logs"]);
    let slow = |w: &World| w.script.borrow_mut().slow = vec![2_500; 50].into();
    let most = TOGETHER / 1_000_000;
    let mut tries = 0;
    loop {
        slow(&w);
        let began = w.node.now();
        let got = logs(&mut c, 9);
        assert!(w.node.now() - began <= most);
        tries += 1;
        if got == Ok(1) {
            break;
        }
        assert_eq!(got, Err(no_answer()));
        assert!(tries < 10, "{:?}", w.came());
    }
    let came = w.came();
    let mut pages: Vec<_> = came.iter().filter(|c| c.starts_with("status")).collect();
    let asked = pages.len();
    pages.sort();
    pages.dedup();
    // The one that a request had no time for is asked again.
    assert!(tries > 1 && asked < pages.len() + tries, "{came:?}");
    // The servers come as far as there is time, with where to go on.
    slow(&w);
    let began = w.node.now();
    let (page, next) = servers(&mut c, 0).unwrap();
    assert!(w.node.now() - began <= most);
    assert_eq!(next, Some(page.len() as u16));
    assert!(!page.is_empty());
}

/// The log says who: whom the check let through last.
#[test]
fn who_asked() {
    use aspis_enforce::Things as _;

    let mut w = World::new();
    let mut c = w.may(&["shutdown"]);
    let ann = aspis_object_id::ObjectId::from_octets([0x11; 32]);
    let said = |t: &Told| t.to_string();
    assert_eq!(shutdown(&mut c, t::Kind::Off), Ok(()));
    w.own.uses(Some(&ann));
    assert_eq!(shutdown(&mut c, t::Kind::Reset), Ok(()));
    w.own.uses(None);
    assert_eq!(shutdown(&mut c, t::Kind::Off), Ok(()));
    let told: Vec<_> = w.told().iter().map(said).collect();
    let nobody = "a program without a token asks to turn the node off: it begins";
    let by_ann = format!("{ann} asks to start the node again: it begins");
    assert_eq!(told, [nobody, &by_ann, nobody]);
}

/// Every line that the log can get about somebody's deed fits the kernel's
/// ring, and says what became of it.
#[test]
fn the_lines_of_the_log() {
    let who = Some(aspis_object_id::ObjectId::from_octets([0xff; 32]));
    let set = |go_back, done| Did::SetTime {
        time: date(253_402_300_799, 999_999_999),
        go_back,
        done,
    };
    let last = date(253_402_300_799, 0);
    let under_way = NotShut::UnderWay(t::Kind::Off, t::Reason::UPDATE);
    let dids = [
        (Did::Shutdown(t::Kind::Off, Ok(())), "it begins"),
        (
            Did::Shutdown(t::Kind::Reset, Err(under_way)),
            "a shutdown runs already",
        ),
        (
            Did::Shutdown(t::Kind::Off, Err(NotShut::NoAnswer)),
            "no answer",
        ),
        (set(false, Ok(3)), "it is set, number 3"),
        (set(true, Ok(3)), "back if need be"),
        (set(true, Err(NotSet::BeforeBuild(last.clone()))), "built"),
        (set(true, Err(NotSet::BeforeFloor(last))), "floor"),
        (set(true, Err(NotSet::BadMoment)), "bad moment"),
        (set(true, Err(NotSet::Loading)), "still starts"),
        (set(true, Err(NotSet::ClockMoved)), "moved"),
        (set(true, Err(NotSet::NoAnswer)), "no answer"),
    ];
    for (did, says) in dids {
        let line = Told { who, did }.to_string();
        assert!(line.contains(says), "{line}");
        assert!(line.len() <= 300, "{line}");
    }
}

/// The list is of one moment, and its pages are whole.
#[test]
fn fonts_are_listed() {
    let mut w = World::new();
    let mut c = w.may(&["fonts"]);
    let font = |family: &str, shipped: bool| (family.to_string(), !shipped, shipped);
    let all = vec![
        font("System", true),
        font("Mine", false),
        font("Yours", false),
    ];
    let windows = ("System".to_string(), Some("Gone".to_string()));
    let want = (all.clone(), None, windows.0.clone(), windows.1.clone());
    assert_eq!(fonts(&mut c, 0), Ok(want.clone()));
    assert_eq!(w.came(), ["font.state", "font.list 0", "font.list 2"]);
    // They change twice meanwhile.
    w.script.borrow_mut().fonts_change = 2;
    assert_eq!(fonts(&mut c, 0), Ok(want));
    assert_eq!(w.came().len(), 7);
    // Without end, nobody waits for that.
    w.script.borrow_mut().fonts_change = 1_000;
    assert_eq!(fonts(&mut c, 0), Err(no_answer()));
    assert_eq!(w.came().len(), 8);
    // More than one answer has.
    w.script.borrow_mut().fonts_change = 0;
    w.script.borrow_mut().fonts = (0..30).map(|i| format!("F{i}")).collect();
    let (first, next, ..) = fonts(&mut c, 0).unwrap();
    assert_eq!((first.len(), next), (16, Some(16)));
    let (last, next, ..) = fonts(&mut c, 16).unwrap();
    assert_eq!((last.len(), next), (15, None));
    assert_eq!(last[14].0, "F29");
    let file = ("a.ttf".to_string(), 9, true);
    assert_eq!(font_disk(&mut c, 3), Ok((3, vec![file], true)));
    assert!(w.came().contains(&"font.offers 3".to_string()));
    // Whoever looks leaves no line in the log.
    assert_eq!(w.told(), []);
}

/// Who changes the fonts is in the log, and the font service hears it with the
/// date. What can't begin says why.
#[test]
fn fonts_are_loaded_taken_away_and_chosen() {
    use node::errors::detail as e;

    let mut w = World::new();
    let mut c = w.may(&["set_fonts"]);
    c.channel.set_auto_retries(0);
    let who = this_node();
    w.own.who.set(Some(who));
    assert_eq!(load_font(&mut c, "a.ttf"), Ok(70));
    assert_eq!(remove_font(&mut c, "Mine"), Ok(70));
    assert_eq!(choose_font(&mut c, Some("Mine")), Ok(70));
    let came = w.came();
    assert_eq!(came[0], "time.status");
    assert!(came[1].starts_with(&format!("font.load a.ttf true Some({}", START / 1_000)));
    assert_eq!(
        came[2..],
        ["font.remove Mine", "font.choose Some(\"Mine\")"]
    );
    // Without a date, and with another task.
    w.script.borrow_mut().has_date = false;
    w.script.borrow_mut().fonts_busy = true;
    let busy = No::App(Error::FontsBusy(e::FontsBusy { unknown_: u() }));
    assert_eq!(load_font(&mut c, "b\n.ttf"), Err(busy));
    assert_eq!(w.came()[1], "font.load b\n.ttf true None");
    let told: Vec<_> = w.told().iter().map(|t| t.to_string()).collect();
    let want = [
        "to load the font \"a.ttf\": task 70 begins",
        "to take the font \"Mine\" away: task 70 begins",
        "for the font \"Mine\" in windows: task 70 begins",
        "to load the font \"b\\n.ttf\": another one runs",
    ];
    assert_eq!(told, want.map(|line| format!("{who} asks {line}")));

    let mine = Some("Mine".to_string());
    assert_eq!(font_task(&mut c, 70), Ok((2, None, mine.clone())));
    w.script.borrow_mut().font_task = Some((3, Some(9)));
    assert_eq!(font_task(&mut c, 70), Ok((3, Some(9), mine)));
    w.script.borrow_mut().font_task = None;
    let none = No::App(Error::NoFontTask(e::NoFontTask { unknown_: u() }));
    assert_eq!(font_task(&mut c, 70), Err(none));

    // A load isn't begun twice, if nobody knows whether it was.
    w.script.borrow_mut().fonts_busy = false;
    w.came();
    w.manager.kernel.fault([Fault::Exit]);
    assert_eq!(remove_font(&mut c, "Mine"), Err(no_answer()));
    assert_eq!(w.came().len(), 1);
    let told = w.told().pop().unwrap().did;
    let wish = FontWish::Remove("Mine".into());
    assert_eq!(told, Did::Fonts(wish, Err(NotBegun::NoAnswer)));
}
