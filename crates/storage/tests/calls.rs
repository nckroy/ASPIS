// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The server's own calls, over the call runtime on the fake kernel: that a
//! client's deadline changes nothing about them, what they cost, and that
//! they leave nothing behind. And what the runtime does with a refusal that
//! the store's clients meet.

#[path = "common/block.rs"]
mod block;
#[path = "common/site.rs"]
mod site;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
};

use aspis_call::limits::Served;
use aspis_gpt::{Guid, Partition};
use aspis_interfaces::aspis::block::v1::{self as wire, methods};
use aspis_object_id::Uuid;
use aspis_rt::slots::CSlot;
use aspis_session::{
    Kernel,
    testing::{Fault, Node, Op, Thread},
};
use aspis_storage::{
    calls::{CLOSES_MS, Driver as Calls, Limit, OPERATION_MS, apart},
    disk::{Disk, HasSerial, Line, Serial, Unusable, Volume},
    testing::{Driver, Session as Model, Trouble},
};
use aspis_store::{
    BLOCK_SIZE, Block as Octets, BlockDevice, IoError,
    format::MIN_BLOCKS,
    testing::{Rng, Room, format, mount, samples},
};
use block::{Block, Maps, ThreadHandle};
use site::{Process, Site, T, served};

static SERVED: [Served; 1] = served(&wire::META);

const FIRST: u64 = 2_048;
const DISK: u64 = FIRST + MIN_BLOCKS * 8 + 2_048;
const CLOSE: u16 = 0xFF04;

fn partition() -> Partition {
    Partition {
        unique: Guid::new(7),
        first: FIRST,
        last: FIRST + MIN_BLOCKS * 8 - 1,
        attributes: 0,
    }
}

fn block(tag: u8) -> Octets {
    Octets([tag; BLOCK_SIZE])
}

/// A block's octet. One that was lost in part has more than one, and then
/// this is no octet's.
fn read(v: &mut impl BlockDevice, at: u64) -> Result<u32, IoError> {
    let mut b = Octets::ZERO;
    v.read(at, &mut b)?;
    let sum: u32 = b.0.iter().map(|o| u32::from(*o)).sum();
    Ok(if sum.is_multiple_of(4_096) {
        sum / 4_096
    } else {
        1_000 + sum
    })
}

type Real<'l> = Volume<'l, Calls<'static, Thread, Maps>>;

/// The disk, its driver and the storage server's process on one node.
struct World {
    node: Node,
    site: Site,
    driver: Rc<RefCell<Driver>>,
    process: Process,
    refuses: Rc<RefCell<bool>>,
    grant: CSlot,
    takes: u64,
}

impl World {
    fn new(seed: u64, takes: u64) -> World {
        let node = Node::new();
        let site = Site::new(&node, &SERVED);
        let process = Process::new(&node);
        let grant = process.k.slot(1);
        let w = World {
            site,
            driver: Rc::new(RefCell::new(Driver::new(DISK, seed))),
            process,
            refuses: Rc::default(),
            grant,
            takes,
            node,
        };
        w.start();
        w.site.grant((&w.process.k, grant));
        w
    }

    fn start(&self) {
        let (driver, takes) = (self.driver.clone(), self.takes);
        self.site.start(|k| Block::new(k, driver, takes));
    }

    fn restart(&self) {
        self.site.stop();
        self.start();
    }

    fn open<'l>(&self, line: &'l Line) -> Result<Disk<'l, Calls<'static, Thread, Maps>>, Unusable> {
        let buffers = Maps {
            k: ThreadHandle(self.process.k.clone()),
            refuses: self.refuses.clone(),
        };
        let calls = Calls::new(&self.process.caller(), self.grant, buffers);
        Disk::open(calls, line)
    }

    fn volume<'l>(&self, line: &'l Line) -> Real<'l> {
        self.open(line).unwrap().volume(&partition()).unwrap()
    }

    /// The process has the grant, and nothing else.
    fn check(&self) {
        assert_eq!(self.process.k.full(), [self.grant.address]);
        assert_eq!(self.process.space.available(), self.process.all);
        assert_eq!(self.process.k.mappings(), 0);
    }
}

/// Lets a count pass before each call that the thread makes from now on.
fn tick(k: &Thread) {
    let me = k.clone();
    k.before(
        |op| matches!(op, Op::Call(_)),
        move || {
            me.node().pass(1);
            tick(&me);
            None
        },
    );
}

/// A message that went out: its method, the kernel's deadline, and all but
/// its request ID, which is another in each world.
type Message = (u16, Option<u64>, Vec<u8>);

fn messages(k: &Thread) -> Vec<Message> {
    let of = |op| match op {
        Op::Call(s) => {
            let mut octets = s.octets.clone();
            octets[16..32].fill(0);
            Some((s.method(), s.deadline, octets))
        }
        _ => None,
    };
    k.take_ops().into_iter().filter_map(of).collect()
}

/// What the server does for one request of a client's, on a volume.
type Script = fn(&World, &mut Real<'_>) -> Vec<String>;

fn said<R: std::fmt::Debug>(r: R) -> String {
    format!("{r:?}")
}

/// All that a script came to.
#[derive(PartialEq, Debug)]
struct End {
    said: Vec<String>,
    messages: Vec<Message>,
    disk: BTreeMap<u64, Vec<u8>>,
    reachable: bool,
    stuck: bool,
    from: u64,
    until: u64,
}

fn run(script: Script, deadline: Option<u64>) -> End {
    // Another disk each time, whose numbers begin again.
    aspis_store::testing::restart(0);
    // A request costs one count before it and one in the driver.
    let w = World::new(3, 1);
    let line = Line::new();
    let mut v = w.volume(&line);
    v.write(1, &block(1)).unwrap();
    v.flush().unwrap();
    let k = &w.process.k;
    k.take_ops();
    tick(k);
    let from = w.node.now();
    let serving = k.serve(deadline.map(|d| from + d));
    let said = script(&w, &mut v);
    assert_eq!(k.served_deadline(), deadline.map(|d| from + d));
    drop(serving);
    let d = w.driver.borrow();
    let shows = |b| (b, d.shows(FIRST + b * 8, 8));
    End {
        said,
        messages: messages(k),
        disk: (0..300).map(shows).collect(),
        reachable: line.is_reachable(),
        stuck: line.is_stuck(),
        from,
        until: w.node.now(),
    }
}

/// A store on the disk, which formats, mounts, and commits an object, with
/// a new run of the driver before the commit.
fn a_commit(w: &World, v: &mut Real<'_>) -> Vec<String> {
    let mut room = Room::new(MIN_BLOCKS, 64);
    // An empty partition: what `run` wrote is a root record's place.
    let mut all = vec![said(v.write(1, &Octets::ZERO))];
    all.push(said(format(v, room.work(), Uuid::from_octets([0x4A; 16]))));
    let (mut store, report) = mount(v, room.memory()).unwrap();
    all.push(said(report));
    let id = samples::a();
    all.push(said(store.create(id, 9, BLOCK_SIZE as u64)));
    all.push(said(store.write_page(id, 0, &block(7))));
    // After a checkpoint nothing waits for a flush, so this is no loss.
    all.push(said(store.checkpoint()));
    w.restart();
    all.push(said(store.commit(&[id])));
    all.push(said(store.checkpoint()));
    let mut b = Octets::ZERO;
    all.push(said(store.read_page(id, 0, &mut b)));
    all.push(said(b.0[9]));
    all.push(said(store.info()));
    all
}

/// Each script with each deadline that ends before, during or after any of
/// its calls: a rebind and a close are among them. The results, the disk,
/// each message and its kernel deadline are the same as with no deadline.
#[test]
fn a_clients_deadline_changes_nothing() {
    let scripts: [(&str, usize, Script); 12] = [
        ("a read", 1, |_, v| vec![said(read(v, 1))]),
        ("a write", 3, |_, v| {
            vec![said(v.write(2, &block(2))), said(v.flush())]
        }),
        ("a read after a restart", 6, |w, v| {
            w.restart();
            vec![said(read(v, 1))]
        }),
        ("a write after a restart", 6, |w, v| {
            w.restart();
            vec![said(v.write(2, &block(2)))]
        }),
        ("a flush after a restart", 6, |w, v| {
            w.restart();
            vec![said(v.flush())]
        }),
        ("a loss, then a read, then its report", 9, |w, v| {
            let one = said(v.write(2, &block(2)));
            w.restart();
            vec![one, said(read(v, 1)), said(v.flush()), said(v.flush())]
        }),
        ("a disk that was taken over", 6, |w, v| {
            w.driver.borrow_mut().open(1);
            vec![said(read(v, 1))]
        }),
        ("a disk that fails", 4, |w, v| {
            w.driver.borrow_mut().next = vec![Some(Trouble::Reset), Some(Trouble::Refused)];
            vec![
                said(v.write(2, &block(2))),
                said(v.flush()),
                said(v.flush()),
            ]
        }),
        ("a driver that exits, and is asked again", 3, |w, v| {
            w.process.k.fault([None, Some(Fault::Exit)]);
            vec![said(v.write(2, &block(2)))]
        }),
        ("a request that the kernel stops", 7, |w, v| {
            w.process.k.fault([None, Some(Fault::CancelAfter)]);
            vec![said(v.write(2, &block(2)))]
        }),
        ("a serial number, and one after a restart", 6, |w, v| {
            let one = said(v.serial());
            w.restart();
            vec![one, said(v.serial())]
        }),
        ("a commit", 100, a_commit),
    ];
    for (name, calls, script) in scripts {
        let without = run(script, None);
        let n = without.messages.len();
        assert!(n >= calls, "{name}: {n} calls, {:?}", without.said);
        for (method, deadline, _) in &without.messages {
            // Each has the limit of its operation, or a close's own second.
            let left = deadline.expect("a limit") - without.from;
            let most = without.until - without.from + OPERATION_MS - CLOSES_MS;
            let least = if *method == CLOSE {
                T.close
            } else {
                OPERATION_MS - CLOSES_MS
            };
            assert!((least..=most).contains(&left), "{name}: {method:#x} {left}");
        }
        assert!(name != "a commit" || without.said.iter().all(|s| !s.starts_with("Err")));
        for deadline in 0..=without.until - without.from + 1 {
            let with = run(script, Some(deadline));
            assert_eq!(with.said, without.said, "{name}, {deadline}");
            assert!(with == without, "{name}: a deadline of {deadline} shows");
        }
    }
}

/// The function itself: the deadline is gone for the call, and back after
/// it, in calls within calls too.
#[test]
fn a_call_apart_has_its_limit_alone() {
    let node = Node::new();
    let k = node.process();
    let limit = Limit::after(&k, &T, 500);
    assert_eq!(limit.count(), 1_500);
    let _serving = k.serve(Some(1_001));
    let seen = apart(&k, limit, |until| {
        let inner = apart(&k, Limit::after(&k, &T, 1), |_| k.served_deadline());
        (until, k.served_deadline(), inner)
    });
    assert_eq!(seen, (aspis_session::Until::At(1_500), None, None));
    assert_eq!(k.served_deadline(), Some(1_001));
    assert!(!limit.is_over(&k));
    node.pass(500);
    assert!(limit.is_over(&k));
}

/// With no driver to answer, an operation takes less than its 20 s, closes
/// included, and the turn no more than that. The next one that finds a
/// driver goes on.
#[test]
fn a_silent_driver_costs_one_limit() {
    let w = World::new(1, 0);
    let line = Line::new();
    let mut v = w.volume(&line);
    v.write(1, &block(1)).unwrap();
    w.site.stop();
    for turn in 0..3 {
        line.turn();
        let from = w.node.now();
        assert_eq!(read(&mut v, 1), Err(IoError::Device));
        let took = w.node.now() - from;
        assert!(took <= OPERATION_MS, "turn {turn} took {took} ms");
        assert!(took >= OPERATION_MS - CLOSES_MS);
        assert!(line.is_stuck() && !line.is_reachable());
        for _ in 0..20 {
            assert_eq!(read(&mut v, 1), Err(IoError::Device));
        }
        assert_eq!(w.node.now() - from, took, "it waited again");
    }
    w.start();
    line.turn();
    read(&mut v, 1).unwrap();
    assert_eq!(v.flush(), Err(IoError::Device), "a loss was forgotten");
    v.write(1, &block(2)).unwrap();
    v.flush().unwrap();
    // A driver that comes back within the limit is waited for.
    w.site.stop();
    let (site, driver) = (Rc::new(w.site), w.driver.clone());
    let late = site.clone();
    w.node.at(w.node.now() + 9_000, move || {
        late.start(|k| Block::new(k, driver, 0));
    });
    line.turn();
    assert_eq!(read(&mut v, 1), Ok(2));
}

/// Nothing is left when the disk goes, whatever it went through, and a
/// failure in the middle of a connect leaves nothing either.
#[test]
fn nothing_is_left_behind() {
    let w = World::new(1, 0);
    let line = Line::new();
    let mut v = w.volume(&line);
    for n in 0..20 {
        match n % 4 {
            0 => w.restart(),
            1 => {
                w.driver.borrow_mut().open(n);
            }
            2 => *w.refuses.borrow_mut() = true,
            _ => {}
        }
        if n % 4 == 2 {
            w.restart();
            assert_eq!(read(&mut v, 1), Err(IoError::Device), "the map failed");
            assert!(!line.is_reachable());
        }
        assert_eq!(read(&mut v, 1), Ok(0));
        // One session's capability, one buffer's and its mapping.
        assert_eq!(w.process.k.full().len(), 3);
        assert_eq!(w.process.k.mappings(), 1);
    }
    drop(v);
    w.check();
    // Each request of an open, stopped in each way.
    for fault in Fault::ALL {
        for at in 0..3 {
            let faults = std::iter::repeat_n(None, at).chain([Some(fault)]);
            w.process.k.fault(faults);
            line.turn();
            let r = w.open(&line);
            // An exit is asked again by the runtime.
            assert!(r.is_err() || fault == Fault::Exit, "{fault:?} at {at}");
            drop(r);
            w.process.k.take_ops();
            w.check();
        }
    }
    line.turn();
    drop(w.open(&line).unwrap());
    w.check();
}

/// The model of the session, which the seeded runs of `disk.rs` use, does as
/// the real one over the same driver.
#[test]
fn the_model_is_the_session() {
    for seed in 0..60 {
        let mut rng = Rng::new(seed);
        let w = World::new(seed, 0);
        let (one, two) = (Line::new(), Line::new());
        let mut real = w.volume(&one);
        let model = Model::new(Driver::new(DISK, seed));
        let disk = Disk::open(model.clone(), &two).unwrap();
        let mut modeled = disk.volume(&partition()).unwrap();
        for n in 0..60 {
            match rng.below(12) {
                0 => {
                    w.restart();
                    model.world().restart();
                }
                1 => {
                    w.driver.borrow_mut().open(1);
                    model.world().take_over();
                }
                _ => {}
            }
            let next: Vec<_> = (0..2)
                .map(|_| match rng.below(10) {
                    0 => Some(Trouble::Refused),
                    1 => Some(Trouble::Reset),
                    _ => None,
                })
                .collect();
            w.driver.borrow_mut().next = next.clone();
            model.world().driver.next = next;
            let (at, op) = (rng.below(8), rng.below(3));
            if n % 7 == 0 {
                let none = real.serial();
                assert_eq!(none, modeled.serial(), "seed {seed}, operation {n}");
            }
            let both: [&mut dyn BlockDevice; 2] = [&mut real, &mut modeled];
            let got = both.map(|mut v| match op {
                0 => read(&mut v, at),
                1 => v.write(at, &block(n)).map(|()| 0),
                _ => v.flush().map(|()| 0),
            });
            assert_eq!(got[0], got[1], "seed {seed}, operation {n}");
            assert_eq!(one.is_reachable(), two.is_reachable());
            let (a, b) = (w.driver.borrow(), model.driver());
            assert_eq!(a.shows(FIRST, 64), b.shows(FIRST, 64));
            assert_eq!(a.cached(), b.cached());
        }
        drop(real);
        w.check();
        w.node.end();
    }
}

/// Each way that the question for the serial number can fail, over a write
/// that isn't flushed: it is an error and never "none", and the write is lost
/// only if the driver's run is over.
#[test]
fn a_serial_number_that_doesnt_come() {
    for fault in Fault::ALL {
        let w = World::new(1, 0);
        let line = Line::new();
        let mut v = w.volume(&line);
        let serial = Serial::from_slice(b"ASPIS-1").unwrap();
        w.driver.borrow_mut().serial = Some(serial);
        v.write(1, &block(1)).unwrap();
        // The runtime asks again by itself after some of them.
        w.process.k.fault([Some(fault); 5]);
        let got = v.serial();
        assert!(
            got.is_err() || got == Ok(Some(serial)),
            "{fault:?}: {got:?}"
        );
        w.process.k.no_faults();
        line.turn();
        let flushed = v.flush();
        let times = [
            Fault::TimeOutBefore,
            Fault::TimeOutAfter,
            Fault::CancelBefore,
            Fault::CancelAfter,
        ];
        assert!(flushed.is_ok() || !times.contains(&fault), "{fault:?}");
        assert_eq!(v.flush(), Ok(()), "{fault:?}");
        assert_eq!(v.serial(), Ok(Some(serial)), "{fault:?}");
        drop(v);
        w.process.k.take_ops();
        w.check();
    }
}

/// The driver is asked with the groups that the grant names, and for the
/// start of the buffer.
#[test]
fn what_the_driver_is_asked() {
    let w = World::new(1, 0);
    let line = Line::new();
    let mut v = w.volume(&line);
    let k = &w.process.k;
    let asked = || messages(k).iter().map(|m| m.0).collect::<Vec<_>>();
    asked();
    v.write(3, &block(1)).unwrap();
    v.flush().unwrap();
    read(&mut v, 3).unwrap();
    v.serial().unwrap();
    let [info, write, flush, read_, serial] = [
        methods::info::NUMBER,
        methods::write::NUMBER,
        methods::flush::NUMBER,
        methods::read::NUMBER,
        methods::serial::NUMBER,
    ];
    assert_eq!(asked(), [info, write, flush, read_, serial]);
    drop(v);
    assert_eq!(asked(), [CLOSE]);
}

mod refusals {
    //! `write_back_unfinished` with the reply cache: a request that was
    //! refused isn't remembered as done, so the same request ID runs again.

    use super::*;
    use aspis_call::{
        authorize::Objects,
        server::{Host, Service},
    };
    use aspis_interfaces::aspis::store::v1::{
        self as store,
        errors::{Error, detail},
        methods as m,
    };
    use aspis_session::{Binder, Until, Want};
    use idl_rt::{
        cap::CapArg,
        channel::{CallOptions, Ctx, Fail, Request, Responder},
        error::Outcome,
        view::{Seq, Unknown},
    };
    use site::{Itself, no_streams};

    static STORE: [Served; 1] = served(&store::META);

    /// Refuses the first commits, and does the next.
    struct Unfinished {
        refuse: Rc<Cell<u32>>,
        ran: Rc<RefCell<Vec<[u8; 16]>>>,
    }

    no_streams!(Unfinished);

    impl Service<CSlot> for Unfinished {
        fn objects(&self) -> &dyn Objects {
            &Itself
        }

        fn dispatch(
            &mut self,
            _: &mut dyn Host<CSlot>,
            _: u8,
            req: Request<'_, CSlot>,
            resp: &mut dyn Responder<Cap = CSlot>,
        ) {
            self.ran.borrow_mut().push(req.request_id);
            store::dispatch(self, req, resp);
        }
    }

    type Answer<'a, T> = Result<T, Fail<'a, Error<'a>>>;

    macro_rules! no_method {
        ($($name:ident -> $reply:ty),* $(,)?) => {
            $(fn $name<'a>(
                &'a mut self,
                _: &Ctx<'a, CSlot>,
                _: m::$name::Request<'a>,
            ) -> Answer<'a, $reply> {
                panic!("only commit is called");
            })*
        };
    }

    impl store::Server for Unfinished {
        type Cap = CSlot;

        fn commit<'a>(
            &'a mut self,
            _: &Ctx<'a, CSlot>,
            _: m::commit::Request<'a>,
        ) -> Answer<'a, m::commit::Reply<'a>> {
            let unknown_ = Unknown::default();
            if let Some(left) = self.refuse.get().checked_sub(1) {
                self.refuse.set(left);
                let e = detail::WriteBackUnfinished { unknown_ };
                return Err(Fail::app(Error::WriteBackUnfinished(e)));
            }
            Ok(m::commit::Reply { unknown_ })
        }

        no_method! {
            create -> m::create::Reply<'a, CapArg<'a, CSlot>>,
            open -> m::open::Reply<'a, CapArg<'a, CSlot>>,
            open_read_only -> m::open_read_only::Reply<'a, CapArg<'a, CSlot>>,
            resize -> m::resize::Reply<'a>,
            delete -> m::delete::Reply<'a>,
            attribute -> m::attribute::Reply<'a>,
            set_attribute -> m::set_attribute::Reply<'a>,
            remove_attribute -> m::remove_attribute::Reply<'a>,
            close -> m::close::Reply<'a>,
            info -> m::info::Reply<'a>,
            revert -> m::revert::Reply<'a>,
            objects -> m::objects::Reply<'a>,
            read_page -> m::read_page::Reply<'a>,
            write_page -> m::write_page::Reply<'a>,
        }
    }

    #[test]
    fn a_refused_commit_runs_again_with_its_id() {
        let node = Node::new();
        let site = Site::new(&node, &STORE);
        let refuse = Rc::new(Cell::new(0));
        let ran = Rc::<RefCell<Vec<_>>>::default();
        site.start(|_| Unfinished {
            refuse: refuse.clone(),
            ran: ran.clone(),
        });
        let client = Process::new(&node);
        let grant = client.k.slot(1);
        site.grant((&client.k, grant));
        let mut binder = Binder::new(&client.caller(), grant);
        let want = Want::all(&store::META, "client");
        let channel = binder.bind(&want, Until::Never).unwrap();
        let mut c = store::Client { channel };
        let ids = [[7; 32]];
        let req = || m::commit::Request {
            objects: Seq::Slice(&ids),
            unknown_: Unknown::default(),
        };
        let soon = CallOptions::new(Until::At(60_000).deadline());

        // The client's runtime sends it again by itself, since the error
        // says "retry later": the same ID runs until it isn't refused.
        refuse.set(2);
        c.commit(&soon, req()).unwrap();
        let first = ran.take();
        assert_eq!(first.len(), 3);
        assert!(first.iter().all(|id| *id == first[0]), "another ID");

        // It gives up after three more, and says what the error says.
        refuse.set(5);
        let e = c.commit(&soon, req()).unwrap_err();
        assert_eq!(e.outcome, Outcome::Refused);
        assert!(matches!(e.app(), Some(Error::WriteBackUnfinished(_))));
        let sent = e.sent.expect("it was sent");
        let second = ran.take();
        assert_eq!(second.len(), 4);
        assert_ne!(second[0], first[0]);

        // The caller's own retry has the ID too, and runs. This time its
        // answer is lost, and it was remembered: one more retry gets it,
        // and runs nothing.
        refuse.set(0);
        client.k.fault([Fault::CancelAfter]);
        let again = CallOptions::again(sent);
        let e = c.commit(&again, req()).unwrap_err();
        assert_eq!(e.outcome, Outcome::Indeterminate);
        assert_eq!(ran.take(), [second[0]]);
        c.commit(&again, req()).unwrap();
        assert_eq!(ran.take(), [[0; 16]; 0]);
    }
}
