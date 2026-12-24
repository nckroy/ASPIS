// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PL031 over a model of its registers, whose clock says the whole
//! seconds of a true time.

use std::{cell::RefCell, rc::Rc};

use aspis_call::limits::Timing;
use aspis_time::{
    Date, LONGEST_READ, SECOND, WIDEST_READING,
    pl031::{
        self, Device, LOOK_EVERY, NotAClock, Pl031, READ_EVERY, RTCCR, RTCDR, STILL, TRIES, check,
        read,
    },
};

/// QEMU's identification registers, `pl031_id`, as `hw/rtc/pl031.c` has
/// them in 11.1.3.
const QEMU: [u8; 8] = [0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];

/// A PL031 and a count beside it. Each look at the count, and each read,
/// takes as long as the test says.
struct Model {
    id: [u32; 8],
    control: u32,
    /// The clock stands still from this count on, and says nothing of it.
    stops: u64,
    /// The true time at count 0, in nanoseconds since 1970.
    start: u64,
    count: u64,
    hz: u64,
    /// How long each read of the data register takes before the clock is
    /// looked at, and after it, in counts. The last goes on for ever.
    takes: Vec<(u64, u64)>,
    reads: usize,
    /// The true time at each look at the clock, with the count.
    looked: Vec<(u64, u64)>,
}

impl Model {
    fn new(hz: u64, start: u64, takes: &[(u64, u64)]) -> Model {
        Model {
            id: QEMU.map(u32::from),
            control: 1,
            stops: u64::MAX,
            start,
            count: 7_000,
            hz,
            takes: takes.to_vec(),
            reads: 0,
            looked: Vec::new(),
        }
    }

    fn truth(&self) -> u64 {
        self.at(self.count)
    }

    fn at(&self, count: u64) -> u64 {
        let ns = u128::from(count) * u128::from(SECOND) / u128::from(self.hz);
        self.start + ns as u64
    }
}

impl Device for Model {
    fn read(&mut self, offset: usize) -> u32 {
        match offset {
            RTCDR => {
                let at = self.reads.min(self.takes.len() - 1);
                let (before, after) = self.takes[at];
                self.reads += 1;
                self.count += before;
                let truth = self.truth();
                let shows = self.at(self.count.min(self.stops));
                self.looked.push((self.count, truth));
                self.count += after;
                (shows / SECOND) as u32
            }
            RTCCR => self.control,
            0xfe0..=0xffc => {
                assert_eq!(offset % 4, 0, "a register is read whole");
                self.id[(offset - 0xfe0) / 4]
            }
            _ => panic!("the driver reads {offset:#x}"),
        }
    }

    fn count(&mut self) -> u64 {
        self.count
    }
}

#[test]
fn a_pl031_that_runs_is_taken() {
    let model = || Model::new(1_000, 0, &[(0, 0)]);
    assert_eq!(check(&mut model()), Ok(()));
    let with = |at: usize, value: u32| {
        let mut m = model();
        m.id[at] = value;
        check(&mut m)
    };
    // Each octet that names the part, its maker or its kind counts.
    for at in [0, 1, 2, 4, 5, 6, 7] {
        let other = QEMU[at] ^ 1;
        let mut id = QEMU;
        id[at] = other;
        assert_eq!(with(at, other.into()), Err(NotAClock::Other(id)), "{at}");
    }
    // The part's revision, its configuration and the registers' upper
    // octets don't.
    assert_eq!(with(2, 0x04), Ok(()));
    assert_eq!(with(2, 0xf4), Ok(()));
    assert_eq!(with(3, 0xff), Ok(()));
    assert_eq!(with(0, 0xabcd_ef31), Ok(()));
    // The PL011 at the next address, and a page where nothing is.
    let mut uart = model();
    uart.id[0] = 0x11;
    assert!(matches!(check(&mut uart), Err(NotAClock::Other(_))));
    let mut nothing = model();
    nothing.id = [0; 8];
    assert_eq!(check(&mut nothing), Err(NotAClock::Other([0; 8])));
    nothing.id = [u32::MAX; 8];
    assert_eq!(check(&mut nothing), Err(NotAClock::Other([0xff; 8])));
}

#[test]
fn a_stopped_clock_is_none() {
    let mut m = Model::new(1_000, 0, &[(0, 0)]);
    m.control = 0;
    assert_eq!(check(&mut m), Err(NotAClock::Stopped));
    // Only bit 0 says that it runs.
    m.control = !1;
    assert_eq!(check(&mut m), Err(NotAClock::Stopped));
    m.control = u32::MAX;
    assert_eq!(check(&mut m), Ok(()));
    // Another part is another part first.
    m.control = 0;
    m.id[0] = 0;
    assert!(matches!(check(&mut m), Err(NotAClock::Other(_))));
}

/// A model that the driver has, and the test too.
#[derive(Clone)]
struct Shared(Rc<RefCell<Model>>);

impl Device for Shared {
    fn read(&mut self, offset: usize) -> u32 {
        self.0.borrow_mut().read(offset)
    }

    fn count(&mut self) -> u64 {
        self.0.borrow_mut().count()
    }
}

impl Shared {
    /// In milliseconds, from this many into a second.
    fn new(start: u64) -> Shared {
        let day = 1_800_000_000 * SECOND;
        let start = day + start * SECOND / 1_000;
        Shared(Rc::new(RefCell::new(Model::new(1_000, start, &[(0, 0)]))))
    }

    fn sleep(&self) -> impl FnMut(u64) + use<> {
        let model = self.0.clone();
        move |nanos| model.borrow_mut().count += nanos.div_ceil(SECOND / 1_000)
    }

    /// A driver of it, and how long its start took.
    fn driver(&self) -> (Result<Pl031<Shared>, NotAClock>, u64) {
        let from = self.0.borrow().count;
        let driver = Pl031::new(self.clone(), self.sleep());
        (driver, self.0.borrow().count - from)
    }
}

/// The control register says that the clock runs, and its seconds never
/// change. The date that it shows may be months old, so the driver doesn't
/// even start.
#[test]
fn a_clock_that_stands_still_is_none() {
    let shows = 1_800_000_007;
    for start in [0, 1, 500, 999] {
        let clock = Shared::new(start);
        clock.0.borrow_mut().stops = 7_000;
        assert_eq!(check(&mut clock.clone()), Ok(()), "it says that it runs");
        let (driver, took) = clock.driver();
        assert_eq!(driver.err(), Some(NotAClock::StandsStill(shows)));
        assert_eq!(took, 2_200);
        // One that runs shows its next second within one.
        let clock = Shared::new(start);
        let (driver, took) = clock.driver();
        assert!(driver.is_ok() && took <= 1_000, "{took} ms");
    }
    assert!(STILL > 2 * SECOND && STILL.is_multiple_of(LOOK_EVERY));
}

/// A clock that stops after its first readings gives no more of them,
/// however soon the next one is taken, and one that runs always does.
#[test]
fn no_second_is_handed_in_twice() {
    let timing = Timing::at(1_000);
    let (every, soon) = (READ_EVERY / 1_000_000, 200);
    for (stops, apart) in [(true, every), (true, soon), (false, every), (false, soon)] {
        let clock = Shared::new(300);
        let mut driver = clock.driver().0.unwrap();
        let mut last = Date::MIN;
        for _ in 0..50 {
            clock.0.borrow_mut().count += apart;
            let r = driver.read(&timing, clock.sleep()).unwrap().unwrap();
            assert!(r.earliest > last);
            let truth = clock.0.borrow().at(r.after);
            assert_eq!(r.earliest.seconds(), (truth / SECOND) as i64);
            last = r.earliest;
        }
        if stops {
            let mut model = clock.0.borrow_mut();
            model.stops = model.count;
        }
        clock.0.borrow_mut().count += apart;
        let next = driver.read(&timing, clock.sleep());
        if stops {
            let shows = last.seconds() as u32;
            assert_eq!(next, Err(NotAClock::StandsStill(shows)));
        } else {
            assert!(next.unwrap().is_some_and(|r| r.earliest > last));
        }
    }
    // A reading that is too slow says nothing, and the next one counts.
    let clock = Shared::new(0);
    let mut driver = clock.driver().0.unwrap();
    clock.0.borrow_mut().takes = vec![(600, 0)];
    assert_eq!(driver.read(&timing, clock.sleep()), Ok(None));
    clock.0.borrow_mut().takes = vec![(0, 0)];
    assert!(matches!(driver.read(&timing, clock.sleep()), Ok(Some(_))));
}

/// Whatever the true time is and wherever in the read the clock is looked
/// at, the true time at that look is within the reading, also when a second
/// ends between the two looks at the count.
#[test]
fn a_reading_holds_the_true_time() {
    let day = 1_800_000_000 * SECOND;
    let mut ended = 0;
    for hz in [1_000, 24_000_000, 62_500_000, 1_000_000_000] {
        let ms = hz / 1_000;
        for tenth in 0..10 {
            for (before, after) in [(0, 0), (0, 40), (40, 0), (20, 20), (99, 1)] {
                let start = day + tenth * SECOND / 10;
                let mut m = Model::new(hz, start, &[(before * ms, after * ms)]);
                let r = read(&mut m, &Timing::at(hz)).expect("a reading");
                assert_eq!(m.reads, 1, "it is good enough");
                assert_eq!(r.width, SECOND);
                let (at, truth) = m.looked[0];
                assert!(r.before <= at && at <= r.after);
                let earliest = r.earliest.as_nanos();
                let truth = i128::from(truth);
                assert!(earliest <= truth && truth <= earliest + i128::from(r.width));
                let second = |t: u64| t / SECOND;
                m.count = r.before;
                let first = m.truth();
                m.count = r.after;
                ended += u32::from(second(first) != second(m.truth()));
            }
        }
    }
    assert!(ended > 0, "a second ended within a read");
}

#[test]
fn the_narrowest_of_four_is_taken() {
    // In milliseconds, as the count is here.
    let run = |takes: &[(u64, u64)]| {
        let mut m = Model::new(1_000, 0, takes);
        let r = read(&mut m, &Timing::at(1_000));
        (r.map(|r| r.after - r.before), m.reads)
    };
    // 100 ms is good enough, and 101 isn't.
    assert_eq!(run(&[(100, 0)]), (Some(100), 1));
    assert_eq!(run(&[(101, 0), (0, 3)]), (Some(3), 2));
    // The narrowest, wherever it is, and at most four.
    assert_eq!(
        run(&[(200, 0), (150, 0), (300, 0), (400, 0)]),
        (Some(150), 4)
    );
    assert_eq!(
        run(&[(400, 0), (300, 0), (200, 0), (0, 150)]),
        (Some(150), 4)
    );
    assert_eq!(
        run(&[(600, 0), (0, 700), (450, 50), (501, 0)]),
        (Some(500), 4)
    );
    // Nothing to submit when none took 500 ms or less.
    assert_eq!(run(&[(500, 0)]), (Some(500), 4));
    assert_eq!(run(&[(501, 0)]), (None, 4));
    assert_eq!(
        run(&[(9_000, 0), (0, 501), (501, 0), (800, 0), (1, 0)]),
        (None, 4)
    );
    assert_eq!(TRIES, 4);
}

/// The count's own rate is what a span is measured with, and a span is
/// rounded up: a read that is over the limit by any part of a count is over
/// it.
#[test]
fn a_span_is_measured_at_the_counts_rate() {
    for hz in [1, 3, 1_000, 24_000_000] {
        let most = LONGEST_READ * hz / SECOND;
        for (counts, taken) in [(most, true), (most + 1, false)] {
            let mut m = Model::new(hz, 0, &[(counts, 0)]);
            let r = read(&mut m, &Timing::at(hz));
            assert_eq!(r.is_some(), taken, "{counts} at {hz} Hz");
        }
    }
}

/// A count that goes back never makes a reading.
#[test]
fn a_count_that_goes_back_is_no_reading() {
    struct Back(u64);
    impl Device for Back {
        fn read(&mut self, _: usize) -> u32 {
            5
        }
        fn count(&mut self) -> u64 {
            self.0 -= 1;
            self.0
        }
    }
    assert_eq!(read(&mut Back(1_000), &Timing::at(1_000)), None);
}

#[test]
fn a_reading_is_what_the_service_takes() {
    // The last second of a 32-bit clock, and the first after it wrapped.
    let end = u64::from(u32::MAX) * SECOND;
    for (start, seconds) in [(end, u32::MAX), (end + SECOND, 0)] {
        let mut m = Model::new(1_000, start, &[(0, 2)]);
        m.count = 0;
        let r = read(&mut m, &Timing::at(1_000)).unwrap();
        assert_eq!(r.earliest, Date::from_seconds(seconds));
        let q = r.request();
        assert_eq!((q.earliest.seconds, q.earliest.nanos), (seconds.into(), 0));
        assert_eq!((q.width, q.before, q.after), (SECOND, 0, 2));
        assert!(q.width <= WIDEST_READING);
    }
    let ms = |ns| ns / 1_000_000;
    assert_eq!(ms(pl031::GOOD_READ), 100);
    assert_eq!(ms(LONGEST_READ), 500);
    assert_eq!(ms(pl031::READ_EVERY), 10_000);
    assert_eq!(
        (ms(pl031::FIRST_WAIT), ms(pl031::LONGEST_WAIT)),
        (200, 5_000)
    );
}
