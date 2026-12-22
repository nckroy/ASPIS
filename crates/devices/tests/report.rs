// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The PCIe driver's report to a device manager that ends at any call.
//!
//! The model has a device manager, which is this crate's own table, and a
//! root server, which only writes down what it is asked for. When the device
//! manager ends, its table goes with it, and a new one starts empty after a
//! while. Every run is bounded by the report's own count of tries, and the
//! model gives up after 1,000,000 calls.

use aspis_devices::report::*;
use aspis_devices::roles::{FUNCTIONS, Functions, VIRTIO, VIRTIO_BLK, VIRTIO_NET, VIRTIO_RNG};
use aspis_devices::{Ask, Bus};

const BUS: Bus = Bus {
    first_requester: 0x1_0000,
    bus: 0,
    window_cpu: 0x1000_0000,
    window_bus: 0x1000_0000,
    window_size: 16 << 20,
};

/// When the device manager ends.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    /// Before it does what this call asks for.
    Before(usize),
    /// After it did, and before it answers.
    After(usize),
    /// Once it has asked for this many of the drivers, in `scanned`.
    Between(usize),
}

struct Model {
    /// The device manager that runs, if one does.
    manager: Option<Functions>,
    /// Whether the driver's session is one of that manager's.
    session: bool,
    /// How long a new one takes to serve.
    restart_ms: u64,
    ended_at: u64,
    /// The ends to come, each by a count of calls from the last one.
    ends: Vec<End>,
    calls: usize,
    all_calls: usize,
    now: u64,
    clock_runs: bool,
    asks: Vec<Ask>,
    managers: usize,
}

impl Model {
    fn new(ends: &[End]) -> Model {
        Model {
            manager: Some(Functions::new()),
            session: false,
            restart_ms: 1_000,
            ended_at: 0,
            ends: ends.to_vec(),
            calls: 0,
            all_calls: 0,
            now: 5,
            clock_runs: true,
            asks: Vec::new(),
            managers: 1,
        }
    }

    fn end(&mut self) {
        self.ends.remove(0);
        self.manager = None;
        self.session = false;
        self.ended_at = self.now;
        self.calls = 0;
    }

    /// One call: `act` is what the manager does.
    fn call<T>(
        &mut self,
        act: impl FnOnce(&mut Model) -> Result<T, CallError>,
    ) -> Result<T, CallError> {
        self.all_calls += 1;
        assert!(self.all_calls < 1_000_000, "the report never ends");
        self.now += 1;
        if self.manager.is_none() || !self.session {
            return Err(CallError::Gone);
        }
        let n = self.calls;
        self.calls += 1;
        if self.ends.first() == Some(&End::Before(n)) {
            self.end();
            return Err(CallError::Gone);
        }
        let answer = act(self)?;
        if self.ends.first() == Some(&End::After(n)) {
            self.end();
            return Err(CallError::Gone);
        }
        Ok(answer)
    }
}

impl Manager for Model {
    fn bind(&mut self) -> Result<(), CallError> {
        if self.manager.is_none() && self.now >= self.ended_at.saturating_add(self.restart_ms) {
            self.manager = Some(Functions::new());
            self.managers += 1;
        }
        self.session = self.manager.is_some();
        self.call(|_| Ok(()))
    }

    fn bridge(&mut self) -> Result<Bus, CallError> {
        self.call(|m| {
            m.manager.as_mut().unwrap().bridge();
            Ok(BUS)
        })
    }

    fn function(&mut self, requester: u32, f: &Found) -> Result<Option<u32>, CallError> {
        self.call(|m| {
            assert_eq!(requester, BUS.first_requester + u32::from(f.place));
            let table = m.manager.as_mut().unwrap();
            table
                .function(requester, f.vendor, f.device)
                .map_err(|_| CallError::Refused)
        })
    }

    fn scanned(&mut self, first: bool) -> Result<(), CallError> {
        self.call(|m| {
            let asks: Vec<Ask> = m.manager.as_ref().unwrap().scanned(first).collect();
            for (i, ask) in asks.into_iter().enumerate() {
                if m.ends.first() == Some(&End::Between(i)) {
                    m.end();
                    return Err(CallError::Gone);
                }
                m.asks.push(ask);
            }
            Ok(())
        })
    }

    fn now_ms(&mut self) -> u64 {
        if self.clock_runs { self.now } else { 0 }
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.now += ms;
    }
}

/// 64 functions, all five roles' among them, the last in the last place.
fn functions() -> Vec<Found> {
    let mut all: Vec<Found> = (0..FUNCTIONS as u8)
        .map(|i| Found {
            place: 4 * i,
            vendor: 0x1b36,
            device: 8,
            class: 0x06_0000,
            ..Found::default()
        })
        .collect();
    for (at, device) in [
        (1, VIRTIO_BLK),
        (2, VIRTIO_RNG),
        (3, VIRTIO_NET),
        (40, VIRTIO_BLK),
        (63, VIRTIO_RNG),
    ] {
        all[at].vendor = VIRTIO;
        all[at].device = device;
    }
    all
}

const ENTRIES: [&str; 5] = [
    "virtio-rng",
    "virtio-blk",
    "virtio-blk-1",
    "virtio-net",
    "virtio-rng-1",
];

/// Makes the report, and checks what must hold in the end.
fn goes_through(ends: &[End], first: bool) -> (Answer, Model) {
    let found = functions();
    let mut m = Model::new(ends);
    let answer = report(&mut m, &found, first).unwrap_or_else(|e| panic!("{ends:?}: {e:?}"));
    assert_eq!(answer.bus, BUS);
    let mut roles = [None; FUNCTIONS];
    for (at, role) in [(2, 1), (1, 2), (40, 3), (3, 4), (63, 5)] {
        roles[at] = Some(role);
    }
    assert_eq!(answer.roles, roles, "{ends:?}");
    assert!(m.ends.is_empty(), "{ends:?} never came");
    assert_eq!(m.managers, 1 + ends.len());
    // The last manager asked for every role's entry, in one go.
    let last: Vec<_> = m.asks.iter().rev().take(5).rev().map(|a| a.entry).collect();
    assert_eq!(last, ENTRIES, "{ends:?}");
    // A new run exactly when the PCIe driver's own is new, also of what was
    // asked for before an end.
    assert!(m.asks.iter().all(|a| a.again == first), "{ends:?}");
    (answer, m)
}

/// The calls of one report: the bind, the bridge, the functions, the end.
const CALLS: usize = FUNCTIONS + 3;

#[test]
fn a_report_that_nothing_disturbs() {
    for first in [true, false] {
        let (answer, m) = goes_through(&[], first);
        assert_eq!((answer.tries, m.all_calls), (1, CALLS));
        assert_eq!(m.asks.len(), 5);
    }
}

#[test]
fn the_device_manager_ends_at_every_call() {
    for first in [true, false] {
        for n in 0..CALLS {
            for end in [End::Before(n), End::After(n)] {
                let (answer, m) = goes_through(&[end], first);
                assert!(answer.tries > 1);
                // Only an end after `scanned` leaves two rounds of asks.
                let twice = end == End::After(CALLS - 1);
                assert_eq!(m.asks.len(), if twice { 10 } else { 5 }, "{end:?}");
            }
        }
        for i in 0..5 {
            let (_, m) = goes_through(&[End::Between(i)], first);
            assert_eq!(m.asks.len(), 5 + i);
        }
    }
}

#[test]
fn it_ends_again_and_again() {
    // At every pair of calls that differ in kind, and five times.
    for a in [0, 1, 2, 33, CALLS - 1] {
        for b in [0, 1, 2, 33, CALLS - 1] {
            goes_through(&[End::After(a), End::Before(b)], true);
        }
    }
    goes_through(&[End::After(CALLS - 1); 5], true);
}

#[test]
fn the_tries_stop_after_30_seconds() {
    // It never comes back.
    let mut m = Model::new(&[End::Before(10)]);
    m.restart_ms = u64::MAX;
    let e = report(&mut m, &functions(), true).unwrap_err();
    let ReportError::Lost { tries } = e else {
        panic!("{e:?}")
    };
    // Each try is one call of 1 ms and a wait of 200.
    assert!((140..=TRIES).contains(&tries), "{tries}");
    let took = m.now - m.ended_at;
    assert!((29_000..=30_000).contains(&took), "{took} ms");

    // The limit is from the first loss, whatever each new manager does.
    let mut m = Model::new(&[End::After(CALLS - 1); 100]);
    let e = report(&mut m, &functions(), true).unwrap_err();
    assert!(matches!(e, ReportError::Lost { .. }), "{e:?}");
    assert!(m.now <= 31_000, "{} ms", m.now);

    // A clock that stands still: the count ends it.
    let mut m = Model::new(&[End::Before(0)]);
    m.restart_ms = u64::MAX;
    m.clock_runs = false;
    let e = report(&mut m, &functions(), true).unwrap_err();
    assert_eq!(e, ReportError::Lost { tries: TRIES });

    // One that comes back just in time is in time.
    let mut m = Model::new(&[End::Before(10)]);
    m.restart_ms = 29_000;
    assert!(report(&mut m, &functions(), true).is_ok());
}

/// A device manager with one odd answer.
struct Odd {
    inner: Model,
    /// The bridge that the second manager tells of.
    other_bus: bool,
    refuses: bool,
}

impl Manager for Odd {
    fn bind(&mut self) -> Result<(), CallError> {
        self.inner.bind()
    }
    fn bridge(&mut self) -> Result<Bus, CallError> {
        if self.refuses {
            return Err(CallError::Refused);
        }
        let mut bus = self.inner.bridge()?;
        bus.bus = u8::from(self.other_bus && self.inner.managers > 1);
        Ok(bus)
    }
    fn function(&mut self, requester: u32, f: &Found) -> Result<Option<u32>, CallError> {
        self.inner.function(requester, f)
    }
    fn scanned(&mut self, first: bool) -> Result<(), CallError> {
        self.inner.scanned(first)
    }
    fn now_ms(&mut self) -> u64 {
        self.inner.now_ms()
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.inner.sleep_ms(ms)
    }
}

#[test]
fn refusals_end_a_report() {
    let mut m = Odd {
        inner: Model::new(&[]),
        other_bus: false,
        refuses: true,
    };
    let e = report(&mut m, &functions(), true).unwrap_err();
    assert_eq!((e, m.inner.all_calls), (ReportError::Refused, 1));

    let mut m = Odd {
        inner: Model::new(&[End::Before(9)]),
        other_bus: true,
        refuses: false,
    };
    let e = report(&mut m, &functions(), true).unwrap_err();
    assert_eq!(e, ReportError::Changed);

    // More functions than a report holds are refused before any call.
    let many = [Found::default(); FUNCTIONS + 1];
    let mut m = Model::new(&[]);
    let e = report(&mut m, &many, true).unwrap_err();
    assert_eq!((e, m.all_calls), (ReportError::TooMany, 0));
}
