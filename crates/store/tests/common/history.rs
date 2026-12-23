// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Calls on a volume that ran once, with what each commit made durable, and
//! what a mount may then find after a crash at any write.

use std::collections::BTreeMap;

use aspis_object_id::{ObjectId, Uuid};
use aspis_store::{
    Store,
    format::log::{MAX_LOG_BLOCKS, MAX_SET, MAX_TRANSACTION_BLOCKS},
    mount::MountReport,
    testing::{
        Committed, Forced, Image, Loss, Model, Op, Room, Seeded, SimDisk, Workload, format, mount,
        objects::{device, force, limit_log, marks},
    },
};

pub const BLOCKS: u64 = 2048;

pub fn empty(room: &mut Room) -> SimDisk {
    let mut disk = SimDisk::new(BLOCKS);
    format(&mut disk, room.work(), super::UUID).unwrap();
    disk
}

/// How a volume behaves while the calls are made.
pub struct Setup {
    pub forced: Forced,
    /// The most blocks of the log, and of a transaction.
    pub limits: (u64, usize),
}

impl Default for Setup {
    fn default() -> Self {
        Self::forced(Forced::Never)
    }
}

impl Setup {
    pub fn forced(forced: Forced) -> Self {
        Self {
            forced,
            limits: (MAX_LOG_BLOCKS, MAX_TRANSACTION_BLOCKS),
        }
    }
}

/// A commit that changed something.
pub struct Commit {
    /// How many events the journal had when it began.
    pub begun: usize,
    /// And when it returned.
    pub returned: usize,
    /// Every object after it.
    pub objects: Committed,
    /// Whether it is in the log. If not, it was a checkpoint.
    pub logged: bool,
}

/// Calls that ran once.
pub struct Run {
    pub disk: SimDisk,
    /// The first is what the volume started with.
    pub commits: Vec<Commit>,
    /// The last number that each call issued, and how many events the
    /// journal had when it returned. A new authority's is 0.
    pub issued: Vec<(usize, Uuid, u64)>,
    /// How many events the journal had when each generation's checkpoint
    /// returned, from the mount's on.
    pub checkpoints: Vec<(u64, usize)>,
}

impl Run {
    /// Makes `calls` on the volume that `start` committed, on a disk that
    /// has just been mounted, and has no authority.
    pub fn new(
        mut disk: SimDisk,
        room: &mut Room,
        start: &Committed,
        setup: Setup,
        mut calls: impl FnMut(&Model) -> Option<Op>,
    ) -> Self {
        let mut model = Model::mounted(start);
        let mut commits = vec![Commit {
            begun: 0,
            returned: 0,
            objects: start.clone(),
            logged: false,
        }];
        disk.settle();
        let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
        force(&mut store, setup.forced);
        limit_log(&mut store, setup.limits.0, setup.limits.1);
        let mut issued = Vec::new();
        let mut checkpoints = vec![(store.info().generation, device(&mut store).events())];
        while let Some(op) = calls(&model) {
            let begun = device(&mut store).events();
            let before = model.issued.clone();
            let _ = model.apply(&mut store, &op);
            let returned = device(&mut store).events();
            let info = store.info();
            if info.generation != checkpoints.last().unwrap().0 {
                checkpoints.push((info.generation, returned));
            }
            for (authority, last) in &model.issued {
                if before.get(authority) != Some(last) {
                    issued.push((returned, *authority, *last));
                }
            }
            let objects = model.committed();
            if objects != commits.last().unwrap().objects {
                assert!(matches!(op, Op::Commit(_)));
                commits.push(Commit {
                    begun,
                    returned,
                    objects,
                    // One that is a checkpoint leaves an empty log.
                    logged: info.log > 0,
                });
            }
        }
        Self {
            disk,
            commits,
            issued,
            checkpoints,
        }
    }

    /// What a mount after a crash at `point` may find: the last commit that
    /// returned, and the one under way.
    pub fn allowed(&self, point: usize) -> Vec<Committed> {
        let returned = self.commits.iter().rposition(|c| c.returned <= point);
        let returned = returned.unwrap();
        let under_way = self.commits.get(returned + 1).filter(|c| c.begun < point);
        [Some(&self.commits[returned]), under_way]
            .into_iter()
            .flatten()
            .map(|c| c.objects.clone())
            .collect()
    }

    /// The last number that was issued for each authority at `point`.
    pub fn issued(&self, point: usize) -> BTreeMap<Uuid, u64> {
        let returned = self.issued.iter().filter(|i| i.0 <= point);
        returned.map(|i| (i.1, i.2)).collect()
    }

    /// Mounts what every crash can leave. Returns how many mounts there
    /// were, and how many of them had the commit under way.
    pub fn crash_everywhere(&self, room: &mut Room, seed: u64) -> (u64, u64) {
        let (mut mounts, mut under_way) = (0, 0);
        let mut crashes = self.disk.crashes();
        loop {
            let allowed = self.allowed(crashes.point());
            let issued = self.issued(crashes.point());
            let losses = [Loss::All, Loss::None, Loss::AllButLast, Loss::Random(seed)];
            for loss in losses {
                let mut disk = SimDisk::from_image(crashes.image(loss));
                let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
                let took = check(&mut store, &report, &allowed);
                check_marks(&store, &issued);
                mounts += 1;
                under_way += u64::from(allowed.len() > 1 && took == allowed[1]);
            }
            if !crashes.advance() {
                return (mounts, under_way);
            }
        }
    }
}

/// Checks a volume that was just mounted: its objects must be one of
/// `allowed` to the last octet. Returns which.
pub fn check(
    store: &mut Store<'_, &mut SimDisk, Seeded>,
    report: &MountReport,
    allowed: &[Committed],
) -> Committed {
    assert_eq!(report.fell_back, None);
    let took = super::holds(store, allowed);
    let found = Model::mounted(&took).check(store);
    // Mount leaves nothing half done.
    assert_eq!((found.totals.working, store.info().promoting), (0, 0));
    assert_eq!(
        (found.totals.objects, store.info().log),
        (took.len() as u64, 0)
    );
    took
}

/// Checks that no number that was issued can be again.
pub fn check_marks(store: &Store<'_, &mut SimDisk, Seeded>, issued: &BTreeMap<Uuid, u64>) {
    let marks = marks(store);
    for (authority, last) in issued {
        assert!(marks[authority] >= *last, "{marks:?}, {issued:?}");
    }
}

/// Mounts an image, whose objects must be one of `allowed` to the last
/// octet. Returns which, and the disk after the mount.
pub fn whole(room: &mut Room, image: Image, allowed: &[Committed]) -> (Committed, SimDisk) {
    let mut disk = SimDisk::from_image(image);
    let (mut store, report) = mount(&mut disk, room.memory()).unwrap();
    let took = check(&mut store, &report, allowed);
    (took, disk)
}

/// A volume with some committed objects.
pub fn started(room: &mut Room, calls: &mut Workload, count: u64) -> (SimDisk, Committed) {
    let mut disk = empty(room);
    let mut model = Model::default();
    let (mut store, _) = mount(&mut disk, room.memory()).unwrap();
    for _ in 0..count {
        let op = calls.next(&model);
        let _ = model.apply(&mut store, &op);
    }
    let all: Vec<ObjectId> = model.objects.keys().copied().collect();
    for set in all.chunks(MAX_SET) {
        model.apply(&mut store, &Op::Commit(set.to_vec())).unwrap();
    }
    (disk, model.committed())
}
