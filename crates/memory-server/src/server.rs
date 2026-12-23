// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What S does: one round after another, each a bounded number of kernel
//! calls.
//!
//! S receives until nothing waits, and tells the [`Server`] of each message
//! ([`Server::request`], [`Server::register`], [`Server::unregister`],
//! [`Server::call`]) and of W's result ([`Server::worked`]). Then it begins
//! a round, and does each [`Action`] that [`Server::next_action`] gives, and tells
//! its [`Outcome`] to [`Server::did`]. At the end [`Server::due`] says when
//! the next round is due, if no message comes before.
//!
//! **A round**, in this order:
//!
//! 1. the pool's free pages, and every job's accounts if they are older than
//!    [`TICK_MS`] or the pool isn't as S left it;
//! 2. C's call, if there is one;
//! 3. one step for each job that waits;
//! 4. an original for the store, if it is short;
//! 5. one step of each open pass ([`crate::reclaim`]);
//! 6. one task for W.
//!
//! **Which count of the pool is used.** Lending is safe only if the pool was
//! read before the rows ([`crate::lending`]): a job that ends in between then
//! leaves more free than S knows of. So S keeps the count of the last time
//! it read them all, moved by what it did itself, and never raises it
//! otherwise until the next time. A lower one it believes at once.

use crate::lending::{Borrowed, INLINE_RECORDS, Pool, Refusal};
use crate::pieces::{self, Ended, Grant, NoPiece, NotLent, NotReleased, Original, Pieces};
use crate::pieces::{JobsCopy, MAX_BITS, MIN_BITS, Supply, Task};
use crate::reclaim::{Asks, Ms, Own, Pass, Phase, Places, Round, Step, place, places_of, row_of};
use crate::rows::{NotEnded, NotRegistered, Number, Rows, Words};
use crate::settings::ASKS_IN_ROUND;
use crate::settings::{
    FLOOR_PAGES, GIVE_WITHIN_MS, LOOKS_IN_ROUND, MAX_BATCH_PAGES, PASS_REST_MS, ROWS, SOON_MS,
    Settings, TICK_MS,
};

/// A job's accounts, as `job_memory/info` gives them, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub free: u64,
    pub reserved: u64,
    pub borrowed: u64,
    pub piece_reserved: u64,
    pub piece_borrowed: u64,
    pub limit: u64,
    pub subtree: u64,
    /// Its end has begun.
    pub dying: bool,
    pub ended: bool,
}

impl Snapshot {
    /// The pages it uses, pieces aside. Eviction lowers this, and neither a
    /// lend nor a take-back changes it.
    fn used(&self) -> u64 {
        let own = self.reserved.saturating_sub(self.piece_reserved);
        (own + self.as_pages()).saturating_sub(self.free)
    }

    /// What it borrowed as pages.
    fn as_pages(&self) -> u64 {
        self.borrowed.saturating_sub(self.piece_borrowed)
    }

    fn room(&self) -> u64 {
        self.limit.saturating_sub(self.subtree)
    }
}

/// The kernel's memory request, as S received it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// The payload of the badge that it came on.
    pub job: Number,
    pub seq: u32,
    pub pages: u32,
    /// Which generation's limit binds, 0 for the job's own. None if none
    /// does.
    pub limit_up: Option<u8>,
    /// The payload of that job's badge, if it has one.
    pub limit_job: Option<Number>,
}

/// S's answer to a memory request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Lent,
    /// The job has free pages of its own again.
    Freed,
    Refused,
}

/// What a job asks of S, through C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Pages { count: u32 },
    Piece { number: u32, bits: u8 },
    Release { number: u32 },
    Info,
    AddPager,
    RemovePager { pager: u32 },
    Done { ask: u64 },
}

/// How short of memory the node is, for `info`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Normal,
    /// The pool has fewer free pages than the low watermark.
    Warning,
    /// A pass for the node's pages is open, or failed a moment ago.
    Critical,
}

/// S's answer to C.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Lent(u64),
    /// The piece is lent, and the job's copy of its capability is in this
    /// slot. C sends the copy, and then deletes what is there.
    Piece(JobsCopy),
    Released,
    Info(Snapshot, Level),
    /// C moves the pager's endpoint into this fixed slot of the row's two.
    Pager {
        place: usize,
        number: u32,
    },
    Removed,
    Noted,
    AtLimit {
        up: u8,
    },
    Exhausted {
        retry_after_ms: u32,
    },
    TooLarge,
    NotRegistered,
    PieceInUse,
    NoSuchPiece,
    NoSuchPager,
    Full,
}

/// A request to a pager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Evict {
    /// Which of the fixed slots of the row's pagers it goes to.
    pub row: usize,
    pub place: usize,
    pub job: Number,
    pub ask: u64,
    pub pages: u32,
    pub phase: Phase,
    pub within_ms: u32,
}

/// What S does next. Each says which [`Outcome`] it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Read the root job's free pages. [`Outcome::Pool`].
    ReadPool,
    /// Read the accounts of the row's job. [`Outcome::Job`], or
    /// [`Outcome::Failed`] if the capability is dead: a manager that revokes
    /// its job's capability kills S's too. The call has no other error that
    /// passes, so S then gives the job up.
    ReadJob { row: usize },
    /// List the job's pieces, from this address on. [`Outcome::Pieces`].
    ListPieces { row: usize, from: u64 },
    /// Lend the job pages. [`Outcome::Done`], or why not.
    Lend { row: usize, pages: u64 },
    /// Take back at most this many free borrowed pages.
    /// [`Outcome::Taken`].
    TakeBack { row: usize, pages: u64 },
    /// A step of a piece for the job. [`Outcome::Done`], or why not. A lend
    /// puts the job's copy into the [`JobsCopy`].
    Piece { row: usize, step: pieces::Step },
    /// Give this original, which is clean, from the keep node to the root
    /// job. [`Outcome::Done`], or [`Outcome::Failed`].
    Give(Original),
    /// Answer the job's memory request. Whatever comes of it is fine: a
    /// request that is over needs no answer.
    Answer {
        row: usize,
        seq: u32,
        answer: Answer,
    },
    /// Send it, if the pager is receiving right now. [`Outcome::Done`] if it
    /// was, else [`Outcome::Failed`].
    Evict(Evict),
    /// Advance the pressure eventcount.
    Pressure,
    /// Give W this task.
    Work(Task),
    /// Answer C's call.
    Reply(Reply),
}

/// One of a job's pieces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub base: u64,
    pub is_borrowed: bool,
    /// The kernel is certain that it is empty.
    pub is_empty: bool,
}

/// What came of an [`Action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome<'a> {
    Done,
    /// A limit of the job, or of one it is inside, doesn't allow it.
    AtLimit,
    /// It didn't happen, for any other reason.
    Failed,
    Pool(u64),
    Job(Snapshot),
    Taken(u64),
    /// The pieces, and the address where the list goes on, or 0.
    Pieces(&'a [Listed], u64),
}

/// The scope of the pass for the node's pages, and that of the one for a
/// piece. Every other is its row's.
const NODE: usize = ROWS;
const PIECE: usize = ROWS + 1;
const SCOPES: usize = ROWS + 2;

/// The most actions of one round: the reads; C's call; for each waiting job
/// its accounts, two lends and an answer, and what it asks its pagers; a
/// give; looks at jobs; one signal for each pass; and W's task.
pub const ACTIONS_IN_ROUND: usize =
    1 + ROWS + 8 + 5 * ROWS + ASKS_IN_ROUND + 1 + LOOKS_IN_ROUND + SCOPES + 1;

/// A job's memory request.
#[derive(Clone, Copy, Debug)]
struct Waiting {
    seq: u32,
    pages: u64,
    /// The job whose limit bound, by the kernel's message.
    limit: Option<Number>,
    /// A limit of a job that isn't registered binds, so it counts as the
    /// job's own.
    hidden: bool,
    /// Until when it may wait for others' memory.
    reclaim_until: Ms,
    /// Until when it waits for what W is about, once it has begun to.
    give_until: Option<Ms>,
    seen: Ms,
    /// The pass that it waits for.
    scope: Option<usize>,
    own: Option<Own>,
    /// The scope whose pass failed before the job's own pages were asked for,
    /// if any did.
    failed: Option<usize>,
}

/// What a job's runtime was short of, while a pass works on it.
#[derive(Clone, Copy, Debug)]
struct Called {
    pages: u64,
    /// It is for a piece's record, which may take the pool below the low
    /// watermark.
    record: bool,
}

/// What S knows of a row's job.
#[derive(Clone, Copy, Debug, Default)]
struct Job {
    is: Snapshot,
    waiting: Option<Waiting>,
    called: Option<Called>,
}

/// What an action's outcome is for.
#[derive(Clone, Copy, Debug)]
enum Doing {
    /// Nothing depends on it.
    Told,
    Pool,
    Row(usize),
    CallPool(usize, Call),
    CallJob(usize, Call),
    CallPages {
        row: usize,
        asked: u64,
        pages: u64,
    },
    CallPiece {
        row: usize,
        number: u32,
        bits: u8,
        release: bool,
    },
    Grant {
        row: usize,
        number: u32,
        grant: Grant,
        at: usize,
    },
    TurnPool(usize),
    TurnJob(usize),
    Lend {
        row: usize,
        pages: u64,
    },
    Own {
        at: usize,
        evict: Evict,
    },
    Give(Original),
    Taken(usize),
    List {
        scope: usize,
        row: usize,
    },
    Asked {
        scope: usize,
        at: usize,
        evict: Evict,
    },
}

type Next = Option<(Action, Doing)>;

/// Where the round is.
#[derive(Clone, Copy, Debug)]
enum Stage {
    Over,
    Pool,
    Rows(usize),
    Call,
    Jobs(usize),
    Feed,
    Passes(usize),
    Pass(usize),
    Work,
}

/// What keeps a job from being lent what it asks.
enum Block {
    /// A limit that counts as its own.
    Own,
    Scope(usize),
}

/// The memory server's state, but for C's accounts of processor time
/// (module docs).
#[derive(Debug)]
pub struct Server<'w> {
    settings: Settings,
    rows: Rows<'w>,
    pieces: Pieces,
    jobs: [Job; ROWS],
    borrowed: Borrowed,
    /// The pool's free pages (module docs).
    free: u64,
    /// When every row was read last.
    read_at: Option<Ms>,
    /// That was in this round.
    fresh: bool,
    now: Ms,
    asks: Asks,
    passes: [Option<Pass>; SCOPES],
    /// When the next pass of each scope may open.
    rest: [Ms; SCOPES],
    call: Option<(Number, Call)>,
    stage: Stage,
    follow: Next,
    doing: Doing,
    /// Which row is first in this round.
    turn: usize,
    looks: usize,
    /// Something changed that another round can make use of at once.
    again: bool,
}

impl<'w> Server<'w> {
    pub fn new(settings: Settings, words: &'w Words) -> Server<'w> {
        Server {
            settings,
            rows: Rows::new(words),
            pieces: Pieces::new(),
            jobs: [Job::default(); ROWS],
            borrowed: Borrowed::default(),
            free: 0,
            read_at: None,
            fresh: false,
            now: 0,
            asks: Asks::new(),
            passes: [None; SCOPES],
            rest: [0; SCOPES],
            call: None,
            stage: Stage::Over,
            follow: None,
            doing: Doing::Told,
            turn: 0,
            looks: 0,
            again: false,
        }
    }

    /// Takes over an original, at the start ([`Pieces::add`]).
    pub fn add_original(&mut self, place: usize, base: u64, bits: u8, used: bool) -> bool {
        self.pieces.add(place, base, bits, used)
    }

    pub fn rows(&self) -> &Rows<'w> {
        &self.rows
    }

    pub fn pieces(&self) -> &Pieces {
        &self.pieces
    }

    // What S received.

    /// A manager registers a job ([`Rows::register`]).
    pub fn register(&mut self, within: u32) -> Result<Number, NotRegistered> {
        let number = self.rows.register(within)?;
        self.forget(number.row());
        Ok(number)
    }

    /// A manager unregisters a job. `ended` is what the kernel says of it
    /// now.
    pub fn unregister(&mut self, number: u32, ended: bool) -> Result<(), NotEnded> {
        let row = self.rows.find(Number(number));
        let row = row.ok_or(NotEnded::NoSuchJob)?;
        if !ended {
            return Err(NotEnded::JobRunning);
        }
        self.end(row);
        Ok(())
    }

    /// The capability to a registered job is dead, though the job's manager
    /// still names it. The registration is over, and nothing that the job
    /// had is free ([`Action::ReadJob`] finds the same).
    pub fn lost(&mut self, number: u32) -> Result<(), NotEnded> {
        let row = self.rows.find(Number(number));
        self.lose(row.ok_or(NotEnded::NoSuchJob)?);
        Ok(())
    }

    /// The kernel asks for memory. A request that names a job which isn't
    /// registered any more is dropped: the kernel ends its wait with the
    /// job. Says whether there is such a job.
    pub fn request(&mut self, r: Request, now: Ms) -> bool {
        let Some(row) = self.rows.find(r.job) else {
            return false;
        };
        let limit = r.limit_job.filter(|&n| self.rows.find(n).is_some());
        let above = r.limit_up.is_some_and(|up| up > 0);
        if let Some(job) = self.jobs.get_mut(row) {
            job.waiting = Some(Waiting {
                seq: r.seq,
                pages: r.pages.into(),
                limit: limit.filter(|_| above),
                hidden: above && limit.is_none(),
                // Its pass ends first, if it is the first to wait for it.
                reclaim_until: now + Ms::from(self.settings.reclaim_within_ms()) + LATE,
                give_until: None,
                seen: now,
                scope: None,
                own: None,
                failed: None,
            });
        }
        true
    }

    /// C hands over a call of this job. The round that follows answers it
    /// with an [`Action::Reply`].
    pub fn call(&mut self, job: Number, what: Call) {
        self.call = Some((job, what));
    }

    /// W's task ended.
    pub fn worked(&mut self, how: Ended) {
        if let Some(fixed) = self.pieces.done(how) {
            self.rows.deleted(fixed, how == Ended::Done);
        }
        // It moved memory that S has no count of.
        self.read_at = None;
    }

    // A round.

    pub fn begin(&mut self, now: Ms) {
        self.now = self.now.max(now);
        self.asks.begin_round();
        self.looks = LOOKS_IN_ROUND;
        self.again = false;
        self.fresh = false;
        self.turn = (self.turn + 1) % SCOPES;
        self.follow = None;
        self.stage = Stage::Pool;
    }

    /// In how many milliseconds the next round is due. None if only a
    /// message, or W, can bring something to do.
    pub fn due(&self) -> Option<Ms> {
        let waits = self.jobs.iter().any(|j| j.waiting.is_some());
        if self.again {
            Some(0)
        } else if waits || self.passes.iter().any(Option::is_some) {
            Some(TICK_MS.into())
        } else {
            None
        }
    }

    /// What to do next in this round, or None when it is over.
    pub fn next_action(&mut self) -> Option<Action> {
        let mut next = self.follow.take();
        // Each time round goes on to the next row, pass or stage.
        while next.is_none() {
            next = match self.stage {
                Stage::Over => return None,
                Stage::Pool => {
                    self.stage = Stage::Call;
                    Some((Action::ReadPool, Doing::Pool))
                }
                Stage::Rows(from) => {
                    let row = self.rows.used().find(|&r| r >= from);
                    self.stage = match row {
                        Some(row) => Stage::Rows(row + 1),
                        None => Stage::Call,
                    };
                    if row.is_none() {
                        let jobs = &self.jobs;
                        let used = |row: usize| jobs.get(row).map_or(0, |j| j.is.used());
                        self.asks.expire(self.now, used);
                    }
                    row.map(|row| (Action::ReadJob { row }, Doing::Row(row)))
                }
                Stage::Call => {
                    self.stage = Stage::Jobs(0);
                    self.call
                        .take()
                        .and_then(|(n, what)| self.answer_call(n, what))
                }
                Stage::Jobs(n) if n >= ROWS => {
                    self.stage = Stage::Feed;
                    None
                }
                Stage::Jobs(n) => {
                    self.stage = Stage::Jobs(n + 1);
                    let row = (self.turn + n) % ROWS;
                    let waits = self.jobs.get(row).is_some_and(|j| j.waiting.is_some());
                    waits.then_some((Action::ReadPool, Doing::TurnPool(row)))
                }
                Stage::Feed => {
                    self.stage = Stage::Passes(0);
                    self.feed()
                }
                Stage::Passes(n) if n >= SCOPES => {
                    self.stage = Stage::Work;
                    None
                }
                Stage::Passes(n) => {
                    self.stage = Stage::Pass(n);
                    self.step((self.turn + n) % SCOPES)
                }
                Stage::Pass(n) => {
                    let next = self.go_on((self.turn + n) % SCOPES);
                    if next.is_none() {
                        self.stage = Stage::Passes(n + 1);
                    }
                    next
                }
                Stage::Work => {
                    self.stage = Stage::Over;
                    let task = self.pieces.next_task(self.rows.next_delete());
                    task.map(|t| (Action::Work(t), Doing::Told))
                }
            };
        }
        let (action, doing) = next?;
        self.doing = doing;
        Some(action)
    }

    /// What came of the action that [`Server::next_action`] gave last.
    pub fn did(&mut self, how: Outcome) {
        let doing = core::mem::replace(&mut self.doing, Doing::Told);
        self.follow = match (doing, how) {
            (Doing::Pool, Outcome::Pool(free)) => {
                let tick = Ms::from(TICK_MS);
                let recent = self.read_at.is_some_and(|at| self.now < at + tick);
                if !recent || free != self.free {
                    self.free = free;
                    self.read_at = Some(self.now);
                    self.fresh = true;
                    self.stage = Stage::Rows(0);
                }
                None
            }
            (Doing::Row(row), Outcome::Job(is)) => {
                self.saw(row, is);
                None
            }
            (Doing::Row(row) | Doing::TurnJob(row), Outcome::Failed) => {
                self.lose(row);
                None
            }
            (Doing::CallJob(row, _), Outcome::Failed) => {
                self.lose(row);
                reply(Reply::NotRegistered)
            }
            (Doing::CallPool(row, what), Outcome::Pool(free)) => {
                self.free = self.free.min(free);
                Some((Action::ReadJob { row }, Doing::CallJob(row, what)))
            }
            (Doing::CallJob(row, what), Outcome::Job(is)) => {
                self.saw(row, is);
                if is.dying || is.ended {
                    reply(Reply::NotRegistered)
                } else {
                    self.serve(row, what)
                }
            }
            (Doing::CallPages { row, pages, .. }, Outcome::Done) => {
                self.moved(row, pages, true);
                self.set_called(row, None);
                reply(Reply::Lent(pages))
            }
            (Doing::CallPages { row, asked, pages }, Outcome::AtLimit) if pages > asked => {
                self.lend_call(row, asked, asked)
            }
            (Doing::CallPages { .. }, Outcome::AtLimit) => reply(Reply::AtLimit { up: 1 }),
            (Doing::CallPages { .. }, _) => reply(SOON),
            (
                Doing::CallPiece {
                    row,
                    number,
                    bits,
                    release,
                },
                Outcome::Pieces(all, _),
            ) => {
                let base = self.pieces.piece(row, number).map(|(base, _)| base);
                let of = |p: &&Listed| Some(p.base) == base && p.is_borrowed;
                let is_empty = all.iter().find(of).is_some_and(|p| p.is_empty);
                if release {
                    reply(match self.pieces.release(row, number, is_empty) {
                        Ok(()) => Reply::Released,
                        Err(NotReleased::InUse) => Reply::PieceInUse,
                        Err(NotReleased::NoSuchPiece) => Reply::NoSuchPiece,
                    })
                } else {
                    self.take(row, number, bits, is_empty)
                }
            }
            (
                Doing::Grant {
                    row,
                    number,
                    grant,
                    at,
                },
                how,
            ) => self.granted(row, number, grant, at, how),
            (Doing::TurnPool(row), Outcome::Pool(free)) => {
                self.free = self.free.min(free);
                Some((Action::ReadJob { row }, Doing::TurnJob(row)))
            }
            (Doing::TurnJob(row), Outcome::Job(is)) => {
                self.saw(row, is);
                self.turn(row)
            }
            (Doing::Lend { row, pages }, how) => self.lent(row, pages, how),
            (Doing::Own { at, evict }, how) => {
                let row = evict.row;
                if self.sent(at, evict, how)
                    && let Some(own) = self.waiting(row).and_then(|w| w.own.as_mut())
                {
                    own.round.reached(at);
                }
                self.ask_own(row)
            }
            (Doing::Give(original), how) => {
                let ok = how == Outcome::Done;
                self.pieces.given(original, ok);
                if ok {
                    self.free += self.pieces.pages_of(original);
                }
                self.again = true;
                None
            }
            (Doing::Taken(row), Outcome::Taken(pages)) => {
                self.moved(row, pages, false);
                None
            }
            (Doing::List { scope, row }, Outcome::Pieces(all, next)) => {
                for p in all.iter().filter(|p| p.is_borrowed && p.is_empty) {
                    self.pieces.reclaim(row, p.base);
                }
                if let Some(Some(pass)) = self.passes.get_mut(scope) {
                    pass.list = (next != 0).then_some((row, next));
                }
                None
            }
            (Doing::List { scope, .. }, _) => {
                if let Some(Some(pass)) = self.passes.get_mut(scope) {
                    pass.list = None;
                }
                None
            }
            (Doing::Asked { scope, at, evict }, how) => {
                if self.sent(at, evict, how)
                    && let Some(Some(pass)) = self.passes.get_mut(scope)
                {
                    pass.round.reached(at);
                }
                None
            }
            // C always gets an answer.
            (Doing::CallPool(..) | Doing::CallJob(..) | Doing::CallPiece { .. }, _) => reply(SOON),
            _ => None,
        };
    }

    /// A request went to a pager, or it wasn't receiving. Says which.
    fn sent(&mut self, at: usize, evict: Evict, how: Outcome) -> bool {
        let received = how == Outcome::Done;
        let until = self.now + Ms::from(evict.within_ms);
        let used = self.is(evict.row).used();
        self.asks
            .sent(at, evict.ask, received, self.now, until, used);
        received
    }

    // The rows' jobs.

    fn is(&self, row: usize) -> Snapshot {
        self.jobs.get(row).map(|j| j.is).unwrap_or_default()
    }

    fn waiting(&mut self, row: usize) -> Option<&mut Waiting> {
        self.jobs.get_mut(row)?.waiting.as_mut()
    }

    fn waits(&self, row: usize) -> bool {
        self.jobs.get(row).is_some_and(|j| j.waiting.is_some())
    }

    fn set_called(&mut self, row: usize, called: Option<Called>) {
        if let Some(j) = self.jobs.get_mut(row) {
            j.called = called;
        }
    }

    /// Nothing that was known of a row is so any more.
    fn forget(&mut self, row: usize) {
        if let Some(j) = self.jobs.get_mut(row) {
            *j = Job::default();
        }
        self.borrowed.clear(row);
        self.asks.clear(places_of(row));
        self.close(row, true);
        if let Some(rest) = self.rest.get_mut(row) {
            *rest = 0;
        }
    }

    /// The row's job has ended.
    fn end(&mut self, row: usize) {
        self.rows.end(row);
        self.pieces.job_ended(row);
        self.forget(row);
    }

    /// S has no capability to the row's job any more. It can neither lend to
    /// it nor answer it, so the row is over as at the job's end. But the job
    /// may go on, so nothing that it has is free.
    fn lose(&mut self, row: usize) {
        self.pieces.job_lost(row);
        self.end(row);
    }

    /// The accounts of a row's job, just read.
    fn saw(&mut self, row: usize, is: Snapshot) {
        if is.ended {
            self.end(row);
            return;
        }
        self.borrowed.set(row, is.borrowed, is.piece_borrowed);
        if let Some(j) = self.jobs.get_mut(row) {
            j.is = is;
            if is.dying {
                // The kernel ends its requests.
                (j.waiting, j.called) = (None, None);
            }
        }
    }

    /// The registered jobs that this one is inside, the nearest first.
    fn above(&self, row: usize) -> impl Iterator<Item = usize> + '_ {
        core::iter::successors(self.rows.above(row), |&r| self.rows.above(r)).take(ROWS)
    }

    /// Pages went to the row's job from the pool, or back.
    fn moved(&mut self, row: usize, pages: u64, lent: bool) {
        let by = |n: &mut u64| {
            *n = if lent {
                n.saturating_add(pages)
            } else {
                n.saturating_sub(pages)
            };
        };
        self.free = if lent {
            self.free.saturating_sub(pages)
        } else {
            self.free.saturating_add(pages)
        };
        if let Some(j) = self.jobs.get_mut(row) {
            by(&mut j.is.free);
            by(&mut j.is.borrowed);
            self.borrowed.set(row, j.is.borrowed, j.is.piece_borrowed);
        }
        self.held(row, by);
    }

    /// The subtree of the row's job changed, and of all that it is inside.
    fn held(&mut self, row: usize, by: impl Fn(&mut u64)) {
        let mut at = Some(row);
        for _ in 0..ROWS {
            let Some(r) = at else { break };
            if let Some(j) = self.jobs.get_mut(r) {
                by(&mut j.is.subtree);
            }
            at = self.rows.above(r);
        }
    }

    fn pool(&self) -> Pool<'_> {
        Pool {
            free: self.free,
            borrowed: &self.borrowed,
            settings: &self.settings,
        }
    }

    // C's calls.

    fn answer_call(&mut self, job: Number, what: Call) -> Next {
        let Some(row) = self.rows.find(job) else {
            return reply(Reply::NotRegistered);
        };
        match what {
            Call::Done { ask } => {
                if self.asks.done(row, ask) {
                    // The passes look at what it freed in this round.
                    Some((Action::ReadJob { row }, Doing::CallJob(row, what)))
                } else {
                    reply(Reply::Noted)
                }
            }
            Call::AddPager => reply(match self.rows.add_pager(row) {
                // It inherits the strikes of the one before it.
                Some((place, number)) => Reply::Pager { place, number },
                None => Reply::Full,
            }),
            Call::RemovePager { pager } => reply(match self.rows.pager(row, pager) {
                Some(at) => {
                    self.rows.remove_pager(row, pager);
                    let used = self.is(row).used();
                    self.asks.left(place(row, at), self.now, used);
                    Reply::Removed
                }
                None => Reply::NoSuchPager,
            }),
            Call::Release { number } => {
                let look = self.look(row, number, 0, true);
                look.or(reply(Reply::NoSuchPiece))
            }
            Call::Piece { number, bits } => {
                if bits > MAX_BITS {
                    return reply(Reply::TooLarge);
                }
                // The number may have a piece, which must go back first.
                let look = self.look(row, number, bits, false);
                look.or(Some((Action::ReadPool, Doing::CallPool(row, what))))
            }
            Call::Pages { .. } | Call::Info => Some((Action::ReadPool, Doing::CallPool(row, what))),
        }
    }

    /// Looks whether the job's piece of this number is empty, if it has one.
    fn look(&self, row: usize, number: u32, bits: u8, release: bool) -> Next {
        let (from, _) = self.pieces.piece(row, number)?;
        let doing = Doing::CallPiece {
            row,
            number,
            bits,
            release,
        };
        Some((Action::ListPieces { row, from }, doing))
    }

    fn serve(&mut self, row: usize, what: Call) -> Next {
        let is = self.is(row);
        match what {
            Call::Pages { count } => {
                let asked = u64::from(count);
                match self.pool().for_runtime(row, asked, is.room()) {
                    Ok(0) => reply(Reply::Lent(0)),
                    Ok(pages) => {
                        let above = self.above(row).map(|r| self.is(r).room()).min();
                        match above {
                            Some(room) if room < asked => reply(Reply::AtLimit { up: 1 }),
                            Some(room) => self.lend_call(row, asked, pages.min(room)),
                            None => self.lend_call(row, asked, pages),
                        }
                    }
                    Err(Refusal::AtLimit) => reply(Reply::AtLimit { up: 0 }),
                    Err(Refusal::Short) => self.short_call(row, asked, false),
                }
            }
            Call::Piece { number, bits } => {
                let pages = pieces::pages(bits.max(MIN_BITS));
                // Its manager's pieces take records too, and S has no count
                // of them.
                let theirs = if is.piece_reserved > 0 {
                    INLINE_RECORDS
                } else {
                    0
                };
                let held = self.pieces.held(row) + theirs;
                let above = self.above(row).any(|r| self.is(r).room() < pages);
                match self.pool().for_piece(row, pages, held, is.room()) {
                    Err(Refusal::AtLimit) => reply(Reply::AtLimit { up: 0 }),
                    _ if above => reply(Reply::AtLimit { up: 1 }),
                    Err(Refusal::Short) => self.short_call(row, 1, true),
                    Ok(()) => self.take(row, number, bits, false),
                }
            }
            Call::Info => reply(Reply::Info(is, self.level())),
            // They need no accounts.
            _ => reply(Reply::Noted),
        }
    }

    fn lend_call(&self, row: usize, asked: u64, pages: u64) -> Next {
        let doing = Doing::CallPages { row, asked, pages };
        Some((Action::Lend { row, pages }, doing))
    }

    /// A call finds too few pages. A pass over the node begins, or the open
    /// one works for it too, and C's caller asks again.
    ///
    /// The caller has nothing of this yet, and pays for nothing. So a call
    /// for more than could ever be had begins nothing. And no call has more
    /// reclaimed than [`MAX_BATCH_PAGES`] beyond what is free: the job must
    /// borrow that before more is.
    fn short_call(&mut self, row: usize, pages: u64, record: bool) -> Next {
        let called = Called { pages, record };
        let excess = (0..ROWS).map(|r| self.excess(NODE, r)).sum::<u64>();
        let in_reach = self.free + self.pieces.to_spare() + excess;
        let needs = pages.saturating_add(self.kept_for(row, called));
        if self.rest(NODE) <= self.now && needs <= in_reach {
            self.open(NODE);
            let before = self.short(NODE);
            let pages = pages.min(MAX_BATCH_PAGES.into());
            self.set_called(row, Some(Called { pages, record }));
            self.joined(NODE, before);
        }
        self.exhausted(NODE)
    }

    /// What must stay free when a call is served.
    fn kept_for(&self, row: usize, called: Called) -> u64 {
        let kept = self.borrowed.kept(row);
        // Past its floor, a call stops at the low watermark.
        let floor = FLOOR_PAGES.saturating_sub(self.borrowed.of(row));
        if called.record || called.pages <= floor {
            kept
        } else {
            kept.max(self.settings.low_watermark())
        }
    }

    /// The answer to a call that the pass of this scope works for.
    fn exhausted(&self, scope: usize) -> Next {
        let rest = self.rest(scope).saturating_sub(self.now);
        let wait = if rest > 0 {
            u32::try_from(rest).unwrap_or(PASS_REST_MS)
        } else {
            // A caller that tries four times sees the whole pass.
            self.settings.reclaim_within_ms() / 4
        };
        reply(Reply::Exhausted {
            retry_after_ms: wait.max(SOON_MS),
        })
    }

    fn take(&mut self, row: usize, number: u32, bits: u8, is_empty: bool) -> Next {
        match self.pieces.take(row, number, bits, is_empty) {
            Ok(grant) => self.grant(row, number, grant, 0),
            Err(NoPiece::TooLarge) => reply(Reply::TooLarge),
            Err(NoPiece::InUse) => reply(Reply::PieceInUse),
            Err(NoPiece::Soon { .. }) => reply(SOON),
            // Nothing of others' would help.
            Err(NoPiece::Most) => reply(SOON),
            Err(NoPiece::Short) => {
                if self.rest(PIECE) <= self.now {
                    self.open(PIECE);
                }
                self.exhausted(PIECE)
            }
        }
    }

    /// The next step of a piece from `at` on.
    fn grant(&mut self, row: usize, number: u32, grant: Grant, at: usize) -> Next {
        let mut left = grant.steps.iter().enumerate().skip(at);
        let next = left.find_map(|(at, step)| step.map(|s| (at, s)));
        let Some((at, step)) = next else {
            let pages = pieces::pages(grant.bits);
            if let Some(j) = self.jobs.get_mut(row) {
                j.is.borrowed += pages;
                j.is.piece_borrowed += pages;
            }
            self.held(row, |n| *n += pages);
            return reply(Reply::Piece(JobsCopy));
        };
        let doing = Doing::Grant {
            row,
            number,
            grant,
            at,
        };
        Some((Action::Piece { row, step }, doing))
    }

    fn granted(&mut self, row: usize, number: u32, grant: Grant, at: usize, how: Outcome) -> Next {
        if how == Outcome::Done {
            return self.grant(row, number, grant, at + 1);
        }
        let step = grant.steps.get(at).copied().flatten();
        let lend = matches!(step, Some(pieces::Step::Lend { .. }));
        let why = if lend {
            NotLent::Refused
        } else {
            NotLent::NotMade
        };
        self.pieces.not_lent(row, number, why);
        reply(if lend && how == Outcome::AtLimit {
            Reply::AtLimit { up: 1 }
        } else {
            SOON
        })
    }

    fn level(&self) -> Level {
        let open = self.passes.get(NODE).is_some_and(Option::is_some);
        if open || self.rest(NODE) > self.now {
            Level::Critical
        } else if self.free < self.settings.low_watermark() {
            Level::Warning
        } else {
            Level::Normal
        }
    }

    // One step for a job that waits.

    fn turn(&mut self, row: usize) -> Next {
        let is = self.is(row);
        let w = *self.waiting(row)?;
        if is.free >= w.pages {
            return self.answer(row, Answer::Freed);
        }
        match self.may_lend(row, &w) {
            Ok(pages) => Some((Action::Lend { row, pages }, Doing::Lend { row, pages })),
            Err(Block::Own) => self.own(row, None),
            Err(Block::Scope(scope)) => self.join(row, scope),
        }
    }

    /// How much to lend for a request, or what is in the way.
    fn may_lend(&self, row: usize, w: &Waiting) -> Result<u64, Block> {
        let mut room = self.is(row).room();
        if w.hidden || w.pages > room {
            return Err(Block::Own);
        }
        let named = w.limit.and_then(|n| self.rows.find(n));
        for r in self.above(row).chain(named) {
            let theirs = self.is(r).room();
            if w.pages > theirs {
                return Err(Block::Scope(r));
            }
            room = room.min(theirs);
        }
        let pool = self.pool().for_fault(row, w.pages, room);
        pool.map_err(|_| Block::Scope(NODE))
    }

    fn lent(&mut self, row: usize, pages: u64, how: Outcome) -> Next {
        let w = *self.waiting(row)?;
        match how {
            Outcome::Done => {
                self.moved(row, pages, true);
                self.answer(row, Answer::Lent)
            }
            Outcome::AtLimit if pages > w.pages => {
                let pages = w.pages;
                Some((Action::Lend { row, pages }, Doing::Lend { row, pages }))
            }
            // A limit that S can't see.
            Outcome::AtLimit => self.own(row, None),
            // Someone else lent meanwhile, or the job is ending. The next
            // round looks again.
            _ if self.now < w.reclaim_until => None,
            _ => self.own(row, None),
        }
    }

    fn answer(&mut self, row: usize, answer: Answer) -> Next {
        let job = self.jobs.get_mut(row)?;
        let seq = job.waiting.take()?.seq;
        Some((Action::Answer { row, seq, answer }, Doing::Told))
    }

    /// The job waits for the pass of this scope, or for its own pages once
    /// that has failed, or has taken too long.
    fn join(&mut self, row: usize, scope: usize) -> Next {
        let (now, rest) = (self.now, self.rest(scope));
        let coming = scope == NODE && self.pieces.has_for_store(true);
        let w = self.waiting(row)?;
        let since = now.saturating_sub(w.seen);
        w.seen = now;
        if coming && now < *w.give_until.get_or_insert(now + GIVE) {
            // The pool isn't short while an original is on its way.
            w.reclaim_until = w.reclaim_until.saturating_add(since);
        }
        // While its own pagers were asked, a limit may have eased, and what is
        // short now has had no pass yet.
        let tried = w.own.is_some() && w.failed == Some(scope);
        if tried || now >= w.reclaim_until || now < rest {
            w.failed = Some(scope);
            return self.own(row, Some(scope));
        }
        let before = self.short(scope);
        self.waiting(row)?.scope = Some(scope);
        self.open(scope);
        self.joined(scope, before);
        None
    }

    /// Step 5: the job's own pages.
    fn own(&mut self, row: usize, scope: Option<usize>) -> Next {
        let now = self.now;
        let pagers = self.pagers(row);
        let within = self.settings.pager_within_ms();
        let w = self.waiting(row)?;
        w.scope = None;
        let own = w.own.get_or_insert(Own::new(now, within, pagers));
        own.round.to_ask &= pagers;
        let until = own.until;
        let (round, late) = (own.round, own.round.to_ask);
        let is_over = pagers == 0 || round.is_over(&self.asks, now);
        if is_over && round.phase == Phase::Clean && pagers != 0 && now < until {
            self.asks.unreached(late, now);
            let own = self.waiting(row)?.own.as_mut()?;
            own.round = Round::new(Phase::Dirty, until, pagers);
        } else if is_over {
            self.asks.unreached(late, now);
            return self.refuse(row, scope);
        }
        self.ask_own(row)
    }

    /// The next of the job's own pagers to ask, if any.
    fn ask_own(&mut self, row: usize) -> Next {
        let batch = self.settings.batch();
        let w = self.waiting(row)?;
        let pages = w.pages.max(batch) as u32;
        let round = w.own?.round;
        // Jobs with pagers that never receive can't keep the passes from
        // asking theirs.
        let (mut evict, at) = self.evict(&round, ASKS_IN_ROUND / 2)?;
        evict.pages = pages;
        Some((Action::Evict(evict), Doing::Own { at, evict }))
    }

    /// Step 6, unless W is about memory that the job could have, or another
    /// job may have ended since S last looked at them all.
    fn refuse(&mut self, row: usize, scope: Option<usize>) -> Next {
        if scope.is_some() && !self.fresh {
            self.read_at = None;
            self.again = true;
            return None;
        }
        let rows = match scope {
            Some(scope) => self.in_scope(scope),
            None => 1 << row,
        };
        let gives = scope == Some(NODE) && self.pieces.has_for_store(true);
        let coming = gives || self.pieces.is_coming_back(rows);
        let now = self.now;
        let w = self.waiting(row)?;
        if coming && now < *w.give_until.get_or_insert(now + GIVE) {
            return None;
        }
        self.answer(row, Answer::Refused)
    }

    // The store.

    /// Step 0, whether or not a job waits: an original for the store when
    /// the pool falls below the low watermark, or is short.
    fn feed(&mut self) -> Next {
        let (pages, last) = self.store_needs();
        if pages == 0 {
            self.pieces.store_has_enough();
            return None;
        }
        match self.pieces.for_store(pages, last) {
            Supply::Now(original) => Some((Action::Give(original), Doing::Give(original))),
            Supply::Coming | Supply::None => None,
        }
    }

    /// How many pages the store is short of, and whether it may have the last
    /// whole original for them. A runtime's call alone is no reason for that
    /// one: an original never comes back from the store.
    fn store_needs(&self) -> (u64, bool) {
        let low = self.settings.low_watermark().saturating_sub(self.free);
        let last = low > 0 || self.short_of(NODE, false) > 0;
        (low.max(self.short(NODE)), last)
    }

    // Passes.

    fn rest(&self, scope: usize) -> Ms {
        self.rest.get(scope).copied().unwrap_or(0)
    }

    fn open(&mut self, scope: usize) {
        if let Some(pass) = self.passes.get_mut(scope) {
            pass.get_or_insert(Pass::new(self.now));
        }
    }

    /// More is missing than `before`, for one that comes to an open pass. It
    /// counts from the phase's beginning, so that what pagers freed since is
    /// seen as help, and they are asked again.
    fn joined(&mut self, scope: usize, before: u64) {
        let more = self.short(scope).saturating_sub(before);
        if let Some(Some(pass)) = self.passes.get_mut(scope) {
            pass.short = pass.short.saturating_add(more);
        }
    }

    /// Ends a pass. If it failed, none of its scope opens for a while.
    fn close(&mut self, scope: usize, ok: bool) {
        let Some(pass) = self.passes.get_mut(scope) else {
            return;
        };
        if pass.take().is_none() {
            return;
        }
        if let Some(rest) = self.rest.get_mut(scope)
            && !ok
        {
            *rest = self.now + Ms::from(PASS_REST_MS);
        }
        if scope == NODE {
            self.jobs.iter_mut().for_each(|j| j.called = None);
        }
        self.again = true;
    }

    /// The rows of a scope, a bit for each.
    fn in_scope(&self, scope: usize) -> u32 {
        if scope >= NODE {
            self.rows.used().map(|r| 1u32 << r).sum()
        } else {
            self.rows.subtree(scope).map(|r| 1u32 << r).sum()
        }
    }

    /// How many pages are missing for all that wait for the pass of this
    /// scope.
    fn short(&self, scope: usize) -> u64 {
        self.short_of(scope, true)
    }

    /// The same, with or without what runtimes called for.
    fn short_of(&self, scope: usize, calls: bool) -> u64 {
        let (mut asked, mut kept) = (0u64, 0);
        for (row, job) in self.jobs.iter().enumerate() {
            if let Some(w) = job.waiting.filter(|w| w.scope == Some(scope)) {
                asked = asked.saturating_add(w.pages);
                kept = kept.max(self.borrowed.kept(row));
            }
            if let Some(called) = job.called.filter(|_| calls && scope == NODE) {
                asked = asked.saturating_add(called.pages);
                kept = kept.max(self.kept_for(row, called));
            }
        }
        if asked == 0 {
            0
        } else if scope == NODE {
            asked.saturating_add(kept).saturating_sub(self.free)
        } else {
            asked.saturating_sub(self.is(scope).room())
        }
    }

    /// What reclaim may take of a row's job: what it borrowed as pages. For
    /// the node, only what is above the floor that is kept for it anyway: a
    /// page below that frees nothing that another job may have. Nothing of a
    /// dying job: the kernel takes nothing back from it, and returns it all.
    fn excess(&self, scope: usize, row: usize) -> u64 {
        let is = self.is(row);
        let borrowed = if is.dying { 0 } else { is.as_pages() };
        if scope == NODE {
            borrowed.saturating_sub(FLOOR_PAGES)
        } else {
            borrowed
        }
    }

    fn pagers(&self, row: usize) -> Places {
        let all = self.rows.pagers(row);
        all.map(|(at, _)| place(row, at)).sum()
    }

    /// The rows of these pagers whose jobs have free pages to take back.
    fn to_take(&self, scope: usize, of: Places) -> u32 {
        let free = |&row: &usize| {
            let asked = of & places_of(row) != 0;
            asked && !self.waits(row) && self.is(row).free > 0 && self.excess(scope, row) > 0
        };
        (0..ROWS).filter(free).map(|r| 1u32 << r).sum()
    }

    /// One step of a pass: goes on to its next step if this one is done.
    /// [`Server::go_on`] then does what there is to do.
    fn step(&mut self, scope: usize) -> Next {
        let mut pass = (*self.passes.get(scope)?)?;
        let short = self.short(scope);
        if short == 0 && scope != PIECE {
            self.close(scope, true);
            return None;
        }
        let now = self.now;
        let since = now.saturating_sub(pass.seen);
        pass.seen = now;
        pass.paused = scope == NODE
            && self.pieces.has_for_store(self.store_needs().1)
            && now < *pass.give_until.get_or_insert(now + GIVE);
        if pass.paused {
            pass.put_off(since);
            self.keep(scope, pass);
            return None;
        }
        if now >= pass.until {
            self.asks.unreached(pass.round.to_ask, now);
            self.close(scope, false);
            return None;
        }
        let there: Places = self.rows.used().map(|r| self.pagers(r)).sum();
        pass.round.to_ask &= there;
        let looks = self.in_scope(scope);
        let mut signal = None;
        match pass.step {
            Step::Give => {
                pass.until = now + Ms::from(self.settings.reclaim_within_ms());
                pass.step = Step::TakeBack { again: false };
                pass.looks = looks;
            }
            Step::TakeBack { again } if pass.looks == 0 && pass.list.is_none() => {
                // A silent pager must leave time for the steps after it.
                let (phase, until) = if again {
                    (Phase::Dirty, pass.until)
                } else {
                    (Phase::Clean, now + (pass.until - now) / 2)
                };
                self.ask_all(scope, &mut pass, phase, until);
            }
            Step::Evict(phase) if pass.round.is_over(&self.asks, now) => {
                let round = pass.round;
                pass.looks = self.to_take(scope, round.asked);
                if pass.looks != 0 && now < round.until && self.looks > 0 {
                    // What they freed first.
                } else if short < pass.short && short > 0 && now < round.until {
                    // It helps, so once more.
                    self.ask_all(scope, &mut pass, phase, round.until);
                } else {
                    self.asks.unreached(round.to_ask, now);
                    pass.looks = 0;
                    if phase == Phase::Dirty {
                        self.close(scope, false);
                        return None;
                    }
                    let wait = Ms::from(self.settings.pressure_wait_ms());
                    pass.step = Step::Pressure(now + wait);
                    signal = Some((Action::Pressure, Doing::Told));
                }
            }
            Step::Evict(_) => pass.looks = self.to_take(scope, pass.round.asked),
            Step::Pressure(until) if now >= until => {
                pass.step = Step::TakeBack { again: true };
                pass.looks = looks;
            }
            Step::TakeBack { .. } | Step::Pressure(_) => {}
        }
        self.keep(scope, pass);
        signal
    }

    fn keep(&mut self, scope: usize, pass: Pass) {
        if let Some(p) = self.passes.get_mut(scope) {
            *p = Some(pass);
        }
    }

    /// Begins a phase of evicting: which pagers are asked, and for how much.
    fn ask_all(&self, scope: usize, pass: &mut Pass, phase: Phase, until: Ms) {
        let skipped = self.asks.skipped(self.now);
        let rows = self.in_scope(scope);
        let short = self.short(scope);
        let mut excess = [0; ROWS];
        let mut pagers = [0; ROWS];
        for (row, (excess, pagers)) in excess.iter_mut().zip(&mut pagers).enumerate() {
            *pagers = self.pagers(row) & !skipped;
            if rows & 1 << row != 0 && *pagers != 0 && short > 0 {
                *excess = self.excess(scope, row);
            }
        }
        // A few more than are missing, so that the next is served sooner.
        pass.quota = crate::reclaim::quotas(short.max(self.settings.batch()), &excess);
        let mut to_ask = 0;
        for (quota, pagers) in pass.quota.iter_mut().zip(pagers) {
            if *quota > 0 {
                to_ask |= pagers;
                // S can't tell which of two pagers has the pages.
                *quota = quota.div_ceil(pagers.count_ones().max(1));
            }
        }
        pass.step = Step::Evict(phase);
        pass.round = Round::new(phase, until, to_ask);
        pass.short = short;
        pass.looks = 0;
    }

    /// The next thing that a pass does in this round.
    fn go_on(&mut self, scope: usize) -> Next {
        let short = self.short(scope);
        // Each time round is done with one row at least.
        for _ in 0..=ROWS {
            let pass = (*self.passes.get(scope)?)?;
            if pass.paused {
                return None;
            }
            if short == 0 && scope != PIECE {
                // Those that wait can be lent it at once.
                self.again = true;
                return None;
            }
            if let Some((row, from)) = pass.list {
                if let Some(from) = self.pieces.next_lent(row, from) {
                    self.looks = self.looks.checked_sub(1)?;
                    return Some((Action::ListPieces { row, from }, Doing::List { scope, row }));
                }
                self.passes.get_mut(scope)?.as_mut()?.list = None;
            }
            let Some(row) = (0..ROWS).find(|&r| pass.looks & 1 << r != 0) else {
                break;
            };
            let is = self.is(row);
            // Up to a batch, as from a pager: each pass is a wait for those
            // that ask, and more of them come while memory is short. For a
            // piece none: it comes from an original, and no page makes one
            // whole. That pass only looks for empty pieces.
            let most = if scope == PIECE {
                0
            } else {
                short.max(self.settings.batch())
            };
            let pages = is.free.min(self.excess(scope, row)).min(most);
            let takes = pages > 0 && !self.waits(row);
            if takes {
                self.looks = self.looks.checked_sub(1)?;
            }
            let pass = self.passes.get_mut(scope)?.as_mut()?;
            pass.looks &= !(1 << row);
            let lists =
                is.piece_borrowed > 0 && !is.dying && matches!(pass.step, Step::TakeBack { .. });
            pass.list = lists.then_some((row, 0));
            if takes {
                return Some((Action::TakeBack { row, pages }, Doing::Taken(row)));
            }
        }
        let pass = (*self.passes.get(scope)?)?;
        let Step::Evict(_) = pass.step else {
            return None;
        };
        // Since the phase began, a job may have lost all that it can.
        let excess = |r: &usize| self.excess(scope, *r) > 0;
        let some: Places = (0..ROWS).filter(excess).map(places_of).sum();
        let round = &mut self.passes.get_mut(scope)?.as_mut()?.round;
        round.to_ask &= some;
        let round = *round;
        let (mut evict, at) = self.evict(&round, 0)?;
        let quota = pass.quota.get(evict.row).copied().unwrap_or(0);
        let excess = self.excess(scope, evict.row);
        evict.pages = u64::from(quota).min(excess).max(1) as u32;
        Some((Action::Evict(evict), Doing::Asked { scope, at, evict }))
    }

    /// A request to the next pager of a phase, if one may be sent now. The
    /// round's last `keep` are for others.
    fn evict(&mut self, round: &Round, keep: usize) -> Option<(Evict, usize)> {
        let left = round.until.saturating_sub(self.now);
        if left < TICK_MS.into() {
            return None;
        }
        let left = u32::try_from(left).unwrap_or(u32::MAX);
        let (at, ask) = self.asks.next(round.to_ask, keep)?;
        let (row, place) = row_of(at);
        let evict = Evict {
            row,
            place,
            job: self.rows.number(row)?,
            ask,
            pages: 1,
            phase: round.phase,
            within_ms: left.min(self.settings.pager_within_ms()),
        };
        Some((evict, at))
    }
}

const GIVE: Ms = GIVE_WITHIN_MS as Ms;
/// How much later than a job's request the pass that it waits for may begin.
const LATE: Ms = 100;

const SOON: Reply = Reply::Exhausted {
    retry_after_ms: SOON_MS,
};

fn reply(r: Reply) -> Next {
    Some((Action::Reply(r), Doing::Told))
}
