// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The orderly end.

use aspis_log::Level;
use aspis_log::events::Event;

use super::{ENTRIES, Service, State, Stopped};
use crate::form::{KERNEL, LINE_BESIDE, WRITERS, length};
use crate::limits;
use crate::names::Short;
use crate::world::{Node, Storage};

/// The commits of one `stop`, at most. The clock ends it long before.
const COMMITS: usize = 2 * WRITERS + 8;

impl Service {
    /// Reads what every server said last, and stores it with the mark that
    /// says that the boot ended in order.
    ///
    /// 1. It reads each ring once, the root server's first, which says what
    ///    kind of end this is.
    /// 2. **The first commit has the mark,** with the root server's and the
    ///    kernel's lines.
    /// 3. Then it stores the rest, those with warnings first. A server whose
    ///    page was full is read on once the page is stored.
    ///
    /// **Of a server that said more than it may have, the newest lines are
    /// kept,** since they say how it ended ([`Service::limit`]). It may have
    /// one full bucket, whatever it had before, and no more, so it can't take
    /// the others' time. The older lines are counted, in its next line and in
    /// [`Stopped::dropped`].
    ///
    /// It looks at the clock before each commit but the first, and begins none
    /// that it might not finish: four seconds, less twice what the longest so
    /// far took.
    pub fn stop<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S) -> Stopped {
        let end = node.now().saturating_add(self.counts(limits::STOP_MS));
        let half = node.now().saturating_add(self.counts(limits::STOP_MS / 2));
        // A `stop` so soon after the start that it doesn't know yet where the
        // writers were.
        for _ in 0..WRITERS + 2 {
            if matches!(self.state, State::Loading { .. }) && node.now() < half {
                self.round(node, storage);
            }
        }
        let mut stopped = Stopped::default();
        if self.state != State::Open {
            return stopped;
        }
        self.dropped = 0;
        self.look(node);
        self.find_ending(node);
        for n in 0..ENTRIES {
            self.limit(node, n);
        }
        let place = self.place(KERNEL);
        self.writers[KERNEL].last_bucket(&place, self.setup.frequency, node.now());
        let mut more = [true; ENTRIES];
        for (n, more) in more.iter_mut().enumerate() {
            // A reader waits one round for a line that may just be written.
            // There is no other round, so it looks twice.
            *more = self.last_words(node, storage, n) || self.last_words(node, storage, n);
        }
        let mut kernel = self.kernel(node, storage, limits::STOP_KERNEL);
        self.note_boot(node, true);
        let mut longest = 0;
        for _ in 0..COMMITS {
            let now = node.now();
            let left = end.saturating_sub(now);
            let first = !stopped.marked && stopped.commits == 0;
            if !first && left < longest * 2 {
                break;
            }
            self.mark();
            if !self.has_more() {
                break;
            }
            let ms = u128::from(left) * 1000 / u128::from(self.setup.frequency.max(1));
            let within = u32::try_from(ms).unwrap_or(u32::MAX).min(limits::ANSWER_MS);
            let done = self.commit(node, storage, within, true);
            longest = longest.max(node.now().saturating_sub(now));
            stopped.commits += 1;
            let Ok(pages) = done else { continue };
            stopped.marked = true;
            stopped.pages += pages;
            // Those whose pages were full have room now.
            for (n, more) in more.iter_mut().enumerate() {
                let stored = |w: usize| !self.writers[w].dirty;
                if *more && self.sources[n].writer.is_some_and(stored) {
                    *more = self.last_words(node, storage, n);
                }
            }
            if kernel && !self.writers[KERNEL].dirty {
                kernel = self.kernel(node, storage, limits::STOP_KERNEL);
            }
        }
        stopped.left = self.writers.iter().filter(|w| w.dirty).count() as u32;
        let rings = (0..ENTRIES).filter(|n| more[*n]);
        let unread = rings.map(|n| self.unread(node, n, |_| {}) as u32);
        stopped.dropped = unread.fold(self.dropped, u32::saturating_add);
        for source in &mut self.sources {
            (source.keep_from, source.warnings_from) = (0, 0);
        }
        self.writers.iter_mut().for_each(|w| w.free = 0);
        stopped
    }

    /// Looks at what a server's ring still has, takes nothing, and says how
    /// many records there are.
    fn unread(
        &self,
        node: &impl Node,
        n: usize,
        each: impl FnMut(&aspis_log::Record<'_>),
    ) -> usize {
        let (Some(words), mut each) = (node.ring(n), each) else {
            return 0;
        };
        let mut reader = self.sources[n].reader.clone();
        // Twice, as in `stop`.
        let first = reader
            .round(words, limits::STOP_RECORDS, |r| each(&r))
            .taken;
        let rest = limits::STOP_RECORDS - first;
        first + reader.round(words, rest, |r| each(&r)).taken
    }

    /// Finds out which of a server's last lines are kept: the newest ones that
    /// fit into three quarters of a full bucket, and of the warnings before
    /// them the newest that fit into the rest.
    ///
    /// The server may write meanwhile. Then these limits fit less well, and
    /// what it may have in all stays the same.
    fn limit(&mut self, node: &impl Node, n: usize) {
        let Some(writer) = self.sources[n].writer else {
            return;
        };
        let place = self.place(writer);
        let burst = limits::BURST * place.times;
        let most = burst - burst / limits::FOR_WARNINGS;
        let (keep_from, kept) = self.newest_that_fit(node, n, most, |_| true);
        let (warnings_from, _) = self.newest_that_fit(node, n, burst - kept, |r| {
            r.number < keep_from && r.written.level >= Level::WARNING
        });
        let source = &mut self.sources[n];
        (source.keep_from, source.warnings_from) = (keep_from, warnings_from);
        self.writers[writer].last_bucket(&place, self.setup.frequency, node.now());
    }

    /// From which number on the records that count take at most so many octets
    /// of the disk, and how many they take.
    fn newest_that_fit(
        &self,
        node: &impl Node,
        n: usize,
        most: u64,
        counts: impl Fn(&aspis_log::Record<'_>) -> bool,
    ) -> (u64, u64) {
        let octets = |r: &aspis_log::Record<'_>| (LINE_BESIDE + length(&r.written)) as u64;
        let mut left = 0;
        self.unread(node, n, |r| left += if counts(r) { octets(r) } else { 0 });
        let mut found = None;
        self.unread(node, n, |r| {
            if counts(r) {
                if left <= most {
                    found.get_or_insert((r.number, left));
                }
                left = left.saturating_sub(octets(r));
            }
        });
        // Whatever comes later than all of them is kept too.
        found.unwrap_or((self.sources[n].reader.next(), 0))
    }

    /// Reads what one server still has. True if there is more, for which its
    /// page has no room.
    fn last_words<N: Node, S: Storage>(&mut self, node: &mut N, storage: &mut S, n: usize) -> bool {
        let more = self.ring(node, storage, n, limits::STOP_RECORDS);
        self.sources[n].count_now = true;
        if !more {
            self.count(node, storage, n, true);
        }
        more
    }

    /// Looks for what the root server says of this end. It is behind all that
    /// it said before, which may be too much for the first commit.
    fn find_ending(&mut self, node: &impl Node) {
        let Some(words) = node.ring(0) else { return };
        let mut reader = self.sources[0].reader.clone();
        reader.round(words, limits::STOP_RECORDS, |record| {
            let written = &record.written;
            let event = written.event.map(|n| Event::read(n, &written.text));
            if let Some(Some(Event::Ending { what })) = event {
                self.ending = Some(Short::of(what));
            }
        });
    }

    /// Puts down that this boot ends in order, and what the root server said
    /// of it.
    fn mark(&mut self) {
        let words = self.ending.unwrap_or(Short::EMPTY);
        let mark = Some((self.boot(), words));
        if self.names.mark != mark {
            self.names.mark = mark;
            self.names_dirty = true;
        }
    }
}
