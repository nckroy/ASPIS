// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The orderly end.

use aspis_log::events::Event;

use super::{ENTRIES, Service, State, Stopped};
use crate::form::{KERNEL, WRITERS};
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
    ///    page was full is read on once the page is stored. A server's limit
    ///    holds here too, so it can't take the others' time.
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
        self.look(node);
        self.find_ending(node);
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
        stopped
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
                self.ending = Some(super::clean(what));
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
