// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The window manager: events in, calls to Display SVG out.
//!
//! **An event only changes what dm holds.** [`Dm::turn`] then brings Display SVG
//! to that: surfaces and their sizes, documents, the focus and the text cursor.
//! It compares states, and nothing waits in a list. So whatever happens in
//! between, and in whatever order answers come, it ends at what is so now.
//!
//! **To whom a key goes.** Keys from a pad's surface are that pad's, and those
//! from the root's are for whatever dm has open there: a question, a window
//! that is moved, or its line. dm gives the root the focus for these. So what
//! was typed into a pad before never answers a question of dm's.
//!
//! **While the mouse moves a window, the surface that hears of its button has the
//! focus,** the root or a pad ([`Dm::drags`]). So the keys and the button's release
//! come in one stream, in their order: a letter before the release is nobody's, and
//! one right behind it is the window's. So a pad has no text cursor meanwhile
//! ([`View::cursor`]).
//!
//! The keys that are dm's come on another stream. [`Order`](crate::order::Order)
//! puts both into the order in which they were typed. **What is typed right
//! behind one of dm's keys goes to where that key leads,** such as to dm's line
//! behind F1, though it still comes from the pad's surface: dm gives the focus
//! only after it has seen the key. So it is behind Enter on dm's line.
//!
//! **A question of dm's takes no key before Display SVG has its words,** wherever
//! the key was typed, dm's line too. Nobody has read the question by then, so
//! such a key is dropped.
//!
//! **After F12, and while the screen is locked, the root document has the bar
//! and dm's own pad, and nothing else.** The attention key works at Display SVG
//! before dm hears of it. dm then only draws, and asks for the focus once both
//! documents are there as they are to be.
//!
//! **A login** is the pad's to ask for ([`person`](crate::person)). dm hands out
//! its calls ([`Dm::next_call`]), another thread makes them, and what it hears
//! comes back ([`Dm::answered`], [`Dm::is_over`]). Nothing here waits for that
//! thread. The screen locks by itself when nobody has touched a key or the
//! pointer for a while. What programs write counts for nothing there.

use alloc::{format, string::String, vec::Vec};

use aspis_input::usage::keys as usages;
use aspis_login::{
    idle::Idle,
    pad::{Call, Opens},
    said::{Over, Said},
    taste::LOCKS_AFTER,
    texts::Why,
};
use aspis_pad::{
    NoMemory, Refused,
    copied::Copied,
    pad::Done,
    picture::Area as Part,
    search::{Direction, Sought},
    shown::Shown,
    taste::{self, ALT, Action, CONTROL, META, SHIFT},
    transcript::{self, Span},
    view::Size,
    wiped::Wiped,
};
use aspis_words::{help, screen as words, when::Moment};
use zeroize::Zeroizing;

use crate::{
    commands::{Does, NO_MEMORY, read},
    errands::Errands,
    keys::{Keys, Which, chords, is_attention, number},
    limits::{DRAW_EVERY, DRAWN, PIXELS, RETRY, SAID_ROWS, WINDOWS},
    line::{Leads, Line, refused, said_in_rows},
    look::{DRAG_FROM, Letters, SIZE, Sizes},
    pads::{For, NotMade, Pads},
    paint,
    person::{Choice, NO_LOCK, Person, Up},
    root,
    scene::Scene,
    screen::{Canvas, Display, Kind, No, Ruler},
    typed::{self, Key},
    windows::{Area, Change, Holds, Window, Windows, grip},
};

/// What dm tells of a login: [`Errands`], which keeps the sessions of whoever is
/// logged in.
pub trait Sessions {
    fn log_in(&mut self);
    /// Closes all of them, and drops all questions.
    fn log_out(&mut self);
}

impl<C: Clone + PartialEq, Q> Sessions for Errands<C, Q> {
    fn log_in(&mut self) {
        Errands::log_in(self);
    }

    fn log_out(&mut self) {
        Errands::log_out(self);
    }
}

/// What dm works with, and the time.
pub struct Cx<'a, D, S> {
    /// In nanoseconds, from any beginning.
    pub now: u64,
    pub display: &'a mut D,
    pub pads: &'a mut Pads,
    pub sessions: &'a mut S,
}

/// What the pointer does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press {
    /// The first button.
    Down,
    Up,
    /// Another button, from 2 on. It does nothing by itself, but while it is down
    /// the pointer stays with the surface where it went down.
    OtherDown(u16),
    OtherUp(u16),
    Moved,
    /// So many lines. Away from the person is above 0.
    Wheel(i32),
}

/// The surface of a pad.
struct View {
    pad: u32,
    canvas: Canvas,
    shown: Shown,
    /// The pad can look different from what was sent last.
    stale: bool,
    /// Where its picture has the text cursor. [`View::cursor`] says whether one is
    /// to be seen.
    cursor: Option<Area>,
    /// The rows of its input line when it was drawn last, or 0 without one.
    rows: usize,
    /// How often programs had written when dm looked last.
    writes: u64,
    /// It calls: a program wrote where nobody could see all of it, and the
    /// person hasn't accepted that. The number is higher for a later call.
    calls: Option<u64>,
}

impl View {
    /// Where Display SVG is to show its text cursor, while the mouse `drags` a
    /// window with this surface. A pad that takes no letters now has none. **Every
    /// look at where it is goes through here,** or dm would be woken again and again
    /// for a difference that nobody removes.
    fn cursor(&self, drags: Option<u64>) -> Option<Area> {
        let is_dragged = drags.is_some_and(|surface| self.canvas.is(surface));
        self.cursor.filter(|_| !is_dragged)
    }
}

/// A question about a window whose program runs.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Question {
    window: u32,
    stops: bool,
    /// Its words. They are on the screen for as long as it stands, whatever
    /// else dm has to say meanwhile.
    says: String,
    /// They are in what the root document was last asked to show.
    is_drawn: bool,
    /// The root's surface, and the number of its first change with all of them.
    since: Option<(u64, u64)>,
    /// That change is on the screen. Until then every key was typed ahead of
    /// them.
    is_shown: bool,
}

/// A button went down where it takes hold of a window: at its title, at one of
/// its sides or at its sign.
#[derive(Clone, Copy, Debug)]
struct Grasp {
    /// The surface that hears of the button until it is up, and where it went
    /// down there.
    surface: u64,
    from: (i32, i32),
    window: u32,
    change: Change,
    /// The pointer has gone so far that this is a drag and no click.
    begun: bool,
    /// The cell of the pad that a click is for, if it isn't the one that gave the
    /// window the focus. **It waits for the button to go up,** since a drag does
    /// nothing in a pad.
    cell: Option<(u32, (Part, usize, usize))>,
}

/// The buttons that are down since the first of them went down in a pad. Until all
/// are up, each place is counted from where that pad was then, **also if its window
/// has moved since.**
#[derive(Clone, Copy, Debug)]
struct Hold {
    surface: u64,
    /// Where the pad's upper left corner was on the screen.
    from: (i32, i32),
    /// A bit for each button.
    down: u32,
}

/// A bit for this button.
fn bit(button: u16) -> u32 {
    1u32.checked_shl(button.into()).unwrap_or(0)
}

/// How many keys can go down while the mouse has a window and be known when they go
/// up. Nobody holds more.
const UNHEARD: usize = 8;

/// A button is held in a pad.
#[derive(Clone, Copy, Debug)]
struct Drag {
    pad: u32,
    cell: (Part, usize, usize),
    /// The cursor is there. The first click into a window only gives it the
    /// focus.
    is_set: bool,
    /// It has left the cell, so it marks.
    marks: bool,
}

/// See the [module](self).
pub struct Dm {
    screen: (i32, i32),
    console: Option<u64>,
    /// The console's size as Display SVG has it.
    console_size: (i32, i32),
    person: Person,
    /// Since when nobody has done anything.
    idle: Idle,
    /// After how long without anybody the screen locks, in nanoseconds.
    locks_after: u64,
    windows: Windows,
    views: Vec<View>,
    keys: Keys,
    /// There is one during a login.
    line: Option<Line>,
    /// The person types there.
    in_line: bool,
    question: Option<Question>,
    copied: Copied,
    /// The pad where a search goes on.
    search: Option<u32>,
    /// How many calls there were ([`View::calls`]).
    calls: u64,
    /// The pad of dm's own with its help.
    page: Option<u32>,
    drag: Option<Drag>,
    grasp: Option<Grasp>,
    hold: Option<Hold>,
    /// The keys that went down in a pad while the mouse had a window. Nobody hears
    /// of them, nor of their repeats and ups after that. 0 is no key.
    unheard: [u32; UNHEARD],
    /// Nobody has pressed a key since dm said something, so all of it is
    /// shown.
    is_new: bool,
    place: String,
    time: String,
    root: Canvas,
    /// How large letters are to be, and how wide those are that there are.
    asked: i32,
    /// Since the fonts changed: the size that is tried next, from what was asked for
    /// down to one that fits.
    tries: Option<i32>,
    ruler: Ruler,
    root_cursor: Option<Area>,
    entry: Canvas,
    /// Which surface has the focus, as far as dm knows.
    focused: Option<u64>,
    /// The surface that had the keys when one of them, or one of dm's own, led
    /// away from it. Until it says that its focus has changed, its keys are for
    /// where that led.
    left: Option<u64>,
    /// One of these keys has led somewhere that hasn't said yet that it has the
    /// focus. A surface that gets it before then has it from an older key.
    leads: bool,
    /// Which surface has said in its own stream that it has it. The clicks into
    /// a window are in that stream too, so this is what was so at the click.
    held: Option<u64>,
    /// When dm may ask for the focus again.
    focus_not_before: u64,
}

fn size_of(sizes: &Sizes, area: &Area) -> Size {
    Size {
        columns: sizes.columns(area.wide),
        rows: sizes.lines(area.high),
    }
}

/// A text of several parts that is wiped, and leaves nothing behind.
fn joined(parts: &[&str]) -> Zeroizing<String> {
    let long = parts.iter().map(|p| p.len()).sum();
    let mut all = Zeroizing::new(String::with_capacity(long));
    parts.iter().for_each(|part| all.push_str(part));
    all
}

/// The number in a pad's name. dm counts its pads from 1, and names them from 0.
fn named(pad: u32) -> u32 {
    pad.saturating_sub(1)
}

/// dm's own name for a pad's window, as on Apollo: pad0000 to pad9999, and then
/// pad10000 and on. No name comes twice while dm runs.
pub fn name(pad: u32) -> String {
    format!("pad{:04}", named(pad))
}

const CONSOLE: &str = "Console";
/// What the bar says instead of a time.
const NO_DATE: &str = "no date";

/// What the first pad of a trial says, in one row of 80 letters.
const OF_TRIAL: &str =
    "Test image: nobody is logged in. The shell acts as the realm's administrator.";
/// dm's words when a pad has no shell yet. A node has a fixed number of them.
const NO_SHELL: &str = "The new pad waits for a shell that is free.";

/// The size of the surface of a window that is hidden, or for which there are no
/// pixels left. A surface has one at least.
const ASLEEP: (i32, i32) = (1, 1);

/// What the page with the function keys says below them.
const WITHOUT_KEYS: [&str; 2] = [
    "The mouse moves a window by its title, and sizes it by a side or a corner.",
    "On a Mac laptop hold fn with a function key.",
];

/// How many lines a step of the wheel scrolls. A default.
const WHEEL: i32 = 3;

const ENTER: u32 = number(usages::ENTER);
const KEYPAD_ENTER: u32 = number(usages::KEYPAD_ENTER);
const ESCAPE: u32 = number(usages::ESCAPE);

impl Dm {
    /// dm has the screen, of this size, with this surface of the console's.
    pub fn new(display: &mut impl Display, screen: (i32, i32), console: Option<u64>) -> Self {
        Self::of(display, screen, console, Person::new())
    }

    /// The same on a test image, whose windows anybody may open. **Only a test
    /// build calls this:** whoever sits there has the sessions of the test realm's
    /// administrator, and no passphrase is asked.
    pub fn trial(display: &mut impl Display, screen: (i32, i32), console: Option<u64>) -> Self {
        Self::of(display, screen, console, Person::trial())
    }

    /// The same in a build that has no login. It says so, and opens nothing.
    pub fn closed(display: &mut impl Display, screen: (i32, i32), console: Option<u64>) -> Self {
        Self::of(display, screen, console, Person::closed())
    }

    /// dm ended, and this is another one. The first pad says what is gone.
    pub fn has_started_again(&mut self) {
        self.person.has_started_again();
    }

    /// Display SVG had to be opened again: it has no surface of before, and its
    /// screen is locked. The pads and what is in them stay.
    pub fn reopened<D: Display, S>(
        &mut self,
        cx: &mut Cx<'_, D, S>,
        screen: (i32, i32),
        console: Option<u64>,
    ) {
        cx.display.reserve(&mut chords());
        let canvases = self.views.iter_mut().map(|v| &mut v.canvas);
        for canvas in canvases.chain([&mut self.root, &mut self.entry]) {
            canvas.forget();
            canvas.hurry(cx.now);
        }
        self.ruler = Ruler::default();
        self.console = console;
        self.console_size = (0, 0);
        self.root_cursor = None;
        self.left = None;
        self.leads = false;
        self.held = None;
        self.leave_windows(cx);
        self.person.lock(cx.now, Why::Display);
        self.resize(screen);
    }

    /// Has the screen lock after another time than [`LOCKS_AFTER`]. It is called
    /// before anybody logs in. **It is for tests alone,** which don't wait a
    /// quarter of an hour.
    pub const fn set_locks_after(&mut self, nanoseconds: u64) {
        self.locks_after = nanoseconds;
        self.idle = Idle::after(0, nanoseconds);
    }

    /// Has all letters as large as this, or as large as fits on the screen. It is
    /// called before the first turn.
    pub fn set_letters(&mut self, size: i32) {
        self.asked = size;
        self.set_sizes(Sizes::on(self.screen, size));
    }

    /// What goes by the letters has another size. All is drawn anew.
    fn set_sizes(&mut self, sizes: Sizes) {
        if sizes == *self.windows.sizes() {
            return;
        }
        self.windows.set_sizes(sizes);
        self.drag = None;
        if let Some(line) = &mut self.line {
            line.resize(root::bottom_columns(&sizes, self.screen).0);
        }
        self.views.iter_mut().for_each(|v| v.stale = true);
    }

    /// The node has other fonts. How wide their letters are is asked once, at the
    /// root document's surface.
    pub fn fonts_changed(&mut self, surface: u64) {
        if self.root.is(surface) {
            self.measure_anew();
        }
    }

    /// The letters may be as large as was asked for again: a font that was too wide
    /// may be gone.
    fn measure_anew(&mut self) {
        let sizes = Sizes::on(self.screen, self.asked);
        self.tries = Some(sizes.letters.size);
        self.ruler.again();
    }

    /// Has the cells that the letters need, once Display SVG says how wide those are.
    /// Letters that aren't all as wide stand in the cells that there were. Until a
    /// size is found that fits, all stays as it is.
    fn measure<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        let size = self.tries.unwrap_or(self.windows.sizes().letters.size);
        let surface = self.root.surface();
        let Some((of, wide)) = self.ruler.measure(cx.now, cx.display, surface, size) else {
            return;
        };
        if of != size {
            self.ruler.again();
            return;
        }
        let Some(wide) = wide else {
            self.tries = None;
            return;
        };
        let sizes = Sizes::of(Letters::wide(size, wide));
        let smaller = Sizes::on(self.screen, size - 1).letters.size;
        if !sizes.fits(self.screen) && smaller < size {
            // A font that is broader than most.
            self.tries = Some(smaller);
            self.ruler.again();
        } else {
            self.tries = None;
            self.set_sizes(sizes);
        }
    }

    fn of(
        display: &mut impl Display,
        screen: (i32, i32),
        console: Option<u64>,
        person: Person,
    ) -> Self {
        display.reserve(&mut chords());
        Self {
            screen,
            console,
            console_size: (0, 0),
            person,
            idle: Idle::new(0),
            locks_after: LOCKS_AFTER,
            windows: Windows::new(screen.0, screen.1),
            views: Vec::new(),
            keys: Keys::new(),
            line: None,
            in_line: false,
            question: None,
            copied: Copied::new(),
            search: None,
            calls: 0,
            page: None,
            drag: None,
            grasp: None,
            hold: None,
            unheard: [0; UNHEARD],
            is_new: false,
            place: String::new(),
            time: String::from(NO_DATE),
            root: Canvas::new(0, Kind::Root, DRAW_EVERY),
            asked: SIZE,
            tries: None,
            ruler: Ruler::default(),
            root_cursor: None,
            entry: Canvas::new(0, Kind::Pad, 0),
            focused: None,
            left: None,
            leads: false,
            held: None,
            focus_not_before: 0,
        }
    }

    // For whoever looks.

    pub fn screen(&self) -> (i32, i32) {
        self.screen
    }

    pub fn person(&self) -> &Person {
        &self.person
    }

    pub fn windows(&self) -> &Windows {
        &self.windows
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn line(&self) -> Option<&Line> {
        self.line.as_ref()
    }

    pub fn copied(&self) -> &Copied {
        &self.copied
    }

    /// What comes from one of dm's surfaces is still for somewhere else, since a
    /// key has led there and the focus hasn't followed yet.
    pub fn is_leading(&self) -> bool {
        let is_there = |s: u64| self.root.is(s) || self.view_of(s).is_some();
        self.left.is_some_and(is_there)
    }

    pub fn is_in_line(&self) -> bool {
        self.in_line
    }

    /// Whether dm waits for Enter or Escape.
    pub fn asks(&self) -> bool {
        self.question.is_some()
    }

    /// The window that calls, while the alarm is lit. If several do, it is the
    /// one that has waited longest.
    pub fn alarm(&self) -> Option<u32> {
        let calls = self.views.iter().filter_map(|v| Some((v.calls?, v.pad)));
        let (_, pad) = calls.min()?;
        self.windows.of(Holds::Pad(pad)).map(|w| w.number)
    }

    /// What dm says beside its line: its question while there is one, and what the
    /// arrows do as long as they do it.
    pub fn says(&self) -> &str {
        if let Some(question) = &self.question {
            return &question.says;
        }
        match self.windows.hollow().filter(|h| !h.is_mouses()) {
            Some(hollow) => match hollow.change {
                Change::Move => "The arrows move it. Enter keeps, Escape goes back.",
                Change::Size(_) => "The arrows change its size. Enter keeps, Escape goes back.",
            },
            None => self.line.as_ref().map_or("", Line::said),
        }
    }

    /// The root document.
    pub fn root(&self) -> &Canvas {
        &self.root
    }

    /// The pad for passphrases.
    pub fn entry(&self) -> &Canvas {
        &self.entry
    }

    /// The surface of a pad.
    pub fn canvas(&self, pad: u32) -> Option<&Canvas> {
        self.view(pad).map(|v| &v.canvas)
    }

    fn view(&self, pad: u32) -> Option<&View> {
        self.views.iter().find(|v| v.pad == pad)
    }

    fn view_of(&self, surface: u64) -> Option<&View> {
        self.views.iter().find(|v| v.canvas.is(surface))
    }

    fn is_open(&self) -> bool {
        self.person.up() == Up::Windows
    }

    fn say_so(&mut self, what: &str) {
        if let Some(line) = &mut self.line {
            line.message(what);
            self.is_new = true;
        }
    }

    // What the node says.

    /// The realm and the node, for the bar.
    pub fn set_place(&mut self, place: &str) {
        self.place = String::from(place);
    }

    /// The time, or that there is none.
    pub fn set_time(&mut self, time: &str) {
        self.time = String::from(time);
    }

    /// The same, from the seconds since 1970. It gives back in how many seconds
    /// the bar has to say something else.
    pub fn set_date(&mut self, seconds: Option<i64>) -> Option<u64> {
        const MINUTE: i64 = 60;
        let date = seconds.and_then(|s| Some((Moment::from_seconds(s)?, s)));
        let Some((Moment { date, time }, seconds)) = date else {
            self.set_time(NO_DATE);
            return None;
        };
        self.set_time(&format!("{date} {:02}:{:02} UTC", time.hour, time.minute));
        u64::try_from(MINUTE - seconds.rem_euclid(MINUTE)).ok()
    }

    // What the provider says.

    /// The next thing to ask of the provider. Another thread does it, since a
    /// passphrase takes seconds to check. It is wiped with the call.
    pub fn next_call(&mut self) -> Option<Call> {
        self.person.pad_mut().next_call()
    }

    /// Whether anybody waits for the answer to this call. If not, it may be
    /// canceled.
    pub fn waits_for(&self, number: u64) -> bool {
        self.person.pad().waits_for(number)
    }

    /// The answer to a call. **Nothing else opens the screen of a login.** An
    /// answer that nobody waits for opens nothing, and the login that it may
    /// have is ended by the next call.
    pub fn answered<D: Display, S: Sessions>(
        &mut self,
        cx: &mut Cx<'_, D, S>,
        number: u64,
        said: Said,
    ) {
        let was_open = self.person.is_open();
        let was_checking = self.person.pad().is_checking();
        let opens = self.person.answer(cx.now, number, said);
        if was_checking && !self.person.pad().is_checking() {
            // Whoever waited for this begins to be idle only now.
            self.idle.touched(cx.now);
        }
        match opens {
            Some(Opens::Begins(notices)) => {
                self.root.hurry(cx.now);
                self.idle = Idle::after(cx.now, self.locks_after);
                if let Some(pad) = self.opens(cx) {
                    let columns = cx.pads.get(pad).map(|p| p.text().view().size().columns);
                    let all = notice_below_name(columns.unwrap_or(0)).chain(notices);
                    all.for_each(|line| cx.pads.tell(pad, &line));
                }
            }
            Some(Opens::Unlocks(notices)) => {
                self.root.hurry(cx.now);
                self.idle = Idle::after(cx.now, self.locks_after);
                if !notices.is_empty() {
                    self.say_so(&notices.join(" "));
                }
            }
            // The next entry needs another press of F12.
            None if was_open && !self.person.is_open() => {
                cx.display.lock();
                self.focused = None;
            }
            None => {}
        }
    }

    /// Somebody found out that this login is over. If it is the screen's, that is
    /// locked. A person who was suspended or removed is logged out.
    pub fn is_over<D: Display, S: Sessions>(
        &mut self,
        cx: &mut Cx<'_, D, S>,
        login: u64,
        over: Over,
    ) {
        match over {
            _ if !self.person.is_over(login, over) => {}
            Over::Person => self.log_out(cx),
            Over::Gone | Over::TooOld | Over::Replaced | Over::Restored | Over::NoToken => {
                self.lock(cx, Why::Over(over));
            }
        }
    }

    /// Whoever is logged in may see the node's log, so its window is there, behind
    /// the others.
    pub fn opens_log(&mut self) {
        let is_there = self.windows.of(Holds::Console).is_some();
        if self.person.is_logged_in() && self.console.is_some() && !is_there {
            self.windows.open_behind(Holds::Console);
        }
    }

    /// The first window of a login or of a trial, and which pad it has.
    fn opens<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>) -> Option<u32> {
        cx.sessions.log_in();
        self.make_line();
        self.new_pad(cx)
    }

    /// dm's line, once somebody is there to type on it.
    fn make_line(&mut self) {
        if self.person.is_logged_in() && self.line.is_none() {
            // Without memory for it there is none until the next turn.
            let sizes = self.windows.sizes();
            self.line = Line::new(root::bottom_columns(sizes, self.screen).0).ok();
        }
    }

    /// Enter was pressed on the pad of a trial.
    fn begin<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>) {
        if self.person.begin() {
            self.root.hurry(cx.now);
            // A test image has nothing in its log that somebody may not see.
            if let Some(pad) = self.opens(cx) {
                cx.pads.tell(pad, OF_TRIAL);
            }
            self.opens_log();
        }
    }

    /// The shell in this pad has asked for the end of the login. In a trial
    /// there is none to end, so the pad is closed, and its shell ends with it.
    pub fn shell_logs_out<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>, pad: u32) {
        if !self.person.is_trial() {
            self.log_out(cx);
            return;
        }
        if let Some(window) = self.windows.of(Holds::Pad(pad)).map(|w| w.number) {
            self.close(cx, window, false);
        }
        self.say_so(NO_LOCK);
    }

    /// Locks the screen: a person has been away, or the provider has ended.
    /// Without a login nothing is open.
    pub fn lock<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>, why: Why) {
        cx.display.lock();
        self.leave_windows(cx);
        self.person.lock(cx.now, why);
    }

    /// A person did something. **If they come too late, the screen is locked
    /// before anything else,** also if dm was slow.
    fn touched<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        self.lock_by_itself(cx);
        self.idle.touched(cx.now);
    }

    /// Whether the screen would lock by itself, or a pad would be shut. Whoever waits
    /// for the check of a passphrase isn't idle, and that ends by itself
    /// (`aspis_login::taste::CHECK`). A trial has no lock.
    fn may_be_idle(&self) -> bool {
        match self.person.up() {
            Up::Windows | Up::Choices => !self.person.is_trial(),
            Up::LogIn | Up::Locked => self.person.is_open() && !self.person.pad().is_checking(),
            Up::Trial | Up::Closed => false,
        }
    }

    fn lock_by_itself<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        if self.may_be_idle() && self.idle.is_over(cx.now) {
            // What is half typed on a pad goes too.
            self.lock(cx, Why::Idle);
        }
    }

    /// Ends the login. All windows, all that is in them and all that was typed
    /// or copied is gone, and so are the person's sessions.
    pub fn log_out<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>) {
        cx.display.lock();
        cx.sessions.log_out();
        cx.pads.close_all();
        for mut view in self.views.drain(..) {
            view.canvas.close(cx.display);
        }
        self.windows.close_all();
        self.keys.log_out();
        self.person.log_out(cx.now);
        self.copied.clear();
        self.line = None;
        self.in_line = false;
        self.question = None;
        self.search = None;
        self.page = None;
        self.drag = None;
        self.grasp = None;
        self.hold = None;
        self.unheard = [0; UNHEARD];
        self.left = None;
        self.leads = false;
        self.focused = None;
        // What it was asked to draw had titles in it, and what was typed.
        self.root_cursor = None;
        self.root.hurry(cx.now);
    }

    /// The keys go to nobody now, and what was open on the root is over.
    fn leave_windows<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        self.interrupt();
        self.leave_line();
        // Nothing that was typed before leads anywhere now.
        self.left = None;
        self.leads = false;
        self.keys.forget();
        self.drag = None;
        self.hold = None;
        self.unheard = [0; UNHEARD];
        for view in &self.views {
            cx.pads.all_up(view.pad);
        }
        self.focused = None;
        self.focus_not_before = 0;
        self.root.hurry(cx.now);
        self.entry.hurry(cx.now);
    }

    fn leave_line(&mut self) {
        if let Some(line) = &mut self.line {
            line.leave();
        }
        self.in_line = false;
    }

    /// Something else is done, so the question is answered with no, a window
    /// stays where it is, and a search ends. A button that is still down does
    /// nothing until it goes down again.
    fn interrupt(&mut self) {
        self.windows.end(false);
        self.grasp = None;
        self.question = None;
        self.search = None;
    }

    // What Display SVG says.

    /// The attention key was pressed. Display SVG has hidden all windows and
    /// taken the keys from them already.
    pub fn attention<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        self.touched(cx);
        self.leave_windows(cx);
        self.person.press(cx.now);
    }

    /// Events of this surface's were lost, or of the screen's. No key and no
    /// button is known to be held. **What the mouse does with a window is given
    /// up,** since what would have ended it may be among them.
    pub fn lost(&mut self, from: Option<u64>) {
        self.keys.forget();
        self.hold = self.hold.filter(|h| from.is_some_and(|s| h.surface != s));
        // While a window follows the mouse, the keys are that surface's too.
        let holds = |s: u64| self.grasp.is_some_and(|g| g.surface == s);
        if from.is_none_or(holds) {
            self.let_go();
        }
        let marks = |s: u64| {
            let pad = self.view_of(s).map(|v| v.pad);
            self.drag.is_some_and(|d| Some(d.pad) == pad)
        };
        if from.is_none_or(marks) {
            self.drag = None;
        }
    }

    /// The mouse lets go of a window, which stays where it is. Nothing comes of
    /// its button until that goes down again.
    fn let_go(&mut self) {
        self.grasp = None;
        if self.is_mouses() {
            self.end_drag(false);
        }
    }

    /// The mouse has the hollow rectangle.
    fn is_mouses(&self) -> bool {
        self.windows.hollow().is_some_and(|h| h.is_mouses())
    }

    /// The surface that hears of the button with which the mouse moves a window. It
    /// has the focus meanwhile.
    pub fn drags(&self) -> Option<u64> {
        let grasp = self.grasp.filter(|g| g.begun && self.is_mouses());
        grasp.map(|g| g.surface)
    }

    /// The mouse no longer has a window, which is where the rectangle is or stays.
    fn end_drag(&mut self, keeps: bool) {
        self.windows.end(keeps);
        let root = self.focused.filter(|s| self.root.is(*s));
        if root.is_some() && self.typed_into().is_some() {
            // The root document has the keys until dm gives them back, so what comes
            // from there is the pad's already, as behind one of dm's keys.
            self.left = root;
            self.leads = true;
        }
    }

    /// The screen has another size.
    pub fn resize(&mut self, screen: (i32, i32)) {
        self.screen = screen;
        self.let_go();
        self.windows.resize(screen.0, screen.1);
        if let Some(line) = &mut self.line {
            line.resize(root::bottom_columns(self.windows.sizes(), screen).0);
        }
        let sizes = Sizes::on(screen, self.asked);
        if sizes.letters.size != self.windows.sizes().letters.size {
            self.set_sizes(sizes);
        }
        self.measure_anew();
    }

    /// The surface's changes up to this one are on the screen.
    pub fn shown<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>, surface: u64, change: u64) {
        if !self.root.is(surface) {
            return;
        }
        self.root.shows(change);
        if self.question.is_some() {
            // The answer to that change may not have been looked at yet, and an
            // Enter can be next.
            self.root.settle(cx.now, cx.display);
            self.look_for_question();
        }
    }

    /// This surface has the focus now, or doesn't have it any more.
    pub fn focus(&mut self, surface: u64, has: bool) {
        self.left = self.left.filter(|s| *s != surface);
        if has {
            self.held = Some(surface);
            // With two of dm's keys in a row, the window between them may get the
            // focus once the second key was typed. What is typed there is for where
            // that one led.
            self.leads &= !self.is_typed_into(surface);
            if self.leads {
                self.left = Some(surface);
            }
        } else if self.held == Some(surface) {
            self.held = None;
        }
    }

    /// A button went down in this window, which doesn't have the focus. This
    /// comes on a stream of its own, so it may be behind what the button has done
    /// since. If that has taken hold of a window, dm knows of the click already.
    pub fn clicked<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>, surface: u64) {
        self.touched(cx);
        if !self.is_open() || self.grasp.is_some() {
            return;
        }
        if let Some(pad) = self.view_of(surface).map(|v| v.pad) {
            self.click(Holds::Pad(pad));
        }
    }

    fn click(&mut self, holds: Holds) {
        if let Some(number) = self.windows.of(holds).map(|w| w.number) {
            self.left = None;
            self.leads = false;
            self.interrupt();
            self.leave_line();
            self.windows.go_to(number);
            self.uncover_input();
        }
    }

    /// Brings the window that has just got the focus to the front if any of its
    /// input line is covered, or somebody would type what they can't see. A
    /// window without an input line stays where it is.
    fn uncover_input(&mut self) {
        let Some(window) = self.windows.focus() else {
            return;
        };
        let view = self
            .views
            .iter()
            .find(|v| window.holds == Holds::Pad(v.pad));
        let Some(rows) = view.map(|v| v.rows).filter(|rows| *rows > 0) else {
            return;
        };
        let sizes = self.windows.sizes();
        let (number, inside) = (window.number, root::inside(sizes, &window.area));
        let line = paint::input(sizes, (inside.wide, inside.high), rows);
        let line = Area::new(
            window.area.x + inside.x + line.x,
            window.area.y + inside.y + line.y,
            line.wide,
            line.high,
        );
        if self.windows.covers(number, &line) {
            self.windows.pop(number);
        }
    }

    /// This surface ended by itself. There is a new one after the next turn.
    pub fn ended(&mut self, surface: u64) {
        let canvases = self.views.iter_mut().map(|v| &mut v.canvas);
        for canvas in canvases.chain([&mut self.root, &mut self.entry]) {
            if canvas.is(surface) {
                canvas.forget();
            }
        }
        if self.focused == Some(surface) {
            self.focused = None;
        }
        if self.grasp.is_some_and(|g| g.surface == surface) {
            self.let_go();
        }
    }

    /// One of dm's keys, with what is held beside it, and the surface that had
    /// the keys then. `down` is true as well while it repeats.
    pub fn reserved_key<D: Display, S: Sessions>(
        &mut self,
        cx: &mut Cx<'_, D, S>,
        key: u32,
        modifiers: u8,
        down: bool,
        from: Option<u64>,
    ) {
        self.touched(cx);
        if !down {
            self.keys.up(key);
            return;
        }
        // On dm's own pads these keys do nothing.
        if !self.is_open() {
            return;
        }
        let Some(does) = self.keys.down(key, modifiers).map(read) else {
            return;
        };
        self.is_new = false;
        let before = self.typed_into();
        self.interrupt();
        match does {
            Ok(does) => self.does(cx, does, true),
            Err(why) => self.say_so(&why),
        }
        if self.typed_into() != before {
            self.left = from;
            self.leads = true;
        }
    }

    /// The pad that is to have the keys, or None for the root document.
    fn typed_into(&self) -> Option<u32> {
        if self.in_line || self.question.is_some() || self.windows.hollow().is_some() {
            return None;
        }
        match self.windows.focus().map(|w| w.holds) {
            Some(Holds::Pad(pad)) => Some(pad),
            _ => None,
        }
    }

    /// Whether the keys are to go to this surface. A pad that is new has none yet.
    fn is_typed_into(&self, surface: u64) -> bool {
        if let Some(drags) = self.drags() {
            return drags == surface;
        }
        match self.typed_into() {
            None => self.root.is(surface),
            Some(pad) => self.canvas(pad).is_some_and(|c| c.is(surface)),
        }
    }

    /// A key from a surface of dm's.
    pub fn key<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>, surface: u64, key: &Key) {
        self.touched(cx);
        if self.entry.is(surface) {
            match self.person.key(cx.now, key) {
                None => {}
                Some(Choice::Begin) => self.begin(cx),
                Some(Choice::Back) if self.person.up() == Up::Trial => self.lock(cx, Why::ByHand),
                Some(Choice::Back) => {
                    self.person.go_back();
                    self.root.hurry(cx.now);
                }
                Some(Choice::Lock) => self.lock(cx, Why::ByHand),
                Some(Choice::LogOut) => self.log_out(cx),
            }
            return;
        }
        // It was typed before F12, and nobody saw what it did.
        if !self.is_open() {
            return;
        }
        if key.action != typed::Action::Up {
            self.is_new = false;
        }
        let is_root = self.root.is(surface);
        let was_heard = is_root || !self.is_unheard(key);
        // Wherever the focus is by now.
        if self.is_mouses() && key.action == typed::Action::Down && key.usage == ESCAPE {
            self.let_go();
            if !is_root {
                self.mute(key);
            }
            return;
        }
        if !was_heard {
            return;
        }
        // While a window follows the mouse, a letter is nobody's. Keys that were held
        // before go up where they went down.
        if !is_root && self.drags() == Some(surface) && key.action != typed::Action::Up {
            self.mute(key);
            return;
        }
        // Where it was typed: a pad, or the root document. None if that has been
        // closed since.
        let from = match self.root.is(surface) {
            true => Some(None),
            false => self.view_of(surface).map(|v| Some(v.pad)),
        };
        // A key goes up where it went down.
        let leads = self.left == Some(surface) && key.action != typed::Action::Up;
        let before = self.typed_into();
        let Some(to) = from.filter(|_| !leads).or(leads.then_some(before)) else {
            return;
        };
        let elsewhere = Some(to) != from;
        match to {
            // Nobody has read the question yet.
            _ if elsewhere && self.question.is_some() => return,
            None => self.root_key(cx, key),
            Some(pad) => {
                self.pad_key(cx, pad, key);
                if elsewhere {
                    // Its up goes to the other surface.
                    cx.pads.all_up(pad);
                }
            }
        }
        // As behind one of dm's own keys.
        if self.typed_into() != before {
            self.left = Some(surface);
            self.leads = true;
        }
    }

    /// Whether this is a later word of a key that nobody heard of when it went down.
    fn is_unheard(&mut self, key: &Key) -> bool {
        let place = self.unheard.iter_mut().find(|k| **k == key.usage);
        let Some(place) = place.filter(|k| **k != 0) else {
            return false;
        };
        if key.action != typed::Action::Repeat {
            *place = 0;
        }
        key.action != typed::Action::Down
    }

    /// Nobody hears of this key until it goes down again.
    fn mute(&mut self, key: &Key) {
        if key.action == typed::Action::Down
            && let Some(free) = self.unheard.iter_mut().find(|k| **k == 0)
        {
            *free = key.usage;
        }
    }

    fn root_key<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>, key: &Key) {
        let is_enter = [ENTER, KEYPAD_ENTER].contains(&key.usage);
        if let Some(question) = &self.question {
            let (window, stops) = (question.window, question.stops);
            match (key.action, key.usage) {
                // Nobody has read it yet, wherever this was typed.
                _ if !question.is_shown => {}
                (typed::Action::Down, _) if is_enter => {
                    self.question = None;
                    self.close(cx, window, stops);
                }
                (typed::Action::Down, ESCAPE) => {
                    self.question = None;
                    self.say_so("It stays.");
                }
                // The question stands until one of the two comes.
                _ => {}
            }
            return;
        }
        if self.windows.hollow().is_some() {
            self.hollow_key(key, is_enter);
            return;
        }
        if !self.in_line {
            return;
        }
        let Some(line) = &mut self.line else {
            return;
        };
        match line.key(key, &mut self.copied) {
            Ok(Leads::On) => {
                // What Tab shows is to be seen.
                self.is_new = key.usage == number(usages::TAB);
            }
            Ok(Leads::Away) => self.leave_line(),
            Ok(Leads::ToWork) => self.work(cx),
            Err(why) => self.say_so(refused(why)),
        }
    }

    fn hollow_key(&mut self, key: &Key, is_enter: bool) {
        let is_mouses = self.windows.hollow().is_some_and(|h| h.is_mouses());
        if key.action == typed::Action::Up || is_mouses {
            return;
        }
        let (right, down) = match key.usage {
            k if k == number(usages::LEFT) => (-1, 0),
            k if k == number(usages::RIGHT) => (1, 0),
            k if k == number(usages::UP) => (0, -1),
            k if k == number(usages::DOWN) => (0, 1),
            _ => {
                if is_enter {
                    self.windows.end(true);
                } else if key.usage == ESCAPE {
                    self.windows.end(false);
                }
                return;
            }
        };
        let Letters { width, line, .. } = self.windows.sizes().letters;
        let (wide, high) = match key.modifiers & SHIFT {
            0 => (width, line),
            _ => (1, 1),
        };
        self.windows.go(right * wide, down * high);
    }

    /// Does what was entered on dm's line, one line after the other, until one
    /// of them won't do or asks something.
    fn work<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>) {
        let mut stays = false;
        while let Some(line) = self.line.as_mut().and_then(Line::take) {
            match read(&line) {
                Ok(does) => {
                    stays = matches!(does, Does::ToLine);
                    self.does(cx, does, false);
                    if self.question.is_none() {
                        continue;
                    }
                }
                Err(why) => self.say_so(&why),
            }
            while self.line.as_mut().and_then(Line::take).is_some() {}
        }
        if !stays {
            self.leave_line();
        }
    }

    fn pad_key<D, S>(&mut self, cx: &mut Cx<'_, D, S>, pad: u32, key: &Key) {
        if cx.pads.key(pad, key) || key.action == typed::Action::Up {
            return;
        }
        self.end_search(pad);
        if let Some(action) = taste::action(key.usage, key.modifiers) {
            self.act(cx, pad, action);
            return;
        }
        // With these held a key is a command that there isn't.
        let is_text = key.modifiers & (CONTROL | META) == 0 || key.modifiers & ALT != 0;
        if is_text
            && !key.text().is_empty()
            && let Some(Err(why)) = cx.pads.with(pad, |text| text.type_text(key.text()))
        {
            self.say_so(refused(why));
        }
    }

    /// Whatever else is done in a pad ends a search there. dm says nothing then,
    /// since it hasn't looked everywhere.
    fn end_search(&mut self, pad: u32) {
        self.search = self.search.filter(|p| *p != pad);
    }

    fn act<D, S>(&mut self, cx: &mut Cx<'_, D, S>, pad: u32, action: Action) {
        self.end_search(pad);
        match cx.pads.act(pad, action, &mut self.copied) {
            Some(Ok(Done::Searches)) => self.search = Some(pad),
            // dm's own answer, at once: the program may take a while, or be stuck.
            Some(Ok(Done::Stop)) => {
                self.say_so(match cx.pads.get(pad).is_some_and(|p| p.has_program()) {
                    true => "What runs in this pad is told to stop.",
                    false => "Nothing runs in this pad.",
                });
            }
            Some(Err(why)) => self.say_so(refused(why)),
            _ => {}
        }
    }

    /// Something with the pointer, at a pixel of a surface.
    pub fn pointer<D: Display, S>(
        &mut self,
        cx: &mut Cx<'_, D, S>,
        surface: u64,
        press: Press,
        at: (i32, i32),
    ) {
        self.touched(cx);
        let sizes = *self.windows.sizes();
        if self.entry.is(surface) && press == Press::Down {
            let size = self.entry.size();
            self.person.click(cx.now, &sizes.pad, size, at);
        }
        if !self.is_open() {
            return;
        }
        // Where a pad's window is, as it is before this.
        let view = self.view_of(surface).map(|v| (v.pad, v.canvas.size()));
        let area = view.and_then(|(pad, _)| self.windows.of(Holds::Pad(pad)));
        let area = area.map(|w| (w.number, w.area));
        let now = area.map(|(_, area)| {
            let inside = root::inside(&sizes, &area);
            (area.x + inside.x, area.y + inside.y)
        });
        let from = self.holds(surface, press, now);
        if matches!(press, Press::Moved | Press::Up)
            && let Some(grasp) = self.grasp.filter(|g| g.surface == surface)
        {
            self.pull(cx, grasp, at, press == Press::Up);
            return;
        }
        if self.root.is(surface) {
            if press == Press::Down {
                self.root_press(surface, at, at);
            }
            return;
        }
        let Some((pad, size)) = view else {
            return;
        };
        if press == Press::Down
            && let (Some((window, area)), Some(from)) = (area, from)
        {
            let there = (from.0.saturating_add(at.0), from.1.saturating_add(at.1));
            if now != Some(from) || !Area::new(0, 0, size.0, size.1).has(at.0, at.1) {
                // Another button went down in this pad before, and is still down. So
                // the pointer may be anywhere, and the window somewhere else by now.
                self.root_press(surface, at, there);
                return;
            }
            if let Some(change) = grip(&sizes, &area, there) {
                let had = self.held == Some(surface);
                self.drag = None;
                self.click(Holds::Pad(pad));
                let cell = cx.pads.get(pad).filter(|_| had);
                let cell = cell.map(|p| (pad, paint::cell(p.text(), &sizes, size, at)));
                self.grasp = Some(Grasp {
                    surface,
                    from: at,
                    window,
                    change,
                    begun: false,
                    cell,
                });
                return;
            }
        }
        let Some(cell) = cx
            .pads
            .get(pad)
            .map(|p| paint::cell(p.text(), &sizes, size, at))
        else {
            return;
        };
        let holds = Holds::Pad(pad);
        match press {
            // Nothing else is done while a window follows the mouse.
            Press::Wheel(_) if self.grasp.is_some_and(|g| g.begun) => {}
            Press::Wheel(by) => {
                self.act(cx, pad, Action::Lines(by.saturating_mul(-WHEEL)));
            }
            Press::Down => {
                let had = self.held == Some(surface);
                self.click(holds);
                if had {
                    self.point(cx, pad, cell);
                }
                self.drag = Some(Drag {
                    pad,
                    cell,
                    is_set: had,
                    marks: false,
                });
            }
            Press::Moved => {
                let Some(mut drag) = self.drag.filter(|d| d.pad == pad) else {
                    return;
                };
                if !drag.marks && cell != drag.cell {
                    if !drag.is_set {
                        self.point(cx, pad, drag.cell);
                    }
                    self.act(cx, pad, Action::Mark);
                    drag.marks = true;
                }
                if drag.marks {
                    self.point(cx, pad, cell);
                }
                self.drag = Some(drag);
            }
            Press::OtherDown(_) | Press::OtherUp(_) => {}
            Press::Up => {
                if let Some(drag) = self.drag.take()
                    && drag.pad == pad
                    && drag.is_set
                    && !drag.marks
                {
                    self.choose(cx, pad);
                }
            }
        }
    }

    /// Keeps which buttons are down in this pad, which is `now` at this place of the
    /// screen. Returns where it was when the first of them went down.
    fn holds(&mut self, surface: u64, press: Press, now: Option<(i32, i32)>) -> Option<(i32, i32)> {
        let old = self.hold.filter(|h| h.surface == surface);
        let down = old.map_or(0, |h| h.down);
        let (button, goes_down) = match press {
            Press::Down => (bit(1), true),
            Press::Up => (bit(1), false),
            Press::OtherDown(n) => (bit(n), true),
            Press::OtherUp(n) => (bit(n), false),
            Press::Moved | Press::Wheel(_) => return old.map(|h| h.from),
        };
        self.hold = match (goes_down, old) {
            (true, Some(old)) if down & button == 0 => Some(Hold {
                down: down | button,
                ..old
            }),
            // One that is down already has lost its up, and all begins anew.
            (true, _) => now.map(|from| Hold {
                surface,
                from,
                down: button,
            }),
            (false, old) => old
                .map(|old| Hold {
                    down: down & !button,
                    ..old
                })
                .filter(|h| h.down != 0),
        };
        self.hold.map(|h| h.from)
    }

    /// The pointer went on with the button that took hold of a window, or that
    /// button went up. Any of these says where the pointer is by now, so it
    /// doesn't matter how many come.
    fn pull<D, S>(&mut self, cx: &mut Cx<'_, D, S>, grasp: Grasp, at: (i32, i32), up: bool) {
        let far = |a: i32, b: i32| a.saturating_sub(b).saturating_abs();
        let far = far(at.0, grasp.from.0).max(far(at.1, grasp.from.1));
        if !grasp.begun && far < DRAG_FROM {
            if up {
                self.grasp = None;
                if let Some((pad, cell)) = grasp.cell {
                    self.point(cx, pad, cell);
                    self.choose(cx, pad);
                }
            }
            return;
        }
        if !grasp.begun {
            // What a click does. It has been done, but not for a press beside
            // the window.
            if let Some(holds) = self.windows.get(grasp.window).map(|w| w.holds) {
                self.click(holds);
            }
            self.windows.take(grasp.window, grasp.change, grasp.from);
        }
        // Somebody may have ended it, or have begun something else with the
        // arrows.
        let is_mouses = self.is_mouses();
        self.grasp = (is_mouses && !up).then_some(Grasp {
            begun: true,
            ..grasp
        });
        if is_mouses {
            self.windows.drag(at);
            if up {
                self.end_drag(true);
            }
        }
    }

    /// A button went down at a place of the screen that isn't in a pad.
    fn root_press(&mut self, surface: u64, from: (i32, i32), (x, y): (i32, i32)) {
        // By what is there before the click.
        let grip = self.windows.grip(x, y);
        self.drag = None;
        self.root_click((x, y));
        self.grasp = grip.map(|(window, change)| Grasp {
            surface,
            from,
            window,
            change,
            begun: false,
            cell: None,
        });
    }

    /// A click on something that has a name puts that into the input.
    fn choose<D, S>(&mut self, cx: &mut Cx<'_, D, S>, pad: u32) {
        if let Some(Err(why)) = cx.pads.with(pad, |text| text.choose())
            && why != Refused::OnlyRead
        {
            self.say_so(refused(why));
        }
    }

    fn point<D, S>(&mut self, cx: &mut Cx<'_, D, S>, pad: u32, cell: (Part, usize, usize)) {
        self.end_search(pad);
        cx.pads.with(pad, |text| text.point(cell.0, cell.1, cell.2));
    }

    /// A click on what isn't a pad's own. Wherever it is, it answers a question
    /// with no.
    fn root_click(&mut self, (x, y): (i32, i32)) {
        self.interrupt();
        let [line, ..] = root::bottom(self.windows.sizes(), self.screen);
        if line.has(x, y) {
            if !self.in_line {
                // A click has no order against keys: what comes from a pad until
                // the focus has moved is the pad's.
                self.left = None;
                self.leads = false;
            }
            self.go_to_line();
        } else if let Some(holds) = self.windows.at(x, y).map(|w| w.holds) {
            self.click(holds);
        }
    }

    // What the commands do.

    fn go_to_line(&mut self) {
        self.in_line = self.line.is_some();
    }

    /// The pad that a command is for.
    fn pad(&mut self) -> Option<u32> {
        match self.windows.focus().map(|w| w.holds) {
            Some(Holds::Pad(pad)) => Some(pad),
            Some(Holds::Console) => {
                self.say_so("The console's text can't be changed or marked.");
                None
            }
            None => {
                self.say_so("There is no window.");
                None
            }
        }
    }

    fn window(&mut self) -> Option<u32> {
        let window = self.windows.focus().map(|w| w.number);
        if window.is_none() {
            self.say_so("There is no window.");
        }
        window
    }

    /// What a command or a key says. With a key, what is done to text is done
    /// where the person types, which can be dm's line.
    fn does<D: Display, S: Sessions>(&mut self, cx: &mut Cx<'_, D, S>, does: Does, by_key: bool) {
        use Action::{Again, Copy, Cut, Mark, Paste, Undo};
        if by_key
            && self.in_line
            && let Does::Text(action @ (Again | Copy | Cut | Mark | Paste | Undo)) = does
        {
            let done = self.line.as_mut().map(|l| l.act(action, &mut self.copied));
            if let Some(Err(why)) = done {
                self.say_so(refused(why));
            }
            return;
        }
        if by_key && !matches!(does, Does::ToLine | Does::Nothing) {
            self.leave_line();
        }
        match does {
            Does::Nothing => {}
            Does::ToLine => self.go_to_line(),
            Does::NewPad => {
                self.new_pad(cx);
            }
            Does::Next { back } => {
                if self.window().is_some() {
                    self.windows.go_on(back);
                    self.uncover_input();
                }
            }
            Does::Order { front } => {
                if let Some(window) = self.window() {
                    let front = front.unwrap_or(!self.windows.is_clear(window));
                    if front {
                        self.windows.pop(window);
                    } else {
                        self.windows.push(window);
                    }
                }
            }
            Does::Hide => {
                if let Some(window) = self.window() {
                    self.windows.hide(window);
                }
            }
            Does::HideOrShow => match self.windows.focus().map(|w| w.number) {
                Some(window) => self.windows.hide(window),
                None => self.show(cx, None),
            },
            Does::Show(title) => self.show(cx, title.as_deref()),
            Does::Change(change) => {
                if let Some(window) = self.window() {
                    self.windows.begin(window, change);
                    // Nothing that was said before is there again afterward.
                    self.say_so("");
                }
            }
            Does::Fill => {
                if let Some(window) = self.window() {
                    self.windows.fill(window);
                }
            }
            Does::Text(action) => {
                if let Some(pad) = self.pad() {
                    self.act(cx, pad, action);
                }
            }
            Does::Hold(on) => {
                if let Some(pad) = self.pad() {
                    let held = cx.pads.get(pad).is_some_and(|p| p.text().view().is_held());
                    if on != Some(held) {
                        self.act(cx, pad, Action::Hold);
                    }
                }
            }
            Does::Close { stops } => self.ask_to_close(cx, stops),
            Does::Search(direction, text) => self.look_for(cx, direction, text),
            Does::Accept { pops } => {
                // One call at a time, so that none is lost among others.
                if let Some(window) = self.alarm() {
                    let holds = self.windows.get(window).map(|w| w.holds);
                    let mut views = self.views.iter_mut();
                    if let Some(view) = views.find(|v| holds == Some(Holds::Pad(v.pad))) {
                        view.calls = None;
                    }
                    if pops {
                        self.windows.show(window);
                    }
                }
            }
            Does::ShowKeys => match help::keys(self.keys.rows()) {
                Ok(mut lines) => {
                    let plain = |text| words::Span::new(String::from(text), words::Kind::Plain);
                    lines.push(Vec::new());
                    lines.extend(WITHOUT_KEYS.map(|text| Vec::from([plain(text)])));
                    self.show_page(cx, "The function keys", &lines);
                }
                Err(_) => self.say_so(NO_MEMORY),
            },
            Does::ShowKey(key) => self.show_key(&key),
            Does::ChangeKey(key, command) => self.change_key(&key, &command),
            Does::LogOut if self.person.is_trial() => self.say_so(NO_LOCK),
            Does::LogOut => self.log_out(cx),
            Does::Read(title, lines) => self.show_page(cx, &title, &lines),
        }
    }

    fn look_for<D, S>(&mut self, cx: &mut Cx<'_, D, S>, direction: Direction, text: Option<Wiped>) {
        let Some(pad) = self.pad() else {
            return;
        };
        let Some(text) = text else {
            let again = match direction {
                Direction::Forward => Action::SearchForward,
                Direction::Backward => Action::SearchBackward,
            };
            self.act(cx, pad, again);
            return;
        };
        match cx.pads.with(pad, |p| p.search(&text, direction, false)) {
            Some(Err(why)) => self.say_so(refused(why)),
            Some(Ok(_)) => self.search = Some(pad),
            None => {}
        }
    }

    fn show_key(&mut self, key: &str) {
        let Some(which) = Which::named(key) else {
            self.no_such_key(key);
            return;
        };
        let says = match self.keys.command(which) {
            "" => format!("{key} is free."),
            command => format!("{key} is {command}"),
        };
        self.say_so(&says);
    }

    fn no_such_key(&mut self, key: &str) {
        if is_attention(key) {
            self.say_so("F12 is the attention key, and nothing changes it.");
        } else {
            self.say_so(&format!(
                "There is no key {key}. They are f1 to f24, and f1s with Shift."
            ));
        }
    }

    fn change_key(&mut self, key: &str, command: &str) {
        let Some(which) = Which::named(key) else {
            self.no_such_key(key);
            return;
        };
        // Nobody could change it back.
        let to_line = read(command);
        if which.is_to_line() && !matches!(to_line, Ok(Does::ToLine)) {
            self.say_so("f1 stays tdm, since nobody could come to this line without it.");
            return;
        }
        match to_line {
            Err(why) => self.say_so(&why),
            Ok(_) => match self.keys.change(which, command) {
                Ok(()) => self.say_so(&format!("{key} is {command} until you log out.")),
                Err(NoMemory) => self.say_so(NO_MEMORY),
            },
        }
    }

    // Windows.

    /// A pad with a shell. If no shell waits for a pad, dm's output window says
    /// so.
    fn new_pad<D, S>(&mut self, cx: &mut Cx<'_, D, S>) -> Option<u32> {
        let pad = self.open(cx, For::Shell)?;
        if cx.pads.get(pad).is_some_and(|p| !p.has_program()) {
            self.say_so(NO_SHELL);
            if let Some(says) = cx.pads.next_shell(cx.now, pad) {
                self.say_so(&says);
            }
        }
        Some(pad)
    }

    /// A new pad in a new window.
    fn open<D, S>(&mut self, cx: &mut Cx<'_, D, S>, whose: For) -> Option<u32> {
        if self.windows.iter().len() >= WINDOWS {
            self.say_so(&format!(
                "There are {WINDOWS} windows, and no room for more."
            ));
            return None;
        }
        // The next turn gives it the size of its window.
        let size = size_of(self.windows.sizes(), &self.windows.room());
        let pad = match cx.pads.create(whose, size) {
            Ok(pad) => pad,
            Err(NotMade::TooMany) => {
                self.say_so("There is no room for another pad.");
                return None;
            }
            Err(NotMade::NoMemory) => {
                self.say_so(NO_MEMORY);
                return None;
            }
        };
        let client = cx.pads.get(pad).map_or(0, |p| p.client());
        self.windows.open(Holds::Pad(pad));
        self.views.push(View {
            pad,
            canvas: Canvas::new(client, Kind::Window, 0),
            shown: Shown::new(),
            stale: true,
            cursor: None,
            rows: 0,
            writes: 0,
            calls: None,
        });
        self.fit(cx);
        Some(pad)
    }

    /// Each pad has as many cells as its window has room for.
    fn fit<D, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        let sizes = self.windows.sizes();
        for window in self.windows.iter() {
            if let Holds::Pad(pad) = window.holds {
                cx.pads.leave_free(pad, sizes.sign_columns());
                cx.pads.resize(pad, size_of(sizes, &window.area));
            }
        }
    }

    /// Shows a page of dm's own, in the window that has such a page already if
    /// there is one.
    fn show_page<D, S>(&mut self, cx: &mut Cx<'_, D, S>, title: &str, lines: &[words::Line]) {
        let old = self.page.filter(|pad| cx.pads.get(*pad).is_some());
        let Some(pad) = old.or_else(|| self.open(cx, For::Nobody)) else {
            return;
        };
        self.page = Some(pad);
        self.end_search(pad);
        if let Some(window) = self.windows.of(Holds::Pad(pad)).map(|w| w.number) {
            self.windows.show(window);
        }
        let turned = cx.pads.turn_page(pad, title, |text| {
            for line in lines {
                let spans: Vec<Span<'_>> = line.iter().map(span).collect();
                text.write(&spans);
            }
        });
        if turned.is_err() {
            self.say_so(NO_MEMORY);
        }
    }

    /// What a window is called: dm's own name first, then its program's words.
    fn title(&self, pads: &Pads, window: &Window) -> Zeroizing<String> {
        let Holds::Pad(pad) = window.holds else {
            return joined(&[CONSOLE]);
        };
        match pads.get(pad).map(|p| p.title()) {
            None | Some("") => joined(&[&name(pad)]),
            Some(words) => joined(&[&name(pad), "  ", words]),
        }
    }

    /// Shows a hidden window: the last one, or the one that is called so.
    fn show<D, S>(&mut self, cx: &mut Cx<'_, D, S>, called: Option<&str>) {
        let Some(called) = called else {
            match self.windows.last_hidden().map(|w| w.number) {
                Some(window) => self.windows.show(window),
                None => self.say_so("No window is hidden."),
            }
            return;
        };
        let begins = |text: &str| {
            let start = text.get(..called.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(called))
        };
        let mut fit = Vec::new();
        for window in self.windows.hidden() {
            let own = match window.holds {
                Holds::Pad(pad) => name(pad),
                Holds::Console => String::from(CONSOLE),
            };
            let words = match window.holds {
                Holds::Pad(pad) => cx.pads.get(pad).map_or("", |p| p.title()),
                Holds::Console => "",
            };
            let is_it = own.eq_ignore_ascii_case(called)
                || matches!(window.holds, Holds::Pad(pad) if called.parse() == Ok(named(pad)));
            if is_it {
                fit = Vec::from([(window.number, own)]);
                break;
            }
            if begins(&own) || begins(words) {
                fit.push((window.number, own));
            }
        }
        match &fit[..] {
            [] => self.say_so("No hidden window is called so."),
            [(window, _)] => self.windows.show(*window),
            _ => {
                let names: Vec<String> = fit.into_iter().map(|(_, name)| name).collect();
                self.say_so(&format!("Several are called so: {}.", root::list(&names)));
            }
        }
    }

    fn ask_to_close<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>, stops: bool) {
        let Some(window) = self.window() else {
            return;
        };
        let holds = self.windows.get(window).map(|w| w.holds);
        let runs = match holds {
            Some(Holds::Pad(pad)) => cx.pads.get(pad).filter(|p| p.has_program()),
            _ => None,
        };
        let Some(pad) = runs else {
            self.close(cx, window, stops);
            return;
        };
        let what = if stops { "stops it and " } else { "" };
        let says = format!(
            "A program runs in {}. Enter {what}closes the pad, Escape keeps it.",
            name(pad.number())
        );
        self.question = Some(Question {
            window,
            stops,
            says,
            is_drawn: false,
            since: None,
            is_shown: false,
        });
    }

    fn close<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>, window: u32, stops: bool) {
        let pad = match self.windows.get(window).map(|w| w.holds) {
            Some(Holds::Pad(pad)) => pad,
            Some(Holds::Console) => {
                self.windows.hide(window);
                self.say_so("The console is only hidden. wi -w console shows it.");
                return;
            }
            None => return,
        };
        if stops {
            // The program hears of both, one after the other.
            cx.pads.act(pad, Action::Stop, &mut self.copied);
        }
        self.windows.close(window);
        self.end_search(pad);
        self.page = self.page.filter(|p| *p != pad);
        self.drag = None;
        if let Some(at) = self.views.iter().position(|v| v.pad == pad) {
            let mut view = self.views.remove(at);
            if view.canvas.surface() == self.focused {
                self.focused = None;
            }
            view.canvas.close(cx.display);
        }
        if let Some(change) = cx.pads.close(pad) {
            // dm's own words come first, and the program's are one row at most:
            // this place is dm's, and nothing may push them out of it.
            let (_, columns) = root::bottom_columns(self.windows.sizes(), self.screen);
            self.say_so(&joined(&[
                "?? ",
                &name(pad),
                " was closed before it said how this ended, so it may or may not have happened: ",
                &paint::cut(&change, columns),
            ]));
        }
    }

    // What follows from all that.

    /// Brings Display SVG to what is so now, as far as that can be done at once.
    /// Returns when to call it again, if nothing happens before.
    pub fn turn<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) -> Option<u64> {
        self.lock_by_itself(cx);
        self.person.turn(cx.now);
        self.make_line();
        self.measure(cx);
        self.search_on(cx);
        self.fit(cx);
        self.look_for_calls(cx);
        self.settle(cx);
        self.place(cx);
        self.draw_pads(cx);
        self.draw_entry(cx);
        // What was under way is done, or what was drawn just now.
        self.look_for_question();
        self.draw_root(cx);
        self.look_for_question();
        let up = self.person.up();
        self.sync_focus(cx);
        if up != self.person.up() {
            // There is another pad to draw.
            return Some(cx.now);
        }
        self.next(cx)
    }

    /// One step of a search. Keys can come between two.
    fn search_on<D, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        let Some(pad) = self.search else {
            return;
        };
        match cx.pads.with(pad, |text| text.search_on()) {
            Some(Sought::More) => return,
            Some(Sought::Nothing) => self.say_so("It isn't there."),
            Some(Sought::Found(_)) | None => {}
        }
        self.search = None;
    }

    /// A program that wrote where nobody can see all of it lights the alarm. Each
    /// window calls once until that is accepted, and keeps its place among
    /// others that call.
    fn look_for_calls<D, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        for view in &mut self.views {
            let writes = cx.pads.get(view.pad).map_or(0, |p| p.writes());
            if writes == view.writes {
                continue;
            }
            view.writes = writes;
            if let Some(window) = self.windows.of(Holds::Pad(view.pad)).map(|w| w.number)
                && view.calls.is_none()
                && !self.windows.is_clear(window)
            {
                self.calls += 1;
                view.calls = Some(self.calls);
            }
        }
    }

    fn settle<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        let canvases = self.views.iter_mut().map(|v| &mut v.canvas);
        for canvas in canvases.chain([&mut self.root, &mut self.entry]) {
            canvas.settle(cx.now, cx.display);
        }
    }

    /// The size of each window's surface. All windows together have a limit. So the
    /// one with the focus comes first, then those that can be seen, from the front,
    /// and one that is hidden needs none. **A window that gets none says so**
    /// ([`root::NO_ROOM`]), and a click there gives it the focus.
    fn sizes(&self) -> Vec<(u32, (i32, i32))> {
        let mut left = PIXELS - self.views.len() as i64;
        let mut all = Vec::new();
        let seen = |w: &Window| self.windows.is_seen(w.number);
        let mut order: Vec<&Window> = self.windows.shown().rev().collect();
        let focus = self.windows.focus().map(|w| w.number);
        // Those that can't be seen come last, and else the order stays.
        order.sort_by_key(|w| (Some(w.number) != focus, !seen(w)));
        for window in order {
            let Holds::Pad(pad) = window.holds else {
                continue;
            };
            let inside = root::inside(self.windows.sizes(), &window.area);
            let pixels = i64::from(inside.wide) * i64::from(inside.high);
            let fits = pixels <= left;
            if fits {
                left -= pixels;
                all.push((pad, (inside.wide, inside.high)));
            }
        }
        all
    }

    /// Makes the surfaces that are missing, and gives each its size. What
    /// becomes smaller comes first, so that there is room for the others.
    fn place<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        let (now, screen) = (cx.now, self.screen);
        self.root.place(now, cx.display, screen);
        if self.person.up() != Up::Windows {
            let at = root::entry_area(self.windows.sizes(), screen);
            self.entry.place(now, cx.display, (at.wide, at.high));
        }
        let sizes = self.sizes();
        let size = |pad: u32| {
            let found = sizes.iter().find(|(p, _)| *p == pad);
            found.map_or(ASLEEP, |(_, size)| *size)
        };
        let pixels = |(wide, high): (i32, i32)| i64::from(wide) * i64::from(high);
        for grows in [false, true] {
            for view in &mut self.views {
                let to = size(view.pad);
                let was = view.canvas.size();
                if (pixels(to) > pixels(was)) == grows {
                    view.canvas.place(now, cx.display, to);
                    // Its ground is as wide as it is, also if it has no cell
                    // more or less.
                    view.stale |= view.canvas.size() != was;
                }
            }
        }
        if let (Some(console), Some(window)) = (self.console, self.windows.of(Holds::Console)) {
            let inside = root::inside(self.windows.sizes(), &window.area);
            let to = (inside.wide, inside.high);
            if self.console_size != to && cx.display.resize(console, to.0, to.1).is_ok() {
                self.console_size = to;
            }
        }
    }

    fn draw_pads<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        while let Some(pad) = cx.pads.draw(cx.now) {
            if let Some(view) = self.views.iter_mut().find(|v| v.pad == pad) {
                view.stale = true;
            }
        }
        let drags = self.drags();
        for view in &mut self.views {
            let Some(window) = self.windows.of(Holds::Pad(view.pad)) else {
                continue;
            };
            let Some(pad) = cx.pads.get(view.pad) else {
                continue;
            };
            let size = view.canvas.size();
            let is_awake = !window.is_hidden() && size != ASLEEP;
            let wants = view.stale || !view.canvas.is_settled();
            if is_awake && wants && view.canvas.is_free(cx.now) {
                let sizes = self.windows.sizes();
                match paint::pad(pad.text(), &mut view.shown, sizes, size, window.pair) {
                    Ok((scene, cursor)) => {
                        view.stale = false;
                        view.cursor = cursor;
                        view.rows = pad.text().picture().map_or(0, |p| p.input_height());
                        view.canvas.draw(cx.now, cx.display, &scene);
                    }
                    Err(NoMemory) => view.canvas.rest(cx.now),
                }
            }
            let cursor = view.cursor(drags);
            view.canvas.point(cx.now, cx.display, cursor);
        }
    }

    fn draw_entry<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        if self.is_open() || !self.entry.is_free(cx.now) {
            return;
        }
        let (scene, cursor) = self.person_scene();
        self.entry.draw(cx.now, cx.display, &scene);
        self.entry.point(cx.now, cx.display, cursor);
    }

    /// What the pad for passphrases is to show.
    fn person_scene(&self) -> (Scene, Option<Area>) {
        let sizes = self.windows.sizes();
        self.person.scene(sizes, self.entry.size())
    }

    /// The windows that the root document has, from the front to the back: those
    /// of which something can be seen, as far as Display SVG draws so much.
    fn drawn(&self) -> Vec<&Window> {
        let mut left = DRAWN;
        let shown = self.windows.shown().rev();
        let mut drawn: Vec<&Window> = shown.filter(|w| self.windows.is_seen(w.number)).collect();
        drawn.retain(|w| {
            let pixels = i64::from(w.area.wide) * i64::from(w.area.high);
            left -= pixels;
            left >= 0
        });
        drawn
    }

    /// What the root document is to be now, and where its cursor is.
    pub fn picture(&self, pads: &Pads) -> (Scene, Option<Area>) {
        let sizes = self.windows.sizes();
        let mut scene = Scene::of(&sizes.letters);
        let is_open = self.is_open();
        let mut right = String::from(self.person.who());
        if !right.is_empty() {
            right += "   ";
        }
        right += &self.time;
        let hidden: Vec<String> = match is_open {
            true => self.windows.hidden().iter().map(|w| own_name(w)).collect(),
            false => Vec::new(),
        };
        let bar = root::Bar {
            place: &self.place,
            real: self.person.real(),
            right: &right,
            hidden: &root::list(&hidden),
        };
        if !is_open {
            root::bar(&mut scene, sizes, self.screen.0, &bar);
            if let Some(entry) = self.entry.surface() {
                root::entry(&mut scene, sizes, self.screen, entry);
            }
            return (scene, None);
        }
        let drawn = self.drawn();
        for window in drawn.into_iter().rev() {
            let title = self.title(pads, window);
            let (surface, modes, has_room) = match window.holds {
                Holds::Console => (self.console, None, true),
                Holds::Pad(pad) => {
                    let canvas = self.canvas(pad);
                    let awake = canvas.filter(|c| c.size() != ASLEEP);
                    (
                        awake.and_then(Canvas::surface),
                        pads.get(pad).map(|p| p.text()),
                        awake.is_some() || canvas.is_none(),
                    )
                }
            };
            let frame = root::Frame {
                title: &title,
                input: modes.is_some_and(|text| text.input().is_some()),
                held: modes.is_some_and(|text| text.view().is_held()),
                surface,
                has_room,
            };
            root::window(&mut scene, sizes, window, &frame);
        }
        if let Some(hollow) = self.windows.hollow() {
            root::hollow(&mut scene, hollow.area);
        }
        let cursor = root::line(
            &mut scene,
            sizes,
            self.screen,
            self.line.as_ref().map(Line::pad),
        );
        root::alarm(&mut scene, sizes, self.screen, self.alarm().is_some());
        let (_, columns) = root::bottom_columns(self.windows.sizes(), self.screen);
        let is_whole = self.is_new || self.asks();
        let most = if is_whole { SAID_ROWS } else { 1 };
        let said = said_in_rows(self.says(), columns, most);
        root::output(&mut scene, sizes, self.screen, &said);
        // Last, so that nothing is ever over it.
        root::bar(&mut scene, sizes, self.screen.0, &bar);
        (scene, cursor.filter(|_| self.in_line))
    }

    fn draw_root<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        if !self.root.is_free(cx.now) {
            return;
        }
        let (scene, cursor) = self.picture(cx.pads);
        self.root.draw(cx.now, cx.display, &scene);
        if let Some(question) = &mut self.question {
            question.is_drawn = true;
        }
        self.root_cursor = cursor;
        self.root.point(cx.now, cx.display, cursor);
    }

    /// Whether the question is on the screen by now, in all of the root document.
    /// That Display SVG has it isn't enough: a person can only answer what can be
    /// read.
    fn look_for_question(&mut self) {
        let Some(question) = &mut self.question else {
            return;
        };
        let Some(root) = self.root.surface() else {
            return;
        };
        // Another surface counts its changes from 1 again.
        question.since = question.since.filter(|(surface, _)| *surface == root);
        if question.since.is_none() && question.is_drawn && self.root.is_settled() {
            question.since = Some((root, self.root.number()));
        }
        let shown = self.root.shown();
        question.is_shown |= question.since.is_some_and(|(_, number)| shown >= number);
    }

    /// The surface that is to have the keys.
    fn target(&self) -> Option<u64> {
        if !self.is_open() {
            return self.entry.surface().filter(|_| self.person.is_open());
        }
        if let Some(drags) = self.drags() {
            return Some(drags);
        }
        let root = self.root.surface();
        let pad = self.typed_into().and_then(|pad| self.canvas(pad));
        pad.and_then(Canvas::surface).or(root)
    }

    fn sync_focus<D: Display, S>(&mut self, cx: &mut Cx<'_, D, S>) {
        let is_gone = |s: u64| !self.root.is(s) && self.view_of(s).is_none();
        if self.grasp.is_some_and(|g| is_gone(g.surface)) {
            // dm has closed it, such as for a new one after an answer got lost. No
            // release comes from there any more.
            self.let_go();
        }
        let target = self.target();
        let is_open = self.is_open();
        if target == self.focused {
            // One of the keys led away and another one back, before anybody else
            // had the focus. So no word of a change comes that would end it.
            self.left = self.left.filter(|s| Some(*s) != target);
        }
        if target.is_some() && target != self.focused && self.focus_not_before <= cx.now {
            // Whoever types a passphrase is to see the pad and nothing else.
            let is_ready = is_open || self.is_drawn(cx.pads);
            if is_ready {
                match cx.display.focus(target) {
                    Ok(()) => {
                        let old = self.focused.and_then(|s| self.view_of(s));
                        if let Some(old) = old.map(|v| v.pad) {
                            cx.pads.all_up(old);
                        }
                        self.focused = target;
                    }
                    Err(No::AttentionFirst) => {
                        self.leave_windows(cx);
                        self.person.shut(cx.now);
                        return;
                    }
                    Err(No::Gone | No::Full) => {
                        self.focus_not_before = cx.now + RETRY;
                    }
                }
            }
        }
        // The pad goes only after another surface has the keys: with the pad
        // Display SVG would lock the screen.
        if is_open && self.focused.is_some() && self.focused == target {
            self.entry.close(cx.display);
        }
    }

    /// Whether Display SVG has the pad and the root document as they are to be.
    fn is_drawn(&self, pads: &Pads) -> bool {
        let is_as = |canvas: &Canvas, scene: &Scene| {
            canvas.is_settled() && canvas.drawn().towards(scene, usize::MAX).is_none()
        };
        is_as(&self.root, &self.picture(pads).0) && is_as(&self.entry, &self.person_scene().0)
    }

    fn next<D, S>(&self, cx: &Cx<'_, D, S>) -> Option<u64> {
        if self.search.is_some() {
            return Some(cx.now);
        }
        let drags = self.drags();
        let views = self.views.iter().filter_map(|v| {
            let is_awake = v.canvas.size() != ASLEEP;
            let wants = is_awake && (v.stale || !v.canvas.is_settled());
            v.canvas.next(cx.now, wants, v.cursor(drags))
        });
        let is_other = |canvas: &Canvas, scene: &Scene| {
            !canvas.is_settled() || canvas.drawn().towards(scene, usize::MAX).is_some()
        };
        let root = is_other(&self.root, &self.picture(cx.pads).0);
        let root = self.root.next(cx.now, root, self.root_cursor);
        let entry = (!self.is_open()).then(|| {
            let (scene, cursor) = self.person_scene();
            self.entry
                .next(cx.now, is_other(&self.entry, &scene), cursor)
        });
        let target = self.target();
        let waits = target.is_some() && target != self.focused && self.is_open();
        let focus = waits.then_some(self.focus_not_before);
        let idle = self.may_be_idle().then(|| self.idle.ends());
        let person = self.person.next().into_iter().chain(idle);
        let all = views.chain(root).chain(entry.flatten()).chain(focus);
        let all = all.chain(person).chain(self.ruler.next(cx.now));
        all.chain(cx.pads.next_draw()).min()
    }
}

/// The notice of the version for a pad of this width, without the version's name:
/// each pad has that already.
fn notice_below_name(columns: usize) -> impl Iterator<Item = String> {
    // Then the name is one line.
    let width = columns.max(aspis_version::NAME.chars().count());
    aspis_version::lines(width)
        .skip(1)
        .map(|line| format!("{line}"))
}

/// dm's own name for a window, for the bar: never a program's words.
fn own_name(window: &Window) -> String {
    match window.holds {
        Holds::Pad(pad) => format!("{pad}"),
        Holds::Console => String::from(CONSOLE),
    }
}

/// A part of a line of help, as a pad takes it.
fn span(span: &words::Span) -> Span<'_> {
    Span {
        text: span.text.as_bytes(),
        kind: match span.kind {
            words::Kind::Plain => transcript::Kind::Plain,
            words::Kind::Dim => transcript::Kind::Dim,
            words::Kind::Strong => transcript::Kind::Strong,
            words::Kind::Heading => transcript::Kind::Heading,
            words::Kind::Warning => transcript::Kind::Warning,
            words::Kind::Error => transcript::Kind::Error,
            words::Kind::Command => transcript::Kind::Command,
            words::Kind::Path => transcript::Kind::Path,
            words::Kind::Object => transcript::Kind::Object,
        },
        names: span.names.as_deref().map(str::as_bytes),
    }
}
