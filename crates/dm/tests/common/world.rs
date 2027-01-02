// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! dm with its pads and its errands, Display SVG, programs, and a person at the
//! keyboard. And what has to hold after each thing that any of them does.

#![allow(dead_code, reason = "not every test uses all of it")]

use std::collections::BTreeMap;

use aspis_display_svg::{Action, Mode};
use aspis_dm::{
    dm::{Cx, Dm},
    errands::Errands,
    pads::{By, Pads},
    person::Up,
    root,
    scene::{Drawn, Scene},
    windows::{Area, Holds},
};
use aspis_interfaces::aspis::{login::v1::types::Ending, surface::v1::types::PointerAction};
use aspis_login::{
    pad::{Call, What},
    said::{No, Opened, Said},
    texts::Why,
};
use aspis_pad::transcript::Span;
use aspis_svg::{Document, Handle, Letters, ROOT, Size};

use super::stage::{F12, Heard, INSIDE, Stage};

pub const ENTER: u32 = 0x7_0028;
pub const ESCAPE: u32 = 0x7_0029;
pub const TAB: u32 = 0x7_002b;
pub const RIGHT: u32 = 0x7_004f;
pub const LEFT: u32 = 0x7_0050;
pub const DOWN: u32 = 0x7_0051;
pub const UP: u32 = 0x7_0052;

/// A function key, from 1 to 12.
pub const fn f(n: u32) -> u32 {
    0x7_0039 + n
}

/// Nothing that dm does by itself waits so long, but what a time without a person
/// does.
const LONG: u64 = 30_000_000_000;

pub const NAME: &str = "ada";
/// Her object ID.
pub const ADA: [u8; 32] = [7; 32];
pub const PHRASE: &str = "correct horse battery";

pub struct World {
    pub stage: Stage,
    pub dm: Dm,
    pub pads: Pads,
    pub errands: Errands<u32, ()>,
    /// What goes to dm and hasn't arrived.
    pub late: Vec<Heard>,
    /// Whether the person who logs in may see the log.
    pub logs: bool,
    /// Whoever has this world has a real provider beside it, and takes dm's calls
    /// itself. Else it is this one.
    pub provided: bool,
    /// The provider: what dm asked and has no answer to. None of it is a look,
    /// which is answered at once.
    pub asked: Vec<Call>,
    /// How many logins it has begun, and those that are open.
    logins: u64,
    pub open: Vec<u64>,
    /// Every key that a program has read.
    pub read: Vec<u32>,
    sessions: u64,
}

impl World {
    pub fn new(stage: Stage) -> Self {
        Self::of(stage, Dm::new)
    }

    /// The same with a dm that is made in this way.
    pub fn of(stage: Stage, make: fn(&mut Stage, (i32, i32), Option<u64>) -> Dm) -> Self {
        let mut world = Self::build(stage, make);
        world.rest();
        world
    }

    /// The same for a test that has a real provider ([`provided`](Self::provided)).
    pub fn beside_a_provider(stage: Stage) -> Self {
        let mut world = Self::build(stage, Dm::new);
        world.provided = true;
        world.rest();
        world
    }

    fn build(stage: Stage, make: fn(&mut Stage, (i32, i32), Option<u64>) -> Dm) -> Self {
        let mut stage = stage;
        let screen = stage.desk.screen();
        let screen = (screen.width as i32, screen.height as i32);
        let console = stage.desk.console();
        let mut dm = make(&mut stage, screen, console);
        dm.set_place("realm lab.example   node first");
        Self {
            stage,
            dm,
            pads: Pads::new(),
            errands: Errands::new().unwrap(),
            late: Vec::new(),
            logs: false,
            provided: false,
            asked: Vec::new(),
            logins: 0,
            open: Vec::new(),
            read: Vec::new(),
            sessions: 0,
        }
    }

    pub fn small() -> Self {
        Self::new(Stage::small(1024, 768))
    }

    /// The same with somebody logged in, and a shell in the first pad.
    pub fn logged_in(stage: Stage) -> Self {
        let mut world = Self::new(stage);
        world.log_in();
        world
    }

    pub fn with<T>(
        &mut self,
        what: impl FnOnce(&mut Dm, &mut Cx<'_, Stage, Errands<u32, ()>>) -> T,
    ) -> T {
        let mut cx = Cx {
            now: self.stage.now,
            display: &mut self.stage,
            pads: &mut self.pads,
            sessions: &mut self.errands,
        };
        INSIDE.set(true);
        let done = what(&mut self.dm, &mut cx);
        INSIDE.set(false);
        done
    }

    /// dm hears one thing.
    pub fn hear(&mut self, heard: Heard) {
        self.with(|dm, cx| dm.hear(cx, heard));
    }

    /// One turn of dm's, with what Display SVG says before.
    pub fn turn(&mut self) -> Option<u64> {
        for heard in self.stage.events() {
            self.hear(heard);
        }
        let next = self.with(|dm, cx| dm.turn(cx));
        self.takes_calls();
        // Nobody can type a passphrase while anything else is up.
        let takes_keys = matches!(self.stage.mode(), Mode::Waiting { .. } | Mode::Entry { .. });
        // A new root document begins with nothing.
        let root = self.dm.root().surface();
        let has_root = root.is_some_and(|root| self.stage.document(root).is_some());
        if takes_keys && has_root && self.dm.person().up() != Up::Windows {
            assert!(self.pads_alone() <= 1);
        }
        next
    }

    /// Goes on until nothing is left to do, and lets time go by as dm needs it.
    pub fn rest(&mut self) {
        for _ in 0..3_000 {
            let next = self.turn();
            self.stage.work();
            let heard = self.stage.events();
            let idle = heard.is_empty();
            for heard in heard {
                self.hear(heard);
            }
            match next {
                None if idle => return,
                // Nor is what dm does when nobody is there.
                Some(at) if idle && at > self.stage.now + LONG => return,
                // What a lost answer would need isn't waited for.
                Some(at) if idle => self.stage.now = self.stage.now.max(at),
                _ => {}
            }
        }
        panic!("dm never comes to rest");
    }

    // The person.

    pub fn down(&mut self, usage: u32, modifiers: u8, text: &str) {
        self.stage.key(usage, Action::Down, modifiers, text);
    }

    pub fn up(&mut self, usage: u32) {
        self.stage.key(usage, Action::Up, 0, "");
    }

    /// Presses a key, and waits until all is done that follows.
    pub fn tap(&mut self, usage: u32, modifiers: u8) {
        self.down(usage, modifiers, "");
        self.up(usage);
        self.rest();
    }

    pub fn types(&mut self, text: &str) {
        for letter in text.chars() {
            let mut octets = [0; 4];
            self.down(0x7_0004, 0, letter.encode_utf8(&mut octets));
            self.up(0x7_0004);
        }
        self.rest();
    }

    /// Types a command on dm's line.
    pub fn command(&mut self, command: &str) {
        self.tap(f(1), 0);
        assert!(self.dm.is_in_line(), "F1 leads to the line");
        self.types(command);
        self.tap(ENTER, 0);
    }

    /// The left button, at a pixel of the screen.
    pub fn click(&mut self, at: (i32, i32)) {
        self.stage.point(PointerAction::DOWN, at, 0);
        self.stage.point(PointerAction::UP, at, 0);
        self.rest();
    }

    /// The left button goes down there, and all is done that follows.
    pub fn press(&mut self, at: (i32, i32)) {
        self.points(PointerAction::DOWN, at);
    }

    /// The pointer goes there.
    pub fn moves(&mut self, at: (i32, i32)) {
        self.points(PointerAction::MOVED, at);
    }

    pub fn lets_go(&mut self, at: (i32, i32)) {
        self.points(PointerAction::UP, at);
    }

    fn points(&mut self, action: PointerAction, at: (i32, i32)) {
        self.stage.point(action, at, 0);
        self.rest();
    }

    /// From one place to the other with the button held.
    pub fn drag(&mut self, from: (i32, i32), to: (i32, i32)) {
        self.press(from);
        self.moves(to);
        self.lets_go(to);
    }

    pub fn f12(&mut self) {
        self.tap(F12, 0);
    }

    pub fn log_in(&mut self) {
        assert_eq!(self.dm.person().up(), Up::LogIn);
        self.f12();
        self.types(NAME);
        self.tap(ENTER, 0);
        self.types(PHRASE);
        self.tap(ENTER, 0);
        assert!(self.answer(true));
        assert_eq!(self.stage.mode(), Mode::Open);
        self.shell(1);
    }

    /// The provider takes what dm asks. A look is answered at once: it is ready.
    pub fn takes_calls(&mut self) {
        if self.provided {
            return;
        }
        while let Some(call) = self.with(|dm, _| dm.next_call()) {
            match call.what {
                What::Look => {
                    let ready = Said::No(No::Ended(Ending::UNKNOWN));
                    self.with(|dm, cx| dm.answered(cx, call.number, ready));
                }
                What::End { login } => self.open.retain(|open| *open != login),
                What::Keep { login } => assert!(self.open.contains(&login)),
                What::LogIn { .. } | What::First { .. } | What::Confirm { .. } => {
                    self.asked.push(call);
                }
            }
        }
    }

    /// What dm has asked with a passphrase, if anybody waits for the answer.
    pub fn next_ask(&mut self) -> Option<Call> {
        self.takes_calls();
        let dm = &self.dm;
        self.asked.retain(|call| dm.waits_for(call.number));
        self.asked.pop()
    }

    /// A login of this person begins.
    pub fn opened(&mut self, person: [u8; 32], name: &str) -> Said {
        self.logins += 1;
        self.open.push(self.logins);
        Said::Opened(Box::new(Opened {
            login: self.logins,
            person,
            name: name.into(),
            wrong_tries: 0,
            new_code: None,
            no_date: false,
            ask: None,
        }))
    }

    /// Whoever knows the passphrase answers. False if nobody asked.
    pub fn answer(&mut self, right: bool) -> bool {
        let Some(ask) = self.next_ask() else {
            return false;
        };
        let said = match &ask.what {
            What::LogIn { name, .. } if right => self.opened(ADA, name),
            _ => Said::No(No::Wrong(0)),
        };
        let logs = self.logs;
        self.with(|dm, cx| {
            dm.answered(cx, ask.number, said);
            if logs {
                dm.opens_log();
            }
        });
        self.rest();
        true
    }

    pub fn lock(&mut self) {
        self.with(|dm, cx| dm.lock(cx, Why::ByHand));
        self.rest();
    }

    pub fn log_out(&mut self) {
        self.with(|dm, cx| dm.log_out(cx));
        self.rest();
    }

    // The programs.

    /// A new run of a shell.
    pub fn shell(&mut self, program: u16) -> By {
        self.sessions += 1;
        let by = By {
            program,
            session: self.sessions,
        };
        self.with(|_, cx| cx.pads.open(0, by, true).unwrap());
        self.rest();
        by
    }

    pub fn write(&mut self, by: By, text: &str) {
        let line = [Span::plain(text.as_bytes())];
        let _ = self.with(|_, cx| cx.pads.write(cx.now, by, &[&line]));
    }

    /// For so many milliseconds every one of these programs writes as much as
    /// it is let, in calls of `lines` lines of 100 letters. Returns how many
    /// lines arrived.
    pub fn flood(&mut self, programs: &[By], milliseconds: u64, lines: usize) -> u64 {
        let end = self.stage.now + milliseconds * 1_000_000;
        let mut arrived = 0;
        while self.stage.now < end {
            for by in programs {
                let text = format!("{:<100}", self.stage.now);
                let line = [Span::plain(text.as_bytes())];
                let all = vec![&line[..]; lines];
                let write =
                    |_: &mut Dm, cx: &mut Cx<'_, Stage, _>| cx.pads.write(cx.now, *by, &all);
                while self.with(write).is_ok() {
                    arrived += lines as u64;
                }
            }
            self.turn();
            self.stage.work();
            self.stage.now += 4_000_000;
        }
        arrived
    }

    // What there is.

    /// Runs a shell in this pad.
    pub fn run_in(&mut self, pad: u32) -> By {
        let by = self.shell(pad as u16);
        assert!(self.pads.get(pad).unwrap().has_program());
        by
    }

    pub fn area(&self, pad: u32) -> Area {
        self.dm.windows().of(Holds::Pad(pad)).unwrap().area
    }

    /// Where on the screen a pad shows a text, at this column of it.
    pub fn place(&self, pad: u32, text: &str, column: i32) -> (i32, i32) {
        let document = self.document(self.dm.canvas(pad).unwrap().surface().unwrap());
        let all = texts(document);
        let ((y, x, _), _) = all.iter().find(|(_, t)| t.contains(text)).unwrap();
        let (area, inside) = (
            self.area(pad),
            root::inside(self.dm.windows().sizes(), &self.area(pad)),
        );
        let (x, y) = (area.x + inside.x + x, area.y + inside.y + y);
        (
            x + column * self.dm.windows().sizes().letters.width + 3,
            y + 5,
        )
    }

    /// The pad that has the focus.
    pub fn pad(&self) -> u32 {
        match self.dm.windows().focus().map(|w| w.holds) {
            Some(Holds::Pad(pad)) => pad,
            other => panic!("{other:?}"),
        }
    }

    /// What is typed in the pad that has the focus.
    pub fn input(&self) -> String {
        let pad = self.pads.get(self.pad()).unwrap();
        let input = pad.text().input().unwrap();
        input.edit().text().to_string()
    }

    pub fn said(&self) -> &str {
        self.dm.says()
    }

    /// The words that dm's output window has on the screen, in one line.
    pub fn output(&self) -> String {
        let at = root::bottom(self.dm.windows().sizes(), self.dm.screen())[2].x;
        // Its rows are the last that are drawn over the windows, so the numbers
        // of their elements say which they are.
        let first = 70..100;
        let texts = texts(self.root());
        let rows = texts
            .iter()
            .filter(|((_, x, number), _)| *x >= at && first.contains(number));
        rows.map(|(_, text)| text.as_str()).collect()
    }

    pub fn root(&self) -> &Document {
        self.document(self.dm.root().surface().unwrap())
    }

    pub fn document(&self, surface: u64) -> &Document {
        self.stage.document(surface).unwrap()
    }

    /// Every text that a person can see now, on whatever surface.
    pub fn seen(&self) -> String {
        let mut all = String::new();
        for surface in self.stage.desk.surfaces() {
            let is_root = self.dm.root().is(surface);
            if !is_root && !self.stage.is_shown(surface) {
                continue;
            }
            for (_, text) in texts(self.document(surface)) {
                all += &text;
                all.push('\n');
            }
        }
        all
    }

    /// What has to hold once dm is at rest.
    pub fn check(&self) {
        let windows = self.dm.windows();
        let room = windows.room();
        for window in windows.iter() {
            let area = window.area;
            assert!(room.holds(&area), "{area:?} is outside of {room:?}");
        }
        let shown = windows.shown().count();
        let focus = windows.focus().map(|w| w.is_hidden());
        assert_eq!(focus, (shown > 0).then_some(false), "one has the focus");
        if let Some(window) = windows.focus() {
            let area = window.area;
            assert!(windows.is_seen(window.number), "{area:?} is covered");
        }
        assert!(windows.iter().len() <= aspis_dm::limits::WINDOWS);
        assert_eq!(self.dm.person().is_logged_in(), self.errands.is_logged_in());
        // At the provider there is the login of this person, and no other.
        let person = self.dm.person();
        if !self.provided && !person.is_trial() && self.asked.is_empty() {
            let login = person.pad().who().map(|who| who.login);
            assert_eq!(self.open, Vec::from_iter(login));
        }
        self.check_focus();
        self.check_root();
        self.check_pads();
    }

    /// Display SVG gives the keys to whom dm means.
    fn check_focus(&self) {
        let target = self.stage.desk.target();
        let dm = &self.dm;
        match dm.person().up() {
            Up::Windows if dm.drags().is_some() => {
                assert_eq!(self.stage.mode(), Mode::Open);
                // The surface that has the mouse's button has the keys too.
                assert_eq!(target, dm.drags());
                assert!(!dm.is_leading());
            }
            Up::Windows => {
                let is_root = dm.is_in_line() || dm.asks() || dm.windows().hollow().is_some();
                let pad = dm.windows().focus().map(|w| w.holds);
                let to = match pad {
                    Some(Holds::Pad(pad)) if !is_root => dm.canvas(pad),
                    _ => Some(dm.root()),
                };
                assert_eq!(self.stage.mode(), Mode::Open);
                assert_eq!(target, to.unwrap().surface());
                // Each key goes to the surface it comes from again.
                assert!(!dm.is_leading());
            }
            _ if dm.person().is_open() => {
                let pad = dm.entry().surface().unwrap();
                assert_eq!(self.stage.mode(), Mode::Entry { pad });
            }
            _ => assert_eq!(self.stage.mode(), Mode::Locked),
        }
    }

    /// The root document is what a full redraw gives. While dm asks something,
    /// all of the question is there.
    fn check_root(&self) {
        if self.dm.asks() {
            let words = |text: &str| text.replace(' ', "");
            let (says, output) = (words(self.dm.says()), words(&self.output()));
            assert!(
                says.starts_with("Aprogramruns") && output == says,
                "{output}"
            );
        }
        let (scene, _) = self.dm.picture(&self.pads);
        let letters = self.stage.letters();
        same(self.root(), &scene, letters, "the root document");
        if self.dm.person().up() != Up::Windows {
            assert_eq!(self.pads_alone(), 1);
        }
    }

    /// The root document has the bar and dm's own pad, and nothing else. Returns
    /// how often the pad is there.
    fn pads_alone(&self) -> usize {
        let entry = self.dm.entry().surface().unwrap();
        let screen = self.dm.screen();
        let mut only = Scene::new();
        root::entry(&mut only, self.dm.windows().sizes(), screen, entry);
        let [pad] = only.elements() else {
            panic!("the pad is one element");
        };
        // How high the bar is that is drawn. Where the cells or the screen have just
        // changed, or the surface is a new one, the root document comes a moment later.
        let bar = self.root().look(1).and_then(|look| look.drawn);
        let bar = bar.map_or(0, |drawn| drawn.covers_all.y1);
        assert!(bar < 80);
        let mut pads = 0;
        for number in self.root().children(ROOT) {
            let look = self.root().look(number).unwrap();
            let covers = look.drawn.unwrap().covers_all;
            if number == pad.number {
                pads += 1;
                continue;
            }
            assert!(covers.y1 <= bar, "{look:?} is up too");
        }
        for surface in self.stage.desk.surfaces() {
            let is_dms = self.dm.root().is(surface) || surface == entry;
            assert!(is_dms || !self.stage.is_shown(surface));
        }
        pads
    }

    /// Each pad that is shown has the newest state on the screen.
    fn check_pads(&self) {
        if self.dm.person().up() != Up::Windows {
            return;
        }
        for window in self.dm.windows().shown() {
            let Holds::Pad(pad) = window.holds else {
                continue;
            };
            let canvas = self.dm.canvas(pad).unwrap();
            let size = canvas.size();
            if size == (1, 1) {
                continue;
            }
            let sizes = self.dm.windows().sizes();
            let inside = root::inside(sizes, &window.area);
            assert_eq!(size, (inside.wide, inside.high));
            let document = self.document(canvas.surface().unwrap());
            let text = self.pads.get(pad).unwrap().text();
            let mut shown = aspis_pad::shown::Shown::new();
            let (scene, _) =
                aspis_dm::paint::pad(text, &mut shown, sizes, size, window.pair).unwrap();
            // Its rows have other numbers there, so what is drawn is compared.
            let fresh = redraw(&scene, document.size(), self.stage.letters());
            assert_eq!(drawn(document), drawn(&fresh), "pad {pad}");
        }
    }
}

/// A document that is drawn from nothing.
pub fn redraw(scene: &Scene, size: Size, letters: &dyn Letters) -> Document {
    let mut document = Document::new(size, true);
    let mut drawn = Drawn::new();
    while let Some(way) = drawn.towards(scene, 48 << 10) {
        document
            .prepare(&way.ops[..], 4 << 20, letters)
            .unwrap()
            .keep();
        drawn = way.then;
        if way.whole {
            break;
        }
    }
    document
}

/// Everything that is drawn, in order: what it is, where on the screen, how it
/// looks, and what it says. Groups and numbers aren't among it.
pub fn drawn(document: &Document) -> Vec<String> {
    let mut all = Vec::new();
    let mut next: Vec<Handle> = vec![ROOT];
    while let Some(number) = next.pop() {
        let look = document.look(number).unwrap();
        if let Some(drawn) = look.drawn.filter(|d| !d.covers.is_empty()) {
            let (covers, fill, text) = (drawn.covers, drawn.style.fill, look.text);
            all.push(format!("{:?} {covers:?} {fill:?} {text:?}", look.kind));
        }
        let below: Vec<_> = document.children(number).collect();
        next.extend(below.iter().rev());
    }
    all
}

pub fn same(document: &Document, scene: &Scene, letters: &dyn Letters, what: &str) {
    let fresh = redraw(scene, document.size(), letters);
    assert_eq!(drawn(document), drawn(&fresh), "{what}");
    assert_eq!(document.elements(), fresh.elements(), "{what}");
}

/// The texts of a document, by the place of each.
pub fn texts(document: &Document) -> BTreeMap<(i32, i32, Handle), String> {
    let mut all = BTreeMap::new();
    let mut next: Vec<Handle> = vec![ROOT];
    while let Some(number) = next.pop() {
        let look = document.look(number).unwrap();
        if let Some(drawn) = look.drawn
            && !look.text.is_empty()
        {
            let at = drawn.covers;
            all.insert((at.y0, at.x0, number), look.text.to_string());
        }
        next.extend(document.children(number));
    }
    all
}

/// The middle of an area.
pub fn middle(area: &Area) -> (i32, i32) {
    (area.x + area.wide / 2, area.y + area.high / 2)
}
