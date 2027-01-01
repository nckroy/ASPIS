// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! A reader for one SVG file, that of the logo. It knows what that has, and
//! refuses all else, so that nothing is left out in silence.
//!
//! **A part** is what one `use` without a stroke draws, by the name of its `id`.
//! The paths that stand outside of `defs` are the part `word`. A `use` with a
//! stroke is the black outline of the boot screen, which the pad doesn't have:
//! there the edges are light and shade. The one ellipse without a fill is the
//! ring in the shield.
//!
//! All numbers become whole ones at once, in 1/4096 of a unit, and a scale in
//! 1/65536, to the nearest and up from halfway. No floating point is used.

use std::{collections::BTreeMap, fmt::Write};

type Result<T> = std::result::Result<T, String>;

const NUM: i64 = 4096;
const FACTOR: i64 = 65_536;

/// A part of the logo, with its pieces in the order of drawing.
#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    pub name: String,
    pub pieces: Vec<Piece>,
}

/// One path, with every transform that is above it, the outermost first. The
/// steps and the segments are in Rust.
#[derive(Clone, Debug, PartialEq)]
pub struct Piece {
    pub steps: Vec<String>,
    pub even_odd: bool,
    pub path: Vec<String>,
}

/// An ellipse: its center, its two radii and what is above it.
#[derive(Clone, Debug, PartialEq)]
pub struct Ring {
    pub at: [i32; 4],
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Logo {
    /// `viewBox`, in whole units.
    pub view: [i32; 4],
    pub parts: Vec<Part>,
    pub ring: Ring,
}

// ---- Elements -------------------------------------------------------------

#[derive(Debug, Default)]
struct Element {
    name: String,
    attributes: BTreeMap<String, String>,
    below: Vec<Element>,
}

impl Element {
    fn get(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    fn needs(&self, name: &str) -> Result<&str> {
        self.get(name)
            .ok_or_else(|| format!("<{}> has no {name}", self.name))
    }

    /// It has no attribute but these.
    fn only(&self, names: &[&str]) -> Result<()> {
        match self.attributes.keys().find(|k| !names.contains(&&***k)) {
            Some(other) => Err(format!("<{}> has an unknown {other}", self.name)),
            None => Ok(()),
        }
    }

    fn is(&self, name: &str, value: &str) -> Result<()> {
        match self.needs(name)? {
            v if v == value => Ok(()),
            v => Err(format!("<{}> has {name}=\"{v}\", not {value}", self.name)),
        }
    }

    fn is_leaf(&self) -> Result<()> {
        match self.below.first() {
            Some(e) => Err(format!("<{}> has a <{}> in it", self.name, e.name)),
            None => Ok(()),
        }
    }
}

/// What stands before `end`, and what comes behind it.
fn until<'a>(text: &'a str, end: &str) -> Result<(&'a str, &'a str)> {
    text.split_once(end)
        .ok_or_else(|| format!("a {end:?} is missing"))
}

/// A tag without its brackets: the name, and the attributes in double quotes.
fn tag(text: &str) -> Result<Element> {
    let (name, mut rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    let mut attributes = BTreeMap::new();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let (key, behind) = until(rest, "=\"")?;
        let (value, behind) = until(behind, "\"")?;
        if value.contains(['&', '<']) {
            return Err(format!("{key} of <{name}> isn't plain text"));
        }
        if attributes.insert(key.into(), value.into()).is_some() {
            return Err(format!("<{name}> has two {key}"));
        }
        rest = behind;
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric()) || name.is_empty() {
        return Err(format!("<{name}> is unknown"));
    }
    Ok(Element {
        name: name.into(),
        attributes,
        below: Vec::new(),
    })
}

/// The document as a tree. Text may stand in a title and a description alone.
fn tree(mut rest: &str) -> Result<Element> {
    let mut open = vec![Element::default()];
    while !rest.is_empty() {
        let (text, behind) = rest.split_once('<').unwrap_or((rest, ""));
        let last = open.last().ok_or("an end too many")?;
        if !text.trim().is_empty() && !matches!(&*last.name, "title" | "desc") {
            return Err(format!("there is text in <{}>: {}", last.name, text.trim()));
        }
        if behind.is_empty() {
            break;
        }
        if let Some(comment) = behind.strip_prefix("!--") {
            rest = until(comment, "-->")?.1;
            continue;
        }
        let (inside, behind) = until(behind, ">")?;
        rest = behind;
        let ends = |mut open: Vec<Element>, name: &str| -> Result<Vec<Element>> {
            let last = open.pop().filter(|e| e.name == name && !open.is_empty());
            let last = last.ok_or_else(|| format!("</{name}> ends nothing"))?;
            open.last_mut().ok_or("no root")?.below.push(last);
            Ok(open)
        };
        if let Some(name) = inside.strip_prefix('/') {
            open = ends(open, name)?;
        } else if let Some(inside) = inside.strip_suffix('/') {
            let element = tag(inside)?;
            let name = element.name.clone();
            open.push(element);
            open = ends(open, &name)?;
        } else {
            open.push(tag(inside)?);
        }
    }
    let mut all = open.pop().filter(|_| open.is_empty()).ok_or("no end")?;
    let root = all.below.pop().filter(|_| all.below.is_empty());
    root.ok_or_else(|| "it isn't one element".into())
}

// ---- Numbers --------------------------------------------------------------

/// Reads a decimal number at the beginning, in parts of `one`.
fn number(text: &str, one: i64) -> Result<(i32, &str)> {
    let wrong = || format!("no number: {:?}", text.get(..20).unwrap_or(text));
    let digits = text.strip_prefix('-').unwrap_or(text);
    let mut end = digits.len();
    let (mut value, mut parts, mut dot, mut any) = (0i64, 1i64, false, false);
    for (at, c) in digits.char_indices() {
        match c {
            '0'..='9' => {
                value = value * 10 + i64::from(c as u8 - b'0');
                parts *= if dot { 10 } else { 1 };
                any = true;
            }
            '.' if !dot && any => dot = true,
            _ => {
                end = at;
                break;
            }
        }
        // More digits than any place here has.
        if value > 1 << 40 || parts > 1_000_000 {
            return Err(wrong());
        }
    }
    let (seen, rest) = digits.split_at(end);
    if !any || seen.ends_with('.') {
        return Err(wrong());
    }
    let value = if text.starts_with('-') { -value } else { value };
    // To the nearest, and up from halfway.
    let rounded = (2 * value * one + parts).div_euclid(2 * parts);
    Ok((i32::try_from(rounded).map_err(|_| wrong())?, rest))
}

/// Behind a number may be spaces and one comma.
fn gap(text: &str) -> &str {
    let text = text.trim_start();
    text.strip_prefix(',').map_or(text, str::trim_start)
}

/// All of the text is numbers.
fn numbers(mut text: &str, one: i64) -> Result<Vec<i32>> {
    let mut all = Vec::new();
    text = text.trim();
    while !text.is_empty() {
        let (n, rest) = number(text, one)?;
        all.push(n);
        if rest.starts_with(|c: char| c != ' ' && c != ',' && c != '-') {
            return Err(format!("no number: {text:?}"));
        }
        text = gap(rest);
    }
    Ok(all)
}

fn one_number(text: &str) -> Result<i32> {
    match numbers(text, NUM)?[..] {
        [n] => Ok(n),
        _ => Err(format!("not one number: {text:?}")),
    }
}

/// `transform`, as steps in Rust.
fn steps(mut text: &str) -> Result<Vec<String>> {
    let mut all = Vec::new();
    text = text.trim();
    while !text.is_empty() {
        let (name, rest) = until(text, "(")?;
        let (inside, rest) = until(rest, ")")?;
        let one = if name == "scale" { FACTOR } else { NUM };
        all.push(match (name, &numbers(inside, one)?[..]) {
            ("translate", [x, y]) => format!("Step::Translate(n({x}), n({y}))"),
            ("scale", [s]) => format!("Step::Scale(f({s}), f({s}))"),
            ("rotate", [a]) => format!("Step::Rotate(n({a}))"),
            ("rotate", [a, x, y]) => format!("Step::RotateAbout(n({a}), p({x}, {y}))"),
            ("skewX", [a]) => format!("Step::SkewX(n({a}))"),
            _ => return Err(format!("transform {name}({inside}) is unknown")),
        });
        text = rest.trim_start();
    }
    Ok(all)
}

/// A path's `d`, as segments in Rust. It knows the commands `M L H V C A Z`, each
/// of which may have several groups of numbers.
fn segments(mut text: &str) -> Result<Vec<String>> {
    let mut all = Vec::new();
    let (mut x, mut y, mut begin) = (0, 0, None);
    text = text.trim();
    while let Some(command) = text.chars().next() {
        text = gap(&text[command.len_utf8()..]);
        let many = match command {
            'M' | 'L' => 2,
            'H' | 'V' => 1,
            'C' => 6,
            'A' => 7,
            'Z' => 0,
            _ => return Err(format!("command {command:?} is unknown")),
        };
        if command != 'M' && begin.is_none() {
            return Err("a path begins with M".into());
        }
        if command == 'Z' {
            all.push("Segment::Close".into());
            (x, y) = begin.unwrap_or((0, 0));
            continue;
        }
        let mut is_first = true;
        while is_first || text.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
            let mut v = Vec::new();
            for _ in 0..many {
                let (n, rest) = number(text, NUM)?;
                v.push(n);
                text = gap(rest);
            }
            all.push(match (command, &v[..]) {
                ('M', &[a, b]) if is_first => {
                    (x, y) = (a, b);
                    begin = Some((a, b));
                    format!("Segment::Move(p({x}, {y}))")
                }
                ('M' | 'L', &[a, b]) => {
                    (x, y) = (a, b);
                    format!("Segment::Line(p({x}, {y}))")
                }
                ('H', &[a]) => {
                    x = a;
                    format!("Segment::Line(p({x}, {y}))")
                }
                ('V', &[b]) => {
                    y = b;
                    format!("Segment::Line(p({x}, {y}))")
                }
                ('C', &[a, b, c, d, e, f]) => {
                    (x, y) = (e, f);
                    format!("Segment::Cubic(p({a}, {b}), p({c}, {d}), p({x}, {y}))")
                }
                ('A', &[rx, ry, turn, large, sweep, a, b]) => {
                    let flag = |n: i32| match i64::from(n) {
                        0 => Ok(false),
                        NUM => Ok(true),
                        _ => Err(format!("an arc's flag is 0 or 1, not {n}/{NUM}")),
                    };
                    (x, y) = (a, b);
                    format!(
                        "Segment::Arc {{ rx: n({rx}), ry: n({ry}), turn: n({turn}), \
                         large: {}, sweep: {}, end: p({x}, {y}) }}",
                        flag(large)?,
                        flag(sweep)?
                    )
                }
                _ => return Err(format!("{command} has other numbers")),
            });
            is_first = false;
        }
    }
    match all.is_empty() {
        true => Err("a path is empty".into()),
        false => Ok(all),
    }
}

// ---- What is drawn --------------------------------------------------------

#[derive(Default)]
struct Reader {
    /// What `defs` has, by its `id`, and the transforms above it, which its
    /// pieces have too.
    known: BTreeMap<String, (Vec<String>, Vec<Piece>)>,
    parts: Vec<Part>,
    ring: Option<Ring>,
}

const WHITE: &str = "#fff";
const BLACK: &str = "#000";
const WORD: &str = "word";

/// The steps above an element, and its own.
fn with(above: &[String], element: &Element) -> Result<Vec<String>> {
    let mut all = above.to_vec();
    all.extend(steps(element.get("transform").unwrap_or(""))?);
    Ok(all)
}

fn path(element: &Element, above: &[String]) -> Result<Piece> {
    element.only(&["id", "transform", "d", "fill-rule"])?;
    element.is_leaf()?;
    let even_odd = match element.get("fill-rule") {
        None => false,
        Some("evenodd") => true,
        Some(other) => return Err(format!("fill-rule {other} is unknown")),
    };
    Ok(Piece {
        steps: with(above, element)?,
        even_odd,
        path: segments(element.needs("d")?)?,
    })
}

/// The center and the radii of an ellipse.
fn ellipse(element: &Element) -> Result<[i32; 4]> {
    element.is_leaf()?;
    let mut at = [0; 4];
    for (n, name) in at.iter_mut().zip(["cx", "cy", "rx", "ry"]) {
        *n = one_number(element.needs(name)?)?;
    }
    if at[2] <= 0 || at[3] <= 0 {
        return Err("an ellipse has no size".into());
    }
    Ok(at)
}

impl Reader {
    /// What stands in `defs`.
    fn defines(&mut self, defs: &Element, above: &[String]) -> Result<()> {
        defs.only(&[])?;
        for element in &defs.below {
            let pieces = match &*element.name {
                "g" => {
                    element.only(&["id"])?;
                    let paths = element.below.iter().map(|e| match &*e.name {
                        "path" if e.get("id").is_none() => path(e, above),
                        _ => Err(format!("<{}> in a group of <defs>", e.name)),
                    });
                    paths.collect::<Result<Vec<_>>>()?
                }
                "path" => vec![path(element, above)?],
                "ellipse" => {
                    element.only(&["id", "transform", "cx", "cy", "rx", "ry"])?;
                    let [cx, cy, rx, ry] = ellipse(element)?;
                    vec![Piece {
                        steps: with(above, element)?,
                        even_odd: false,
                        path: vec![format!("..ellipse({cx}, {cy}, {rx}, {ry})")],
                    }]
                }
                other => return Err(format!("<{other}> in <defs>")),
            };
            let id = element.needs("id")?.to_string();
            if self
                .known
                .insert(id.clone(), (above.to_vec(), pieces))
                .is_some()
            {
                return Err(format!("two have the id {id}"));
            }
        }
        Ok(())
    }

    fn group(&mut self, group: &Element, above: &[String]) -> Result<()> {
        for element in &group.below {
            match &*element.name {
                "g" => {
                    element.only(&["transform"])?;
                    self.group(element, &with(above, element)?)?;
                }
                "defs" => self.defines(element, above)?,
                "use" => self.uses(element, above)?,
                "path" => {
                    if element.get("id").is_some() {
                        return Err("a path that is drawn has an id".into());
                    }
                    let piece = path(element, above)?;
                    match self.parts.last_mut() {
                        Some(part) if part.name == WORD => part.pieces.push(piece),
                        _ => self.part(WORD, vec![piece])?,
                    }
                }
                "ellipse" => {
                    let names = ["transform", "cx", "cy", "rx", "ry"];
                    let stroke = ["fill", "stroke", "stroke-width"];
                    element.only(&[&names[..], &stroke[..]].concat())?;
                    element.is("fill", "none")?;
                    element.is("stroke", BLACK)?;
                    one_number(element.needs("stroke-width")?)?;
                    let ring = Ring {
                        at: ellipse(element)?,
                        steps: with(above, element)?,
                    };
                    if self.ring.replace(ring).is_some() {
                        return Err("there are two rings".into());
                    }
                }
                other => return Err(format!("<{other}> is unknown")),
            }
        }
        Ok(())
    }

    /// A `use` stands in the group that its `defs` stands in, so the transforms
    /// above it are those that the pieces have.
    fn uses(&mut self, element: &Element, above: &[String]) -> Result<()> {
        element.only(&["href", "stroke", "stroke-width"])?;
        element.is_leaf()?;
        let href = element.needs("href")?;
        let id = href.strip_prefix('#').unwrap_or("");
        let known = self.known.get(id).cloned();
        let (there, pieces) =
            known.ok_or_else(|| format!("nothing before it has the id {href}"))?;
        if there != above {
            return Err(format!("{href} is used in another group"));
        }
        if element.get("stroke").is_some() || element.get("stroke-width").is_some() {
            element.is("stroke", BLACK)?;
            one_number(element.needs("stroke-width")?)?;
            return Ok(());
        }
        self.part(id, pieces)
    }

    fn part(&mut self, name: &str, pieces: Vec<Piece>) -> Result<()> {
        if self.parts.iter().any(|part| part.name == name) {
            return Err(format!("{name} is drawn twice"));
        }
        self.parts.push(Part {
            name: name.into(),
            pieces,
        });
        Ok(())
    }
}

/// Reads the logo.
pub fn logo(text: &str) -> Result<Logo> {
    let root = tree(text)?;
    if root.name != "svg" {
        return Err("it is no <svg>".into());
    }
    root.only(&["xmlns", "viewBox", "role", "aria-labelledby"])?;
    root.is("xmlns", "http://www.w3.org/2000/svg")?;
    let whole = numbers(root.needs("viewBox")?, 1)?;
    let exact = numbers(root.needs("viewBox")?, NUM)?;
    let view: [i32; 4] = whole.try_into().map_err(|_| "a viewBox has four numbers")?;
    if view.map(|n| i64::from(n) * NUM)[..]
        != exact.iter().map(|n| i64::from(*n)).collect::<Vec<_>>()[..]
    {
        return Err("the viewBox isn't in whole units".into());
    }
    let mut reader = Reader::default();
    let mut groups = 0;
    for element in &root.below {
        match &*element.name {
            "title" | "desc" => {
                element.only(&["id"])?;
                element.is_leaf()?;
            }
            // The boot screen's ground, below all else.
            "rect" if groups == 0 => {
                element.only(&["x", "y", "width", "height", "fill"])?;
                element.is_leaf()?;
                element.is("fill", BLACK)?;
                for (name, n) in ["x", "y", "width", "height"].iter().zip(view) {
                    element.is(name, &n.to_string())?;
                }
            }
            "g" => {
                element.only(&["fill"])?;
                element.is("fill", WHITE)?;
                groups += 1;
                reader.group(element, &[])?;
            }
            other => return Err(format!("<{other}> is unknown")),
        }
    }
    if let Some(id) = reader
        .known
        .keys()
        .find(|id| !reader.parts.iter().any(|p| p.name == **id))
    {
        return Err(format!("{id} is never drawn"));
    }
    if reader.parts.is_empty() {
        return Err("nothing is drawn".into());
    }
    Ok(Logo {
        view,
        parts: reader.parts,
        ring: reader.ring.ok_or("there is no ring")?,
    })
}

impl Logo {
    /// `src/logo.rs` includes this, and has the types and the short names.
    pub fn code(&self) -> String {
        let mut code = String::from("// Made by build.rs from assets/logo/aspis-boot.svg.\n");
        let [x, y, wide, high] = self.view;
        let _ = write!(
            code,
            "pub const VIEW: [i32; 4] = [{x}, {y}, {wide}, {high}];\n\
             pub static PARTS: [Part; {}] = [\n",
            self.parts.len()
        );
        for part in &self.parts {
            let _ = writeln!(code, "Part {{ name: {:?}, pieces: &[", part.name);
            for piece in &part.pieces {
                let steps = piece.steps.join(", ");
                let rule = match piece.even_odd {
                    true => "EvenOdd",
                    false => "NonZero",
                };
                let path = match &piece.path[..] {
                    [one] if one.starts_with("..") => format!("&{}", &one[2..]),
                    all => format!("&[{}]", all.join(", ")),
                };
                let _ = writeln!(
                    code,
                    "Piece {{ steps: &[{steps}], rule: FillRule::{rule}, path: {path} }},"
                );
            }
            code.push_str("] },\n");
        }
        let [cx, cy, rx, ry] = self.ring.at;
        let _ = write!(
            code,
            "];\npub static RING: [Segment; 6] = ellipse({cx}, {cy}, {rx}, {ry});\n\
             pub static RING_INSIDE: [Segment; 6] = \
             ellipse({cx}, {cy}, {rx} - GROOVE, {ry} - GROOVE);\n\
             pub static RING_STEPS: [Step; {}] = [{}];\n",
            self.ring.steps.len(),
            self.ring.steps.join(", ")
        );
        code
    }
}
