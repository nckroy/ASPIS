// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Small fonts that the tests make, with only what they say. None of them looks
//! like a font that anybody has.

#![allow(dead_code, reason = "not every test needs all of it")]

/// A place of a TrueType outline, and whether the outline goes through it.
pub type Dot = (i16, i16, bool);

/// A letter with its width.
#[derive(Clone, Debug)]
pub struct Letter {
    pub character: char,
    pub advance: u16,
    pub shape: Shape,
}

#[derive(Clone, Debug)]
pub enum Shape {
    Empty,
    Dots(Vec<Vec<Dot>>),
    /// The octets of a letter that is put together from others, after its box.
    Parts(Vec<u8>),
    /// A CFF letter's program.
    Program(Vec<u8>),
}

/// What a font is made of.
#[derive(Clone, Debug)]
pub struct Made {
    pub family: &'static str,
    pub weight: u16,
    /// The first one is what stands for a character that isn't there, as in
    /// every font. So those that a test gives count from 1.
    pub letters: Vec<Letter>,
    /// Programs that CFF letters may call.
    pub shared: Vec<Vec<u8>>,
}

/// The letter that no character has.
fn missing() -> Letter {
    Letter {
        character: char::MAX,
        advance: 500,
        shape: Shape::Empty,
    }
}

fn u16s(all: &[u16]) -> Vec<u8> {
    all.iter().flat_map(|v| v.to_be_bytes()).collect()
}

pub fn square(x: i16, y: i16, side: i16) -> Vec<Dot> {
    vec![
        (x, y, true),
        (x, y + side, true),
        (x + side, y + side, true),
        (x + side, y, true),
    ]
}

/// A part of a letter: another one, moved.
pub fn part(glyph: u16, x: i16, y: i16, more: bool) -> Vec<u8> {
    let flags = 1 | 2 | if more { 0x20 } else { 0 };
    u16s(&[flags, glyph, x.cast_unsigned(), y.cast_unsigned()])
}

/// A number as a CFF program has it.
pub fn number(v: i16) -> Vec<u8> {
    let [a, b] = v.to_be_bytes();
    vec![28, a, b]
}

pub fn program(steps: &[(&[i16], &[u8])]) -> Vec<u8> {
    let step = |(numbers, name): &(&[i16], &[u8])| {
        let mut octets: Vec<u8> = numbers.iter().flat_map(|v| number(*v)).collect();
        octets.extend(*name);
        octets
    };
    steps.iter().flat_map(step).collect()
}

fn index(all: &[Vec<u8>]) -> Vec<u8> {
    let mut octets = u16s(&[all.len() as u16]);
    if all.is_empty() {
        return octets;
    }
    octets.push(4);
    let mut at = 1u32;
    octets.extend(at.to_be_bytes());
    for one in all {
        at += one.len() as u32;
        octets.extend(at.to_be_bytes());
    }
    octets.extend(all.concat());
    octets
}

impl Made {
    /// Printable ASCII, each letter another square, all as wide.
    pub fn plain(family: &'static str) -> Self {
        let ascii = (' '..='~').chain(['\u{2588}']);
        let shape = |c: char| match c {
            ' ' => Shape::Empty,
            '\u{2588}' => Shape::Dots(vec![vec![
                (0, -200, true),
                (0, 800, true),
                (500, 800, true),
                (500, -200, true),
            ]]),
            c => Shape::Dots(vec![square(50, 0, 100 + 3 * (c as i16 - 32))]),
        };
        let letters = ascii.map(|c| Letter {
            character: c,
            advance: 500,
            shape: shape(c),
        });
        Self {
            family,
            weight: 400,
            letters: [missing()].into_iter().chain(letters).collect(),
            shared: Vec::new(),
        }
    }

    pub fn with(family: &'static str, letters: Vec<(char, Shape)>) -> Self {
        let letter = |(character, shape)| Letter {
            character,
            advance: 500,
            shape,
        };
        Self {
            family,
            weight: 400,
            letters: [missing()]
                .into_iter()
                .chain(letters.into_iter().map(letter))
                .collect(),
            shared: Vec::new(),
        }
    }

    fn is_cff(&self) -> bool {
        let program = |l: &Letter| matches!(l.shape, Shape::Program(_));
        self.letters.iter().any(program)
    }

    pub fn file(&self) -> Vec<u8> {
        self.file_with(&|_, _| {})
    }

    /// The file, with a chance to change each table before it is put together.
    pub fn file_with(&self, change: &dyn Fn(&[u8; 4], &mut Vec<u8>)) -> Vec<u8> {
        let count = self.letters.len() as u16;
        let mut head = vec![0; 54];
        head[12..16].copy_from_slice(&0x5f0f_3cf5u32.to_be_bytes());
        head[18..20].copy_from_slice(&1000u16.to_be_bytes());
        head[51] = 1;
        let mut hhea = vec![0; 36];
        hhea[4..6].copy_from_slice(&800i16.to_be_bytes());
        hhea[6..8].copy_from_slice(&(-200i16).to_be_bytes());
        hhea[34..36].copy_from_slice(&count.to_be_bytes());
        let mut os2 = vec![0; 78];
        os2[4..6].copy_from_slice(&self.weight.to_be_bytes());
        let mut tables: Vec<([u8; 4], Vec<u8>)> = vec![
            (*b"OS/2", os2),
            (*b"head", head),
            (*b"hhea", hhea),
            (*b"maxp", u16s(&[0, 1, count])),
            (*b"cmap", self.cmap()),
            (*b"name", self.name()),
        ];
        let mut hmtx = Vec::new();
        if self.is_cff() {
            for letter in &self.letters {
                hmtx.extend(u16s(&[letter.advance, 0]));
            }
            tables.push((*b"CFF ", self.cff()));
        } else {
            let (mut loca, mut glyf) = (vec![0; 4], Vec::new());
            for letter in &self.letters {
                let (left, octets) = letter.glyf();
                hmtx.extend(u16s(&[letter.advance, left.cast_unsigned()]));
                glyf.extend(octets);
                loca.extend((glyf.len() as u32).to_be_bytes());
            }
            tables.push((*b"loca", loca));
            tables.push((*b"glyf", glyf));
        }
        tables.push((*b"hmtx", hmtx));
        for (name, octets) in &mut tables {
            change(name, octets);
        }
        let version: &[u8] = if self.is_cff() {
            b"OTTO"
        } else {
            &[0, 1, 0, 0]
        };
        let mut file = version.to_vec();
        file.extend(u16s(&[tables.len() as u16, 0, 0, 0]));
        let mut at = 12 + 16 * tables.len();
        for (name, octets) in &tables {
            file.extend(name);
            file.extend([0; 4]);
            file.extend((at as u32).to_be_bytes());
            file.extend((octets.len() as u32).to_be_bytes());
            at += octets.len().next_multiple_of(4);
        }
        for (_, octets) in &tables {
            file.extend(octets);
            file.resize(file.len().next_multiple_of(4), 0);
        }
        file
    }

    /// One span for each letter, in the long form.
    fn cmap(&self) -> Vec<u8> {
        let mut letters: Vec<_> = self.letters.iter().zip(0u32..).collect();
        letters.sort_by_key(|(letter, _)| letter.character);
        let mut octets = u16s(&[0, 1, 3, 10, 0, 12, 12, 0]);
        octets.extend((16 + 12 * letters.len() as u32).to_be_bytes());
        octets.extend(0u32.to_be_bytes());
        octets.extend((letters.len() as u32).to_be_bytes());
        for (letter, glyph) in letters {
            for v in [letter.character as u32, letter.character as u32, glyph] {
                octets.extend(v.to_be_bytes());
            }
        }
        octets
    }

    fn name(&self) -> Vec<u8> {
        let text: Vec<u8> = self
            .family
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let mut octets = u16s(&[0, 1, 18, 3, 1, 0x409, 1, text.len() as u16, 0]);
        octets.extend(text);
        octets
    }

    fn cff(&self) -> Vec<u8> {
        let programs = self.letters.iter().map(|letter| match &letter.shape {
            Shape::Program(program) => program.clone(),
            _ => vec![14],
        });
        let letters = index(&programs.collect::<Vec<_>>());
        let head = vec![1, 0, 4, 4];
        let name = index(&[b"Made".to_vec()]);
        let (text, shared) = (index(&[]), index(&self.shared));
        // The settings say where the letters are, in five octets.
        let settings = |at: u32| {
            let mut octets = vec![29];
            octets.extend(at.to_be_bytes());
            octets.push(17);
            index(&[octets])
        };
        let before = head.len() + name.len() + settings(0).len() + text.len() + shared.len();
        [head, name, settings(before as u32), text, shared, letters].concat()
    }
}

impl Letter {
    /// Where its box begins, and its octets.
    fn glyf(&self) -> (i16, Vec<u8>) {
        match &self.shape {
            Shape::Empty | Shape::Program(_) => (0, Vec::new()),
            Shape::Parts(parts) => {
                let mut octets = u16s(&[u16::MAX, 0, 0, 0, 0]);
                octets.extend(parts);
                octets.resize(octets.len().next_multiple_of(2), 0);
                (0, octets)
            }
            Shape::Dots(contours) => {
                let dots = contours.concat();
                let left = dots.iter().map(|dot| dot.0).min().unwrap_or(0);
                let mut octets = u16s(&[contours.len() as u16, left.cast_unsigned(), 0, 0, 0]);
                let mut end = 0;
                for contour in contours {
                    end += contour.len() as u16;
                    octets.extend((end - 1).to_be_bytes());
                }
                octets.extend([0, 0]);
                octets.extend(dots.iter().map(|dot| u8::from(dot.2)));
                for axis in [|dot: &Dot| dot.0, |dot: &Dot| dot.1] {
                    let mut at = 0;
                    for dot in &dots {
                        octets.extend((axis(dot) - at).to_be_bytes());
                        at = axis(dot);
                    }
                }
                octets.resize(octets.len().next_multiple_of(2), 0);
                (left, octets)
            }
        }
    }
}

/// Numbers by chance, the same for each seed.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut v = self.0;
        v = (v ^ v >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        v = (v ^ v >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        v ^ v >> 31
    }

    pub fn below(&mut self, end: usize) -> usize {
        (self.next() % end.max(1) as u64) as usize
    }
}
