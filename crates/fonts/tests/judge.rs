// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! What is read of the shipped faces, held to what another reader, ttf-parser,
//! reads: each letter's outline and width, and what a font says of itself.

use std::path::{Path, PathBuf};

use aspis_fonts::{
    Checked, Glyph, Refused, Tables,
    info::{BLOCK, Block, Extent, Piece, Place, limits::BLOCK_OCTETS},
};
use ttf_parser::{Face, GlyphId, OutlineBuilder, name_id};

/// What another reader draws, in units with a fraction.
#[derive(Default)]
struct Drawn(Vec<(u8, Vec<[f32; 2]>)>);

impl OutlineBuilder for Drawn {
    fn move_to(&mut self, x: f32, y: f32) {
        self.0.push((0, vec![[x, y]]));
    }
    fn line_to(&mut self, x: f32, y: f32) {
        self.0.push((1, vec![[x, y]]));
    }
    fn quad_to(&mut self, a: f32, b: f32, x: f32, y: f32) {
        self.0.push((2, vec![[a, b], [x, y]]));
    }
    fn curve_to(&mut self, a: f32, b: f32, c: f32, d: f32, x: f32, y: f32) {
        self.0.push((3, vec![[a, b], [c, d], [x, y]]));
    }
    /// Ours are closed without a word. Some readers draw the line back first.
    fn close(&mut self) {}
}

fn kind(piece: &Piece) -> u8 {
    match piece {
        Piece::Move(_) => 0,
        Piece::Line(_) => 1,
        Piece::Quad(..) => 2,
        Piece::Cubic(..) => 3,
    }
}

/// A line or curve with where it begins, in a contour.
type Side = (u8, Vec<[f32; 2]>);

/// The contours of a letter as sides around them. A line without a length shows
/// nothing, and neither does a contour of such lines. A contour that is left
/// open gets the line that closes it.
fn contours(pieces: &[(u8, Vec<[f32; 2]>)]) -> Vec<Vec<Side>> {
    let mut all: Vec<Vec<Side>> = Vec::new();
    let (mut start, mut at) = ([0.0; 2], [0.0; 2]);
    let closing = |all: &mut Vec<Vec<Side>>, at: [f32; 2], start: [f32; 2]| {
        if let Some(last) = all.last_mut() {
            last.push((1, vec![at, start]));
        }
    };
    for (kind, places) in pieces {
        let to = *places.last().unwrap();
        if *kind == 0 {
            closing(&mut all, at, start);
            start = to;
            all.push(Vec::new());
        } else {
            let side = [at].iter().chain(places).copied().collect();
            all.last_mut().unwrap().push((*kind, side));
        }
        at = to;
    }
    closing(&mut all, at, start);
    for contour in &mut all {
        contour.retain(|(kind, p)| *kind != 1 || !near(&p[0], &p[1], 1.01));
    }
    all.retain(|contour| !contour.is_empty());
    all
}

fn near(a: &[f32; 2], b: &[f32; 2], by: f32) -> bool {
    (0..2).all(|i| (a[i] - b[i]).abs() <= by)
}

/// Whether two contours are the same but for where they begin. Ours has whole
/// units, so each place may be half of one away.
fn same(a: &[Side], b: &[Side]) -> bool {
    let sides =
        |(k, p): &Side, (l, q): &Side| k == l && p.iter().zip(q).all(|(p, q)| near(p, q, 0.52));
    let begins = |by: usize| {
        let turned = b.iter().cycle().skip(by).take(b.len());
        a.iter().zip(turned).all(|(a, b)| sides(a, b))
    };
    a.len() == b.len() && (0..b.len()).any(begins)
}

struct Seen {
    letters: usize,
    most: Extent,
    longest_block: usize,
    overlap: usize,
}

fn judge(path: &Path) -> Result<Seen, Refused> {
    let file = std::fs::read(path).unwrap();
    let face = Face::parse(&file, 0).unwrap();
    let checked = Checked::new(&file)?;
    let about = checked.about;
    let font = checked.font(&file).unwrap();
    assert!(about.is_sound());
    assert_eq!(font.glyphs(), face.number_of_glyphs());
    assert_eq!(about.units, face.units_per_em());
    assert_eq!(i32::from(about.ascent), i32::from(face.ascender()).max(0));
    assert_eq!(
        i32::from(about.descent),
        -i32::from(face.descender()).min(0)
    );
    let names: Vec<_> = face.names().into_iter().collect();
    let family = [name_id::TYPOGRAPHIC_FAMILY, name_id::FAMILY];
    let family = family.iter().find_map(|id| {
        let mut named = names.iter().filter(|name| name.name_id == *id);
        named.find_map(|name| (name.language_id == 0x409).then(|| name.to_string())?)
    });
    if let Some(family) = family {
        assert_eq!(about.family.as_str(), family);
    }

    let mut seen = Seen {
        letters: 0,
        most: Extent::default(),
        longest_block: 0,
        overlap: 0,
    };
    let mut pieces = Vec::new();
    for first in (0..0x11_0000).step_by(BLOCK as usize) {
        let mut writer = aspis_fonts::info::Writer::default();
        let mut ours = Vec::new();
        for character in first..first + BLOCK {
            let theirs = char::from_u32(character).and_then(|c| face.glyph_index(c));
            let own = char::from_u32(character).and_then(|c| font.glyph(c));
            let own_number = own.map(Glyph::number);
            // Some fonts name letter 0, the box, for what they haven't.
            let theirs = theirs.map(|glyph| glyph.0).filter(|glyph| *glyph != 0);
            assert_eq!(own_number, theirs, "U+{character:04X} of {path:?}");
            let Some(glyph) = own else {
                writer.missing();
                ours.push(None);
                continue;
            };
            seen.letters += 1;
            let id = GlyphId(glyph.number());
            assert_eq!(Some(font.advance(glyph)), face.glyph_hor_advance(id));
            let extent = font.outline(glyph, &mut pieces).unwrap();
            seen.most.points = seen.most.points.max(extent.points);
            seen.most.edges = seen.most.edges.max(extent.edges);
            seen.overlap += usize::from(extent.overlaps);
            let mut drawn = Drawn::default();
            let _ = face.outline_glyph(id, &mut drawn);
            // The other reader leaves out that a letter stands where the table
            // of widths says.
            let shift = match (&face.tables().cff, face.glyph_hor_side_bearing(id)) {
                (None, Some(bearing)) if !drawn.0.is_empty() => {
                    let left = face.tables().glyf.and_then(|t| t.bbox(id));
                    f32::from(bearing) - left.map_or(f32::from(bearing), |b| f32::from(b.x_min))
                }
                _ => 0.0,
            };
            let place = |p: Place| [f32::from(p.x) - shift, f32::from(p.y)];
            let own: Vec<_> = pieces
                .iter()
                .map(|piece| (kind(piece), piece.places().map(place).collect()))
                .collect();
            let (own, theirs) = (contours(&own), contours(&drawn.0));
            let same =
                own.len() == theirs.len() && own.iter().zip(&theirs).all(|(a, b)| same(a, b));
            assert!(
                same,
                "U+{character:04X} of {path:?}: {own:?}, and {theirs:?}"
            );
            writer.letter(font.advance(glyph), &pieces);
            ours.push(Some((font.advance(glyph), pieces.clone())));
        }
        // What is told of them comes back, and says no less.
        if ours.iter().all(Option::is_none) {
            continue;
        }
        seen.longest_block = seen.longest_block.max(writer.octets());
        let octets = writer.done().unwrap();
        assert!(octets.len() <= BLOCK_OCTETS);
        let block = Block::open(octets, &about).unwrap();
        for (i, ours) in ours.iter().enumerate() {
            let letter = block
                .letter(i)
                .map(|l| (l.advance, l.pieces().collect::<Vec<_>>()));
            assert_eq!(letter, *ours);
        }
    }
    Ok(seen)
}

fn shipped() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/fonts")
}

#[test]
fn each_letter_of_the_shipped_faces_is_what_another_reader_reads() {
    let mut letters = 0;
    for (name, family, weight, monospaced) in [
        ("NotoSansMono-Regular", "Noto Sans Mono", 400, true),
        ("NotoSansMono-Bold", "Noto Sans Mono", 700, true),
        ("NotoSansMath-Regular", "Noto Sans Math", 400, false),
        ("NotoSansSymbols-Regular", "Noto Sans Symbols", 400, false),
    ] {
        let path = shipped().join(name).with_extension("ttf");
        let seen = judge(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        let checked = Checked::new(&std::fs::read(&path).unwrap()).unwrap();
        let about = checked.about;
        println!(
            "{name}: {} letters, {} of which overlap, at most {} points, a block {} octets\n{about:?}",
            seen.letters, seen.overlap, seen.most.points, seen.longest_block
        );
        assert_eq!(about.family.as_str(), family);
        assert_eq!((about.weight, about.monospaced), (weight, monospaced));
        assert_eq!(about.cell.is_some(), monospaced);
        letters += seen.letters;
    }
    assert!(letters > 9_000, "{letters}");
}

/// Any fonts that somebody has: `FONTS_TO_JUDGE` names folders or files, with a
/// colon between two. Those that aren't taken are told with the reason.
#[test]
#[ignore = "a report, run by name"]
fn other_fonts() {
    let list = std::env::var("FONTS_TO_JUDGE").unwrap();
    let mut files = Vec::new();
    for path in list.split(':').map(PathBuf::from) {
        if path.is_dir() {
            let all = std::fs::read_dir(path).unwrap();
            files.extend(all.map(|entry| entry.unwrap().path()));
        } else {
            files.push(path);
        }
    }
    files.sort();
    for path in files {
        let ending = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !["ttf", "otf", "ttc"].contains(&ending) {
            continue;
        }
        let file = std::fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if let Err(refused) = Tables::open(&file) {
            println!("{name}: refused, {refused}");
            continue;
        }
        // The first difference is told as a panic.
        match std::panic::catch_unwind(|| judge(&path)) {
            Ok(Ok(seen)) => println!("{name}: {} letters, the same", seen.letters),
            Ok(Err(refused)) => println!("{name}: refused, {refused}"),
            Err(_) => println!("{name}: differs"),
        }
    }
}
