// SPDX-FileCopyrightText: 2026-2027 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Judges the runs with a virtio GPU (C48): QEMU's pictures of the device's
//! screen, and its trace of what the driver told the device
//! (`qemu::GPU_TRACE`). What the client draws, and what each frame changes, is in
//! `programs/test-display/src/look.rs`.
//!
//! The trace doesn't have a copy's rectangle. So the driver says of each frame
//! how many pixels the device copied for it, in how many rectangles, and the
//! trace must have exactly as many copies as it says.

use std::fs;
use std::path::Path;

use crate::ppm::Ppm;
use crate::{qemu, screens};

#[allow(dead_code, reason = "the program uses the rest")]
#[path = "../../programs/test-display/src/look.rs"]
mod look;

use look::{BAND, FIRST, FRAMES, HOT, LARGE, POINT, Rgb, SECOND};

type Judged = Result<(), String>;

/// One command of the driver's, as QEMU traces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    /// It asks for the screen's modes, as this driver does once in each run and
    /// the firmware's never does.
    Edid,
    /// A copy from memory into a resource.
    Copy(u32),
    /// The resource that the screen shows from now on, or 0.
    Show(u32),
    /// The pointer: where its image's corner is, and its resource, or 0 for none.
    Point { at: (i64, i64), resource: u32 },
}

/// The number after `name` in a line of the trace.
fn number(line: &str, name: &str) -> Option<i64> {
    let (_, rest) = line.split_once(name)?;
    let rest = rest.trim_start();
    let end = rest.find([',', ' ']).unwrap_or(rest.len());
    let text = &rest[..end];
    match text.strip_prefix("0x") {
        Some(hex) => i64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// What the driver told the device, from its first run on. The firmware used the
/// device before.
fn told(trace: &str) -> Result<Vec<Told>, String> {
    let mut all = Vec::new();
    for line in trace.lines() {
        let of = |what: &str| line.contains(&format!("virtio_gpu_{what} "));
        let resource = || number(line, "res ").map(|n| n as u32);
        let one = if line.contains("virtio_gpu_cmd_get_edid") {
            Some(Told::Edid)
        } else if of("cmd_res_xfer_toh_2d") {
            resource().map(Told::Copy)
        } else if of("cmd_set_scanout") {
            resource().map(Told::Show)
        } else if of("update_cursor") {
            let at = number(line, " x ").zip(number(line, " y "));
            at.zip(resource())
                .map(|(at, resource)| Told::Point { at, resource })
        } else {
            continue;
        };
        all.push(one.ok_or(format!("the trace has the line `{line}`"))?);
    }
    let first = all.iter().position(|t| *t == Told::Edid);
    let first = first.ok_or("the trace has nothing of the driver's")?;
    Ok(all.split_off(first))
}

fn read_trace(run: &Path) -> Result<Vec<Told>, String> {
    let path = run.join(qemu::GPU_TRACE);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    told(&text)
}

fn picture(run: &Path, name: &str) -> Result<Ppm, String> {
    let path = run.join(name).with_extension("ppm");
    let of = |e: String| format!("{}: {e}", path.display());
    let file = fs::read(&path).map_err(|e| of(e.to_string()))?;
    Ppm::parse(&file).map_err(of)
}

/// Whether the picture has this size and each of its pixels is as `want` says.
fn shows(p: &Ppm, what: &str, size: (u32, u32), want: impl Fn(u32, u32) -> Rgb) -> Judged {
    if (p.width as u32, p.height as u32) != size {
        return Err(format!("{what}: a screen of {}x{}", p.width, p.height));
    }
    for y in 0..size.1 {
        for (x, there) in (0..).zip(p.row(y as usize)) {
            let want = want(x, y);
            if *there != want {
                return Err(format!(
                    "{what}: the pixel at {x}, {y} is {there:02x?}, and not {want:02x?}"
                ));
            }
        }
    }
    Ok(())
}

/// What the driver says of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Copied {
    frame: u64,
    pixels: u64,
    rectangles: u64,
}

/// Its lines of all frames, in their order.
fn copied(seen: &str) -> Result<Vec<Copied>, String> {
    let lines = seen
        .lines()
        .filter_map(|l| Some(l.split_once("virtio-gpu: frame ")?.1));
    lines
        .map(|l| {
            let mut words = l.split([' ', ':']).filter_map(|w| w.parse().ok());
            match (words.next(), words.next(), words.next()) {
                (Some(frame), Some(pixels), Some(rectangles)) => Ok(Copied {
                    frame,
                    pixels,
                    rectangles,
                }),
                _ => Err(format!("the driver says `{l}`")),
            }
        })
        .collect()
}

fn area(damage: &[look::Rect]) -> u64 {
    let each = damage.iter().map(|r| u64::from(r[2]) * u64::from(r[3]));
    each.sum()
}

/// Each frame of [`FRAMES`] and the large one is there once. The device copied at
/// least what a frame changed, and at most that and what the last one on the
/// screen did. For the first two, and for the large one, that is a whole screen.
/// A frame that changes nothing isn't put there, so it isn't the last one.
fn judge_copies(copied: &[Copied]) -> Judged {
    let frames = FRAMES.len() + 1;
    let mut last = 0;
    if copied.len() != frames {
        return Err(format!("{} frames, not {frames}", copied.len()));
    }
    for (n, c) in copied.iter().enumerate() {
        let (least, most) = match FRAMES.get(n).map(|damage| area(damage)) {
            None => {
                let all = u64::from(SECOND.0) * u64::from(SECOND.1);
                (all, all)
            }
            Some(0) => (0, 0),
            Some(changed) => {
                let both = changed + last;
                last = changed;
                (changed, both)
            }
        };
        let right = c.frame == n as u64 + 1 && (least..=most).contains(&c.pixels);
        if !right {
            return Err(format!(
                "frame {}: {c:?}, and it changed {least} pixels, {most} with the last one",
                n + 1
            ));
        }
    }
    Ok(())
}

/// The picture of the kernel's console, which the driver's run shows first: its
/// resource. It is copied again and again, and shown once.
fn mirror(told: &[Told]) -> Result<u32, String> {
    let first = told.iter().find_map(|t| match t {
        Told::Show(resource) if *resource != 0 => Some(*resource),
        _ => None,
    });
    let first = first.ok_or("the driver showed nothing")?;
    let shown = told.iter().filter(|t| **t == Told::Show(first)).count();
    let copy = told.iter().position(|t| *t == Told::Copy(first));
    let before = told.iter().position(|t| *t == Told::Show(first));
    match (shown, copy < before && copy.is_some()) {
        (1, true) => Ok(first),
        (n, _) => Err(format!(
            "the console's picture was shown {n} times, and copied first at {copy:?}"
        )),
    }
}

/// The trace has what the driver says, and nothing else but the kernel's console
/// until the first frame: a copy for each
/// rectangle, one for the black of the new mode and one for the pointer's image; a
/// flip for each frame that changed something, and one for that black. The
/// pointer got to its last place, and is hidden since its session's end.
fn judge_trace(told: &[Told], copied: &[Copied]) -> Judged {
    let pointed = told.iter().filter_map(|t| match t {
        Told::Point { at, resource } => Some((*at, *resource)),
        _ => None,
    });
    let pointed: Vec<_> = pointed.collect();
    let last = pointed.iter().rfind(|(_, resource)| *resource != 0);
    let Some(&(at, pointer)) = last else {
        return Err("no pointer was ever shown".into());
    };
    let want = |place: u32, hot: u32| i64::from(place) - i64::from(hot);
    let want = (want(POINT.0, HOT.0), want(POINT.1, HOT.1));
    if at != want {
        return Err(format!("the pointer ended at {at:?}, and not at {want:?}"));
    }
    if pointed.last().is_some_and(|(_, resource)| *resource != 0) {
        return Err("the pointer outlived its session".into());
    }
    let console = mirror(told)?;
    let count = |is: &dyn Fn(&Told) -> bool| told.iter().filter(|t| is(t)).count() as u64;
    let rectangles: u64 = copied.iter().map(|c| c.rectangles).sum();
    let shown = copied.iter().filter(|c| c.rectangles > 0).count() as u64;
    for (what, is, want) in [
        (
            "copies for the screen",
            count(&|t| matches!(t, Told::Copy(r) if *r != pointer && *r != console)),
            rectangles + 1,
        ),
        (
            "copies for the pointer",
            count(&|t| *t == Told::Copy(pointer)),
            1,
        ),
        (
            "flips",
            count(&|t| matches!(t, Told::Show(r) if *r != 0 && *r != console)),
            shown + 1,
        ),
        ("runs", count(&|t| *t == Told::Edid), 1),
    ] {
        if is != want {
            return Err(format!("the trace has {is} {what}, and not {want}"));
        }
    }
    Ok(())
}

/// The run `gpu-draw`.
pub fn the_frames(run: &Path, seen: &str) -> Judged {
    let copied = copied(seen)?;
    judge_copies(&copied)?;
    judge_trace(&read_trace(run)?, &copied)?;
    let frames = picture(run, "frames")?;
    shows(&frames, "the last of the frames", FIRST, |x, y| {
        look::after(FRAMES.len(), x, y)
    })?;
    shows(&picture(run, "black")?, "the new mode", SECOND, |_, _| {
        [0; 3]
    })?;
    let large = picture(run, "large")?;
    shows(&large, "the large frame", SECOND, |x, y| {
        look::pixel(LARGE, x, y)
    })
}

/// The run `gpu-no-iommu`: the same, and each page of the first buffer was a piece
/// of its own, or nearly.
pub fn in_pieces(run: &Path, seen: &str) -> Judged {
    let of = |l: &str| -> Option<(u64, u64)> {
        let (_, l) = l.split_once("virtio-gpu: a buffer of ")?;
        let mut words = l.split(' ').filter_map(|w| w.parse().ok());
        words.next().zip(words.next())
    };
    match seen.lines().find_map(of) {
        Some((pages, pieces)) if pieces > pages / 2 => the_frames(run, seen),
        other => Err(format!("the first buffer's pages and pieces: {other:?}")),
    }
}

/// The run `gpu-none`: the firmware's screen has the client's frame.
pub fn the_other_drivers(p: &Ppm) -> Judged {
    shows(p, "the other driver's frame", FIRST, |x, y| {
        look::pixel(LARGE, x, y)
    })
}

/// The picture is a whole frame of one color, and none that was overwritten.
fn is_plain(p: &Ppm, what: &str, of: &[u32]) -> Judged {
    let first = p.row(0)[0];
    match of.iter().find(|n| look::plain(**n) == first) {
        Some(n) => shows(p, what, FIRST, |_, _| look::plain(*n)),
        None if first == look::POISON => Err(format!("{what}: it shows what was taken away")),
        None => Err(format!("{what}: it is {first:02x?}, and not of {of:?}")),
    }
}

/// The run `gpu-revoke`.
pub fn the_lost(run: &Path, seen: &str) -> Judged {
    let round = seen
        .split_once("the screen shows the frame of round ")
        .and_then(|(_, rest)| rest.split_whitespace().next()?.parse().ok());
    let round: u32 = round.ok_or("no round's number")?;
    is_plain(
        &picture(run, "lost")?,
        "after the frames that were lost",
        &[round],
    )?;
    let stopped = picture(run, "stopped")?;
    is_plain(&stopped, "after the client's end", &[201, 202])?;
    shows(
        &picture(run, "next")?,
        "the next run's frame",
        FIRST,
        |x, y| look::pixel(LARGE, x, y),
    )
}

/// A frame of the client that draws without end: both bands have one color, and
/// the rest is as it ever was.
fn is_beat(p: &Ppm, what: &str) -> Judged {
    let [low, high, _] = p.row(0)[0];
    let band = look::band(u32::from_le_bytes([low, high, 0, 0]));
    let inner = BAND..FIRST.1 - BAND;
    shows(p, what, FIRST, |x, y| match inner.contains(&y) {
        true => look::pixel(LARGE, x, y),
        false => band,
    })
}

/// The run `gpu-pointer`: the arrow of Display SVG on the device's layer.
pub fn the_arrow(run: &Path) -> Judged {
    judge_arrow(&read_trace(run)?)
}

/// The places that the run's script points at, in their order, and the pixels that
/// they are: those of `screen-pointer`, and two more.
fn arrows_places() -> Vec<(i64, i64)> {
    let first = screens::POINTS.map(|(_, at)| at);
    let all = first.into_iter().chain([(250, 187), (512, 0)]);
    let corner = |(x, y): (usize, usize)| {
        let (right, down) = screens::TIP;
        (x as i64 - right as i64, y as i64 - down as i64)
    };
    all.map(corner).collect()
}

/// The arrow was at each place in this order, and nowhere else. It was hidden three
/// times: when nobody had moved it for a second, when a key went down, and at the end.
/// It may be hidden between two other places too, if the machine stood still for a
/// second there. Nothing was copied and no frame shown while it went from one place to
/// the next, from the second one to the ninth, whether it was hidden meanwhile or not.
/// No text cursor blinks there.
fn judge_arrow(told: &[Told]) -> Judged {
    let mut want: Vec<_> = arrows_places().into_iter().map(Some).collect();
    want.insert(9, None);
    want.insert(11, None);
    want.push(None);
    // How many of them were there.
    let mut met = 0;
    let mut last = None;
    let mut frames = 0;
    for t in told {
        let place = match t {
            Told::Copy(_) | Told::Show(_) => {
                frames += u32::from((2..9).contains(&met));
                continue;
            }
            Told::Point { at, resource } => (*resource != 0).then_some(*at),
            Told::Edid => continue,
        };
        // It is hidden again at the claim's end.
        if last == Some(place) {
            continue;
        }
        last = Some(place);
        if want.get(met) == Some(&place) {
            met += 1;
        } else if place.is_some() {
            return Err(format!(
                "the arrow was at {place:?} after {met} of {want:?}"
            ));
        }
    }
    if met < want.len() {
        return Err(format!("the arrow was only at the first {met} of {want:?}"));
    }
    match frames {
        0 => Ok(()),
        n => Err(format!("{n} copies and flips while the arrow moved")),
    }
}

/// The run `gpu-panic`: an arrow was there, and is hidden in the end.
pub fn no_arrow_in_the_end(run: &Path) -> Judged {
    judge_the_end(&read_trace(run)?)
}

fn judge_the_end(told: &[Told]) -> Judged {
    let points = told.iter().filter_map(|t| match t {
        Told::Point { resource, .. } => Some(*resource != 0),
        _ => None,
    });
    let shown: Vec<bool> = points.collect();
    match (shown.contains(&true), shown.last()) {
        (true, Some(false)) => Ok(()),
        (true, _) => Err("an arrow is on the report".into()),
        (false, _) => Err("no arrow was ever shown".into()),
    }
}

/// The pointer was shown, and hidden for good when its driver's run had ended.
fn hidden_for_good(told: &[Told]) -> Judged {
    let shown = |t: &Told| matches!(t, Told::Point { resource, .. } if *resource != 0);
    let hidden = |t: &Told| matches!(t, Told::Point { resource: 0, .. });
    let last = told.iter().rposition(shown);
    let last = last.ok_or("no pointer was ever shown")?;
    let ends = told[..last].iter().filter(|t| **t == Told::Edid).count();
    match (ends, told[last..].iter().any(hidden)) {
        (1, true) => Ok(()),
        (1, false) => Err("the pointer outlived its driver".into()),
        (n, _) => Err(format!("a pointer in the driver's run {n}")),
    }
}

/// The run `gpu-restart`.
pub fn the_restarts(run: &Path) -> Judged {
    for name in ["first", "second", "third"] {
        is_beat(&picture(run, name)?, name)?;
    }
    let told = read_trace(run)?;
    let runs = told.iter().filter(|t| **t == Told::Edid).count();
    if runs != 3 {
        return Err(format!("{runs} runs of the driver's, and not 3"));
    }
    hidden_for_good(&told)
}

/// The run `gpu-shutdown`: the screen has a whole frame, or is black, and the
/// pointer went with its client.
pub fn the_shutdown(run: &Path) -> Judged {
    let after = picture(run, "after")?;
    let dark = |p: &Ppm| shows(p, "the end", FIRST, |_, _| [0; 3]);
    is_plain(&after, "the end", &[201, 202]).or_else(|e| dark(&after).map_err(|_| e))?;
    hidden_for_good(&read_trace(run)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The trace of a run that is as it must be, with the firmware's part.
    fn trace() -> String {
        let mut t = String::from(
            "virtio_gpu_cmd_set_scanout id 0, res 0x1, w 800, h 600, x 0, y 0\n\
             virtio_gpu_cmd_res_xfer_toh_2d res 0x1\n\
             virtio_gpu_cmd_get_display_info \n\
             virtio_gpu_update_cursor scanout 0, x 0, y 0, update, res 0x0\n\
             virtio_gpu_cmd_get_edid scanout 0\n\
             virtio_gpu_cmd_res_xfer_toh_2d res 0x20\n\
             virtio_gpu_cmd_set_scanout id 0, res 0x20, w 1024, h 768, x 0, y 0\n\
             virtio_gpu_cmd_res_xfer_toh_2d res 0x20\n",
        );
        for (n, c) in right().iter().enumerate() {
            let resource = 1 + n % 2;
            for _ in 0..c.rectangles {
                t += &format!("virtio_gpu_cmd_res_xfer_toh_2d res 0x{resource:x}\n");
            }
            if c.rectangles > 0 {
                t += &format!(
                    "virtio_gpu_cmd_set_scanout id 0, res 0x{resource:x}, w 1024, h 768, x 0, y 0\n"
                );
            }
        }
        t + "virtio_gpu_cmd_res_xfer_toh_2d res 0x1a\n\
             virtio_gpu_update_cursor scanout 0, x -3, y -4, update, res 0x1a\n\
             virtio_gpu_update_cursor scanout 0, x 697, y 496, move, res 0x1a\n\
             virtio_gpu_update_cursor scanout 0, x 0, y 0, move, res 0x0\n\
             virtio_gpu_cmd_res_xfer_toh_2d res 0x1b\n\
             virtio_gpu_cmd_set_scanout id 0, res 0x1b, w 1280, h 1024, x 0, y 0\n"
    }

    /// What the driver says of the frames, when each copy has the least.
    fn right() -> Vec<Copied> {
        let whole = area(FRAMES[0]);
        let mut all = vec![(whole, 1), (whole + 5_000, 2)];
        let more = |n: usize| {
            // The fourth changes nothing.
            let (now, before) = (FRAMES[n], FRAMES[if n == 4 { 2 } else { n - 1 }]);
            match area(now) {
                0 => (0, 0),
                some => (some + area(before), (now.len() + before.len()) as u64),
            }
        };
        all.extend((2..FRAMES.len()).map(more));
        all.push((1_280 * 1_024, 1));
        let one = |(n, (pixels, rectangles))| Copied {
            frame: n,
            pixels,
            rectangles,
        };
        (1..).zip(all).map(one).collect()
    }

    #[test]
    fn the_right_run_passes() {
        let (told, copied) = (told(&trace()).unwrap(), right());
        assert_eq!(told[0], Told::Edid);
        assert_eq!(judge_copies(&copied), Ok(()));
        assert_eq!(judge_trace(&told, &copied), Ok(()));
        assert_eq!(hidden_for_good(&told), Ok(()));
    }

    #[test]
    fn a_line_of_the_drivers_reads() {
        let seen = "user:2: virtio-gpu: frame 7: copied 512 pixels in 3 rectangles\r\nelse\n";
        let want = Copied {
            frame: 7,
            pixels: 512,
            rectangles: 3,
        };
        assert_eq!(copied(seen), Ok(vec![want]));
        assert!(copied("virtio-gpu: frame 7: copied\n").is_err());
    }

    /// A copy of more than two frames' damage, or of less than one's, a frame
    /// that is missing or there twice.
    #[test]
    fn a_wrong_copy_is_seen() {
        let bad = |change: &dyn Fn(&mut Vec<Copied>)| {
            let mut all = right();
            change(&mut all);
            judge_copies(&all).unwrap_err()
        };
        bad(&|all| all[4].pixels += 1);
        bad(&|all| all[6].pixels = 3);
        bad(&|all| all[3].pixels = 1_024 * 768);
        bad(&|all| all[8].pixels -= 1);
        bad(&|all| {
            all.remove(5);
        });
        bad(&|all| all.insert(5, all[5]));
    }

    /// A copy, a flip or a run of the driver's too many or too few, and a pointer
    /// that ends elsewhere, is never there, or stays.
    #[test]
    fn a_wrong_trace_is_seen() {
        let bad = |from: &str, to: &str| {
            let changed = trace().replacen(from, to, 1);
            assert_ne!(changed, trace(), "{from}");
            told(&changed)
                .and_then(|t| judge_trace(&t, &right()))
                .unwrap_err()
        };
        let copy = "virtio_gpu_cmd_res_xfer_toh_2d res 0x1b\n";
        assert!(bad(copy, "").contains("copies for the screen"));
        assert!(bad(copy, &copy.repeat(2)).contains("copies for the screen"));
        let image = "virtio_gpu_cmd_res_xfer_toh_2d res 0x1a\n";
        assert!(bad(image, &image.repeat(2)).contains("copies for the pointer"));
        let flip = "virtio_gpu_cmd_set_scanout id 0, res 0x2,";
        assert!(bad(flip, "virtio_gpu_cmd_res_flush res 0x2,").contains("flips"));
        let edid = "virtio_gpu_cmd_get_edid scanout 0\n";
        assert!(bad(edid, &edid.repeat(2)).contains("runs"));
        assert!(bad(edid, "").contains("nothing of the driver's"));
        // The kernel's console: shown before it is copied, twice, or never.
        let console = "virtio_gpu_cmd_res_xfer_toh_2d res 0x20\n";
        assert!(bad(console, "").contains("copied first"));
        let shown = "virtio_gpu_cmd_set_scanout id 0, res 0x20, w 1024, h 768, x 0, y 0\n";
        assert!(bad(shown, &shown.repeat(2)).contains("shown 2 times"));
        assert!(bad(shown, "").contains("times, and copied"));
        assert!(bad("x 697", "x 698").contains("ended at"));
        assert!(bad("move, res 0x0", "move, res 0x1a").contains("ended at (0, 0)"));
        let gone = "virtio_gpu_update_cursor scanout 0, x 0, y 0, move, res 0x0\n";
        assert!(bad(gone, "").contains("outlived"));
        assert!(bad("res 0x1b, w", "res what, w").contains("has the line"));
    }

    /// The arrow's places in the trace, with what a machine that stood still may add,
    /// and what no machine may.
    #[test]
    fn an_arrow_that_draws_or_strays_is_seen() {
        let on = |at| Told::Point { at, resource: 7 };
        let off = Told::Point {
            at: (0, 0),
            resource: 0,
        };
        let frame = [Told::Copy(1), Told::Show(1)];
        let places = arrows_places();
        // Hidden after the ninth and the tenth, and at the end twice. Frames may come
        // with the first, and behind the ninth, where a key goes down.
        let mut right = vec![Told::Edid, off];
        for (n, at) in places.iter().enumerate() {
            if matches!(n, 0 | 9 | 10) {
                right.extend(frame);
            }
            right.push(on(*at));
            if n >= 8 {
                right.push(off);
            }
        }
        right.push(off);
        assert_eq!(judge_arrow(&right), Ok(()));
        let place = |n: usize| right.iter().position(|t| *t == on(places[n])).unwrap();
        let changed = |change: &dyn Fn(&mut Vec<Told>)| {
            let mut all = right.clone();
            change(&mut all);
            judge_arrow(&all)
        };

        // It stood still for a second after the fourth. That changes no picture either.
        let after = place(3) + 1;
        assert_eq!(changed(&|all| all.insert(after, off)), Ok(()));
        let still = [&[off][..], &frame].concat();
        let drawn = |all: &mut Vec<Told>| {
            all.splice(after..after, still.iter().copied());
        };
        assert!(changed(&drawn).unwrap_err().contains("2 copies"));

        // A frame with a movement, one that was hidden too seldom, one that is left out,
        // one too many, two in the wrong order.
        let bad = |change: &dyn Fn(&mut Vec<Told>)| changed(change).unwrap_err();
        for n in 1..8 {
            let one = bad(&|all| all.insert(place(n) + 1, Told::Copy(1)));
            assert!(one.contains("1 copies"), "{n}: {one}");
        }
        for n in [8, 9] {
            bad(&|all| {
                all.remove(place(n) + 1);
            });
        }
        bad(&|all| all.truncate(all.len() - 2));
        for n in 0..places.len() {
            bad(&|all| {
                all.remove(place(n));
            });
        }
        bad(&|all| all.insert(place(4), on((3, 3))));
        bad(&|all| all.swap(place(5), place(6)));
        bad(&|all| drop(all.splice(after..after, [off, on(places[2])])));
    }

    /// The pointer of a driver's run must be hidden, by it or by the next one, and
    /// never come back.
    #[test]
    fn a_pointer_that_stays_is_seen() {
        let (edid, resource) = (Told::Edid, 7);
        let at = (1, 1);
        let (on, off) = (
            Told::Point { at, resource },
            Told::Point { at, resource: 0 },
        );
        assert_eq!(hidden_for_good(&[edid, on, off, edid, off, edid]), Ok(()));
        for bad in [
            &[edid, on, edid][..],
            &[edid, on, off, edid, on, off],
            &[edid, off],
        ] {
            assert!(hidden_for_good(bad).is_err(), "{bad:?}");
        }
        assert_eq!(judge_the_end(&[edid, on, off]), Ok(()));
        for bad in [&[edid, on, off, on][..], &[edid, off]] {
            assert!(judge_the_end(bad).is_err(), "{bad:?}");
        }
    }

    /// A picture of the first size, whose pixels `color` says.
    fn made(color: impl Fn(u32, u32) -> Rgb) -> Ppm {
        let (width, height) = FIRST;
        let mut file = format!("P6\n{width} {height}\n255\n").into_bytes();
        let all = (0..height).flat_map(|y| (0..width).map(move |x| (x, y)));
        file.extend(all.flat_map(|(x, y)| color(x, y)));
        Ppm::parse(&file).expect("a picture")
    }

    /// A frame of which one part is the one before, and one that was overwritten.
    #[test]
    fn half_a_frame_is_seen() {
        let half = |old: Rgb, new: Rgb| made(move |_, y| if y < 400 { new } else { old });
        let [one, other] = [201, 202].map(look::plain);
        assert_eq!(is_plain(&half(one, one), "", &[201, 202]), Ok(()));
        assert!(is_plain(&half(one, other), "", &[201, 202]).is_err());
        assert!(is_plain(&half(one, one), "", &[7]).is_err());
        let poison = is_plain(&half(look::POISON, look::POISON), "", &[7]);
        assert!(poison.unwrap_err().contains("what was taken away"));

        let beat = |top: u32, bottom: u32| {
            made(move |x, y| match y {
                0..BAND => look::band(top),
                y if y >= FIRST.1 - BAND => look::band(bottom),
                _ => look::pixel(LARGE, x, y),
            })
        };
        assert_eq!(is_beat(&beat(300, 300), ""), Ok(()));
        assert!(is_beat(&beat(300, 299), "").is_err());
        assert_eq!(
            the_other_drivers(&made(|x, y| look::pixel(LARGE, x, y))),
            Ok(())
        );
        assert!(the_other_drivers(&beat(1, 1)).is_err());
    }

    /// No two frames have one color anywhere, so a picture shows which frame each
    /// of its pixels is of.
    #[test]
    fn the_frames_differ_everywhere() {
        for (x, y) in [(0, 0), (1_023, 767), (512, 33)] {
            let mut all: Vec<Rgb> = (1..=FRAMES.len() as u32)
                .chain([LARGE])
                .map(|n| look::pixel(n, x, y))
                .collect();
            all.sort_unstable();
            all.dedup();
            assert_eq!(all.len(), FRAMES.len() + 1);
        }
    }
}
