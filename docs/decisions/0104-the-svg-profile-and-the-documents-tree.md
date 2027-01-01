<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0104. The SVG profile, the document's tree and how it is drawn

- **Status:** Accepted
- **Date:** 2026-12-24, updated 2026-12-31

## Context

[0010](0010-svg-core-primitive.md) makes SVG the way everything on the screen is described. It leaves open which part of SVG 2 that is (rule 2), how large a client's document may be (rule 11), and how a change redraws only what changed (rule 6). The [design backlog's D100](../design/design-backlog.md#m6-a-console-you-can-log-in-to) asks for the profile, the renderer and the text stack.

The renderer is settled: ASPIS's own, in whole numbers ([0010](0010-svg-core-primitive.md), rule 10). It is `crates/raster`. On top of it, C44a has built `crates/svg` (`aspis-svg`): one document as a tree of elements, which a client changes with operations. This record writes down what those two do, and what is still owed.

Three things shaped it:

- **A client isn't trusted.** One document must not use up the display's memory or time.
- **The display must stay responsive.** A dear picture must not hold up a click, so a drawing has to stop and go on.
- **A repair is easy to get wrong.** A picture that is mended piece by piece must be the one that is drawn from nothing. With whole numbers that can be tested exactly.

**Everything here is Claude's default,** and Claude drafted this record. That ASPIS has a renderer of its own is the project owner's answer of 2026-12-24. They accepted the record on 2026-12-31.

**What is built.** Rules 1 to 13 and 16, but for what they say is to come. A boot test draws a test picture with them on QEMU's screen (rule 14). Display SVG keeps every client's document with them ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md)), and draws in other boot tests. **No production image has them,** since that program (C45) isn't in one yet.

## Decision

### The profile

1. **What is in the profile follows SVG 2, or it isn't in it.** Something added later never changes how an older picture looks. One element is ASPIS's own, `surface` (rule 4).

2. **The profile so far:**

   | Group | What |
   |---|---|
   | Structure | `svg` as the root, with `width`, `height` and `viewBox`; `g`, `title`, `desc` |
   | Shapes | `rect` with `rx` and `ry`, `circle`, `ellipse`, `line`, `polyline`, `polygon`, `path` |
   | Text | `text` and `tspan`, with one `x` and one `y` each, `dx`, `dy`, `text-anchor` |
   | Paint | `fill` and `stroke` with one color, `none` or `currentColor`; `fill-opacity`, `stroke-opacity`, `fill-rule`, `color` |
   | Stroke | `stroke-width`, on `rect`, unless its corners have two unlike radii, and on lines that are level or upright |
   | Font | `font-family`, with up to 4 names and then `monospace` or `sans-serif`; `font-size`; `font-weight` from 1 to 1000. `console` is ASPIS's own generic family, for text that comes from the kernel's console (rule 16) |
   | Place and visibility | `transform` with all of SVG 2's functions, `display`, `visibility`, `id`, `class` |
   | White space | `white-space`: `normal` and `pre`. A tab and the end of a line are one space in both, since there is no layout of lines |

   - `viewBox` is fitted as SVG does it when nothing is said (`xMidYMid meet`). There is no `preserveAspectRatio` yet.
   - **A path has the commands move, line, quadratic and cubic curve, arc and close, with absolute places.** SVG's others can be turned into these, and a reader of path text does so.
   - An element's own text comes before its children. A reader turns mixed text into `tspan`s.

3. **Style sheets are records and not text.** A rule names an element's kind, an `id` and up to 16 classes, each as it likes, and sets properties of the groups paint, stroke, font, visibility and white space. Order and precedence are CSS's: a rule goes before an attribute, and an attribute before what the parent hands on. There are no combinators, no pseudo-classes, no `@` rules and no `!important`. A client replaces the whole sheet at once.

4. **A surface can stand anywhere among the root document's elements.** The element `surface` shows another client's picture. The document doesn't draw it: it asks its caller to, at the element's place in the order. So a menu can lie over a window. Only a document that was made as a root has such elements.

5. **What isn't in the profile is refused with a typed error.** That includes a stroke that can't be drawn yet, and a shape that reaches past the numbers of rule 6. Nothing is left out in silence.

### Numbers

6. **All numbers are whole.** The kinds of number, and how each is rounded:

   | What | Kind | |
   |---|---|---|
   | A place, a length, an angle in degrees | `i32`, in 1/4096 | It reaches 524,287 either way |
   | A factor of a transform | `i32`, in 1/65536 | Its two shifts are places |
   | A place on the screen | in 1/256 of a pixel | |
   | A color; an opacity | 8 bits for each part and for alpha; 16 bits, in 1/65535 | |

   - **Rounding is to the nearest, and up from halfway:** `floor(x + 1/2)`. Transforms are joined from the root down, once for each element, so that errors don't add up over changes.
   - A curve becomes 1 to 256 lines, at most 1/64 of a pixel from it.
   - A pixel's cover, its color's alpha and the opacity become one number `t` from 0 to 255, rounded once. The pixel is then `(from * (255 - t) + to * t) / 255`, cut off. That is the kernel console's formula, so the same letter has the same pixels.
   - A fill rule sees the sum of area times winding number in a pixel. That is exact where one strand of a path goes through the pixel. Where more than one does, their covers add up or cancel, so parts that overlap have to be joined into one outline first, or their edges are too heavy.
   - A letter whose place on its line is past the numbers isn't drawn, and neither are those after it.
   - Below everything is opaque black.

   **So a picture has one right result, on every machine.** A test compares checksums.

### Changes and limits

7. **A client changes its document with operations:** create, set and unset an attribute, set text, insert, remove, replace the style sheet, and replace the lists of font families. An element has a 32-bit number that the client chose, and 0 is the root. Classes and `id`s are numbers too, which the client keeps for its names. The operations have their types in the IDL, in `aspis.surface/1` ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 6). There a transform has at most 32 functions, and a rule at most 14 settings, one for each attribute that a rule can set. The interface has no form for a rule that sets anything else.

8. **A batch is done as a whole or not at all.** A refusal says which operation it was, by its place, and what was wrong. The place is the operation's number, or, where the batch came as octets, the octet where it begins. A batch is prepared first, with its price in memory and in work. Then the caller keeps it or takes it back.

9. **Each document has limits, which are counted before memory is taken:**

   | What | Most |
   |---|---|
   | Elements | 8,192 |
   | Depth | 32 |
   | Pieces of a path | 16,384 in one, 65,536 in a document. An arc counts as four |
   | Text | 4 KiB in one element, 1 MiB in a document |
   | Rules of the style sheet | 256 |
   | Lists of font families | 16, each with up to 4 names of up to 64 octets |
   | Faces | 16. A face is a list of families with a size, a weight and a scale that text is seen in |
   | Elements times rules | 262,144. So a full document has 32 rules, and one with 256 rules 1,024 elements |
   | Elements that one batch takes along to a deeper level | 262,144, counted at each move |
   | **Work to draw the document from nothing** | 8,192 units (rule 10) |

   - How many octets a document may take is the caller's to say. The document counts what the heap really gives, or a little more.
   - **What a batch takes doesn't follow from its length.** One operation on the root can have every style worked out again, which holds each element to each rule, or every letter counted again. Nothing stops that on the way, so it is why elements times rules has a limit. Measured on the development machine at that limit: 1.5 to 2.1 ms, as long again to take the batch back, and 23 ms in QEMU. Another font size for 1 MiB of text takes some 2 ms on the machine itself. Each batch tells its steps, and the document those of refused ones too, so that its caller can charge a client for them.
   - A screen can change its size, and that may bring a document over the limit of work. Then only a batch that makes it dearer is refused, so a client can always get out.
   - The limits on filters, pictures and layers inside each other ([0010](0010-svg-core-primitive.md), rule 11) come with those.

10. **Work is counted, and isn't time.** A unit is 256 steps of the renderer, with a weight for each kind of pixel, edge and letter, and for each octet of text that is read, though it be a space that nobody sees. It is the same on every machine, so that a test is too. All weights are in `crates/svg/src/work.rs`, and what is estimated is never less than what the drawing takes.
    - **A path's price goes by how much its curves bend,** and a letter's by what its picture takes. Each picture of a letter is paid for once in a drawing, and each copy of it every time, whether or not a cache had it. A document whose letters have more than 1 MiB of pictures pays for each every time.

### Drawing

11. **Only what changed is drawn again.** The document keeps the damage as at most 16 rectangles, which is what `aspis.display` takes for one frame ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), Consequences). When there are more, the two whose union wastes least become one. A repair starts at the topmost plain rectangle that hides all below it, or at a surface that does.
    - **Pixels that only moved are moved, not drawn.** From its own changes, and never from pixels, the document finds one rectangle whose pixels are what others were in the picture that was drawn last, a number of whole pixels away. It knows both ways in which text scrolls: a group whose transform changes, and rows that each get the text of another one. Letters are compared, all of them.
    - **Everything in doubt is drawn:** what changed in another way, came or went, and what stays where it is while text goes by below or above it. Only a plain ground that covers both places isn't.
    - The caller makes the move, since only it has the last picture. One that doesn't ask gets damage that draws all, as before. One move waits at a time. A later one is joined to it, or the damage takes its place.
    - A move is taken if it and what is drawn after it are at most two thirds of the work to draw all. The search is counted in the batch's steps, has a bound, and takes no memory. It isn't begun if what changed is less work than the search.
    - **Each element has 32 octets more for this,** 312 and not 280 beside its text and its lists, for what became of its pixels and where they were. So a client's 2 MiB ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 7) hold some 6,700 elements at the most, and not 7,500. A full pad has 40 to 500.

12. **A drawing stops at a budget and goes on where it stopped.**
    - It passes its budget by at most one piece of 2,048 units, and nearly always by one unit.
    - While it isn't done, its picture must not be shown.
    - A change begins it again. **So whoever draws holds back a document's changes until its drawing is done,** which is after a bounded number of calls. Else a document that changes for every frame might never be whole.
    - However many rectangles there are, the whole of it takes at most two and a half times the document's work.
    - It takes no memory that grows: some 1.5 MB, taken once for all documents of a program.
    - **A picture that was repaired is the one that is drawn from nothing, octet for octet,** wherever the drawing stopped.

13. **What is at a place** is the topmost element that covers half of that pixel or more. A text and a surface count with their whole box. A color that lets everything through counts, and `none` doesn't. For a surface the answer also has the place inside it.

### Speed

14. **The goal is a whole screen from nothing in under 0.1 s of processor time,** on QEMU on the development machine, at 1024 × 768. Measured on 2026-12-30 in the boot test `display-tree`, for a test picture with two windows of text and a pointer, which is drawn without moving pixels (rule 11). Each number is the middle one of 15, over four boots, and a letter's is a mean of 200:

    | What | Processor time |
    |---|---|
    | The screen from nothing | 1.9 to 2.7 ms |
    | The copy of all its pixels into the shared buffer | 0.4 to 0.6 ms |
    | One typed letter: the change, the drawing and the copy | 0.012 to 0.019 ms |
    | A moved window | 1.2 to 1.6 ms, and 0.1 to 0.4 ms for the copy |
    | A text that scrolled by one line | 0.6 to 0.9 ms, and 0.1 to 0.3 ms for the copy |
    | One unit of work | 0.004 to 0.012 ms |

    **The drawing meets the goal, and so does the way to the glass.** Through Display SVG, whose thread that draws has 35% of a core, a whole screen is shown 6 ms after the change that made it, and at worst after 7, `bootfb`'s copy included. That took 7 ms of processor time, all the threads together. Before `aspis-rt` had copies of its own (`crates/rt/src/copy.rs`) it was 49 and 74 ms, and 14 of processor time. `bootfb` has 30% of a core in that test. No other machine was measured. The boots log these numbers and no test judges them.

### What is still owed

15. **These are not settled, and each comes with an edit of this record:**
    - **Shaping:** combined accents, text that runs from right to left, and scripts whose letters join ([0109](0109-fonts-are-bound-late.md), proposed). And `font-style`.
    - **All other strokes** (its fourth step), with joins, caps and dashes; gradients, and `clipPath` and `opacity` on a group.
    - **Reading and writing files** (its fifth step): XML, and the text forms of CSS, paths and colors, with `style`, `defs` and `use`. An element that a file has and the profile doesn't is then left out, and the reader says so.
    - **The rest of [0010](0010-svg-core-primitive.md), rules 1 to 4 and 11** (C44b): pictures, patterns, masks, blending and filters; documents as objects; the isolated decoders of XML and images; and the render service.
    - **A choice of the letters' size** ([0106](0106-dm-pads-and-keys.md), rule 1, and [0109](0109-fonts-are-bound-late.md), rule 14, proposed). A person gets it before the first production release, ASPIS SR 1.0 (the project owner, 2026-12-31). All sizes follow one setting already, which so far only a test build takes.
    - **A screen of 5120 × 2880,** which production is to have ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), Consequences). Nobody has looked yet at whether the limits of rule 9 are enough for it.

### Text

16. **Letters come from fonts that are read while the system runs** (C44a, its third step; [0109](0109-fonts-are-bound-late.md), proposed). `crates/svg` holds no font and reads none. It asks whoever has the letters, through the traits `Letters` and `Glyphs`.
    - **The size on the screen is `font-size` times the transform's scale.** Letters that stand upright and are scaled the same both ways are copied from pictures at 4 to 64 pixels. All others, turned, skewed, smaller or larger, are filled as paths.
    - **A letter may come late.** It is drawn as nothing until then. When letters come, or the fonts change, the document asks again for the runs that it concerns, and repairs what differs. The picture is then the one that is drawn from nothing with those letters.
    - **The family `console` is the exception:** the kernel's own letters at the nearest of their three sizes, upright and unscaled whatever the transform. So the kernel's text looks as the kernel drew it.
    - One character is one letter, and its width is the font's. A character that no font has is drawn as U+FFFD, and so are the controls of writing direction, so that a text can't be made to look like another.

## Consequences

- Display SVG can hold one document for each surface and share its time between them by counting work. In Display SVG a unit takes 5 to 9 microseconds of processor time in QEMU, so a budget of 8,000 units is some 40 to 70 ms there. It took 11 to 14 when the budgets were last looked at, and they stayed as they were ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 8).
- **Display SVG charges clients for changes too,** and not only for drawing: by a batch's steps, those of refused batches included, 128 to a unit ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 8). At 125 batches a second, the dearest ones that are kept take a quarter of a second of processor time in each second on the development machine, and more than a whole core in QEMU.
- A caller that keeps a document's memory within a limit has to give a batch more room than that while it is prepared, since the way back is there too. A document that is full can still be made smaller only with that room.
- A client that sends a path which crosses itself gets edges that are too heavy there. Nobody else is hurt by it.
- Two shapes that share an edge and are drawn one after the other let a little of the background through on that edge, as in every renderer that smooths edges. Windows should end on whole pixels.
- The renderer and its strokes are ASPIS's to write and maintain. resvg judges shapes in host tests, and never reaches an image.
- The fuzz targets `raster-path` and `svg-operations` hold rules 5 to 13 against slow models that share no code with the library. Both still owe their hour of processor time and their coverage review ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5).
- **Two faces of one text aren't free.** A document that shows a text in a seventeenth face is refused, with `faces` as the limit that it names.
- A change of the letters or of a weight changes checksums or budgets, and has to look at the picture first.

## References

- [SVG 2](https://www.w3.org/TR/SVG2/), a Candidate Recommendation Snapshot of 2026-10-06, not yet a Recommendation
- [0010. SVG as a core primitive](0010-svg-core-primitive.md); [0034. Noto fonts under the OFL](0034-noto-fonts-under-ofl.md); [0109. Fonts are bound late](0109-fonts-are-bound-late.md), proposed; [0068. The fuzzing gate](0068-the-fuzzing-and-differential-testing-gate.md); [0080. The display driver interface](0080-the-display-driver-interface-and-the-console-handoff.md)
- [Design backlog, D100](../design/design-backlog.md#m6-a-console-you-can-log-in-to)
