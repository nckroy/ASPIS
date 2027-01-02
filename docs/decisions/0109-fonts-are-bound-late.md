<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0109. Fonts are bound late: read while the system runs, and loaded by people

- **Status:** Accepted
- **Date:** 2026-12-31, updated 2027-01-02

## Context

Text in windows needs fonts ([0010](0010-svg-core-primitive.md), rule 5). Until now the letters there were the kernel console's: pictures in three sizes, made when the system is built ([0034](0034-noto-fonts-under-ofl.md), rule 4). They were a stand-in until the text stack came ([0104](0104-the-svg-profile-and-the-documents-tree.md)). A plan for that stack turned fonts into tables of outlines at build time, as the kernel's atlases are made.

**The project owner refused that on 2026-12-31, and set a requirement:** "In order to enable dynamic fonts, the system MUST late-bind them (read them at load time, NOT at build time). It can read and cache them. Make a utility to load new fonts, if necessary."

**Rule 1 is that requirement. Everything else here is Claude's default,** and open to change: every limit, every name, who may do what, and how it looks. Claude drafted this record, and the project owner accepted it on 2027-01-01.

Four things shaped it:

- **A font file is hostile input.** It is a large format with programs in it, and font readers have a long history of faults. [0010](0010-svg-core-primitive.md), rule 11 wants it read by a server without the display's authority.
- **The screen must not wait for it.** The login, the lock and the pad for passphrases have to work while fonts are being read, when the reader has ended, and without any font.
- **Fonts come and go while documents are open.** What is on the screen must then be what it would be if the fonts had been there from the start.
- **ASPIS has no files with contents yet,** and no way for a file to come from outside. So a new font needs a way in.

**What is built** (C44a's third step, and C44b as far as fonts need it): all of the rules below, in test images alone. No production image has windows yet, nor this service, nor a font for windows. The logic is in `crates/fonts` (the service), `crates/font-info` (what goes between it and whoever draws) and `crates/text` (the letters for documents). The program is `programs/font-service`. A person can try it with `cargo xtask run --window --login` ([Using ASPIS](../guide/using-aspis.md#try-a-font-of-your-own-first)).

**Terms.** A *family* is what CSS calls so, such as Noto Sans Mono. A *face* is one weight and slant of it, and one file. To *load* a font means that a person gives it to a node, which keeps it.

## Decision

### The requirement

1. **No font for windows is bound when the system is built.** *The project owner's.* No outline, width, name table or picture of such a font is compiled into a program or made by a build tool. Font files are read while the system runs. What was read may be cached.
   - **Three things are still in the code, and the project owner allowed all three on 2027-01-01.** The next three points have them.
   - **The kernel's own letters** ([0009](0009-text-as-graphics-console.md), rule 3; [0034](0034-noto-fonts-under-ofl.md), rules 3 and 4). The console draws before any program runs, and after a panic, so it keeps its atlases. Display SVG has them too, for the kernel's text that it imports and as a stand-in until the first font is there. It also writes its own sentence with them when the window system has stopped, which is Claude's reading of the exception.
   - **Names, which are no font data:** those of the four files that ship, and of the families that `monospace`, `sans-serif` and the fallbacks stand for.
   - **One guessed width,** `STAND_IN` in `crates/svg/src/limits.rs`: before there is a font, letters that stand in are 3/5 of their size wide, as most fonts for windows are, Noto Sans Mono among them. Display SVG and dm both take it from there. It only keeps windows from moving when the system's font comes. Once a font is there its own width counts, and no letter of a font is ever brought to this one.

### The service

2. **One program reads fonts, the font service.** It has no grant on the display, the namespace or keys. Whoever draws reads no font file.

   ```mermaid
   flowchart LR
     I["Initial image: the font files that ship"] --> F["Font service"]
     D["Font disk, read only"] --> F
     S["Object store: loaded fonts"] <--> F
     F -- "outlines and widths" --> X["Display SVG: checks, pictures, caches"]
     X --> W["Windows"]
     C["Shell commands"] --> N["Node manager, asks the policy"]
     N -- "load, take away, choose" --> F
   ```

   - It serves `aspis.font/1`, number `0x023a` ([0070](0070-the-object-id-format.md), rule 5), which is `[local]` and unpublished. The group `read` is for whoever draws, and `change` for the node manager alone.
   - It answers on one thread, and checks files on another. So a dear file holds up no answer.
   - Each thread has 1 ms of 20 on core 0. It starts early in the boot order, and a node with fewer than four cores leaves it out, as it does Display SVG.
   - **The reader is ASPIS's own,** without unsafe code and without a dependency: TrueType and CFF (Compact Font Format) outlines, and the two common forms of the table of characters. `skrifa` was read and would have done. It brings more than 100,000 lines with its packages, some of which have unsafe code, and lets one letter of a CFF font take a million steps. Ours counts every step and says why it refuses. Host tests hold all 10,739 letters of the files that ship to `ttf-parser`, a reader that no image has.

3. **Every font file is hostile, those that ship too.** A font is used only after a check of every letter that a character has.

   | What | Most |
   |---|---|
   | A file | 4 MiB, 64 tables, one face |
   | A letter | 4,096 points, 64 parts, 6 levels of parts, 65,536 steps |
   | The check of a whole file | 2^26 steps |
   | How far a letter reaches, and how wide it is | 4 ems |
   | A family's name | 64 octets, without control characters |
   | Loaded fonts | 16, with 16 MiB together |

   - **Refused, each with a sentence of its own:** collections (`.ttc`), web fonts, Type 1, CFF2, fonts of pictures or colors alone, and a font with a letter past a limit. A variable font is used at its default place. Instructions for a screen's grid (hints) are passed over.
   - **A file that ends the service isn't read for ever.** A note on a page that outlives the runs names the file that is being checked. The next run refuses it. The run after that tries once more, since somebody may just have ended the service in the check. If that run ends in it too, the file is refused until the machine starts again. It is the same for a file that a person loads.

4. **The service hands out outlines, and no pictures.** They go in blocks of 32 characters, in the font's own units.

   | Letters of | A cell | Its picture, without the empty edges | Making it, once |
   |---|---|---|---|
   | 10 pixels | 6 × 13 | 40 octets | 1.3 µs |
   | 15 pixels | 9 × 19 | 78 octets | 1.6 µs |
   | 20 pixels | 12 × 25 | 133 octets | 1.8 µs |
   | 30 pixels | 18 × 38 | 281 octets | 2.5 µs |
   | 60 pixels | 36 × 76 | 1,061 octets | 4.5 µs |

   These are means over printable ASCII of Noto Sans Mono, on the development Mac. **An outline has some 140 octets, for all sizes together.** So one answer serves every size, a page in a new size asks nobody, and no picture of a wrong size can come. `aspis-raster` makes the picture in whole numbers, so it is the same on every machine ([0010](0010-svg-core-primitive.md), rule 10).

   - **Blocks say little of what is typed.** The service learns that somebody uses a block, and not which letter. Printable ASCII is fetched with each new list of fonts, before anybody types. It goes before all other wishes, and has places of its own in the caches, so nobody can keep it from coming.

5. **Display SVG trusts no answer.** It holds each block to limits of its own, and draws a letter that isn't sound, or that would take too long, as an empty box. A list of fonts that makes no sense changes nothing. Fonts are known by their files' digests, so one is recognized after the service started again and numbered them anew.

### What is on the screen

6. **Nobody waits for a letter.** A thread of Display SVG's own alone calls the service, with 1 ms of 20 on core 3. The thread that draws leaves it wishes and goes on. The one that takes keys knows nothing of it.
   - **Before the first font is there,** and on a node without any, text has the console's letters, each in the middle of the cell that the real one will have. So nothing moves when the font comes.
   - **A letter that is on its way is drawn as nothing,** and its place is repaired when it comes. If the service can't be reached, the letter is U+FFFD after about 4 seconds, and is asked for again later.
   - **If the service ends, all letters that were fetched stay.** An empty list of fonts from a service that is still checking never takes them away.
   - No letter of a passphrase is ever in a document, which has dots or nothing. So none reaches the service or the caches.

7. **A document names fonts as CSS does:** up to 4 families in order, and then `monospace` or `sans-serif`; a size; and a weight from 1 to 1000. `console` is ASPIS's own, for the kernel's text.
   - **The match is CSS's,** by weight and slant ([CSS Fonts Module Level 4](https://www.w3.org/TR/css-fonts-4/), section 5.2), among the fonts that are there at that moment. Each letter comes from the first font of the list that has it, then from the generic family, then from Noto Sans Math and Noto Sans Symbols. What no font has is U+FFFD.
   - **When fonts change, documents are measured and drawn again,** and the picture is the one that would be there if the fonts had always been so. Surfaces hear `fonts_changed` when what they were told of widths may not hold any more.
   - A document has at most 16 lists of families and 16 faces. So a client can't fill the cache with one text in a hundred sizes.
   - **Any program with a surface can find out which fonts a node has,** by measuring a text. Everybody may list them anyway (rule 13).

8. **A monospaced font has cells of whole pixels:** as wide as the font says, rounded, and 19/15 of the size high. Letters stand on whole pixels. A letter from another font is fitted into the cell. Box-drawing characters and blocks are stretched to it, so that lines meet.
   - At 4 to 64 pixels, upright and in a scale that is the same both ways, letters are copied from kept pictures. All others are filled as paths.
   - **A letter has the same pixels wherever and whenever it is drawn.** The caches never change a picture or the count of its work.

9. **Coverage is blended as it is,** without heavier stems and without a curve for the eye. Pictures of both were compared, at one to one and as a screen with twice the pixels shows them. Blending as light makes black letters on a pale ground much thinner, and half way there still does. Heavier stems and a mild curve change little. One constant changes it, `HEAVIER` in `crates/text/src/limits.rs`. **How it looks is for the project owner to judge.**

10. **The caches have limits:** 4 MiB of outlines and 4 MiB of pictures in Display SVG. A full cache makes room at most every 10 seconds, and drops what no document has. Until then new letters are U+FFFD, and what is on the screen stays.

### Fonts that ship, and fonts that people load

11. **The fonts that ship are files of the initial image,** unchanged, as entries of the kind data ([0037](0037-initial-image-format-and-contents.md), rule 3): Noto Sans Mono in regular and bold, Noto Sans Math and Noto Sans Symbols, 1,579,092 octets together. The build holds them to the pinned digests ([0034](0034-noto-fonts-under-ofl.md), rule 1), and does nothing else with them.
    - **The service gets the whole image to read,** by the boot manifest's resource `image_data`, and not its entries alone ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5). The kernel can't make an object that is a part of another one and never changes, and a copy would take another 1.6 MB. The image holds no secret.
    - Nobody can take these fonts away, nor load a font with the name of one of their families, in any weight or slant. Otherwise one person could have everybody's windows, and the pad for passphrases, show other letters under the system's own name: a text asks for a weight and gets the nearest one. A font that was stored before such a name shipped is kept and not used.
    - `sans-serif` is Noto Sans Mono too, until a proportional font ships. Somebody can load one.

12. **A loaded font is an object of the node's store,** of the class `font`, `0x0010` ([0070](0070-the-object-id-format.md), rule 3). Its octets are the file. Its digest, its family, the file's name, and who loaded it and when are attributes.
    - **It is there whole or not at all.** A file is read whole, held to its digest and checked before the store hears of it. One commit then has the new object, and the end of the one that it replaces. Only after that is it used.
    - **The store is right, and not what the service remembers.** At its start, and when the answer to a commit was lost, it looks all its objects up again, and checks each font anew. What was never committed is cleared away.
    - A font replaces the loaded one of the same family, weight and slant.
    - A stored font that is damaged, or that the disk can't read, isn't used. It is counted and named in the log, and nobody erases it but a person. All others can be used, loaded, taken away and chosen as if it weren't there.
    - It has no name in the namespace. `lfont` lists it.

13. **Who may do what is decided by policy,** as all of an administrator's work on a node. A command asks the node manager, which asks the policy decision point and then the font service ([0107](0107-the-node-manager.md)). **Everybody may list** the fonts and the files that can be loaded. **Administrators** load, take away and choose ([0092](0092-the-node-pdp-and-the-policy-service.md), rule 11).
    - A change is a task with a number, and there is one at a time. Whoever asked for it asks how it goes. If the answer is lost, the person hears that nobody knows, and where to look.
    - A realm that was founded before this has the older policies, and nothing brings it newer ones yet. The command that starts such a trial realm says so.
    - **A font's license is the matter of whoever loads it.** ASPIS ships only what [0034](0034-noto-fonts-under-ofl.md) allows.

14. **All windows use one font, for the whole node,** the login pad's too. An administrator chooses it. Pads count in cells. So the faces that they would take, the nearest to 400 and to 700, have to be monospaced, as wide as each other, and to have all of printable ASCII. Any other family is refused with a sentence that says so, and documents can still name it. What other faces it has doesn't matter.
    - If a later change ends that, windows have Noto Sans Mono until the family fits again.
    - The choice is an object of its own, and stays when that font goes. Windows then have Noto Sans Mono, and `lfont` says both.
    - **An evil font could show one letter as another.** Nothing here finds that out. It is why only administrators load fonts.

### How a file reaches a node

15. **A new font comes on a disk of its own, the font disk.** On the development machine `cargo xtask fonts add FILE...` writes it, `list` shows it and `remove` takes a file off. On the node the shell has `lfont`, `fl`, `stfont` and `dlfont` ([0105](0105-the-command-language.md), rule 6).
    - The disk has the initial image's format, with a mark that no other image has, and room for 30 files. Its serial number is `aspis-fonts`. The node can only read it.
    - **It can be written while the node runs.** The command makes the table unreadable first, then writes the files, then the table. A node that reads meanwhile finds no table, or a file whose digest is wrong, and says "ask again".
    - The command checks a font with the node's own code, and refuses it in the same words. It writes to font disks alone: a file that is neither empty nor one is refused. So it never writes to a node's own disk.
    - **This is for QEMU.** How a font reaches a node in production isn't decided.

## Consequences

- **A font that no build has seen works.** The boot test `login-window-loads` makes one on the host, loads it while the node runs, names it in an open document, uses it for all windows, and finds it after a restart, before anybody has logged in. It reads the screen pixel by pixel. Then the font is replaced and taken away under the open document.
- **A login needs no font service.** In `login-window-fonts` the service ends at each point of a login, a lock and an unlock, has no font, and takes 0.3 s for each answer. If each answer takes a second, the root server ends the service, as it does any server that doesn't answer.
- **Before and after,** on Apple's hypervisor, the middle one of 20 in `screen-times`, two runs after: a letter 0.4 and then 0.4 to 0.6 ms, a page by its texts 1.2 and then 1.2 to 1.3, a moved window 0.5 and then 0.5 to 0.6. Ten lines without a rest took 8.9 before, and 8.1 and 25.0 after. The 25.0 is a run in which the share of the thread that takes keys was just used up. Emulated there is one run of each, which says little: a letter took 4.3 and then 3.7 ms, and a moved window 4.5 and then 25.4.
- **From QEMU's start to the first pad** it takes as long as before, 2.1 and 2.4 s in the login's boot test, one run each.
- **The service may use 8 MiB,** and 36 where people load fonts. A check of a file that ships takes 1.2 to 3.7 ms on the development Mac itself.
- **Display SVG has 54.5% of core 3,** and had 49.5. The heap of the thread that draws needs up to 113 of its 120 MiB at 1920 × 1200 with every limit reached and both caches full. The new thread has another 16 MiB, of which it uses up to 4.
- **A hostile client can fill the cache of outlines** by showing ever other letters. Others' new letters are then U+FFFD for up to 10 seconds, but for printable ASCII, which always has its place. What its letters cost others when they arrive is nothing: only a document that waits for them looks again, and a client's documents do so in its own share of the time.
- **The fuzz targets `font-file` and `font-calls`** hold rules 3 to 6. Both owe their hour of processor time and their coverage review ([0068](0068-the-fuzzing-and-differential-testing-gate.md), rule 5). So do `svg-operations` and `surface-batch` again, since they reach more now.
- **Records that change with this one,** each accepted one by a proposed edit: 0010, rules 3 and 5; 0034, rule 1; 0036, rule 5; 0037, rules 3 and 5; 0046, Consequences; 0070, rules 3 and 5; 0073, rules 5 and 8; 0077, rule 1; and 0090, 0092, 0103, 0104, 0105 and 0107. 0106, which is still proposed, changes too.

**What isn't right yet:**

- **Combined accents.** `é` as one character is right. `e` with U+0301 behind it is two cells. That needs shaping, for which `harfrust` was looked at and isn't taken.
- **Text that runs from right to left,** and scripts whose letters join, aren't shaped.
- **A document can't ask for letters that lean.** The profile has no `font-style`. A face that leans is used only if its family has no upright one.
- **Collections** can't be loaded, nor a font over 4 MiB, such as most with all of Chinese.
- **A font with one weight is used for bold as it is,** without heavier strokes.

**Open:**

- **How fonts reach a node in production,** and whether the service's objects get their authority there as other managers' do. A test argument gives it today, `root.fonts.test-node`.
- **A font and a size for each person.** It waits for a place where people's settings are kept.
- **Letters drawn at twice the size,** for a screen with twice the pixels each way. A prototype was measured, and it is about eight commits and changes 0103, 0108, 0081 and 0106. Nobody has decided for or against it.
- **A proportional font** that ships.
- **A name in the namespace** for each font, and fonts on other nodes.

## References

- [0009. Console: text as graphics](0009-text-as-graphics-console.md); [0010. SVG as a core primitive](0010-svg-core-primitive.md), rules 3, 5 and 11; [0034. Noto fonts](0034-noto-fonts-under-ofl.md); [0037. The initial image](0037-initial-image-format-and-contents.md); [0068. The fuzzing gate](0068-the-fuzzing-and-differential-testing-gate.md); [0070. The object ID format](0070-the-object-id-format.md); [0073. The boot manifest](0073-the-root-server-and-the-boot-manifest.md); [0077. The object store](0077-the-object-store-and-the-storage-servers.md)
- [0092](0092-the-node-pdp-and-the-policy-service.md), [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), [0104](0104-the-svg-profile-and-the-documents-tree.md), [0105](0105-the-command-language.md), [0106](0106-dm-pads-and-keys.md) (proposed), [0107](0107-the-node-manager.md)
- [OpenType 1.9.1](https://learn.microsoft.com/en-us/typography/opentype/spec/); Adobe's Technical Notes 5176, the Compact Font Format, and 5177, Type 2 charstrings
- [CSS Fonts Module Level 4](https://www.w3.org/TR/css-fonts-4/), a Working Draft of 2026-12-03
- `interfaces/aspis/font/v1.idl`; `crates/fonts`, `crates/font-info`, `crates/text`, `programs/font-service`; `xtask/src/font_disk.rs`
