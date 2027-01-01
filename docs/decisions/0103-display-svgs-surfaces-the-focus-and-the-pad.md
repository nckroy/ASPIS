<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0103. Display SVG's surfaces, the focus and the pad for passphrases

- **Status:** Accepted
- **Date:** 2026-12-24, updated 2027-01-01

## Context

[0010](0010-svg-core-primitive.md) says that Display SVG holds each client's document, draws them together, and hands each click to the client whose element was hit (rules 6 to 9). [0011](0011-dm-window-system.md) makes dm, the display manager, the one client that places windows and routes the focus (rule 1). Neither says how. The design backlog has two entries for it: [D101](../design/design-backlog.md#m6-a-console-you-can-log-in-to), how an element is named, and [D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to), how input reaches Display SVG and dm. The way from the devices to Display SVG is in [0100](0100-input-from-keyboards-and-pointers.md).

Three things make this harder than it looks:

- **A passphrase is typed on this path.** Any program could draw something that looks like the login. And a key that is typed while the focus moves could reach the wrong program.
- **Clients aren't trusted.** One that draws slowly, asks without end or never reads must not hold up another, or keep a person from the login.
- **Programs end at any moment,** dm among them. Neither a surface nor the focus may be left behind. A server hears of the end of a program that has a grant on it, as dm has. It isn't told when one is killed that has only what dm handed to it ([0071](0071-the-call-runtime.md)), so dm has a part in this (rule 2).

**The project owner decided on 2026-12-24 that F12 is the attention key,** that function keys are dm's, and that a window gets the keyboard by a click or with a key, never because the pointer is over it. The same day the project owner chose Apollo's colors and styles for dm, and for the pointer a red arrow with a filled tip and a white outline of about one pixel (rule 16). On 2026-12-26 they decided what happens when the screen's programs fail (rule 2), and kept the 96 MiB and the four cores (rule 12 and Consequences). On 2026-12-31 they decided who may read the log (rule 15), how large a screen production is to have, and that there are to be far more windows (rule 7 and Consequences). **Everything else here is Claude's default,** and Claude drafted this record. The project owner accepted it on 2026-12-31.

**What is built.**

- **The logic,** tested on the host: `crates/display-svg` (`aspis-display-svg`), with the server's side of both interfaces over the call runtime, the documents of [0104](0104-the-svg-profile-and-the-documents-tree.md) in it, and all that is on the screen as one picture in memory: the surfaces, the kernel's text, the pointer and the text cursor.
- **The program,** `programs/display-svg`, which draws on QEMU's screen in the boot tests, through `bootfb` or the driver of a virtio GPU ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md)) ([0036](0036-qemu-configuration-and-test-builds.md), rule 5). In most of them a program of the tests, `programs/test-screen`, is dm and its clients in one.
- **The way from the devices,** with the drivers of a keyboard and of a tablet ([0100](0100-input-from-keyboards-and-pointers.md)). QEMU types and points at them in the boot tests, and a person can do it with `cargo xtask run --window --show-screen` ([CONTRIBUTING.md](../../CONTRIBUTING.md#what-the-display-server-draws)). In some older rows the stand-in still presses the keys itself.
- **No production image has any of it yet.** Without a login dm opens no window for a person. Production would pay for that with 54.5% of core 3, 30% of core 1 in place of 2% for `bootfb` (and 10% more for the virtio GPU's driver), 10% of core 0 for the two input drivers, 10 MiB of reserved memory, the font service with 10% more of core 0 ([0109](0109-fonts-are-bound-late.md), proposed), and two programs that read each key. So the entries come with dm's, once production has the login.
- **dm is there, in test images,** with the login on its pad ([0106](0106-dm-pads-and-keys.md), [0099](0099-the-token-profile-and-login.md), rules 15 to 21). It is the window manager of the boot tests whose names begin with `dm` or `login-window`. A person can try it with `cargo xtask run --window --login`, and without a login with `--dm`. No program but dm has a surface there: dm draws the pads itself.

**Terms.** A **surface** is one rectangle of Display SVG's with a document of its own. A **pad** in this record is dm's surface for a passphrase, and not one of its transcripts. A **press** is one press of the attention key. A **batch** is a list of operations that change a document. A **frame** is one picture of the whole screen.

## Decision

### Surfaces

1. **A surface is a capability.** `create_surface` of `aspis.screen/1` makes a surface and returns its one session of `aspis.surface/1`. Whoever holds that session draws into this surface and gets its events. Nothing in the interface names another surface, reads the screen or reads anybody else's keys. No bind can name a surface, so the only way to one is through dm's hand.
2. **`aspis.screen/1` is dm's alone.**
   - One session at a time is the window manager's, the one that called `open`. A newer session of the same grant takes over, so a dm that starts again isn't locked out by its own dead session. Another grant is refused while there is one. A session that is older than one which had the screen never gets it, also after that one has ended, so a run that hung can't wake up as the window manager.
   - **dm hands no copy of its session to anybody.** The methods are refused on a copy, but events belong to a session. Whoever has a copy can read dm's events and end its stream, and then dm doesn't hear of a press. Display SVG acts on the press all the same.
   - **When the window manager ends or changes, all surfaces end,** its clients' too, and no key goes anywhere. That holds also when dm is killed: the root server has the sessions of its grant ended here ([0066](0066-capability-parameters-and-server-streams.md), rule 5), and with them everything goes. In the boot test Display SVG knew of it 43 ms after dm's end was asked for, before dm's next run began, and the screen was black at most half a second later. Until then the old picture is there. At the latest the next dm's `open` does the same.
   - **If no window manager comes back, the screen says so.** 30 seconds after the last one ended, one fixed sentence stands in the middle of the black screen: "The window system has stopped. This node needs a restart." It is in the console's letters, with no name, no log and nothing of a surface. Keys, F12 and the pointer change nothing then, and neither the arrow nor the text cursor shows. The next `open` takes it away. Display SVG goes by the time, since nobody tells it that the root server has given up on dm. If there was no window manager yet in this run of Display SVG, it says nothing.
   - A surface also ends when its session is closed, which is what a program does that ends in good order.
   - **A program that is killed closes nothing,** and its session is on dm's account, so nobody else ends it. The surface stays, with the focus if it had that, and up to 128 events wait there unread. **So dm calls `close_surface` when a program ends that it gave a surface to.** That wipes the events and takes the focus away. While dm holds every surface itself, as in the first version, there is no such program.
3. **The root document places the surfaces.** An element in it shows a surface, by its number, so a window's frame and its content move in one batch. `aspis.screen` has no method that places anything.
4. **dm says for which client each surface is, with a number.** 0 is dm's own, for the root and the pad. **A surface that shows a program's words has another number, never 0,** also if dm draws it, because the attention key hides only the surfaces of the others (rule 9). The highest number is the console's (rule 15), and dm can give it to nobody. Memory, turns and budgets count by this number, never by surface. Rates, the batch that waits and the events that wait are each surface's own.
5. **An element is named by a 32-bit number that its client chooses,** and that means something in the client's own document alone. So a client needs no answer before it goes on. A click carries the number of the topmost element that it hit. This settles D101. [0010](0010-svg-core-primitive.md), rule 9 is edited with it: it said "ID", which [0001](0001-object-identifiers.md) keeps for objects.
6. **A batch is done whole or not at all,** and one that is refused changes nothing.
   - Each surface numbers its batches from 1. The server remembers the answer to the last number, so a call may be repeated. `measure`, which says how wide a text is, works the same way. It also says whether the font is monospaced, and how far its lines reach up and down.
   - A document belongs to the drawing half (rule 12), so an answer may take a while. Until then it is `checking`, and the event `answered` says when to ask again.
   - **The operations have types in the interface,** as [0010](0010-svg-core-primitive.md), rule 7 wants: the closed union `operation` of `aspis.surface/1`, with all that it needs. `crates/svg` has the same in Rust ([0104](0104-the-svg-profile-and-the-documents-tree.md), rule 7).
   - **`change` takes a batch as octets all the same:** the operations one after another, each in the wire encoding of that type, with nothing between them and no count. A typed parameter would be checked before the call is answered, on the thread that takes everybody's keys (rule 12), and a batch may have 64 KiB. So the thread that draws reads it, one operation at a time, and an error names the octet where the bad one begins. `aspis_display_svg::batch::write` makes the octets, so no client has to.
   - A batch over 64 KiB is refused as `malformed`, by the generated client and by the server, since the parameter's type bounds it.

### Limits

7. **Everything a client can use has a limit, counted before it is taken.** A server whose memory is full ends, and every window with it. All numbers are in one file, `crates/display-svg/src/limits.rs`:

   | What | Limit |
   |---|---|
   | Surfaces | 32, one of them kept for the console |
   | All documents | 8 MiB, of which 4 MiB are dm's. The console has 1 MiB beside them |
   | Pictures of all windows | 6,291,456 pixels, which is eight screens of 1024 by 768. The root document, the pad and the console have one screen each beside them |
   | One client's documents | 2 MiB. 32 KiB are set aside for each surface, so two greedy clients don't keep a third from drawing |
   | A batch | 64 KiB, and one waits for each surface |
   | Events that wait | 128 for each surface |
   | Batches, their octets, texts to measure, and new places of the text cursor, for each surface | 125, 1,000,000, 250 and 125 a second |

   **32 surfaces and that number of pixels are what is built, and both have to grow.** The project owner decided on 2026-12-31 that there may be 256 windows at a time to begin with, and that a node's administrator can change that number ([0106](0106-dm-pads-and-keys.md), rule 14, proposed). *Decided, not built. Open, with the design of that:* the new numbers here, what they cost in memory, and whether the other limits hold with so many windows.

   `describe` tells a holder what holds for its surface. The root document and the pad have budgets of their own, and a window's is its client's.

8. **Drawing takes turns.** In each round the pad comes first, then the console, then the clients, beginning after the one that was served last, and the root document at the end. Its drawing puts all surfaces together, so a frame is whole when that is done.
   - Each has a budget, in units of work and not in time: 4,000 for the pad, 2,000 for the console, 2,000 for a client and 8,000 for all clients, 16,000 for the root document. A unit takes one to two microseconds on the development machine itself. In QEMU there it takes 5 to 9 of processor time, and 14 to 26 on the clock once the thread has used up its share. So a round in which everybody uses up all of it, 34,000 units, takes half a second to a second in QEMU. One piece of work may go past a budget. A client owes that itself, so with four or more that wait and owe nothing, at least four are drawn in a round.
   - **The window with the focus goes before the other clients',** with its check and its drawing, between two pieces of theirs, and once more right before the root document's drawing. It has its client's budget and no more. Once it is drawn, all others together have 2,000 units left in that round, not 8,000. **When its check went before somebody who waits, the next check is theirs.** Else checks that cost a little less than a budget would keep out everybody, dm too: where nothing is to be drawn, a round is one turn, and its start pays all of that off. So a letter is seen soon however many others draw, and whoever is next waits for one such check at the most. Among six windows that are as dear as they may be it waits for at most six turns, and for 7,349 units in the test's run.
   - Whoever isn't done goes on in the next round and keeps the last picture until then, so nothing half drawn is ever shown. For that each surface has two pictures, and so has the screen. **The two take turns:** when the one that is drawn into is whole, they are exchanged, and nothing is copied. What the other one lacks is copied to it when its next drawing begins, but for what that draws anew, and pixels that only moved come from the last whole one ([0104](0104-the-svg-profile-and-the-documents-tree.md), rule 11). A half drawn picture may have older pixels of its own surface, never another's.
   - **Checking a batch counts as well,** also one that is refused, and so does measuring a text. Reading it is part of that: 3 octets are a step, so the longest batch costs 171 units beside what its operations are. A client pays from its one budget, and all clients' checks together have 4,000 units a round. Whoever took more pays that off first.
   - A frame counts as shown once the program says that it is on the screen, and no drawing of the root document begins before that.
   - dm's part is kept free, whatever clients do.

### Who gets the keys

9. **The attention key is F12, whatever else is held.** No interface changes it, and no client ever sees it. Display SVG acts in the call that brings the key, before it tells dm:
   1. it takes the focus from every surface, and lifts the keys that were held;
   2. it hides all surfaces but dm's own;
   3. it drops every key that follows. None is kept for later, and the person sees no mark for it.
10. **A pad gets the keys only after a press, and only once a person can see it.**
    - dm gives its pad the focus. Keys flow once a frame is shown that was begun after that, and that has the pad and the root document with every change that dm made before, without any client's surface. As long as a change of either waits or isn't drawn, no key flows. So nobody types a passphrase under the prompt before.
    - One press is good for one entry. How often somebody may try in one entry is dm's to say.
    - A window gets the focus only while the screen is open, or right after an entry. So after a press the only way back to a window leads through the pad, also if nothing was typed there.
    - `lock` does what a press does, but isn't one. Display SVG starts locked.

```mermaid
stateDiagram-v2
    [*] --> Locked
    Locked --> Pressed: F12
    Pressed --> Waiting: dm focuses its pad
    Waiting --> Entry: a new frame shows the pad
    Waiting --> Pressed: F12, no focus, or the pad ends
    Entry --> Open: dm focuses a window
    Entry --> Pressed: F12
    Entry --> Locked: dm focuses nothing, or the pad ends
    Open --> Pressed: F12
    Open --> Locked: lock
```

`lock`, and the end of dm, lead from every state to Locked.

| State | Keys | Clients' surfaces |
|---|---|---|
| Open | To the surface with the focus. Reserved ones to dm | Drawn and shown |
| Locked, Pressed, Waiting | Dropped, reserved ones too | Neither |
| Entry | To the pad alone. Reserved ones to dm | Neither |

11. **Only dm moves the focus, and nothing goes along with it.**
    - When the focus goes, each key that the old surface was told is down is told up. A key that was down before the focus came is never told of at the new one.
    - dm names up to 32 **reserved keys,** which come to it and to no surface. **Which keys are the system's stands in one table,** `aspis_input::system::KEYS` ([0100](0100-input-from-keyboards-and-pointers.md), rule 7). Display SVG takes the attention key from it, and the build fails unless the table names exactly one. dm makes its reserved keys from it, and they are all function keys but F12. **No surface ever gets a key that the table gives to dm,** whatever dm has reserved, so `reserve` can only add keys.
    - **A key of dm's says what was typed before it.** dm reads two streams, its own and that of the surface with the focus, and nothing in either tells the order of the two. So the event `reserved_key` has the surface that had the keys, `surface`, and the position of that surface's last event before it, `after`. dm pulls its surfaces first and its own stream last. Before it does such a key it does that surface's events up to `after`, and pulls once more if some are missing. It never waits for one that doesn't come. `crates/dm/src/order.rs` has this. So a letter right behind F1 lands on dm's line, and one right before it in the pad. Between windows, clicks have no order against keys.
    - **Nothing that is held comes along.** When the surface that gets the keys changes, all keys go up, and one that is still held counts for nobody until it is pressed again, Shift too. Otherwise a Shift from before would change the first letter of a passphrase, and nobody would see it. A mouse button stays down. Where its events go was settled when it went down (below).
    - **New fonts are told** ([0109](0109-fonts-are-bound-late.md), rule 7, proposed). Every surface gets `fonts_changed` when letters may have other widths than it was told, and whoever lays out text by them asks `measure` again. The picture of its document follows by itself. Only the newest such entry waits.
    - **A loss of input is told** ([0100](0100-input-from-keyboards-and-pointers.md), rule 4). Whoever has the keys gets one entry `lost` where the gap is, and all its keys go up. At a pad all that waits is wiped as well, since a passphrase with a gap is of no use. dm hears of it only if one of its own keys was held. Two losses in a row are one entry, and the arrow stays.
    - **At the pad no key overtakes a click.** *Claude's default of 2027-01-01.* A click waits until the studio has said what is under it, and the pad's holder reads nothing that came behind a button's down until then. Otherwise the first letters of a passphrase that is typed right after a click into its box would go into the name's box, which shows them ([0099](0099-the-token-profile-and-login.md), rule 15). The wait is one piece of the studio's work. What waits lies in the pad's own queue and nowhere else, and F12 wipes it at once. If there is no place left for the click, what comes behind it is lost as well, and the pad is told. The order is the one in which the events reach Display SVG from the two drivers.
    - **dm hears which window was clicked,** if that doesn't have the focus, so that a click can give it the focus also when a program holds the window. It hears no place and no element, only of the newest click, and of none from before a press.
    - **The text cursor is a thing of its own.** A surface's holder says where text goes in and how large the block there is, with `set_cursor`. Display SVG draws it and blinks it, so no program sends a change for that. Only the surface that gets the keys shows one, so a pad has none before keys flow there. Rule 16 says how it looks.
    - **A pointer event goes to the surface under the pointer,** whatever has the focus. Where a surface is hidden, that is the root document. It has no fixed order against keys, since the drawing half says what was hit. Among each other pointer events keep theirs.
    - **While a button is down, all pointer events go to the surface where it went down,** until no button is down. So whoever marks text or pulls a window hears of the release wherever that is, and nobody else hears of any of it. The places are still places in that surface, so they may lie outside of it and below 0. They name no element, and no drawing is asked about them. `crates/display-svg/src/desk/grab.rs` has this.
      - It ends with the last release. It ends earlier if the surface ends or is hidden, and with the window manager. Then nobody hears of the pointer until all buttons are up.
      - Whoever loses the pointer so has an entry `lost`, and no button is down after one. A pad for passphrases gets none: it would take it for a passphrase with a gap.
      - A button that goes down a second time has lost its release, and all begins anew. A release whose press nobody took goes to nobody.

### The console, the pointer and the text cursor

15. **The kernel's text is a surface that Display SVG makes and fills itself.**
    - `open` tells dm its number, and dm's root document shows it like any other. It is hidden whenever clients' surfaces are (rule 10). Nobody can close it, give it the focus or draw into it. **What the pointer does over it goes to dm,** as an event of the root document at the screen's place. So dm can give that window the focus, move and size it, and knows that somebody is there.
    - It goes on where the kernel stopped drawing, with the state that `claim` returns ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 7), if dm has left it as many rows and columns as the kernel had. It looks as the kernel drew it: the same records at the same level, letters, colors, rows and scrolling. Records of user programs aren't in it, as they aren't on the kernel's console.
    - **It reads the kernel's log** through a capability that only two programs may have in a production build, `log_read`: Display SVG and the node manager ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5). A test build has one more. The project owner decided to keep that on 2026-12-31.
    - A run of Display SVG that isn't the first to claim gets no such state. It begins with the oldest record that the ring has, at the level that its entry in the manifest says, `info`, or `root.display-svg.level` in its place. Its letters are as high as the kernel's all the same: each run asks `bootfb` for the size of the firmware's screen, on which the kernel drew. If that doesn't answer, they go by the size of its own.
    - **Display SVG claims the display only with its first whole frame that shows a root document with a change of dm's.** Until then the kernel's console stays, so if dm doesn't come, a person can read why.
    - It takes up to 64 records at a time, and sends one change for all that it read. So a flood of records scrolls past, and holds up nobody.
    - In a new size, which has other rows, the text is laid out anew from the oldest record that the ring still has.
    - On a screen far larger than today's, such as 3840 by 2160, full rows can be more work than one document may be ([0104](0104-the-svg-profile-and-the-documents-tree.md)). Then the oldest rows are empty, and the newest are always seen. Nobody has tried it at 5120 by 2880, which production is to have (Consequences).
16. **The pointer is a red arrow, and the text cursor is a red block.** Their shapes follow Apollo's Display Manager. `crates/display-svg/src/look.rs` has them, and their times.
    - The arrow is 10 by 18 pixels with its white outline, and points up and to the right. It can point at every pixel of the screen. It comes when the pointer moves, and goes after a second without a movement, or with a key that goes down.
    - The block is as large as its holder says, up to 64 pixels of a side. The root document's drawing has it, and that budget pays for it, so its size and its rate (rule 7) are bounded. It is there for a second and gone for half a one. Those are Apollo's two times the other way round, which is Claude's default, so that whoever looks for it finds it. It is drawn at its surface's place, so what covers the surface covers it too.
    - **The selected pad shows it in its input line while it takes input** (the project owner, 2026-12-31). *Built, in test images.* How is Claude's default:
      - **It is there at once** when the focus comes, when it gets a new place and when a key goes down. Each of these begins with the whole second. The arrow changes nothing about it. A click on a window that has the focus already, and that moves no cursor, doesn't begin the second anew, so at worst the block is back after half a second.
      - **There is one at most on the screen,** since Display SVG has one place for it: that of the surface which gets the keys.
      - **Whether there is one follows from where letters go,** and dm says so:

        | What has the keys | The red block |
        |---|---|
        | A pad with an input line, and a shell that reads | In the line |
        | A pad whose shell isn't there yet, or whose command runs and reads nothing | In the line, which takes letters typed ahead ([0106](0106-dm-pads-and-keys.md), rules 11 and 12, proposed) |
        | A pad whose program takes each key by itself | In the line too. It alone shows who has the focus (0106, rule 3) |
        | A pad in whose transcript a person reads | There, as long as that place is in the window |
        | A page of help, which has no input line, and the console's window | None, but for a place in the page's text that a person went to |
        | dm's command line | There |
        | A question of dm's, or a window that the arrows move or size | None |
        | A window that the mouse moves or sizes, whichever it is | None until the button is up, since letters are nobody's until then (0106, rule 4) |
        | A window that is hidden, or has no room for its text | None |
        | The pad for the login or the lock, once it takes letters | In the box that they go into |
        | The same pad before F12, while it waits or checks, and where it has choices | None |
        | Nobody, since the window manager is gone | None |

      - **A blink costs little.** It is two frames in a second and a half, as before, and each draws the block's rectangle alone. For a cell of 9 by 19 pixels that is 1 unit of work (rule 8) and 684 octets for the screen. The dearest case that a test has, 64 by 64 below twelve translucent rectangles as large as the screen, is 24 units and 16,384 octets.
    - **Both may be in one picture, and then the arrow lies above.** They have the same red, and the arrow's white outline keeps them apart.
    - **Where the display has a layer for a pointer, the arrow is on that** (C48; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 7). Then it is in no picture of Display SVG's, and a movement draws nothing. The layer is above the picture, so what this rule says of a picture holds of the screen too. A blink says nothing to the layer, and the arrow doesn't flicker.
    - **A movement of the arrow waits for no document.** Without a layer it is laid over the last whole picture on the way to the screen. For that the half that draws looks at what waits after every single turn, which is one piece of work.
    - The half that draws learns that a key went down, and never which.

### Two halves, and secrets

12. **The half that takes keys never waits for a document.** `Desk` has the surfaces, the focus and the events, on one thread. `Studio` has the documents and the drawing, on another. They exchange bounded messages. Each press begins a new epoch, and a frame says in which epoch it was begun, so a late message about an old frame never opens the way for keys.
    - **Nothing that was drawn before a press, or before the screen was locked, goes to the screen after the half that draws has heard of it.** A whole frame that still waits is let go of, and the arrow waits for the next one. So no window appears after the press that nobody had seen, and none comes back with a driver that was away.
    - **The program has a third thread,** which waits for the kernel's log and wakes the one that takes keys, since nothing else can do both. It wakes it 50 times a second at most.
    - **A fourth fetches letters,** and alone calls the font service ([0109](0109-fonts-are-bound-late.md), rule 6, proposed). No other thread waits for it. The one that draws leaves it wishes in a ring, takes what came out of another, and repairs the places of those letters. Until the first font is there, and on a node without any, text has the console's letters.
    - **All four run on core 3, the trusted core.** The one that takes keys has 14% of it and comes first, the one that draws 35%, the one that fetches letters 5%, and the log's 0.5%. With 5% for the keys that thread was the slowest part of everything: it needs 2.3 to 3.4 ms of processor time for each change in QEMU, however small. The numbers are in `crates/display-svg/src/shares.rs`. **Each of their contexts has four refills, not two.** With two, a thread that wakes often and works a little each time waited up to a period for a budget that it had hardly used. **A node with fewer than four cores leaves the program out** and keeps the kernel's console.
    - **The program chooses its display driver once in each run,** at its start: the virtio GPU's, if the table has it and it has an output, else `bootfb` ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 12).
    - **After the choice only the thread that draws calls the driver.** If that is gone, it goes on with checks and measures and looks for it again, after 50 ms at first and once a second in the end. While nothing changes it asks the driver 5 seconds after the last answer whether the screen is still its own, so a picture that stays as it is outlives a restart of the driver too. The documents, the surfaces and the focus stay, and the next frame is a whole one.
13. **A reader that doesn't read loses the newest, and is told so.** What waits stays. What comes past the limit is counted, until all that waits was read, and then comes one entry `lost`. So a client may have the beginning of what was typed, but never a text with a gap that it isn't told of. Moves of the pointer are merged, and one repeat of a key waits at most. What tells of a state, such as the focus or the size, is never lost.
14. **What was typed lies in one place, and is wiped there.**
    - It is wiped when its reader asks for what follows. At a pad it is also wiped when the entry ends, and everywhere when the surface ends.
    - A batch and a text to measure are wiped once they are done with, since a window's text may be somebody's secret too. What a document makes of a batch is its own to wipe.
    - Keys and texts are marked `[sensitive]` in the interface. No `Debug` shows them, and nothing here writes a log.
    - The pad's document has dots. `measure` is never asked about a passphrase.
    - **A Display SVG that crashes may be copied, but not while it holds a passphrase** (the project owner, 2026-12-31; [0098](0098-encrypted-copies-of-crashed-servers.md)). The text of windows may be in a copy. *Decided, not built:* no node makes copies yet, and how that moment is marked is C85's to design, on the safe side.

## Consequences

- **D101 is settled, and D163 in part:** who gets which key and which click, on one screen with one keyboard path and one pointer. How the devices' events reach Display SVG is in [0100](0100-input-from-keyboards-and-pointers.md). Seats, and several displays, stay open.
- **These see a passphrase:** the keyboard's driver, Display SVG, dm, and whoever dm hands it to. On QEMU in a window, macOS and QEMU see it too.
- **The program around this wipes the rest:** the message, the answer's buffer and 64 KiB of its stack after each turn that had a key, and each block of its memory when it is freed. Its entry is `never_debug`, so a shutdown clears all of it ([0081](0081-shutdown-reboot-and-power.md), rule 4). The boot test `screen-secret` types a secret into the pad and searches all of the machine's memory for it, in each form that a key has on its way: after the entry, while a key is held at a window, and after F12 in the middle of an entry. It finds nothing, and finds what it planted itself.
- **A person who types right behind F12 loses those letters,** until the pad is up, and has to type them again. The login's pad says "Press F12" until then, and has a field and a cursor only once it takes keys. After a try it says that what is typed before the next press is dropped.
- **F12 in the middle of work hides everything** until dm gives the focus back. No keystroke is sent anywhere else in between.
- **dm has to hear when a program ends** that it gave a surface to, and to close the surface then. Which server tells it is open ([D168](../design/design-backlog.md)). Until dm does it, keys that a person types go to a program that is gone, and lie in Display SVG's memory.
- **dm's end takes every window with it.** Programs that want to outlive it need another rule, when there are such programs.
- **Most of the memory is pictures.** With every limit reached on a screen of 1024 by 768 they are 66 MiB, and at most 9 MiB of documents come to that. The whole program had 82 MiB then in QEMU, and 8 at rest. It may use 96, and gives back nothing that it took once. The number of pixels in rule 7 is what makes it smaller: with half of them it is some 24 MiB less, and all windows together have four screens. A node of 1 GiB has 907 MiB for all its programs in the boot test. A larger screen takes 24 octets for each pixel that it has more, for the root document's pictures, the pad's and the console's, and 4 for the buffer that the driver reads. At 1920 by 1200, the largest that there is (C48), the heap needs about 120 MiB with every limit reached, 4 of them for the outlines of letters and up to 4 for their pictures, and the entry may then use 138. The boot test's tables for a person's window have that, `dm` and `login-window` among them. Production has no entry yet. So dm may be refused a window's size, and hears that pixels are the reason.
- **Production is to have screens of up to 5120 by 2880 pixels,** which is 5K (the project owner, 2026-12-31). *Decided, and nothing of it is built.*
  - By Claude's reckoning from the numbers above, Display SVG needs some 400 to 550 MiB there, and not 96. Nobody has measured it. More windows come on top of that: all pixels that windows may have today are fewer than half of one such screen.
  - So the program's limit has to follow the size of the screen that is there. How is open.
  - `aspis.screen/1` lets a surface have 4,096 pixels on a side at most, so a root document can't be that wide yet.
  - A shutdown has to clear that memory. The 288 MiB and 40 s that production is to get ([0081](0081-shutdown-reboot-and-power.md)) have no room for it. That has to be measured, and it goes back to the project owner if a shutdown then takes longer than 240 s.
  - A choice of the letters' size has to come with it ([0106](0106-dm-pads-and-keys.md), rule 1, proposed).
- **One buffer is enough with both drivers.** Each has copied it when `present` answers, `bootfb` by itself and the virtio GPU's driver by its device, so Display SVG may write it again at once. It writes a word to each of its pages before a driver gets it, or a device's mapping could lack the memory for them ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 6). `Pictures::put` writes all that a free buffer lacks, and says so in rectangles that `aspis.display/1` takes.
- **How long things take,** on the development machine, which has 18 cores and did other work beside it, 2026-12-30 and 31. Each was done 20 times in each boot. No test judges them, but for a bound of 1,000 ms on a letter's way. "Emulated" is QEMU without the machine's help, as in the boot tests: five boots, at a load of 3 to 11. "Directly" is with Apple's hypervisor: four boots, at a load of 3 to 10. The middle one of 20, from the lowest to the highest of all boots, and the worst of all:

  | From | To | Emulated | Before, at a load of 7 to 9 | Directly | Before, at a load of 5 to 9 |
  |---|---|---|---|---|---|
  | A row of text that a client changes | On the screen | 4 to 24, 51 ms | 5, 28 | 0.5, 1.3 ms | 0.5, 0.6 |
  | A window of 1024 by 700 full of text that scrolls by a line | On the screen | 7 to 28 and once 96, 151 ms | 84 to 113, 153 | 0.8 to 1.1, 1.6 ms | 2.3 to 2.7, 2.9 |
  | The same ten times without a rest | On the screen | 215 to 440, 850 ms | 1,022 to 1,096, 1,344 | 7 to 10 and once 35, 45 ms | 61 to 62, 162 |
  | F12, while nothing else happens | The pad on the screen | 6 to 28, 51 ms | 82, 110 | 0.8, 3.2 ms | 1.2, 1.3 |
  | F12, while three clients ask for all they can | The pad on the screen | 95 to 132, 202 ms | 173 to 178, 230 | 27 to 28, 50 ms | 27, 50 |
  | A letter's key, as its driver took it from the device, while nothing else happens | The letter on the screen | 4 to 24, 71 ms | 5, 29 | 0.6 to 1.1, 22 ms | 0.6, 0.8 |
  | The same while another client scrolls | The letter on the screen | 42 to 67, 109 ms | 94 to 118, 166 | 0.8 to 1.6, twice 8 to 11, 72 ms | 3.6 to 12, 29 |

  These are `bootfb`'s. The virtio GPU's driver is measured in [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md). "Before" is without moved pixels, exchanged pictures, the focus first, four refills, the quicker copies of `aspis-rt` and longer bands in `bootfb` ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), Consequences). Text scrolled in two ways, each row with another text or a group that moved, and both are in the numbers. In the boot with the 96 ms everything took twice the processor time for a minute, so something else had slowed the machine down.
- **What that means for the goals,** which were 20, 100, 100, 100, 50 and 50 ms for all but the third row. **Directly, all are met in the middle,** and at worst all but the last. **Emulated, two are missed,** the first by a little or not at all on a calm machine:
  - The letter while another client scrolls. At a load of 3 to 5 it took 42 to 46 ms if a group scrolled and 47 to 55 if the rows did. At 6 to 11 it was 57 to 63 and 62 to 67.
  - F12 among floods: 95 to 115 ms at a load of 3 to 5, and 129 to 132 at 6 to 11. Most of that is the turn under way, and in it the check of one batch, which no budget divides. A check that can stop and go on would help, and `crates/svg` has none.
  - A row of text missed its goal only in the boot that was slowed down. At worst, all but F12 while nothing else happens are missed.
- **A change costs more than a budget, emulated.** The thread that takes keys needs 2.5 to 3.4 ms for one that scrolls, and has 2.8 in each 20 ms. So most of the time in the table is still a wait for its next period. The thread that draws needs 3 to 4 ms for such a frame, and has 7. When it still needed 7 to 10, longer periods were tried. Twice the period with the same shares brought a scrolled line from 43 to 14 ms, but nothing for ten of them, and F12 among floods took 210 ms and not 174, and directly 50 and not 27. So the periods stay.
- **Where a letter's time goes.** The boot test `screen-echo` counts it from the moment in which the driver took the event, by the machine's own clock. The way from QEMU to the driver isn't in it. Nearly all of it is the screen's: emulated 3 of 4.4 ms if nothing else is drawn, and 26 to 44 of 42 to 62 while another client scrolls. There another 2 to 16 pass before the thread that takes keys has its turn. Directly, the worst are the first letters after a client began to scroll: it may send 32 changes at once, and they use up the share of the thread that takes keys. With the key service searching for primes on the same core a letter took as long as without, while nothing else happened (2026-12-26). Nobody has measured that while a client scrolls. By their shares, core 3 has 64% given away then.
- **dm asks more often than it would have to** (C46a). It reads the stream of the surface with the focus and its own until neither brings more, so that keys come in their order (rule 11). That is 3.5 calls for each change of the picture, and some 28 ms of a letter's 75 in emulation. On the hypervisor a call takes less than half a millisecond. *Open:* one call that reads all streams of a window manager and says that nothing is left.
- **A batch waits while its document is drawn,** since a change would begin the drawing again, and its cost doesn't follow from its length, so it is charged to the client by its steps ([0104](0104-the-svg-profile-and-the-documents-tree.md), rules 8, 9 and 12).
- **Clients' sessions are on dm's account** in the call runtime. The limits are set so that a client at all its bounds leaves dm able to do everything. That holds with a grant for each input driver beside dm's too: each has room of its own in the limits.

**Open:** how the attention key gets faster among clients that ask for all they can; how much memory production gives the program; what the pointer looks like over something that can be clicked, or over a window's side that can be pulled; grabs of keys, which [0010](0010-svg-core-primitive.md), rule 9 leaves to dm's policy; layouts beside the American one; surfaces of clients on other nodes ([0010](0010-svg-core-primitive.md), rule 8), which come with the rest of C45; unlocking without a passphrase; and how assistive technology reads a surface (D142).

## References

- [0009](0009-text-as-graphics-console.md), [0010](0010-svg-core-primitive.md), rules 6 to 9 and 11, [0011](0011-dm-window-system.md), rules 1 and 5, [0066](0066-capability-parameters-and-server-streams.md), rules 6 to 8, [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), rule 5, [0071](0071-the-call-runtime.md), [0073](0073-the-root-server-and-the-boot-manifest.md), [0080](0080-the-display-driver-interface-and-the-console-handoff.md), [0081](0081-shutdown-reboot-and-power.md), rule 4, [0082](0082-supervision-of-system-servers.md), rules 2 and 7, [0098](0098-encrypted-copies-of-crashed-servers.md), [0100](0100-input-from-keyboards-and-pointers.md), [0104](0104-the-svg-profile-and-the-documents-tree.md), [0109](0109-fonts-are-bound-late.md)
- [Design backlog, D101 and D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to); [node view §4](../design/node-components.md#4-graphics-and-the-console)
- [HID Usage Tables 1.7](https://www.usb.org/hid), USB Implementers Forum: page 0x07, for the keys' numbers
