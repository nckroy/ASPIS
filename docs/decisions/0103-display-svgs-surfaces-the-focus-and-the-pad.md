<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0103. Display SVG's surfaces, the focus and the pad for passphrases

- **Status:** Proposed
- **Date:** 2026-12-24, updated 2026-12-26

## Context

[0010](0010-svg-core-primitive.md) says that Display SVG holds each client's document, draws them together, and hands each click to the client whose element was hit (rules 6 to 9). [0011](0011-dm-window-system.md) makes dm, the display manager, the one client that places windows and routes the focus (rule 1). Neither says how. The design backlog has two entries for it: [D101](../design/design-backlog.md#m6-a-console-you-can-log-in-to), how an element is named, and [D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to), how input reaches Display SVG and dm. The way from the devices to Display SVG is in [0100](0100-input-from-keyboards-and-pointers.md), proposed.

Three things make this harder than it looks:

- **A passphrase is typed on this path.** Any program could draw something that looks like the login. And a key that is typed while the focus moves could reach the wrong program.
- **Clients aren't trusted.** One that draws slowly, asks without end or never reads must not hold up another, or keep a person from the login.
- **Programs end at any moment,** dm among them. Neither a surface nor the focus may be left behind. But a server isn't told when a program is killed ([0071](0071-the-call-runtime.md)), so dm has a part in this (rule 2).

**The project owner decided on 2026-12-24 that F12 is the attention key,** that function keys are dm's, and that a window gets the keyboard by a click or with a key, never because the pointer is over it. The same day the project owner chose Apollo's colors and styles for dm, and for the pointer a red arrow with a filled tip and a white outline of about one pixel (rule 16). **Everything else here is Claude's default,** and Claude drafted this record.

**What is built.** The logic is built and tested on the host: `crates/display-svg` (`aspis-display-svg`), with the server's side of both interfaces over the call runtime, the documents of [0104](0104-the-svg-profile-and-the-documents-tree.md) in it, and all that is on the screen as one picture in memory: the surfaces, the kernel's text, the pointer and the text cursor. **No program runs it yet,** and it has never drawn on a screen. The numbers of rules 7 and 8 are guesses until they have been measured in QEMU.

**Terms.** A **surface** is one rectangle of Display SVG's with a document of its own. A **pad** in this record is dm's surface for a passphrase, and not one of its transcripts. A **press** is one press of the attention key. A **batch** is a list of operations that change a document. A **frame** is one picture of the whole screen.

## Decision

### Surfaces

1. **A surface is a capability.** `create_surface` of `aspis.screen/1` makes a surface and returns its one session of `aspis.surface/1`. Whoever holds that session draws into this surface and gets its events. Nothing in the interface names another surface, reads the screen or reads anybody else's keys. No bind can name a surface, so the only way to one is through dm's hand.
2. **`aspis.screen/1` is dm's alone.**
   - One session at a time is the window manager's, the one that called `open`. A newer session of the same grant takes over, so a dm that starts again isn't locked out by its own dead session. Another grant is refused while there is one. A session that is older than one which had the screen never gets it, also after that one has ended, so a run that hung can't wake up as the window manager.
   - **dm hands no copy of its session to anybody.** The methods are refused on a copy, but events belong to a session. Whoever has a copy can read dm's events and end its stream, and then dm doesn't hear of a press. Display SVG acts on the press all the same.
   - **When the window manager ends or changes, all surfaces end,** its clients' too, and no key goes anywhere.
   - A surface also ends when its session is closed, which is what a program does that ends in good order.
   - **A program that is killed closes nothing,** and its session is on dm's account, so nobody else ends it. The surface stays, with the focus if it had that, and up to 128 events wait there unread. **So dm calls `close_surface` when a program ends that it gave a surface to.** That wipes the events and takes the focus away. While dm holds every surface itself, as in the first version, there is no such program.
3. **The root document places the surfaces.** An element in it shows a surface, by its number, so a window's frame and its content move in one batch. `aspis.screen` has no method that places anything.
4. **dm says for which client each surface is, with a number.** 0 is dm's own, for the root and the pad. **A surface that shows a program's words has another number, never 0,** also if dm draws it, because the attention key hides only the surfaces of the others (rule 9). The highest number is the console's (rule 15), and dm can give it to nobody. Memory, turns and budgets count by this number, never by surface. Rates, the batch that waits and the events that wait are each surface's own.
5. **An element is named by a 32-bit number that its client chooses,** and that means something in the client's own document alone. So a client needs no answer before it goes on. A click carries the number of the topmost element that it hit. This settles D101. [0010](0010-svg-core-primitive.md), rule 9 is edited with it: it said "ID", which [0001](0001-object-identifiers.md) keeps for objects.
6. **A batch is done whole or not at all,** and one that is refused changes nothing.
   - Each surface numbers its batches from 1. The server remembers the answer to the last number, so a call may be repeated. `measure`, which says how wide a text is, works the same way.
   - A document belongs to the drawing half (rule 12), so an answer may take a while. Until then it is `checking`, and the event `answered` says when to ask again.
   - The operations are octets for now. `crates/svg` has them as types in Rust ([0104](0104-the-svg-profile-and-the-documents-tree.md), rule 7). They get types in the interface before `aspis.surface` 1.0 is published, since [0010](0010-svg-core-primitive.md), rule 7 wants them in the interface.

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

   `describe` tells a holder what holds for its surface. The root document and the pad have budgets of their own, and a window's is its client's.

8. **Drawing takes turns.** In each round the pad comes first, then the console, then the clients, beginning after the one that was served last, and the root document at the end. Its drawing puts all surfaces together, so a frame is whole when that is done.
   - Each has a budget, in units of work and not in time: 4,000 for the pad, 2,000 for the console, 2,000 for a client and 8,000 for all clients, 16,000 for the root document. A unit was one to two microseconds on the development machine. One piece of work may go past a budget. A client owes that itself, so with four or more that wait and owe nothing, at least four are drawn in a round.
   - Whoever isn't done goes on in the next round and keeps the last picture until then, so nothing half drawn is ever shown. For that each surface has two pictures, and so has the screen.
   - **Checking a batch counts as well,** also one that is refused, and so does measuring a text. A client pays from its one budget, and all clients' checks together have 4,000 units a round. Whoever took more pays that off first.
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
    - dm names up to 32 **reserved keys,** which come to it and to no surface. [0100](0100-input-from-keyboards-and-pointers.md), rule 7 has a table of its own, with all function keys but F12 as dm's. One of the two has to go when the program joins them.
    - **A loss of input isn't told yet.** [0100](0100-input-from-keyboards-and-pointers.md), rule 4 has a field for a passphrase hear of events that got lost. The part that takes the keys here has no call for that yet, and needs one.
    - **dm hears which window was clicked,** if that doesn't have the focus, so that a click can give it the focus also when a program holds the window. It hears no place and no element, only of the newest click, and of none from before a press.
    - **The text cursor is a thing of its own.** A surface's holder says where text goes in and how large the block there is, with `set_cursor`. Display SVG draws it and blinks it, so no program sends a change for that. Only the surface that gets the keys shows one, so a pad has none before keys flow there. Rule 16 says how it looks.
    - **A pointer event goes to the surface under the pointer,** whatever has the focus. Where a surface is hidden, that is the root document. There is no grab yet: a button may come up somewhere else than it went down, and its up goes there. It has no fixed order against keys, since the drawing half says what was hit.

### The console, the pointer and the text cursor

15. **The kernel's text is a surface that Display SVG makes and fills itself.**
    - `open` tells dm its number, and dm's root document shows it like any other. It is hidden whenever clients' surfaces are (rule 10). Nobody can close it, give it the focus or draw into it, and nobody hears of the pointer over it.
    - It goes on where the kernel stopped drawing, with the state that `claim` returns ([0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 7), if dm has left it as many rows and columns as the kernel had. It looks as the kernel drew it: the same records at the same level, letters, colors, rows and scrolling. Records of user programs aren't in it, as they aren't on the kernel's console.
    - **Display SVG claims the display only with its first whole frame that shows a root document with a change of dm's.** Until then the kernel's console stays, so if dm doesn't come, a person can read why.
    - It takes up to 64 records at a time, and sends one change for all that it read. So a flood of records scrolls past, and holds up nobody.
    - In a new size, which has other rows, the text is laid out anew from the oldest record that the ring still has.
    - On a screen far larger than today's, such as 3840 by 2160, full rows can be more work than one document may be ([0104](0104-the-svg-profile-and-the-documents-tree.md)). Then the oldest rows are empty, and the newest are always seen.
16. **The pointer is a red arrow, and the text cursor is a red block.** Their shapes and times follow Apollo's Display Manager, and `crates/display-svg/src/look.rs` has them.
    - The arrow is 10 by 18 pixels with its white outline, and points up and to the right. It can point at every pixel of the screen. It comes when the pointer moves, and goes after a second without a movement, or with a key that goes down.
    - The block is as large as its holder says, up to 64 pixels of a side. The root document's drawing has it, and that budget pays for it, so its size and its rate (rule 7) are bounded. It is there for half a second and gone for one. It is drawn at its surface's place, so what covers the surface covers it too.
    - **They are never in one picture.** While the arrow is there the block isn't, and the arrow waits until the block is gone from the picture.
    - **A movement of the arrow waits for no document.** It is laid over the last whole picture on the way to the screen. For that the half that draws looks at what waits after every single turn, which is one piece of work.
    - The half that draws learns that a key went down, and never which.

### Two halves, and secrets

12. **The half that takes keys never waits for a document.** `Desk` has the surfaces, the focus and the events, on one thread. `Studio` has the documents and the drawing, on another. They exchange bounded messages. Each press begins a new epoch, and a frame says in which epoch it was begun, so a late message about an old frame never opens the way for keys.
13. **A reader that doesn't read loses the newest, and is told so.** What waits stays. What comes past the limit is counted, until all that waits was read, and then comes one entry `lost`. So a client may have the beginning of what was typed, but never a text with a gap that it isn't told of. Moves of the pointer are merged, and one repeat of a key waits at most. What tells of a state, such as the focus or the size, is never lost.
14. **What was typed lies in one place, and is wiped there.**
    - It is wiped when its reader asks for what follows. At a pad it is also wiped when the entry ends, and everywhere when the surface ends.
    - A batch and a text to measure are wiped once they are done with, since a window's text may be somebody's secret too. What a document makes of a batch is its own to wipe.
    - Keys and texts are marked `[sensitive]` in the interface. No `Debug` shows them, and nothing here writes a log.
    - The pad's document has dots. `measure` is never asked about a passphrase.

## Consequences

- **D101 is settled, and D163 in part:** who gets which key and which click, on one screen with one keyboard path and one pointer. How the devices' events reach Display SVG is in [0100](0100-input-from-keyboards-and-pointers.md), which is proposed beside this one. Seats, and several displays, stay open.
- **These see a passphrase:** the keyboard's driver, Display SVG, dm, and whoever dm hands it to. On QEMU in a window, macOS and QEMU see it too.
- **The program around this has more to wipe:** the messages and buffers that carried a key. The library can't reach them.
- **A person who types right behind F12 loses those letters,** until the pad is up, and has to type them again. The pad has to show that it is ready.
- **F12 in the middle of work hides everything** until dm gives the focus back. No keystroke is sent anywhere else in between.
- **dm has to hear when a program ends** that it gave a surface to, and to close the surface then. Which server tells it is open ([D168](../design/design-backlog.md)). Until dm does it, keys that a person types go to a program that is gone, and lie in Display SVG's memory.
- **dm's end takes every window with it.** Programs that want to outlive it need another rule, when there are such programs.
- **Most of the memory is pictures.** With every limit reached on a screen of 1024 by 768 they are 66 MiB, and at most 9 MiB of documents come to that. A larger screen takes up to 24 octets for each pixel that it has more. So dm may be refused a window's size, and hears that pixels are the reason.
- **A driver is to hold one buffer until it gives it back,** and nobody writes that meanwhile. `Pictures::put` writes all that a free buffer lacks, and says so in rectangles that `aspis.display/1` takes.
- **Clients' sessions are on dm's account** in the call runtime. The limits are set so that a client at all its bounds leaves dm able to do everything. That holds while dm's grant is the only one.

**Open:** the numbers of rules 7 and 8, which have to be measured in QEMU; what the pointer looks like over something that can be clicked; grabs of the pointer and of keys, which [0010](0010-svg-core-primitive.md), rule 9 leaves to dm's policy; layouts beside the American one; surfaces of clients on other nodes ([0010](0010-svg-core-primitive.md), rule 8), which come with the rest of C45; unlocking without a passphrase; and how assistive technology reads a surface (D142).

## References

- [0009](0009-text-as-graphics-console.md), [0010](0010-svg-core-primitive.md), rules 6 to 9 and 11, [0011](0011-dm-window-system.md), rules 1 and 5, [0066](0066-capability-parameters-and-server-streams.md), rules 6 to 8, [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), rule 5, [0071](0071-the-call-runtime.md), [0080](0080-the-display-driver-interface-and-the-console-handoff.md), [0100](0100-input-from-keyboards-and-pointers.md), [0104](0104-the-svg-profile-and-the-documents-tree.md)
- [Design backlog, D101 and D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to); [node view §4](../design/node-components.md#4-graphics-and-the-console)
- [HID Usage Tables 1.7](https://www.usb.org/hid), USB Implementers Forum: page 0x07, for the keys' numbers
