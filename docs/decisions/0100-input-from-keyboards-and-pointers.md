<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0100. Input from keyboards and pointers

- **Status:** Accepted
- **Date:** 2026-12-24, updated 2027-01-01

## Context

People log in on a node's screen from M6 on. Until this record ASPIS had no driver for a keyboard or a mouse, and no record says how what they do reaches a program. [0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 8 left it to [D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to), with server streams from the drivers as the starting point.

Three things make input harder than it looks:

- **Events get lost.** A virtio device may drop them when its driver is slow, and gives no sign of it. A driver can crash while a key is held. If a key's release is lost, the key would stay down: a letter that repeats for ever, or a Control that turns the next letter into a command.
- **What is typed is secret.** Two passphrases are typed on this path, one for the disk and one for the person.
- **A program must not be able to imitate the login.** So one key has to belong to the system, whatever a program does.

**The project owner decided on 2026-12-24 which keys are the system's:** "F12, and function keys for windows" (rule 7). **Everything else here is Claude's default,** and Claude drafted this record. The project owner accepted it on 2026-12-31, and decided then that other layouts than the American one come later (rule 6).

**This record says of each rule whether it is built.**

- **The logic** is built and tested on the host: `crates/input` (`aspis-input`), with the server's side of the interface `aspis.input.source`.
- **The driver** is built (C86): `programs/virtio-input`, whose logic is `crates/driver/src/input.rs`. The boot test runs it on QEMU's virtio keyboard and tablet, with a server that exists for tests alone, `programs/test-input`.
- **The server is Display SVG** (C45a), whose program takes the driver's events and joins them with the focus ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md)). That runs in test images. There QEMU types and points in the boot tests, and a person can too, in a window ([CONTRIBUTING.md](../../CONTRIBUTING.md#what-the-display-server-draws)).
- **Production starts no input driver yet,** since it doesn't have Display SVG before dm is there. Its two entries for the driver, behind Display SVG's own, come then. They stop in the phase of the servers, as Display SVG does: a client must not outlive its server ([0081](0081-shutdown-reboot-and-power.md), rule 4).

**Terms.** A **source** is one device: a keyboard, a mouse, a tablet. The **focus** is the surface that gets the keys. **dm** is the display manager ([0011](0011-dm-window-system.md)), and **Display SVG** the server that has the screen ([0010](0010-svg-core-primitive.md)). Who gets the keys there is in [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md). HID is the USB forum's Human Interface Device standard.

## Decision

1. **Drivers push. They publish no stream.** *Built.*
   - A driver calls the server that has the input: `describe` once, and then `submit` with a batch of up to 32 events, or `lost`. That is the interface `aspis.input.source/1` (`0x0234`), which is `[local]` and stays unpublished until a server of the product serves it.
   - **Why not a stream** ([0066](0066-capability-parameters-and-server-streams.md), rules 6 to 8), with which D163 began:
     - A machine without a keyboard starts as before. A server that needs a grant on a driver which never starts wouldn't start either.
     - A keyboard that is plugged in later comes the same way.
     - The driver keeps no history of keys for a reader that is slow. So a passphrase can be overwritten as soon as it was handed over.
     - The server that has the screen waits for no driver, and binds to none.
   - The answer to each call has the lights that are to be on. So the driver needs no way back.
   - One full batch and all else of the call fit in one message of the kernel.
2. **The common form of an event is a HID usage and a value.** *Built.*
   - It has the usage's page and number and a signed 32-bit value, after the HID Usage Tables 1.7: keys on page 0x07, buttons on 0x09, and X, Y and the wheel on 0x01. So a USB keyboard's driver, which the Raspberry Pi 4 needs later, has nothing to translate.
   - Codes of consumer pages, such as play and mail, joysticks and touch come later. The interface needs no change for them, and the server ignores a usage that it doesn't know.
3. **The first devices are virtio's**, after VIRTIO 1.4 (Committee Specification 01, 8 April 2026), section 5.8. *Built.*
   - That standard leaves the meaning of a code to Linux's `input-event-codes.h`. `aspis-input` has a table from these codes to usages. Every code of a keyboard or mouse is in it, or is ignored for a reason that stands beside it. A test compares it with keycodemapdb's.
   - Events come in groups that end with `SYN_REPORT`. A driver pushes a group whole or not at all. A group whose end doesn't come within a second is lost, and one that began before a session does not go to it.
   - A driver is ready before it has a server, and goes on when the server ends. What is typed while there is none is thrown away and overwritten. Events that a server hasn't taken 10 seconds after they came from the device are thrown away, also those that waited behind another call, and the driver says `lost`.
4. **No key stays down.** *Built.*
   - **A loss lifts.** When events of a source are missing, all that it held goes up at once, and a client that gets text hears `lost`. A person then presses again what they hold.
   - **The host's repeats are no press.** A host commonly goes on repeating the last key that is held, without its modifiers. If such a repeat counted after a loss, Control-C would come back as a typed "c". So a key that a loss lifted counts for nobody until it went up, or until it gave no sign for 2 seconds. The price: whoever lets go of a key and presses the same one again within 2 seconds, while the release is what got lost, has to press once more. The attention key is left out. Its next down always counts, since a second look at the real login harms nobody.
   - **The end of a driver's session lifts** in the same way. The end alone is no `lost`. But when the driver is back, clients hear `lost` before its first key, whether the driver says so or not: what was typed in between is missing.
   - **The server tells a grant's sessions apart** by a number that it gives them itself. The first call of a newer session ends the older ones. A call or an end that comes late from an old session changes nothing in the new one.
   - **A driver sees a loss in its device** by counting. The device may drop a group only when buffers are short. So with 64 buffers and groups of 16 at most, more than 48 buffers taken in two polls count as a loss, after the events of the second poll.
   - **The server sees a loss between it and the driver** by a number on each call, which begins at 1 in each session. An old number changes nothing. One that leaves some out lifts first, and then its events count.
   - **A release that nobody saw missing** ends too. A second press after 2 seconds without a sign of the key is a new one. A source that says nothing for 30 seconds holds nothing. And a keyboard holds at most 16 keys beside the modifiers: one more lifts the oldest.
   - Whoever holds a key for 30 seconds without the device saying so has to press it again. That is the price.
5. **Keys repeat by the server's clock.** *Built.* The last key pressed repeats after 500 ms, 30 times a second. The host's or the device's own repeats are dropped. No second repeat is made before the first was taken, so a slow program never gets a backlog.
6. **What a key types comes from a layout,** a table from usages to signs, with dead keys in its form. *Built, with the American layout alone.* The first prerelease, ASPIS SR β1.0, has no other, and others come later (the project owner, 2026-12-31). A client gets the usage, the modifiers that count for it, and the text. Text never has a control character in it: Enter, Tab and Backspace are usages. A key pressed with Control, Alt or the GUI key types nothing. A third sign on a key, which many European layouts need, isn't in the form yet.
7. **The system's keys are in one table,** `aspis_input::system::KEYS`, and no program gets any of them. *Decided by the project owner on 2026-12-24. Built.*
   - **F12 is the attention key.** It always leads to the real login. All keys go up first, dm hears of it, and what is typed behind it, even in the same batch, comes after that. A mouse button that is down goes up right behind it, not before: a release before it would look like the person's own, and a window that the mouse is moving would stay where the mouse had it ([0106](0106-dm-pads-and-keys.md), rule 4, proposed).
   - **F1 to F11 and F13 to F24 are dm's,** for commands on windows.
   - **It makes no difference what else is held.** So a modifier that is stuck can't keep anybody from the real login.
   - All other keys are the programs', also with Control and Alt.
   - **No other place names them.** dm makes from this table the keys that it asks Display SVG for ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 11). Display SVG takes the attention key from it too, and gives dm's keys to no program even if dm asked for none. What each of dm's keys does is dm's matter ([0106](0106-dm-pads-and-keys.md), rule 7, proposed).
   - A key whose press went to dm goes up at dm, whatever has the focus by then.
8. **When the focus moves, nothing goes along.** *Built.* All keys go up where they went down. A key that is still held counts for nobody until it is pressed again, also over a loss that follows, but dm sees with its own keys that Shift is still held. **A mouse button stays down,** since a movement with it may go from one surface to another. In [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md) each key carries its modifiers, so nothing is missing there.
9. **What was typed leaves no trace here.** *Built.*
   - Usages and values are marked `[sensitive]` in the interface. No type prints a key or a text for debugging, and no error names one.
   - The server's part keeps the keys that are down and no history, and overwrites each when it ends. A key that counts for nobody any more is kept for as long as the host may repeat it, at most 30 seconds after the last sign of its device. Callers have to overwrite their own copies, the driver its buffers and the server its messages and outputs.
    - **Both have to overwrite their stacks too,** after each turn. The encoder, the session and the decoder leave copies of a message there. The driver does so, Display SVG and the tests' server.
    - **A key that was just typed is in memory for a short time still,** some tens of milliseconds by estimate, until the driver has had its turn on the processor. The boot test `input-memory` writes the machine's memory down while a key is held and after its driver was ended, and finds nothing that was typed. `screen-secret` does the same with Display SVG as the server, for a secret in a pad.
    - **The server's reply cache keeps nothing of `submit` and `lost`.** Their number makes them idempotent, and the interface says so. Otherwise the cache would keep a digest of what was typed, against which somebody could try keys, and what else the call left on the stack.
    - **A driver that gives up on its device** resets it once more and overwrites its events, since that memory outlasts the driver. One that is ended from outside leaves them to its next run.
   - **A driver that crashes may be copied, but not while it holds a passphrase** (the project owner, 2026-12-31; [0098](0098-encrypted-copies-of-crashed-servers.md)). *Decided, not built:* no node makes copies yet. The driver can't tell a passphrase from other keys. So who marks that moment for it is open, and C85 has to design it on the safe side.
   - Whether a key went to dm can be seen in a debug output. Which one it was can't.
10. **A driver that floods costs little.** *Built.*
    - At most 8 sources, one for each grant.
    - An event costs 1 and a call 8 more. A driver may spend 512 at once and earns 12,500 a second, by the server's clock, over all its sessions. So it can bring at most 10,000 events or 1,562 calls a second for long. A mouse that reports 1,000 times a second, with three events in a call each time, needs 11,000.
    - Past that a call is answered with `too_fast` and how long to wait, at most 4 ms, and changes nothing. That is what one full call costs. A driver that spent all has the 512 back after 41 ms. The driver sends the same call again, or says `lost` in its place.
    - Each event gives two outputs at most, beside one release for each key that was down. The movements of one batch are joined, up to a button or the wheel.
    - The state has a fixed size, 4,312 octets for all sources, and no memory is allocated.
    - **What a driver says of time counts for nothing.**
11. **Seats and several displays stay open.** This record is for one keyboard path and one pointer on one screen. All keyboards act as one, and so do all mice and tablets.

```mermaid
sequenceDiagram
    participant K as Keyboard
    participant D as Its driver
    participant S as The server with the input
    participant F as The surface with the focus
    participant M as dm

    D->>S: describe: a keyboard with three lights
    S-->>D: the lights to turn on
    K->>D: Shift down, A down
    D->>S: submit 1: two usages
    S->>F: Shift down, A down with the text "A"
    K->>D: Shift up, A up
    Note over D,S: Batch 2 gets lost
    K->>D: E down
    D->>S: submit 3: one usage
    Note over S: A number is missing, so all goes up
    S->>F: Shift up, A up, lost, E down with "e"
    K->>D: F12 down
    D->>S: submit 4: one usage
    S->>F: E up
    S->>M: attention
```

## Consequences

- **D163 is settled in part:** how events of one keyboard path and one pointer reach the server, and in which form. Seats, several displays' policy and the Pi 4's drivers stay open.
- **The path can't promise that nothing is lost.** It promises that a loss leaves no key down, and that a field for a passphrase hears of it.
- **A person may have to press again** what they held during a loss, or for longer than 30 seconds.
- **Programs lose the function keys,** which some expect. That comes with the project owner's choice.
- **On a Mac, F12 comes through.** The project owner tried it at QEMU's window on 2026-12-25, with macOS 27.3 and QEMU 11.1.3. F1 to F12 always arrive, alone and with Shift. With Control or Option they arrive only while QEMU has captured the mouse, with its option `full-grab`, which `cargo xtask run --window` sets. So nothing that a person must be able to do may need Control or Option with a function key. A held key was repeated after 495 ms and then every 83 ms, far below rule 4's limit. No test can tell all this, since QEMU's monitor types in the boot tests. A person finds out on another Mac with `cargo xtask run --window --show-keys` ([CONTRIBUTING.md](../../CONTRIBUTING.md#which-keys-reach-aspis-on-a-mac)). With macOS's usual setting, a laptop needs fn too.
- **The 2 seconds of rule 4 rest on hosts that repeat faster than that.** On macOS it was measured once, for a function key (above). The same command shows how fast a held key is repeated, and warns from 1 second on.
- **Whoever runs a driver sees what is typed on its device.** A driver has no other secret, and can't see another's device.
- **A refused call still costs its answer.** The rate bounds what is done with calls, not how many a driver may make. The server's thread and its priority have to bound that.

**Open:** which function keys another Mac hands on, and how fast it repeats a held one; which layouts come beside the American one, when, and who chooses them; the third sign on a key; joysticks and touch.

## References

- [0009](0009-text-as-graphics-console.md), [0010](0010-svg-core-primitive.md), rule 9, [0011](0011-dm-window-system.md), [0066](0066-capability-parameters-and-server-streams.md), [0068](0068-the-fuzzing-and-differential-testing-gate.md), [0070](0070-the-object-id-format.md), [0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 6, [0080](0080-the-display-driver-interface-and-the-console-handoff.md), rule 8, [0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rules 9 to 11
- [Design backlog, D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to); [node view §4](../design/node-components.md#4-graphics-and-the-console)
- [HID Usage Tables 1.7](https://www.usb.org/hid), USB Implementers Forum, 26 January 2026: pages 0x01, 0x07 and 0x09
- [VIRTIO 1.4, OASIS Committee Specification 01, 8 April 2026](https://docs.oasis-open.org/virtio/virtio/v1.4/cs01/virtio-v1.4-cs01.html): §5.8, the input device
- [keycodemapdb](https://gitlab.com/keycodemap/keycodemapdb), whose table from Linux's codes to usages the test compares with
