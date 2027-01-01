<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0080. The display driver interface and the console handoff

- **Status:** Accepted
- **Date:** 2026-12-14, updated 2026-12-31

## Context

The kernel draws its console as text on a framebuffer from its first message ([0009](0009-text-as-graphics-console.md), rule 1). The boot stub picks a linear framebuffer through UEFI's (the Unified Extensible Firmware Interface's) Graphics Output Protocol, GOP, and on QEMU, the machine emulator ASPIS is tested on, that framebuffer is the `ramfb` device's (rule 2). A user-space driver, `bootfb`, takes it over first. Hardware drivers add mode setting and page flipping later: virtio-gpu on QEMU, then the Pi 4's display pipeline. When Display SVG (Scalable Vector Graphics; [0010](0010-svg-core-primitive.md)) claims the display, it imports the console's text so nothing on screen jumps, and from then on the kernel stops drawing (rule 4). A panic is drawn on the boot framebuffer while it is still the active scan-out, and always on the serial UART (universal asynchronous receiver-transmitter) (rule 5).

Other accepted records fix more of the parts:

- **Display SVG** runs one instance per display, and "presents frames through the display driver" ([0010](0010-svg-core-primitive.md), rule 6). Its rendering starts on the CPU (central processing unit), and GPU (graphics processing unit) acceleration comes later through virtio-gpu and native drivers (rule 10).
- **dm**, the window system, adopts the console surface when it starts ([0011](0011-dm-window-system.md), rule 5).
- **The kernel's log ring** is the source of the console's text. Display SVG reads it by ring position, through a capability the root server passes on ([0042](0042-log-ring-and-panic-path.md), rule 5).
- **The boot framebuffer has a kernel object**, whose state tells the panic path whether it may still draw. The states only go forward, each move is a call on the object, and a display driver must retire the boot framebuffer before it changes the scan-out ([0042](0042-log-ring-and-panic-path.md), rule 6).
- **The framebuffer is also a memory object**: resident, mapped normal non-cacheable, outside the kernel's direct map, and never executable ([0048](0048-kernel-memory-and-address-spaces.md), rule 2). It is a boot object, and belongs to no job ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 1). The root server passes it to `bootfb` ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5).

The rest is the [design backlog's D55](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate): the interface Display SVG presents frames through, how input reaches Display SVG, several displays, and how the import and the kernel's stop work. C24 builds `bootfb` and the handoff in M3, and C48's hardware drivers "use the display-driver interface decided for C24" ([build plan](../design/build-plan.md)). So the interface's shape has to be fixed now, although no Display SVG exists until C45, in M6.

The research for M3 found three gaps in what is settled:

- **"Adopt" means three things.** In 0009, rule 4, `bootfb` adopts the boot framebuffer: it takes its memory. In 0042, rule 6, the state Adopted means that Display SVG has claimed the display and the kernel has stopped drawing. In 0011, rule 5, dm adopts the console surface. The build plan's M3 "Done when" says "`bootfb` adopts the boot framebuffer, but the kernel keeps drawing", which reads as a contradiction of 0042. The unpublished interface `aspis.kernel.boot_framebuffer` calls the move `adopt()`.
- **Retiring from Kernel isn't described.** The interface's error list lets `retire()` succeed in any state, but 0042's table reads as Kernel, then Adopted, then Retired. A hardware driver that starts before Display SVG, as on a node with no Display SVG, or on the Pi 4, would retire from Kernel.
- **The log ring alone can't say what is on screen.** Which records the kernel drew depends on the level filter, the cell size, wrapping, scrolling and the cursor. Display SVG needs those to lay out the same text.

Three shapes were considered for the interface:

- **A. Driver-owned buffers.** The driver gives a client memory to render into, and the client presents it with damage rectangles, the parts that changed. Genode's older framebuffer session worked this way, as do the Direct Rendering Manager's (DRM's) dumb buffers and page flips in Linux's kernel mode setting (KMS). It is the simplest for `bootfb`, and the research recommended it, with buffer import as a later minor.
- **B. Client-owned buffers, imported by the driver.** The client renders into its own memory, and the driver imports it. In Wayland, a client attaches a buffer to a surface, marks damage and commits, and the compositor sends `wl_buffer.release` when it no longer uses the buffer, after which the client may reuse it. Fuchsia's display coordinator imports images from shared buffer collections (`ImportBufferCollection`, `ImportImage`), commits a configuration with a stamp, and reports which stamp is displayed at each vertical sync. B gives the zero-copy path a GPU wants, and keeps one shape from `bootfb` to hardware drivers. Its cost is an import, release tracking and, on hardware, importing buffers for direct memory access (DMA).
- **C. Drivers as clients of Display SVG.** Genode 20.08 turned its roles upside down: display drivers became clients of the graphical user interface (GUI) server's Capture session and pull pixels from it, so the server "does no longer depend on the well-being of any driver". In M3 there is no Display SVG for `bootfb` to pull from, and C would reverse 0010, rule 6.

The project owner chose B. From C20a, the kernel programs the SMMUv3, Arm's System Memory Management Unit, version 3, which is the input/output memory management unit (IOMMU) on Arm ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 2). So a hardware driver can map a client's buffer for its device to read, without seeing physical addresses ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rule 4), and `bootfb` needs no DMA at all.

Two smaller choices were made with it. Either `bootfb` holds the boot framebuffer's kernel object and makes the kernel call when Display SVG claims through it, or Display SVG holds the object and calls the kernel itself. The first keeps the state that the panic path reads with the driver that scans out. And the claim could return the console's state, nothing (Display SVG would recompute the layout, and the kernel's layout rules would become an interface), or a copy of the pixels. C45 can't add results to a method once it is published, so the result is fixed now.

Claude drafted this record from the project owner's answers to M3's design questions on 2026-12-14. The owner accepted every recommendation here except the buffer model, and chose client-owned buffers (B) over driver-owned ones (A).

## Decision

1. **Display drivers serve `aspis.display/1`.** Its number is `0x020e`, in [0070](0070-the-object-id-format.md)'s well-known table (rule 5). C20b bound it with a first draft of the interface, and C24 completed the draft. It stays unpublished until 256 windows and the mouse are in, like the other interfaces of the windows, those of the login and those of rights (the project owner, 2026-12-31). Until then it was to wait for its first real client or hardware driver (C45 or C48). Both use it in the boot tests now: Display SVG (C45a), and the driver of a virtio GPU (C48; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md)), for which the pointer and the list of modes were added. 1.0 is published once the login has used it (the project owner, 2026-12-26).
   - It lists outputs from 1.0, so several displays need no new major.
   - A client claims an output exclusively. Display SVG is one instance per display ([0010](0010-svg-core-primitive.md), rule 6), so one client per output is enough.
   - A driver allocates no buffers for clients. Driver-owned buffers don't exist in `aspis.display/1`.
2. **A client renders into its own memory, and imports it.**
   - `import_buffer(memory, format, width, height, stride)` takes a capability to the client's own memory object with the read right, which lets the driver map it readable but not writable ([0049](0049-capability-spaces-rights-and-revocation.md), rule 2; [kernel specification, rights by object type](../design/kernel-specification.md#rights-by-object-type)). The driver maps it read-only and returns a buffer ID (identifier).
   - The client presents a buffer ID with damage rectangles.
   - `import_buffer` and `present` are refused with a typed error before the client has claimed the output.
3. **A presented buffer is busy until the driver releases it.** The client doesn't write a busy buffer.
   - Each output has a release eventcount ([0053](0053-eventcounts.md)), which names the last frame whose buffer the driver has released.
   - Each output also has a frames-presented eventcount, which counts the frames that reached the screen.
   - The client can wait on both, as on any eventcount, and only the driver advances them.
4. **`bootfb` copies, and hardware drivers will import for scan-out.**
   - At each present, `bootfb` copies the damaged rectangles from the client's buffer into the framebuffer, by CPU, and releases the buffer at once. M3 uses no DMA for display.
   - Hardware drivers import buffers for scan-out through the IOMMU: they map the client's buffer into their device's I/O address space, in the SMMUv3 that the kernel programs from C20a ([0075](0075-the-device-manager-the-smmuv3-and-dma.md), rules 2 and 4).
   - Mode setting and page flips are methods of `aspis.display/1` that a driver may refuse. `bootfb` refuses them with a typed error, since the firmware set its mode ([0009](0009-text-as-graphics-console.md), Consequences).
   - **The first hardware driver, `virtio-gpu`, sets modes, and flips by itself** (C48; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rules 4 and 8). Its device can't scan out a client's memory. It reads the buffer through the IOMMU, copies the damage into a picture that isn't on the screen, and shows that. So the method `flip`, which scans out a client's own buffer, is refused by this driver too.
   - `modes` lists the sizes that `set_mode` takes. A new size ends the session's buffers.
   - **An output may have a layer for a pointer.** The client that has the output gives the image and the place (`set_pointer`, `move_pointer`), and no frame is drawn for them. `output.pointer_side` is 0 where there is no such layer, as with `bootfb`, which refuses both methods.
5. **`bootfb` holds the boot framebuffer's kernel object**, with the framebuffer's memory object.
   - Display SVG claims the display through a driver's output, and that driver makes the kernel call. It is `bootfb`, or `virtio-gpu` on a machine that has the device.
   - A hardware driver gets its own copy of the object's capability. One that takes over the same scan-out, such as the Pi 4's display pipeline, retires the framebuffer with it.
   - **`virtio-gpu` claims with it, and never retires.** Its device is a second screen beside `ramfb`, not another scan-out of the same memory. It also has the framebuffer's memory object, to be read by its device: until the claim its screen shows what the kernel draws ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rules 2 and 3).
6. **The boot framebuffer's states are Kernel, Claimed and Retired** (0042, rule 6, as edited with this record). Claimed replaces Adopted, and means that Display SVG has claimed the display through a display driver and the kernel has stopped drawing.
   - `retire` is allowed from Kernel as well as from Claimed. The kernel stops drawing at either move.
   - A second `retire` succeeds and does nothing.
   - **A driver whose screen isn't the framebuffer's may leave the kernel steps for a panic** (`on_panic`, C48). The kernel makes them after the report is drawn, and the device then shows it ([0042](0042-log-ring-and-panic-path.md), rule 7).
   - The interface's `adopt()` becomes `claim()`, and its state `adopted` becomes `claimed`. "Adopt" keeps its meaning in 0009, rule 4 (`bootfb` takes the framebuffer) and 0011, rule 5 (dm takes the console surface).
7. **`claim` returns the console's state** at the moment the kernel stops drawing: the ring position of the first record on screen and the line within it, the cursor, the cell size, the rows and columns, the first row that holds text (the title and the logo are above it), the level filter, and whether this call stopped the drawing. The kernel stops at that call, so the values are exact. With the log ring ([0042](0042-log-ring-and-panic-path.md), rule 5), they let Display SVG lay out the same text the kernel drew. It leaves out servers' records, whose tags start with `user:`, since the kernel never draws those (0042, rule 4). The driver passes them on in its answer to the claim of its output. A later claim changes nothing and returns the same state, with that last value false, and the driver then answers its client with no console. After a retire, a claim is refused. *Built (C45a), in test images so far:* Display SVG claims with its first whole frame that shows a root document. It lays the console's text out from this state and the log ring, in a surface of its own that looks as the kernel drew it, pixel for pixel, and goes on from there with the kernel's later records. A run of it that gets no console begins with the ring's oldest record ([0103](0103-display-svgs-surfaces-the-focus-and-the-pad.md), rule 15).
8. **Input, seats and several displays' policy are decided for M6**, in a new backlog entry, [D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to). It starts from input drivers that publish server streams ([0066](0066-capability-parameters-and-server-streams.md), rules 6 to 8) of HID (Human Interface Device) usages and pointer events. For one path of keyboards and one of pointers, [0100](0100-input-from-keyboards-and-pointers.md) decides it, and turns that around: a driver pushes its events, as HID usages, to the server that has the input (its rule 1 says why). Seats and several displays stay open.

The boot framebuffer's states, and the calls that move it:

```mermaid
stateDiagram-v2
    [*] --> Kernel
    Kernel --> Claimed: claim, through a display driver
    Kernel --> Retired: retire
    Claimed --> Retired: retire
    Retired --> Retired: retire, which does nothing
    note right of Kernel
        The kernel draws its console.
        A panic is drawn on it.
    end note
    note right of Claimed
        The kernel has stopped drawing.
        A panic is still drawn on it.
    end note
    note right of Retired
        No panic is drawn on it again.
    end note
```

A claim and a frame, as C24 tests them on `bootfb`:

```mermaid
sequenceDiagram
    participant C as Client (Display SVG from C45)
    participant B as bootfb
    participant K as Kernel
    C->>B: claim an output
    B->>K: claim()
    K-->>B: the console's state (the kernel stops drawing)
    B-->>C: the claim, with the console's state
    C->>B: import_buffer(memory, format, width, height, stride)
    B-->>C: buffer ID
    C->>B: present(buffer ID, damage rectangles)
    B->>B: copy the damaged rectangles into the framebuffer
    Note over B: advance the frames-presented and release eventcounts
    B-->>C: presented
```

## Consequences

- **D55's display half is settled.** The display driver interface, the holder of the boot framebuffer's object, the names of its states and what the claim returns are decided here. Input, seats and several displays' policy move to D163, under M6, before C45 and C46.
- **The conflict over "adopt" is closed.** 0042's state is Claimed, and "adopt" keeps one meaning in each of 0009 and 0011. The build plan's M3 "Done when" says that `bootfb` holds the boot framebuffer, and Display SVG moves it to Claimed in M6.
- **Nothing claims the display in a production image so far.** The kernel keeps drawing until Display SVG claims it, and only test images have that program (C45a). It comes into production with the window manager. C24's tests claim, present, check that the kernel stopped drawing, retire, and check that a forced panic skips a retired framebuffer.
- **A client pays for its own buffers.** A buffer's pages come from the client's job ([0057](0057-memory-objects-and-the-pager-protocol.md), rule 2). The driver pays only for the mappings, whose records come from its own address space's job ([0048](0048-kernel-memory-and-address-spaces.md), rule 1). So a driver needs a bound on how many buffers a client may import. It is 4 in both drivers.
- **One shape serves `bootfb` and hardware.** `virtio-gpu` takes the same buffers, and has its device read them through the SMMUv3. It accepts anonymous memory that is no clone, whose rows follow each other without a gap ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 6). A client writes to each page of a buffer before it imports it: a device's mapping gives the missing ones to the client's job, and fails if the job hasn't the memory for them.
- **`bootfb` costs a copy.** Every present copies its damage by CPU into non-cacheable memory, which is enough for a console. Nothing times a copy against the scan-out, so a large update may tear. `virtio-gpu` never shows a frame half drawn, but has no vertical synchronization either.
- **Import is local.** A capability to a mutable memory object can't cross nodes ([0066](0066-capability-parameters-and-server-streams.md), rule 4), so `import_buffer` is a local method. A remote client draws through a surface on Display SVG ([0010](0010-svg-core-primitive.md), rule 8), never through the driver.
- **Releases come in frame order.** An eventcount only goes up, so the release eventcount can name only the last frame released. A buffer presented as frame n is free once the count reaches n.
- **A restart doesn't give the console back.** `bootfb` and the other drivers restart under supervision ([0082](0082-supervision-of-system-servers.md), rule 2). A restart ends its claims and imports, so clients claim and import again. The kernel object's state doesn't go back, so the kernel never resumes drawing after a claim.
- **Settled in C24** (December 2026). This record left some details to C24. These are built and tested, in the kernel, in a driver's logic on the host (`crates/display`) and with `bootfb` on QEMU. Whose claim it is, the formats' and buffers' bounds but for the memory, the eventcounts, and the end of a claim hold for `virtio-gpu` too, which shares the code. They are Claude's defaults:
  - **A second `claim()`** of the kernel object changes nothing (rule 7). So `bootfb` and its client can each restart without knowing what an earlier run did.
  - **The console's state** has the same fields in `aspis.kernel.boot_framebuffer` and in `aspis.display/1`, but for the last: `aspis.display/1` leaves the whole state out when the call didn't stop the drawing.
  - **Whose claim it is.** A claim and its buffers belong to the session that made it, and end with it. A newer session of the same grant takes the output over, and the older one's buffers end. The older session is refused while the newer one has the output, so a hung client can't take the screen back from its replacement. A session of another grant is refused.
  - **A retire during a copy** ends the copy at the next band. A band is at most 128 rows of one damage rectangle, and `bootfb` asks the kernel before each whether the framebuffer is retired. So at most a band is written after a retire. A question before each row costs more than the row's pixels, and made a pad of 1024 × 700 pixels take 2.6 seconds on QEMU. `present` answers `output_gone`, and no frame is counted, though part of the damage may have been written. A retire stops nobody but the kernel. So a hardware driver that goes on using the same memory needs `bootfb`'s mapping of it taken away first. `virtio-gpu` doesn't use it. Who does that is open until such a driver is built (C63).
  - **Pager-backed memory** is refused at import. Only an anonymous memory object is taken.
  - **A busy buffer** can't be presented to a driver that copies, since it releases each buffer before it answers.
  - **Formats and bounds.** An output offers one format, the framebuffer's own. A buffer is as large as the output. It has at most as many octets as rows that each begin a page of their own need, and never more than 128 MiB: rows that lie further apart show nothing more, and would take more of `bootfb`'s addresses. More is `bad_buffer`. A frame has at most 16 damage rectangles, and their areas add up to at most the output's. The errors' names are in the interface's file.
  - **The eventcounts** come from a method, `points`, as read-only capabilities.
  - **A buffer's memory that goes away during the copy** makes `present` answer `buffer_lost`. Part of the damage may be on the screen, and no frame is counted. The same goes for a page that was never written. The answer comes at once: `bootfb` waits neither for a pager nor for memory of the client's job. A page that the client gives back while its band is being copied may read as zeros instead, in the client's own picture.
  - **How `bootfb` reads a buffer.** A thread of its own, the copier, loads the pixels from a read-only mapping and stores them into the framebuffer. The mapping derives from the client's capability ([0049](0049-capability-spaces-rights-and-revocation.md), rule 4), so a revocation takes it away, and its fetch timeout is 0 ([0056](0056-faults-and-page-fetch-deadlines.md), rule 4), so a load never waits. Where a page is gone, the copier takes a fault, which the driver's main thread receives. It answers the client, and the same thread starts again from its beginning, so a lost frame costs the driver no memory. Nor does a buffer that is there: the kernel takes a page table of the driver's memory for the first load in each 2 MiB of addresses, and keeps it when the buffer goes, so `bootfb` has the tables made at its start, for every address at which it maps a buffer. Otherwise buffers whose rows lie far apart could use up its memory for every client after them. A fault at any other address is the driver's own mistake, and ends it. Before it draws anything the driver asks the kernel whether every page under the damage is there, since a load would make one that was never written. One question is enough for a memory object with no page missing. Otherwise it asks for each page once, however many rectangles lie on it. The first `bootfb` had the kernel read 512 octets a call, which took 1.75 seconds for a pad of 1024 × 700.
  - **No output.** On a node with no linear framebuffer, or one in a format it doesn't know, `bootfb` runs and lists no output, so the boot's order and clients' grants are the same on every machine ([0073](0073-the-root-server-and-the-boot-manifest.md), rule 5).
  - **When a claim ends.** `bootfb` looks after each message whether the session that has the output still lives. The root server has the sessions of a client that died ended ([0066](0066-capability-parameters-and-server-streams.md), rule 5), and that end is a message too. A copy that is under way holds the answer to it up, and the root server waits 1 second for that. It then goes on with the client's end, which takes the client's memory away and so stops the copy, and asks once more 10 seconds later, or before the client's next run. So the claim ends when the client dies, or some 10 seconds later, and until then another grant is refused the output. The next run of the same grant takes it over at any time.
  - **A picture that nobody keeps up goes dark.** Once a claim has ended and nobody has claimed the output again for 30 seconds, `bootfb` paints all of the screen black. Otherwise the last picture of a client that isn't started again would stay, look alive, and might show what is private. A client that restarts under supervision claims well before that, and the claim ends the wait. So does a client whose driver was started again: Display SVG asks its driver 5 seconds after the last answer whether the output is still its own, since a picture that stays as it is needs no call that would say so. `bootfb` never does this over the kernel's console, since it waits only after a claim, nor on a framebuffer that is retired, which it asks the kernel before each 128 rows. A run of `bootfb` that finds the framebuffer claimed waits the same 30 seconds from its start. The log says it once the screen is dark (C45a). `virtio-gpu` does the same on its own screen. The project owner agreed to the black screen after 30 seconds on 2026-12-26.
  - **Two threads, one at a time.** The main thread serves every call, and waits while the copier copies. So `present` returns once the damage is on the screen, no buffer is unmapped under a copy, and every other call waits meanwhile, the root server's among them. Each thread has a share of its own, on the same core.
- **What a copy takes, and the share it needs.** Measured in QEMU's own emulation on the development machine, with 1024 × 768 pixels, where the main thread has 1 ms and the copier 2 ms in each 10, 30% of a core. A line of text takes about 1 ms. A pad of 1024 × 700 pixels that scrolls takes 2 ms, or up to 17 if a budget is spent. A new buffer's first frame takes 0.1 seconds, nearly all of it page faults. Before the copies took 64 octets at a time (`crates/rt/src/copy.rs`, 2026-12-30), these two were 30 to 55 ms and 0.2 to 0.5 seconds. That is the share that a login needs. With 1 ms in 20 for each thread, 10% in all, the pad took 44 ms then, but a new buffer's first frame 1.2 seconds, and a slower host would have nothing to spare. That share wasn't measured again.
- **Production gives each of the two threads 1% of a core,** since nothing draws there yet. The boot tests that draw, those with Display SVG among them, give the main thread 10% and the copier 20%, which is the share that a login needs. With 1% each, the first frame of the driver's life takes 13 seconds, and 28 for a client that means harm. Whoever adds the first client that draws gives the driver the larger share, for which production has no room on a node with one core, or has it answer the root server between parts of a copy. Two more limits hold, on the largest screen that is supported:
  - **A copy must take well under the time that `bootfb`'s manifest row gives it to be ready,** 20 seconds. When any client with a grant on `bootfb` starts, the root server asks `bootfb` to mint the grant, and gives it that time in all ([0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4). A driver that is still copying then counts as failed: the root server ends it, and the client that was drawing loses its claim, its buffers and its frame.
  - **It must take under 1 second for a dead client's claim to end at once** (above).
  - A test on the host fails when a production entry has a grant on `bootfb` and one of its two threads has less than 5%. The worst frame of 1024 × 768 that a client can ask for then takes 3.7 seconds: the first of the driver's life, in 16 strips, from a memory object with a page missing. With the share that a login needs, such a frame takes 1.4 seconds later on. A larger screen needs more.
- **On QEMU `ramfb` is never retired** (C48; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 3). virtio-gpu is a second display, not a new scan-out of the same memory. So the kernel can still draw a panic's report on `ramfb`, and the steps of `on_panic` bring it to the GPU's screen.
- **Display SVG uses one driver in each of its runs:** `virtio-gpu` if that has an output, else `bootfb` ([0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md), rule 12).
- **C24 renamed the kernel's interface before it published it.** In `aspis.kernel.boot_framebuffer/1`, `adopt()` and `adopted` became `claim()` and `claimed`. C24 published 1.0 once `bootfb` had used it. C48's `on_panic` is in 1.1, which isn't published yet. `aspis.display/1` stays unpublished (rule 1).

## References

- [0009](0009-text-as-graphics-console.md), rules 2, 4 and 5; [0010](0010-svg-core-primitive.md), rules 6, 8 and 10; [0011](0011-dm-window-system.md), rule 5; [0042](0042-log-ring-and-panic-path.md), rules 5 to 7; [0048](0048-kernel-memory-and-address-spaces.md), rules 1 and 2; [0049](0049-capability-spaces-rights-and-revocation.md), rules 2 and 4; [0053](0053-eventcounts.md); [0056](0056-faults-and-page-fetch-deadlines.md), rule 4; [0057](0057-memory-objects-and-the-pager-protocol.md), rules 1 and 2; [0066](0066-capability-parameters-and-server-streams.md), rules 4 and 6 to 8; [0070](0070-the-object-id-format.md), rule 5
- [0072](0072-the-bind-interface-and-bootstrap-binding.md), rule 4; [0073](0073-the-root-server-and-the-boot-manifest.md), rule 5; [0075](0075-the-device-manager-the-smmuv3-and-dma.md), rules 2 and 4; [0082](0082-supervision-of-system-servers.md), rule 2; [0108](0108-virtio-gpu-and-the-screen-that-a-person-sees.md)
- [Design backlog, D55](../design/design-backlog.md#m3-node-user-space-and-the-entropy-gate) and [D163](../design/design-backlog.md#m6-a-console-you-can-log-in-to); [build plan](../design/build-plan.md), C24, C45 and C48; [node view §4](../design/node-components.md#4-graphics-and-the-console)
- [Wayland core protocol](https://wayland.freedesktop.org/docs/html/apa.html): `wl_surface.attach`, `damage_buffer` and `commit`, and `wl_buffer.release`
- [Fuchsia, `fuchsia.hardware.display` coordinator](https://fuchsia.googlesource.com/fuchsia/+/refs/heads/main/sdk/fidl/fuchsia.hardware.display/coordinator.fidl): `ImportBufferCollection`, `ImportImage`, `CommitConfig` and `OnVsync`
- [Genode 20.08 release notes](https://genode.org/documentation/release-notes/20.08): the Capture and Event sessions
- [Linux kernel mode setting](https://docs.kernel.org/gpu/drm-kms.html): dumb buffers, page flips and vertical-blank events
- [HID Usage Tables 1.7](https://usb.org/hid), from the USB (Universal Serial Bus) Implementers Forum
