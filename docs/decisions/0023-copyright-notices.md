<!-- SPDX-FileCopyrightText: 2026-2027 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# 0023. Copyright notices

- **Status:** Accepted
- **Date:** 2026-11-24, updated 2027-01-01

<!-- REUSE-IgnoreStart -->

## Context

The direction: copyrights are 2026 Nicole Roy for novel work and code.

[0008](0008-mpl-2.0-license.md), as first accepted, did three relevant things:

- it licensed all ASPIS code under MPL-2.0;
- it required every source file to begin with `SPDX-License-Identifier: MPL-2.0`;
- it left the documentation license to a separate decision, which [0033](0033-contributions-docs-license-and-notice-years.md) has since made.

The REUSE specification standardizes machine-readable copyright and license tags in each file, `SPDX-FileCopyrightText` and `SPDX-License-Identifier`, which tools can check.

Those tags are for whoever reads the source. On 2026-12-24 the project owner decided that a running system shows a rights legend too, at boot and after login, as the Apollos did, with today's facts in place of the old ones. The project owner also accepted the legend's text (rule 5). The old text called the software restricted. ASPIS never says that, since the Mozilla Public License 2.0 gives everyone the right to use, copy and change it ([0008](0008-mpl-2.0-license.md)).

## Decision

1. **Novel work and code name Nicole Roy as the copyright holder.**
   - Novel work means ASPIS's own documents, designs and diagrams.
   - Code means everything [0008](0008-mpl-2.0-license.md) covers.
   - A notice names the years as a range. It starts with the year the holder first published the file, so `2026 Nicole Roy` for a file first published in 2026.
   - When the holder changes the file in a later year, the notice becomes a range up to that year: `2026-2027 Nicole Roy`. The range runs from the first year to the latest, with no gaps listed.
   - Each holder's line counts that holder's own changes. A contributor's change doesn't extend Nicole Roy's range ([0033](0033-contributions-docs-license-and-notice-years.md), rule 4).
2. **The notice and the license are SPDX tags at the top of each file, in that file's comment syntax.**
   - **Source files** begin with both tags, as [0008](0008-mpl-2.0-license.md), rule 2 requires. In Rust:

     ```rust
     // SPDX-FileCopyrightText: 2026 Nicole Roy
     // SPDX-License-Identifier: MPL-2.0
     ```

   - **Markdown documents** begin with both tags. Line 1 is the copyright tag, and line 2 is the license tag, since documents are licensed under CC BY 4.0 ([0033](0033-contributions-docs-license-and-notice-years.md), rule 2):

     ```html
     <!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
     <!-- SPDX-License-Identifier: CC-BY-4.0 -->
     ```

3. **Third-party material keeps its own notices.** This covers quotations, code copied or vendored from elsewhere, and test vectors taken from standards.
4. **Every existing document gets the notice now.**
5. **A running system shows a notice with three parts:** the version's name ([0101](0101-versions-their-names-and-releases.md)), a copyright line, and the rights legend.
   - **The copyright line** is `Copyright (c) 2026-2027 Nicole Roy and contributors`, with the years that the next item gives it: until the first change of 2027 it said 2026 alone. It names the holder of rule 1, and says "and contributors" because contributors keep their copyright ([0033](0033-contributions-docs-license-and-notice-years.md), rule 1).
   - **Its years** are a range by rule 1, taken from the source, never from a clock: builds are reproducible ([0038](0038-reproducible-builds-and-provenance.md), rule 1), and a node's date can be wrong. The line speaks for all of the code, so its years run from the earliest in any of the code's notices to the latest. A test compares the two. Documents don't count: they aren't part of what runs.
   - **The legend** has the title `RIGHTS LEGEND` and this text, word for word:

     > Use, duplication, modification or disclosure of this software, by the U.S. Government or anyone else, is subject to the Mozilla Public License 2.0. For the Government it is commercial computer software, provided under its public license (DFARS 227.7202-1, FAR 12.212).

   - **Where it is shown.** At every boot, on the screen and on the serial line, after the kernel's own first lines and before those of any server. That is built. Then in the first pad of each login, before the first prompt, which comes with the login. A panic report may take its place on the screen.
   - **One source.** The text stands once, in the library `aspis-version` (`crates/version`), and every place that shows it takes it from there.
   - **It grants and limits nothing.** The license does that, and the legend names it. A program, a client or an administrator needs no right to see it.

<!-- REUSE-IgnoreEnd -->

## Consequences

- **The tags follow REUSE**, so a check can confirm that every file carries its notice and its license.
- **Outside contributions need a policy.** Copyright in a contribution stays with its author unless an agreement assigns or licenses it. The policy is the DCO, and contributors keep their copyright ([0033](0033-contributions-docs-license-and-notice-years.md), rule 1).
- **Notices change in a new year.** The first change a holder makes to a file in a new year extends that file's range.
- **The notice on the screen isn't legal advice.** The two rules it cites say that the Government acquires commercial computer software under the licenses customarily provided to the public. Neither says in words whether an open-source license makes software commercial. Whoever needs an answer to that asks a lawyer. If one of the rules changes its number or its text, the legend has to be looked at again.

## References

- [0008. License: MPL-2.0](0008-mpl-2.0-license.md); [0033. Contributions under the DCO, documents under CC BY 4.0, and year ranges in notices](0033-contributions-docs-license-and-notice-years.md)
- [0101. Versions, their names, and what makes a release](0101-versions-their-names-and-releases.md): the name, the library, and who shows them; [0038](0038-reproducible-builds-and-provenance.md): reproducible builds
- [DFARS 227.7202-1](https://www.acquisition.gov/dfars/227.7202-1-policy.), paragraph (a), read 2026-12-24 in DFARS Change 5/7/2026, effective 2026-05-07; the address ends with a period. [FAR 12.212](https://www.acquisition.gov/far/12.212), paragraph (a), read 2026-12-24 in FAC 2026-01, effective 2026-03-13
- [REUSE specification](https://reuse.software/spec/)
- [SPDX License List](https://spdx.org/licenses/)
