<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# The call language

*2026-11-25, updated 2026-12-24. The call-language specification: the grammars, octet layouts, tables and worked examples behind the M2 call-language records. It follows ADRs 0062 to 0068, [0069](../decisions/0069-cryptography-libraries.md) for `aspis-crypto`'s entries, and [0071](../decisions/0071-the-call-runtime.md), [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md) and [0079](../decisions/0079-base-discovery-and-enumeration.md) for the call runtime, binding and enumeration. What it says of Cedar schemas and AuthZEN follows [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), which is proposed, not accepted.*

This note is the detail that the call-language records cite. The records say what is decided, what is guaranteed, and why. This note says exactly how: every octet layout, grammar, constraint, table and worked example.

- **The records.** [0062](../decisions/0062-core-rules-big-endian-fixed-width.md) settles the core rules (D11), [0063](../decisions/0063-names-and-the-canonical-call-text.md) names and the canonical call text (D12), [0064](../decisions/0064-the-call-header-and-wire-encoding.md) the call header and the wire encoding (D25), [0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md) typed errors and minor versions on the wire (D26), [0066](../decisions/0066-capability-parameters-and-server-streams.md) capability parameters and server streams (D27), [0067](../decisions/0067-the-aspis-idl.md) the ASPIS IDL (D28), and [0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md) the fuzzing and differential-testing gate (D32).
- **The records win.** If a section here and a record disagree, the record is right and the section is wrong.
- **It changes with the build.** C06, C07, C18, C29, C31 and C71 build what this note describes. A detail here may change with them, as long as every record's rules still hold. A change that would break a rule is an edit to that record, proposed in the pull request that needs it.
- **Open questions are numbered.** Each is listed once, as L01, L02, …, under [Open questions](#open-questions) at the end, and the sections link to them.
- **The records are accepted.** The project owner accepted ADRs 0062 to 0068 on 2026-11-25. The pull request that proposed them also edited four accepted rules in place: [0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 4 (with 0062), [0014](../decisions/0014-versioned-object-apis.md), rule 3 (with 0065), and [0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1 and [0002](../decisions/0002-capability-security-model.md), rule 5 (with 0066). It also corrected the citation in [0037](../decisions/0037-initial-image-format-and-contents.md), rule 1, which called the byte order of messages open.
- **The M3 records are accepted.** [0071](../decisions/0071-the-call-runtime.md) (the call runtime), [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md) (binding), [0074](../decisions/0074-the-memory-server.md) (the memory server), [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md) (devices and direct memory access, or DMA), [0077](../decisions/0077-the-object-store-and-the-storage-servers.md) (storage) and [0079](../decisions/0079-base-discovery-and-enumeration.md) (enumeration) were proposed on 2026-12-14 and accepted on 2026-12-19. The sections that follow them cite them, and the open questions they answer are marked settled, or settled in part where something is still open.

**Conventions.** An octet is 8 bits. Every integer on the wire is big-endian. `%xHH` is one octet. Grammar blocks are RFC 5234 ABNF, with RFC 7405's `%s"..."` for case-sensitive literals. A message is an octet string, held in memory in octet order. A word is eight consecutive octets of a message, starting at a multiple of 8. On kernel IPC the first four words travel in registers, each loaded as the big-endian reading of its octets ([Octets and words](#octets-and-words)).

The sections follow the order of the records: the core rules, names and the call text, the call header, typed errors, evolution on the wire, capability parameters and streams, the IDL, and the fuzzing gate.

## Core rules

[0062](../decisions/0062-core-rules-big-endian-fixed-width.md) settles these. C06 builds them.

### Notation and byte order

- **Notation.** RFC 5234 (STD 68), as updated by RFC 7405, in RFC 5234 §2.4's binary-octet external encoding: one terminal value is one octet. The RFC 5234 core rule `BIT` is never used for binary data. Nothing newer than RFC 5234 and RFC 7405 exists (checked 2026-11-25).
- **Byte order.** Every multi-octet integer in an ASPIS message is big-endian: the most significant octet comes first. Signed integers are two's complement. IDs stay big-endian octet strings ([0001](../decisions/0001-object-identifiers.md)). This settles the item that [0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 4 left to the design session, and ADR 0013, rule 4 is edited to match in the same pull request.
- **Scope.** The core rules serve every ASPIS message, every IDL-generated grammar and the canonical text. The initial image and the boot information keep their own little-endian rules (`u16le`, `u32le`, `u64le`), because they are in-memory structures, not messages ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 1; [0041](../decisions/0041-boot-abi.md), rule 2). QUIC's own variable-length integers stay inside QUIC's framing ([0020](../decisions/0020-realm-certificate-authority.md), rule 3). No ASPIS message uses a variable-length integer.
- **Only unsigned fields are keys.** Two's-complement values don't sort bytewise. A field used as a sort or index key, such as an authorization-tree key or a sequence number, is unsigned.

### The core grammar

C06 commits this file as `grammars/core.abnf`. A grammar that uses the core rules says so on a header line, `; uses: core` ([Checkers](#checkers)). C06 committed it unchanged, and `cargo xtask grammars` checks that the file and the block below stay the same, octet for octet. C07 changed one of C06's rules: on the project owner's decision of 2026-11-26, `text-char` excludes the 66 Unicode noncharacters, through the new rules `text-3` and `text-4`, so that the JSON mapping's output is I-JSON ([0062](../decisions/0062-core-rules-big-endian-fixed-width.md), rule 4; [The JSON mapping](#the-json-mapping)). `utf8-2` to `utf8-4` stay RFC 3629's UTF-8, which the IDL's comments and the lock file use. `grammars/core.vectors` holds its vectors ([Vector files](#vector-files)).

The UTF-8 rules are ASPIS's own text, written from RFC 3629's definition rather than copied from section 4 of the RFC. So the file carries only ASPIS's SPDX tags and needs no REUSE snippet. RFC 3629 (2003) predates the IETF Trust's code-component license (RFC 5378), so copying its ABNF would raise a licensing question. RFC 5234's own core rules (`OCTET`, `DIGIT`, `SP`) are referenced, not copied.

```abnf
; SPDX-FileCopyrightText: 2026 Nicole Roy
; SPDX-License-Identifier: MPL-2.0
;
; ASPIS core rules (ADR 0062).
;
; Notation: RFC 5234 ABNF, updated by RFC 7405, in the binary-octet
; external encoding (RFC 5234, section 2.4): each terminal value is
; one octet. Integers are big-endian: the most significant octet comes
; first. Signed integers are two's complement.
;
; Comments marked "constraint:" are normative (ADR 0013, rule 4) and
; use only the forms ADR 0062 lists. In a constraint, a rule name stands
; for its value as an integer, read as the core type the rule is.
; Every name in this file is reserved: no other grammar may define it,
; in any letter case.

; ---- Integers ----------------------------------------------------
u8          = OCTET              ; 0 .. 255
u16         = 2OCTET             ; 0 .. 65535
u32         = 4OCTET             ; 0 .. 2^32 - 1
u64         = 8OCTET             ; 0 .. 2^64 - 1
i8          = OCTET              ; -128 .. 127, two's complement
i16         = 2OCTET             ; two's complement
i32         = 4OCTET             ; two's complement
i64         = 8OCTET             ; two's complement

; ---- Floating point: IEEE 754-2019, most significant octet first --
f32         = 4OCTET             ; binary32
              ; constraint: canonical float
f64         = 8OCTET             ; binary64
              ; constraint: canonical float

; ---- Booleans ----------------------------------------------------
bool        = %x00 / %x01        ; false / true; no other value

; ---- IDs (ADR 0001) ----------------------------------------------
object-id    = id-authority id-sequence id-version id-class id-random
id-authority = 16OCTET           ; UUID of the minting authority (0001, rule 3)
id-sequence  = 8OCTET            ; unsigned
id-version   = OCTET             ; 1 is defined; others pass through
id-class     = 2OCTET            ; unsigned; the registry is ADR 0070's
id-random    = 5OCTET
object-id-v1 = id-authority id-sequence %x01 id-class id-random
uuid         = 16OCTET           ; RFC 9562 octet order

; ---- Lengths, counts and presence ---------------------------------
len32       = 4OCTET             ; a length in octets, unsigned
count32     = 4OCTET             ; a count of elements, unsigned
octets      = len32 *OCTET
              ; constraint: exactly len32 octets
text        = len32 *text-char
              ; constraint: exactly len32 octets
presence    = %x00 / %x01        ; absent / present

; ---- Struct tails (ADR 0065) ---------------------------------------
; A generic tail, for a struct with no required fields and no optional
; field known to the reader. Generated grammars build each struct's own
; tail from tail-count, tag and octets, and bound its unknown tags
; (ADR 0065).
tail        = tail-count *tail-field
              ; constraint: ascending tags
              ; constraint: exactly tail-count tail-field elements
tail-count  = 4OCTET
              ; constraint: at most 65535
tail-field  = tag octets
tag         = 2OCTET
              ; constraint: not 0

; ---- Unions (ADR 0065) ---------------------------------------------
arm-tag     = 2OCTET
              ; constraint: not 0

; ---- Capability references (ADR 0066) ------------------------------
cap-ref     = %x00-02
              ; constraint: capability index

; ---- Text: UTF-8 without U+0000 or noncharacters (ADR 0062) ---------
; UTF-8 as RFC 3629 defines it, written out here: no overlong forms,
; no surrogates, nothing above U+10FFFF. text-char also excludes the 66
; Unicode noncharacters, as I-JSON does (RFC 7493, section 2.1):
; U+FDD0 to U+FDEF, and the last two code points of each of the 17
; planes, U+FFFE and U+FFFF, U+1FFFE and U+1FFFF, and so on to U+10FFFE
; and U+10FFFF. text-3 and text-4 are utf8-3 and utf8-4 without them.
text-char   = %x01-7F / utf8-2 / text-3 / text-4
text-3      = %xE0 %xA0-BF utf8-tail / %xE1-EC 2utf8-tail
            / %xED %x80-9F utf8-tail / %xEE 2utf8-tail
            / %xEF %x80-B6 utf8-tail / %xEF %xB7 ( %x80-8F / %xB0-BF )
            / %xEF %xB8-BE utf8-tail / %xEF %xBF %x80-BD
text-4      = %xF0 ( %x90-9E / %xA0-AE / %xB0-BE ) 2utf8-tail
            / %xF1-F3 ( %x80-8E / %x90-9E / %xA0-AE / %xB0-BE ) 2utf8-tail
            / %xF4 %x80-8E 2utf8-tail
            / ( %xF0 ( %x9F / %xAF / %xBF ) / %xF1-F3 ( %x8F / %x9F / %xAF / %xBF )
              / %xF4 %x8F ) ( %x80-BE utf8-tail / %xBF %x80-BD )
utf8-2      = %xC2-DF utf8-tail
utf8-3      = %xE0 %xA0-BF utf8-tail / %xE1-EC 2utf8-tail
            / %xED %x80-9F utf8-tail / %xEE-EF 2utf8-tail
utf8-4      = %xF0 %x90-BF 2utf8-tail / %xF1-F3 3utf8-tail
            / %xF4 %x80-8F 2utf8-tail
utf8-tail   = %x80-BF
```

### What the core rules define

- **Every width divides a 64-bit word.** There is no `u24` and no 128-bit integer. Either can be added later as a new core rule without breaking anything.
- **16-octet values are octet strings**, not integers: `uuid`, and request IDs. Nothing does arithmetic on them.
- **`object-id` accepts any version octet**, so an ID of a later version parses and compares bytewise. `object-id-v1` is for the places that need exactly version 1.
- **Booleans are strict.** Any octet other than `%x00` or `%x01` is malformed. NDR and SSH treat any nonzero octet as true. ASPIS doesn't, so each value has one encoding.
- **Floats.** `f32` and `f64` are IEEE 754-2019 binary32 and binary64. ISO/IEC 60559:2020 is technically identical. Encoders write every NaN as the canonical quiet NaN: `7FC00000` for `f32`, `7FF8000000000000` for `f64`. A decoder rejects any other NaN pattern as malformed. That keeps one encoding per value: every accepted message re-encodes to the same octets, which the fuzzing gate checks ([The gate for each target](#the-gate-for-each-target), item 2), and reply caches and signatures compare octets. Positive and negative zero are distinct values, and both are valid.
- **Text.** UTF-8 as RFC 3629 defines it, without U+0000, so a C binding can end a string with NUL, and without the 66 Unicode noncharacters: U+FDD0 to U+FDEF, and U+xFFFE and U+xFFFF in each of the 17 planes. I-JSON forbids them (RFC 7493, §2.1), so a string the JSON mapping writes never holds one. Every decoder of text refuses them as malformed, and every encoder refuses to write them (C07). No Unicode normalization is applied or checked: strings compare octet by octet. The names that need one spelling ([Names and the canonical call text](#names-and-the-canonical-call-text)) are ASCII only, so they need none. A length counts octets, not characters.
- **Sequences** are a `count32` element count followed by the elements. Element types are fixed-size or self-delimiting ([Types](#types)), so no octet length is needed.
- **Byte strings and text** carry an octet length, `len32`. Every one of them has a declared maximum in the IDL, written as a constraint in the generated grammar.
- **One width for every length and count in a value encoding: u32.** That covers sequences, byte strings, text and struct tails' field counts, and also stream batches' entry counts and a pull's `max_items`. Raising a maximum never changes the wire format. The call header's fixed fields have their own widths ([The call-header grammar](#the-call-header-grammar)): the one-octet header-words count and extension word counts, the u64 spill offset and length, the u64 count of a `lost` stream entry, and the QUIC frame's capability count, one octet from 0 to 3, which is a closed code rather than a count that can grow ([QUIC framing](#quic-framing)).
- **Optional values have two encodings.** As a field of an open struct, an optional value is a tail field, present or omitted ([The struct encoding](#the-struct-encoding)). Anywhere else (a closed struct, a sequence element, a union arm) it is `presence`, followed by the value when present.

### The constraint vocabulary

`; constraint:` comments keep the convention of `grammars/initfs.abnf`. They are normative, and a rule name stands for its value as an integer (or, for a decimal text rule, the number it spells). Generated grammars use only the forms below, which C06's checker enforces. Any other constraint text is prose. Prose is allowed only in hand-written grammars, and that format's own decoder tests enforce it, as `crates/initfs` does today. The vocabulary's own ABNF is `grammars/constraint.abnf`, with vectors in `grammars/constraint.vectors` ([L22](#l22-the-constraint-vocabularys-grammar-and-the-rust-checker)). Several forms act on the rule's *target*, and [How constraints bind](#how-constraints-bind) says exactly what each form reads.

| Form | Meaning |
|---|---|
| `exactly R octets` | The rule's target holds exactly R octets. |
| `exactly R E elements` | The target holds exactly R matches of rule E. |
| `exactly R words` | The target holds exactly 8 × R octets. |
| `header words R` | The target ends exactly 8 × R octets after the rule's first octet. For a message rule, that is the message's first octet, so R is the number of 8-octet words through the end of its last header extension ([Word 0](#word-0)). |
| `at most N`, `at least N`, `in N..M`, `not N` | Bounds on the rule's integer value. N and M are decimal, and may be negative for signed rules. |
| `not one of N, M, ...` | The value is none of the listed integers. |
| `length at most N` | The whole match is at most N octets. |
| `not word W1 W2 ...` | The match, as ASCII text, is none of the listed words. |
| `ascending R` | Successive matches of R inside the target strictly increase. A match of R counts for the innermost such target open around it. |
| `ascending tags` | In the target, the first two octets of each element, read as a u16, strictly increase. Generated tails use it, because their known fields begin with literal tags ([The struct encoding](#the-struct-encoding)). |
| `capability index` | The value is less than the message's capability count, and the indexes appear in ascending order, each exactly once ([Capability indexes](#capability-indexes)). The count is out of band: the kernel's message info, or the frame's descriptor table. In a vector file it comes from the `# caps:` directive. A core rule's match is a fragment of a body, so a vector that tests one checks only the range and repeats. |
| `canonical float` | A NaN is the canonical quiet NaN. |
| `remaining octets` | The target takes every octet left in the message, as framed by [the call header](#the-call-header-and-wire-encoding): up to the end of the innermost enclosing match bounded by `exactly R octets` or `exactly R words`, or else to the end of the input. |

### How constraints bind

C06 settled these rules ([L22](#l22-the-constraint-vocabularys-grammar-and-the-rust-checker)). The Rust checker enforces them, and generated decoders follow them.

- **Attachment.** A `; constraint:` comment belongs to the rule whose text holds it: the rule's own lines and its indented continuation lines. A constraint comment outside every rule, at column 0 between rules or after a blank line, is an error. A comment is a constraint comment when its text, after the `;` and any spaces or tabs, starts with `constraint:`, in that case. The constraint is the rest of the line after one or more spaces, without trailing spaces or tabs.
- **Strictness.** `core.abnf`, every grammar that uses it (directly or through another grammar), and every grammar the catalog checks are strict: they hold no prose constraint and no prose-val (`<...>`). Other hand-written grammars, such as `initfs.abnf`, may hold both. The checker counts prose constraints and doesn't enforce them. A prose-val whose text is exactly a rule name, such as `<b>`, names that rule, as RFC 5234 section 2.1 allows and abnf 2.9.1 reads it. Any other prose-val matches nothing, as in abnf 2.9.1. A vocabulary form is enforced in every grammar, strict or not.
- **The target.** Seven forms act on the rule's target: `exactly R octets`, `exactly R E elements`, `exactly R words`, `header words R`, `ascending R`, `ascending tags` and `remaining octets`.
  - The rule's definition, after every `=/`, must be one concatenation. One element counts as a concatenation of one.
  - The target is the first element of that concatenation with a variable repeat: `*`, `n*`, `*m`, or `n*m` with n below m. A fixed count, such as `16OCTET`, and an option `[ ]` don't count.
  - With no such element, the target is the rule's whole match. That is allowed for `exactly R octets`, `exactly R words`, `header words R` and `remaining octets`, as the call header's `frame-rest` uses it. `exactly R E elements` and both `ascending` forms need a repetition, and `exactly R E elements` needs it to repeat rule E itself.
  - Several forms on one target apply together, as `tail`'s two do. A count outside the repetition's own bounds matches nothing.
- **Which match R is.** R stands for its latest match among the constrained rule's own elements so far, at any depth of the rule's own definition, but not inside other rules. If the rule hasn't matched R, the rule that called it is searched, at the point of the call, and so on outward. So `cap-table` finds `frame-rest`'s `cap-count`, and a `len32` inside an earlier field's `octets` is never found. If no rule has matched R, the form fails.
- **How a value reads.** Each rule's reading is fixed when the grammar loads.
  - A rule that is `i8` to `i64`, or is defined as just one of them, reads as two's complement.
  - A rule whose every octet is an ASCII digit reads as the decimal number it spells.
  - Any other rule must have a fixed width of 1 to 16 octets, and reads as an unsigned big-endian integer. So `trace-id`'s `not 0` covers all 16 octets.
  - A rule with no reading can't be R, or carry a value form. A negative bound needs a signed rule, and `in N..M` needs N ≤ M. These are load errors.
  - Every form reads big-endian, so a little-endian grammar such as `initfs.abnf` writes its constraints as prose.
- **Values that fit nothing.** A decimal above 2^64 - 1 is greater than every bound. An empty match has no value, so a form that reads it fails. A negative R, or one larger than the input, holds no octets, words or elements, so its form matches nothing.
- **Framing.** `exactly R octets` and `exactly R words` frame a message: inside the span they bound, `remaining octets` ends where the span ends. `header words R` bounds the header but frames nothing.
- **Capabilities.** In a vector of a core rule, `capability index` checks each index's range and repeats only, since a core rule is a fragment of a body. In a vector of any other rule, the indexes must appear in ascending order, each once, and every index below the count must appear ([Capability indexes](#capability-indexes)).

### Vector files

`grammars/core.vectors` uses the format of today's vector files: `ok` or `err`, an optional `@rule`, a tab, then the octets with C escapes and `\xHH`; and the `# rule:` and `# max-length:` directives. [0062](../decisions/0062-core-rules-big-endian-fixed-width.md), rule 8 adds two things.

- **The tag `errc`** marks a vector that matches the context-free grammar but breaks a constraint. The context-free checker treats `errc` as `ok`, and the constraint checker treats it as `err`, so each such vector tests both.
- **The directives `# caps: N`** (0 to 3) **and `# unwrapped: M`** (a 3-bit mask, in hex) give the capability count and the unwrapped mask that the following lines are checked against, until the next such directive. They stand in for the kernel's message info or the frame's descriptor table, which a vector line can't carry, since it holds only body octets. Without them the count is 0.
- **Positions and repeats.** `# caps:` resets the unwrapped mask to 0. `# unwrapped:` is one hex digit whose bits are below the count. A position delivered unwrapped still has its index, so neither checker judges by the mask; generated bindings' conformance tests do. `# rule:` and `# max-length:` hold for the whole file, and each appears at most once. `# rule:` is needed only when some line has no `@rule`.
- **Strict lines.** Every vector line has its tab, even with an empty body. A `#` line that names one of the four directives must be exactly `# keyword: value`. A file holds no CR; a vector writes one as `\x0d`.
- **`max-length` belongs to the context-free judgment**, so an `errc` vector is within it too.
- **No spaced-hex form.** `\xHH` stays the only escape, so the two readers stay the same ([L22](#l22-the-constraint-vocabularys-grammar-and-the-rust-checker)).

The core vectors cover at least:

- every integer rule at its extremes, and a truncated value (`err`);
- `bool` with `%x02` and `%xFF` (`err`);
- `object-id` with version `%x01` and `%x07` (`ok`), and `object-id-v1` with `%x07` (`err`);
- `text`: plain ASCII; a 4-octet code point; U+0000 (`err`); the overlong `%xC0 %x80` (`err`); the surrogate `%xED %xA0 %x80` (`err`); a length longer than the octets (`errc`); each noncharacter range's ends (`err`) and the code points just outside it (`ok`), in three octets and four, and two noncharacters in an overlong four-octet form (`err`) (C07);
- `f32` and `f64`: the canonical NaN (`ok`), another NaN payload (`errc`), both zeros (`ok`);
- `tail`: an empty tail, `%x00.00.00.00`; two fields in order (`ok`); out of order, duplicated, or tag 0 (`errc`); a count of 65,536 (`errc`);
- `octets` with a length that disagrees (`errc`);
- `cap-ref`: under `# caps: 2`, index 0 and index 1, each alone (`ok` as rule matches); under `# caps: 1`, index 1 (`errc`); index 3 (`err`, since the grammar can't match it).

Whole-message capability vectors (a repeated index, an index no capability fills, a capability no index names) live in the generated grammars' files ([Evolution vectors](#evolution-vectors)).

### Checkers

- **`tools/ci/check-grammars.py`**, changed by C06. The `; uses:` header line takes a list of shared grammars to preload, such as `; uses: core, names`. A grammar whose header says `; uses: core` is loaded into the same rule class as `core.abnf`, so its rules resolve against the core rules. The checker rejects any grammar that defines a core rule name, in any letter case. `initfs.abnf` and `kernel-args.abnf` don't say `; uses: core`, and are unchanged. The Python checker can't bind a length to a repetition, so it checks the context-free grammar only, and treats `errc` as `ok`. It follows `; uses:` transitively, loading each grammar once, and fails on a cycle or a missing grammar. It turns abnf's redefinition warnings into failures, and fails num-vals above 255, empty ranges, and `=/` on a rule the file hasn't defined. It reads files as octets, so it treats a CR as the Rust checker does, and it checks every escape and directive. C07 let it take several roots, each walked for grammars (skipping any path with a space in a component), and `--uses DIR`, where `; uses:` names resolve. CI runs it a second time as `check-grammars.py --uses grammars interfaces crates/idl/tests/data/interfaces`, over the generated grammars.
- **C06's Rust checker**, `crates/abnf`: `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`, no dependencies, MPL-2.0. It parses ABNF, matches vectors and enforces the constraint vocabulary. It bounds its time and memory, because the catalog will run it on publishers' grammars ([0027](../decisions/0027-applications-extend-the-system.md), rule 2). It runs the same vector files, and judges `errc` as `err`.
  - It has a hand-written parser and a matcher that works on sets of states, which is exact for ABNF's ambiguity: alternatives are unioned, and nothing is committed early.
  - Its budgets cover grammar size and nesting, input size, steps (linear in the input, with a cap, and charged for constraint work too), the memory its live states hold, recursion depth, and the steps of a whole vector file ([L22](#l22-the-constraint-vocabularys-grammar-and-the-rust-checker)). A run over a budget is reported as exhausted, never as a match or a mismatch.
  - It rejects undefined rule names and left recursion when a grammar loads, and checks that every constraint can apply where it is written ([How constraints bind](#how-constraints-bind)).
  - `cargo xtask grammars` runs it over `grammars/` and the generated grammars under `interfaces/` and `crates/idl/tests/data/interfaces/`, in CI's `docs` job, on every change, and checks that `grammars/core.abnf` is the block above, octet for octet. `cargo xtask test` runs it too.
- **Two checkers, on purpose.** The Python checker stays in CI as an independent implementation. The two are a differential pair for C71 ([Differential tests](#differential-tests)). Some grammars only the Rust checker rejects: undefined names (abnf 2.9.1 fails one only when a vector reaches it), left recursion (which abnf 2.9.1 answers wrongly), prose and prose-vals in strict grammars, misused constraints, and constraint integers out of range. On very deep input, Python's recursion limit gives a parse error where the Rust checker reports exhaustion. So the differential compares only grammars both accept, and only answers both give.
- **No spaced-hex form.** `\xHH` stays the only vector escape ([L22](#l22-the-constraint-vocabularys-grammar-and-the-rust-checker)).

## Names and the canonical call text

[0063](../decisions/0063-names-and-the-canonical-call-text.md) settles these. C07 builds them, with C06's checker.

### Interface and type names

- **One name grammar for interfaces and types.** Names are dotted, reverse-DNS, lowercase ASCII, with at least two labels ([0027](../decisions/0027-applications-extend-the-system.md), rule 7). Labels use `a-z`, digits and `_`, never `-`. Every type name is then a Cedar entity-type path, and every action string is a Cedar string and an OAuth scope-token, with no escaping.
- **Publishers transliterate DNS names the D-Bus way.** A hyphen becomes `_`. A label that starts with a digit, or that is one of Cedar's reserved words `true false if then else in is like has`, or one of `self`, `super` and `crate`, which Rust can't take as raw identifiers in a module path, takes a leading `_`. Examples: `org.aspis_os.sql`, `org._7_zip.archive`, `_in.co.example.ledger`, `io._crate.registry`. (`.in`, `.is` and `.like` are real top-level domains that are also Cedar reserved words.)
- **The `aspis.` prefix is reserved** by ASPIS policy, as Fuchsia reserves `fuchsia.`. `aspis` isn't a top-level domain (IANA root zone list, version 2026112402), and no registration is needed. Where the reservation is enforced, and who owns other prefixes, is D110's ([L03](#l03-minting-application-ids-and-prefix-ownership)).
- **An interface and a type may share a name.** The discovery note's `org.example.sql.table` is both. References tell them apart, because an interface reference carries `/major`.
- **Limits.** A label is 1 to 63 octets; a name at most 255.

### Member names

- **Members are lower snake_case**: methods, fields, parameters, results, errors, enum values, union arms and action groups.
- **No two underscores in a row, and no trailing underscore.** That keeps generated rule names one to one ([Generated grammars](#generated-grammars)).
- **A few words are refused**: Cedar's reserved words, and `self`, `super` and `crate`, which Rust can't take as raw identifiers.
- **Members are frozen within a major version**, because Cedar actions, scopes and the call text use them.
- **Limit.** At most 63 octets.

### Interface references

An interface reference carries a major and an optional minor, as `aspis.catalog/1` or `aspis.catalog/1.2`. A missing minor means `.0`. Majors and minors are 0 to 65,535, to fit the `u16` fields that carry them on the wire, such as the error envelope's major. The wire's range is wider than what an IDL file may declare: a file's minor is at most 1,023 ([Types](#types), Limits).

- **In a requirement**, the minor means "this minor or later" ([0014](../decisions/0014-versioned-object-apis.md), rule 3). Requirements are a bind, a query, a manifest, an IDL `use` line and a `cap<...>` type.
- **In a registration or a catalog result**, it means "exactly this version".

### Method numbers

- **Method numbers sit beside names.** The IDL declares every method as `@n name(...)`. The wire carries the number ([Word 0](#word-0)); text forms carry the name.
- **Within a major, names and numbers are each unique**, never renamed and never reused. There is no overloading. A retired number is kept with `reserved @n;`.
- **IDL methods use 1 to 65,279** (`0x0001` to `0xFEFF`). 0 is invalid. `0xFF00` to `0xFFFF` are the call protocol's own methods ([Protocol methods](#protocol-methods)), so they never collide with an interface's.
- **The minor version is never in an action name.** The minor spoken on a session is fixed when the session is made, by its bind if it has one ([0014](../decisions/0014-versioned-object-apis.md), rule 4; [Binding](#binding)). So it is logged once, there, not with each call.

### Action groups

- **An interface declares its action groups**, and each method names the groups it belongs to ([Attributes](#attributes)).
- **A minor may add a new method to an existing group.** It may not move an existing method between groups, or remove one from a group. A grant names the group, so it then covers the new method too. The project owner decided that on 2026-12-22 ([L11](#l11-groups-that-grow-in-a-minor)). `idlc check` and `idlc lock` print each such method, so that a reviewer sees it: `v1.idl: note: 1.2 adds newest to @read: every grant of that group covers it`. It is a note, never an error ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 5, proposed).
- **A group belongs to one major**, as `aspis.io/1/@read`. A policy that covers two majors names both groups ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 4, proposed).
- **Realm actions that aren't methods**, such as `discover` ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 8), become methods of a well-known interface, such as `aspis.catalog/1/discover`. C51 and D110 confirm it. `discover` applies to every object type, and is evaluated against the object being discovered. Until the catalog's interface declares it, the Cedar fragment of `aspis.pdp/1` does ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 4, proposed).

### The names grammar

C07 committed this file as `grammars/names.abnf`. It is hand-written, and `cargo xtask grammars` checks that the file and the block below stay the same, octet for octet. `DIGIT` and `SP` are RFC 5234 core rules. It uses `grammars/json.abnf`, which C07 also wrote: compact RFC 8259 JSON, written from RFC 8259 and RFC 8785 rather than copied, with every rule prefixed `json-`. It also uses `grammars/object-id.abnf`, the object ID text form `object-id-text` ([0070](../decisions/0070-the-object-id-format.md), rule 2), which `json.abnf` uses for `json-id` too. So `names.abnf` holds no prose-val, and the catalog can load it strictly, with the text grammars that use it.

```abnf
; SPDX-FileCopyrightText: 2026 Nicole Roy
; SPDX-License-Identifier: MPL-2.0
; uses: json, object-id
;
; Names, references, action strings and the canonical call text (ADR 0063).
; Literal words use RFC 7405 %s"...": plain ABNF strings are case-insensitive.
; Object IDs are object-id.abnf's text form, object-id-text, and hex is
; its rule too (ADR 0070, rule 2).

; ---- Names --------------------------------------------------------
name          = label 1*( "." label )
                ; constraint: length at most 255
label         = lc-alpha *lchar / "_" ( lc-alpha / DIGIT ) *lchar
                ; constraint: length at most 63
                ; constraint: not word true false if then else in is like has self super crate
lchar         = lc-alpha / DIGIT / "_"
lc-alpha      = %x61-7A                       ; a-z only
interface-name = name
type-name     = name

member-name   = lc-alpha *( lc-alpha / DIGIT / "_" ( lc-alpha / DIGIT ) )
                ; no "__" and no trailing "_", so "--" never comes from a
                ; name in generated rule names (ADR 0067)
                ; constraint: length at most 63
                ; constraint: not word true false if then else in is like has self super crate

; ---- Versions and references -------------------------------------
number        = "0" / %x31-39 *4DIGIT         ; no leading zeros
                ; constraint: at most 65535
major         = number
minor         = number
interface-ref = interface-name "/" major [ "." minor ]

; ---- Actions, groups and scopes ------------------------------------
action-name   = interface-name "/" major "/" member-name    ; one method
group-name    = interface-name "/" major "/@" member-name   ; an IDL action group
all-methods   = interface-name "/" major "/*"               ; every method of the major
action-ref    = action-name / group-name / all-methods
scope-token   = action-ref                    ; the ASPIS form of an RFC 6749 scope-token

; ---- Errors ---------------------------------------------------------
error-ref     = interface-name "/" major "!" member-name
              / object-id-text "/" major "!#" error-code-text  ; name not known
error-code-text = number
                ; constraint: in 1..65535

; ---- Canonical call text (output only) ---------------------------------
call-text     = action-name SP target [ SP call-args ]
target        = object-id-text / "-"          ; "-": a [kernel] call, named by capability (ADR 0050)
call-args     = json-object                   ; per method, generated (ADR 0067)
reply-text    = %s"ok" [ SP reply-results ]
              / outcome-word SP error-ref
outcome-word  = %s"refused" / %s"failed" / %s"unreachable" / %s"indeterminate"
reply-results = json-object                   ; per method, generated (ADR 0067)
request-id-text = 32hex                       ; for log records and spans, not the call text
```

`call-args` and `reply-results` accept any compact JSON object. Each method's text grammar gives the exact form, from RFC 8259's grammar and [the JSON mapping](#the-json-mapping) ([Generated grammars](#generated-grammars)).

Only `interface-ref`, `action-ref` and `error-ref` are ever parsed: by the policy decision point (PDP), the token library and the catalog. An `action-ref` is at most 326 octets.

### One string everywhere

An action name such as `aspis.catalog/1/watch` is, unchanged:

- **the Cedar action UID** `aspis::Action::"aspis.catalog/1/watch"`. Each interface major's schema fragment declares its actions as quoted strings in the one namespace `aspis`. Groups are `aspis::Action::"aspis.catalog/1/@discover"`. `all-methods` isn't declared as a Cedar group; whether a scope of `*` is expanded by the ceiling rule is D85's ([L10](#l10-scope-semantics));
- **the AuthZEN `action.name`** ([0019](../decisions/0019-authzen-decision-protocol.md), rule 4);
- **a token's scope-token.** Every character fits RFC 6749 §3.3's `scope-token`. Scopes are case-sensitive, and lowercase-only names can't differ by case. Scope semantics are D85's;
- **the OpenTelemetry span name and `rpc.method`**, with `rpc.system.name = aspis` (semantic conventions v1.45.0, RPC spans, stable);
- **the HTTPS binding's path**, as a suggestion to D116. Every character is an RFC 3986 `pchar`.

**Types in Cedar and AuthZEN.** A type name maps to a Cedar entity type by replacing each `.` with `::`: `aspis.file` becomes `aspis::file`. Entity UIDs are `aspis::file::"<object-id-text>"`, the object ID in its text form ([0070](../decisions/0070-the-object-id-format.md), rule 2). The AuthZEN `resource.type` is the type name verbatim. ASPIS's built-in entity types follow the same rule, such as `aspis::principal`. Only the action type, `aspis::Action`, and the context's type, `aspis::Context`, are capitalized, so no lowercase name collides with them. The AuthZEN subject type is `aspis.principal`. Cedar language version 4.7 (crate `cedar-policy` 4.16.0, of 2026-12-16) is the reference. C31 pins it as a test oracle in `fuzz/cedar`, and no shipped crate depends on it ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 12, proposed).

### The canonical call text

The canonical call text is output only. The full call text is never parsed back into a call, which keeps it from becoming a command language ([0031](../decisions/0031-abnf-is-not-a-command-language.md), rule 3).

- **Always on:** `action-name SP target`, such as `aspis.catalog/1/watch ffffffff-ffff-ffff-ffff-ffffffffffff-0000000000008000-01-000c-0000000000`, a watch on the catalog object. The target is the object ID's text form, `object-id-text` ([0070](../decisions/0070-the-object-id-format.md), rule 2).
- **The target** is the object the session is bound to. The server knows it from its badge table (locally) or its session table (remotely). It isn't in the message ([Calls refer to bind state](#calls-refer-to-bind-state)). The kernel knows no object's ID ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 1), and a `[kernel]` call names its object only by capability, so its target is `-`.
- **Arguments are opt-in.** When a log or trace enables them, `SP call-args` follows: the request's parameters in the compact form of [the JSON mapping](#the-json-mapping), keys in declaration order, no whitespace.
- **Sensitive fields are redacted.** A field the IDL marks `[sensitive]` keeps its key, and its value is replaced by JSON `null`.
- **Never rendered:** badges, session IDs, export IDs, capability-space addresses and spill descriptors. A `slot<...>` parameter, which is a capability-space address, keeps its key, with the value `null`, as a sensitive field does.
- **`null` under a field or parameter key always means redacted.** The mapping writes `null` for no other struct field or parameter: an absent optional field is omitted. (An absent optional value elsewhere, such as an optional union arm's value, is `null`, but that is never a field or parameter.)
- **Capabilities.** A capability parameter renders as `{"cap":N}`, its index in the message's capability list ([Capability indexes](#capability-indexes)).
- **Separate fields of the log record or span** (C74, D84): the request ID as 32 lowercase hex digits (`request-id-text`), the deadline, trace context, the bound interface version, and the outcome as `reply-text`, such as `indeterminate aspis.rpc/1!deadline_passed`.
- **Protocol methods** render with action names under `aspis.rpc`, such as `aspis.rpc/1/stream_next`. They aren't IDL methods of `aspis.rpc` or Cedar actions: they ride the session they are sent on ([Protocol methods](#protocol-methods)).

### Kernel interface names

Kernel interfaces are named under the prefix `aspis.kernel.`, one interface per kind of kernel object ([0059](../decisions/0059-the-kernel-interface-library.md), rule 1). C17a confirmed the list ([L02](#l02-reserved-numbers)), at the numbers [0070](../decisions/0070-the-object-id-format.md)'s well-known table gives them under the reserved authority (rule 5): `aspis.kernel.endpoint` (`0x0100`), `.reply`, `.wait_set`, `.eventcount`, `.thread`, `.sched_context`, `.sched_control`, `.cnode` (`0x0107`, the capability space's), `.untyped`, `.address_space`, `.memory`, `.pager_object`, `.job`, `.interrupt_control`, `.interrupt_handler`, `.its_device`, `.log_ring`, `.boot_framebuffer`, `.device_memory` (`0x0112`), `.job_memory` (`0x0113`) and `.clock` (`0x0114`), which names no object: the library's time conversions ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5). C20a added `.device` (`0x0115`), which devices and device control share ([0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 3), and C72 `.power` (`0x0116`), the power object's ([0081](../decisions/0081-shutdown-reboot-and-power.md), rule 1). `.power` stays unpublished until C72 publishes it, in its last step, and `.boot_framebuffer` until `bootfb` has used it: C24 built its object and its calls, `claim`, `retire`, `state` and `info`, and publishes it in its last step ([kernel specification](kernel-specification.md#the-boot-framebuffer)). C17a published the other twenty at 1.0, and C20a `.device`, so their methods, numbers and errors are frozen ([0067](../decisions/0067-the-aspis-idl.md), rule 7). Frames have no interface: DMA uses memory objects ([0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 4). `.pager_object` is the pager capability's interface, named so that it doesn't collide with `aspis.kernel.pager`, the interface pagers implement.

- **Interfaces the kernel calls**, which user-space servers implement: `aspis.kernel.fault`, `aspis.kernel.pager` and `aspis.kernel.memory_request` ([Messages the kernel sends](#messages-the-kernel-sends)), at `0x0120`, `0x0121` and `0x0122`. These three are `[local]`, not `[kernel]`: they have wire grammars ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2), and no network server carries them.
- **Kernel interfaces' errors** are namespaced under their own names, such as `aspis.kernel.eventcount/1!overflow`.

### Name vectors

`grammars/names.vectors` covers at least:

- **ok:** `aspis.catalog`, `org._7_zip.archive`, `_in.co.example.ledger`, `aspis.catalog/1`, `aspis.catalog/1.2`, `aspis.catalog/1/watch`, `aspis.catalog/1/@discover`, `aspis.catalog/1/*`;
- **err:** uppercase; a hyphen; a leading digit; a single label; `01` as a major; a member name `query__all` or `query_`; `__cedar` (the grammar can't match it);
- **errc:** `65536` as a major; a 64-octet label; a 256-octet name; a label `in`, `is` or `like`.

CI also checks, mechanically, that every valid type name parses as a Cedar `Path`, and every `action-ref` as an RFC 6749 `scope-token`. That proves the "no escaping" property. C07's check is `crates/idl-rt/tests/names.rs`. It runs hand-written recognizers of Cedar's `Path` (from the Cedar 4.7 grammar) and of RFC 6749 §3.3's `scope-token` over generated names, and checks that `idl-rt`'s parsers of `interface-ref`, `action-ref` and `error-ref` agree with this grammar's vectors and with crates/abnf's constrained matcher. C31's differential against Cedar itself is `fuzz/cedar/tests/names.rs`. Over 20,000 seeded names, valid and mutated, every name `idl-rt` takes parses as Cedar's `EntityTypeName`, every action string goes through an `EntityUid` unchanged, and names also go through the schema back end and Cedar's schema parser. It checks the list of reserved words against Cedar's too.

## The call header and wire encoding

[0064](../decisions/0064-the-call-header-and-wire-encoding.md) settles these. C07, C18 and C29 build them. C29's `crates/rpc` (`aspis-rpc`) holds the codecs of the messages between nodes, turns one kind into the other, keeps the connections that they travel on, and carries binds, calls and their sessions over them ([0093](../decisions/0093-the-secure-rpc-transport.md), Proposed) ([QUIC framing](#quic-framing) to [What network servers translate](#what-network-servers-translate)). C18's `crates/call` (`aspis-call`) holds the codecs of the messages on kernel IPC, their extensions and spill descriptors, the protocol methods' bodies and stream messages: `#![no_std]`, with no allocator, `#![forbid(unsafe_code)]`, on `idl-rt`'s wire codecs. The error envelope's codec is `idl-rt`'s.

### Calls refer to bind state

- **A call names no object, interface or version.** Locally, the session is the 64-bit badge the kernel delivers with the message ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 5). Remotely, it is a session ID in the request header. The manager's session table gives the object, the interface, the major, and the session's minor ([0014](../decisions/0014-versioned-object-apis.md), rule 4, and its Consequences: "nothing per call"; [0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 12). The illustrative 87-octet header in [0013](../decisions/0013-abnf-for-protocols-and-calls.md) was never normative, and this layout replaces it.
- **One layout on both transports.** Word 0 is the same everywhere. Requests differ only in what the deadline means, and in the session ID that the network adds. The network server is IDL-unaware: it never parses a body.
- **Every request carries a deadline and a request ID**, local or not, because a client can't tell a proxy endpoint from a local one ([0004](../decisions/0004-network-transparency-and-failure.md), rules 2 and 3).
- **The header carries no token, priority or baggage.** Tokens are presented at bind only ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1). Priority is local: scheduling-context donation ([0051](../decisions/0051-scheduling-timers-and-deadlines.md)). Baggage is D84's ([L09](#l09-tracing)).
- **Every header is a whole number of words**, and the body starts on a word boundary. Inside the body there is no padding ([Types](#types)).

### Octets and words

**A message is an octet string, in memory order.** Octet `n` of a message is at offset `n` of the buffer that holds it, on every transport. Word `w` is octets `8w` to `8w + 7`.

- **On kernel IPC** ([0054](../decisions/0054-ipc-endpoints.md), rule 3), words 4 and up live in the IPC buffer's message area as plain octets. The kernel copies them a word at a time, which keeps memory order, so it never swaps or interprets them.
- **The four register words** (octets 0 to 31) are the only ones that move through registers. The sending library loads each with `u64::from_be_bytes` from the message's first 32 octets. The receiving library stores each back with `to_be_bytes` into the first 32 octets of its IPC buffer's message area, which seL4's layout leaves for the register words. That is four `REV` instructions on each side of a message. As a register value, word 0 is then the big-endian reading of its octets, as [Word 0](#word-0) gives it.
- **So the received message is one contiguous octet string**, and decoders borrow from it directly. Text, byte strings and any field that straddles a word are `&str` and `&[u8]` views, with no copy. A `u64` field anywhere, in a register word or in the buffer, is read with `from_be_bytes`, like every other integer.
- **The network server needs no conversion.** It copies the octet string into a QUIC frame and back.

The library writes the register words into the buffer's first 32 octets, which the kernel never reads or writes, so the decoder sees one octet string in the buffer's message area (C14; [K28](kernel-specification.md#k28-message-and-buffer-layout), D156).

**Message lengths are in octets.** The kernel reports each message's length in octets, from 0 to 960, through the private ABI, beside its capability count. seL4's message info word gives the length in words, so the kernel specification's message info changes to match ([K28](kernel-specification.md#k28-message-and-buffer-layout)). The published message is exactly those octets, so every body has an exact end. The published header lives in the message words, never in the message info's label.

### Message types

| Code | Type | Sent by | Header words | Body |
|---|---|---|---|---|
| `%x01` | request | a client, or the kernel ([Messages the kernel sends](#messages-the-kernel-sends)) | IPC: 4 plus extensions. QUIC: 5 plus extensions | The method's request struct, or a protocol method's body |
| `%x02` | reply | a server | 1 | The method's reply struct. With the stream flag: a stream ID (u32) and the stream's start position (u64), then the reply struct ([Server streams in the IDL](#server-streams-in-the-idl)) |
| `%x03` | error reply | a server, or a runtime or network server for the hop it controls | 1 | The error envelope ([The error envelope](#the-error-envelope)) |
| `%x04` | cancel | a client, on IPC only | 3 | None |
| `%x05` | stream item | a server | 1 | A batch of stream entries ([Stream messages](#stream-messages)) |
| `%x06` | stream end | a server | 1 | An end reason, and an error envelope when the reason is `error` |

Any other type code is malformed. One-way isn't a message type: the protocol methods that expect no reply say so ([Protocol methods](#protocol-methods)), and so do IDL methods declared `[oneway]` ([Attributes](#attributes)).

### Word 0

Word 0 is common to every message.

| Octets | Field | Width | Values |
|---|---|---|---|
| 0 | protocol version | u8 | `%x01`. A receiver that doesn't know the version answers `aspis.rpc/1!protocol_unsupported`, outcome refused, in version 1 (below). It must agree with the version in RPC's ALPN identifier (D65). |
| 1 | type | u8 | [Message types](#message-types) |
| 2-3 | flags | u16 | [Flags](#flags) |
| 4-5 | method | u16 | 1 to `0xFEFF` for IDL methods; `0xFF00` to `0xFFFF` for protocol methods. 0 is valid only on an error reply, to a request whose method is 0 or missing; on any other message it is malformed. Replies, error replies, stream items and stream ends echo the request's method, and bindings check it, which catches crossed replies. A cancel carries the canceled call's method. |
| 6 | header words | u8 | Words from octet 0 through the last extension. At most 32 in protocol version 1. |
| 7 | reserved | u8 | `%x00` |

As a register value, word 0 is `version << 56 | type << 48 | flags << 32 | method << 16 | header_words << 8`.

**Every refused request can be answered.** On kernel IPC a call that gets no answer keeps the server's reply object in use, and a receive can't take a reply object a call is still waiting on ([kernel specification](kernel-specification.md#endpoint-operations-and-messages)). So a server answers every call it refuses, whatever is wrong with it.

- **What gets no answer.** A request sent with send, not call, such as a `[oneway]` method's, has no reply object to answer through. The dispatchers of the messages the kernel sends hand anything unknown to the handler and send nothing by default ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 9; [Messages the kernel sends](#messages-the-kernel-sends)). A call whose deadline has already passed is answered, with `overloaded` and the advice not to retry ([Deadlines in nested calls](#deadlines-in-nested-calls)). A server's runtime can't tell a send from a call, so it answers every request a client sends: a `[oneway]` method that ran gets an empty reply, which the kernel drops when no caller waits (C18).

- **The error reply echoes octets 4 and 5** of the request, unchecked. If they are 0, or the request ends before them, the error reply carries method 0. That is the only message that may. No binding sends method 0, so a binding that gets it back sees a reply that doesn't echo its method, as for any crossed reply. The binding then reports the call indeterminate, `malformed`, and never sends its request ID again (C18; [Request IDs](#request-ids)).
- **An unknown protocol version.** Word 0 is common to every message ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 4), so the type is at octet 1 and the method at octets 4 and 5 in every version. A receiver that doesn't know the version reads those and nothing else, and answers in version 1, with `highest` set to the version it knows. A later protocol version keeps them there.
- **C18's codec:** `aspis_call::header::peek` reads the type and the method of any octets, and `ResponseHead::error_to` makes the error reply's header for any request, refused or not.

### Flags

Bits 0 to 7 (octet 3) are **must-understand**: a receiver that sees one it doesn't know set rejects the message as malformed. Bits 8 to 15 (octet 2) are **informational**: a receiver ignores ones it doesn't know.

| Bit | Mask | Name | On | Meaning |
|---|---|---|---|---|
| 0 | `0x0001` | spilled | request, reply, stream item; IPC only | The body is in a memory object ([Spilling](#spilling)). Never on an error reply or a stream end. |
| 1 | `0x0002` | stream | reply only | This reply opens a server stream. The body starts with the stream ID and the start position. |
| 8 | `0x0100` | replayed | reply, error reply | The server answered from its reply cache ([The reply cache](#the-reply-cache)). |

There is no one-way flag and no "not executed" flag. The error envelope's outcome octet, at a fixed offset, already says whether the call ran ([Outcomes](#outcomes)), and two places for one fact could disagree. A network server that needs it reads that octet. One-way behavior belongs to the method, not the message.

### The IPC request

The IPC request header is 32 octets: four words, seL4 AArch64's four fast message registers.

| Word | Octets | Field | Width | Meaning |
|---|---|---|---|---|
| 0 | 0-7 | word 0 | 8 | Type `%x01`; header words at least 4 |
| 1 | 8-15 | deadline | u64 | An absolute value of the node's virtual count ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5); 0 means none. The library writes the value it passes to the kernel's call. A caller that lies only hurts itself. |
| 2-3 | 16-31 | request ID | 16 octets | Opaque to servers, compared only for equality, as RFC 5531 compares transaction IDs. A retry reuses it and the deadline ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 5). All zero only in kernel-sent requests. The client makes it from its process's prefix and a counter ([Request IDs](#request-ids)). |
| 4 and up | 32 and up | extensions | 8 × n | [Header extensions](#header-extensions) |
| then | | body | at most 928 without extensions; at most 704 with the largest header (32 words) | Generated per method; starts on a word boundary |

The session isn't in the header: it is the badge. The object, interface and version are bind state.

### Request IDs

The server keys its reply cache by badge and request ID ([The reply cache](#the-reply-cache)), but a proxy sends many callers' calls under one badge. So each client makes its request IDs unique by itself, in the way [0071](../decisions/0071-the-call-runtime.md), rule 1 sets. Apollo's Network Computing System (NCS), from which the Distributed Computing Environment's (DCE's) remote procedure call grew, did the same, with an activity UUID (universally unique identifier) and a sequence number. C18 builds it.

- **Octets 16 to 23 are a per-process prefix.** The spawner writes it in the startup block's REQUEST_ID_PREFIX record (type 10, in the block's minor 1.1; C19a). C18's runtime takes the prefix as an input. A process gives it `aspis_rt::id::request_prefix`, which reads the record (C19), again for each call, since naming a process changes it ([kernel specification K91](kernel-specification.md#k91-the-startup-blocks-minor-11)). Before the entropy gate the prefix is a tagged spawn number: `SPWN`, then a 4-octet big-endian number, 0 for the root server. After the gate it is 64 random bits, as Linux's `AT_RANDOM` is. A process started before the gate gets a new prefix when it is named.
- **Octets 24 to 31 are a counter** that starts at 1, one value for each new request. A retry reuses the whole ID.
- **`fork` gives the child a new prefix.** C41 builds it ([K10](kernel-specification.md#k10-what-fork-copies)).
- **Servers still treat the ID as opaque.** They compare it only for equality, and never read the prefix ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 5).
- **In the code (C18):** `idl-rt`'s `Request` and `Ctx` carry the request's deadline and its request ID, for the reply cache and for nested calls ([Deadlines in nested calls](#deadlines-in-nested-calls)).
- **A caller never writes an ID.** The channel picks it, and an error that allows a retry carries what the call was sent with, in `CallError`'s `sent`: the ID, the deadline, when the ID was first sent, and whether an earlier send may have run. `CallOptions::again` sends that call again, so a retry always reuses the deadline with the ID ([0071](../decisions/0071-the-call-runtime.md), rule 5). `sent` is there when no answer came, and when a refused or unreachable envelope did. It is absent once the server answered anything else, since the ID is then spent.
- **An ID is spent once any answer came back** that doesn't say nothing ran: a reply, a failed or indeterminate error, a crossed reply, and a reply the client can't use, such as one whose capabilities the kernel dropped ([0071](../decisions/0071-the-call-runtime.md), rule 5). The server may then forget the answer at once ([The reply cache](#the-reply-cache)). An indeterminate envelope from a network server spends it too.
- **A retry of a call with no deadline** keeps 0 in its header, and the channel gives the kernel a deadline 55 seconds after `first_sent`. So the kernel withdraws a queued retry before the server's 60-second window ends.
- **A retry of a remote call** has at most 60 seconds from the first sending, even if the call's deadline is later: past that, network server A answers `indeterminate`, and the ID is spent ([What network servers translate](#what-network-servers-translate); C29).
- **Which errors the runtime retries by itself** (C18): one that says nothing ran and "retry later", and the kernel's word that the server's reply object was destroyed. It does so only within the deadline, after any `retry_after`, and at most three times. A program may set fewer, or none, for its thread's client (C83): one that must not wait takes the error itself. Everything else goes back to the program: a call that was canceled, one whose deadline passed, a `session_dup` and a one-way send included.
- **The outcome covers every send of the ID.** If an earlier send may have run, a retry that is refused, or that never left, is reported indeterminate. The envelope, kept in the error, still says what the server said.

### Deadlines in nested calls

Deadlines pass through nested calls, as [0071](../decisions/0071-the-call-runtime.md), rule 6 sets, and as gRPC's Java and Go libraries do. [0004](../decisions/0004-network-transparency-and-failure.md), rule 3 requires a deadline on every operation that may cross the network, and this default removes a whole class of forgotten deadlines. C18's runtime builds it.

- **An outgoing call defaults to the deadline of the request being served.** The server runtime remembers that request while it serves it.
- **An explicit deadline is clamped** to the earlier of itself and the served request's deadline.
- **Work that outlives the request detaches explicitly**, such as a write-back. It then carries its own deadline or none, and isn't clamped.
- **A server whose own state depends on a call's outcome makes that call detached too**, with its own limit. If a client's deadline cut the storage server's write to its disk short, the server wouldn't know what is on the disk, and would have to stop the volume. A client could then stop it by asking with little time left. So no call of the storage server's has a client's deadline, a bind and a close included, and the client's call runs to its end (C22; [the server's duties](object-store.md#5-the-storage-servers-duties)). `aspis-session`'s `Binder` takes its deadline from the kernel's served request, so `crates/storage` clears that first (`calls::apart`). C22's steps 1 and 2 have this on the host. No storage server boots yet.
- **In the code,** `CallOptions` takes a `Deadline`: `Inherit`, the default, `At(deadline)`, which is clamped, or `Detached`, with a deadline or none (C18).
- **A request whose deadline has already passed is answered, never dispatched.** The server's runtime answers `overloaded`, outcome refused, disposition 0 and no `retry_after` (`Refusal::Late`): no valid retry can arrive after the deadline. An honest caller has usually timed out, so the answer goes nowhere. A caller whose deadline was false, or whose timer was late, is still waiting, and leaving it unanswered would keep the server's reply object in use ([0071](../decisions/0071-the-call-runtime.md), rule 6).
- **A close is always detached**, with its own deadline 1 second ahead, never the served request's: a passed deadline stops a call before it is delivered, and no deadline would let a slow server hold up a drop (C18).
  - **One operation's closes share one second.** One operation can close several badges, and a server that has stopped answering would otherwise take a second for each. So the client's channel, in `aspis-call`, gives all the closes of one operation 1 second together, in equal shares: a close with n - 1 others after it has at most an n-th of what is left, and what it doesn't use goes to the rest. A server that hangs doesn't cost another server's badge its close. The closes of other servers' sessions that one message costs a server share 1 second too, in `aspis-session`, without equal shares.
  - **A close that fails is tried once more,** in the next operation on that session. A close that found no time wasn't sent, and isn't a try. A channel keeps at most 8 closes for later, and when it has more, those that were never sent stay. After the second try the badge stays until its session ends.
  - **The last operation,** the close of the session itself or the channel's drop, has none after it, so it tries each once: the streams' closes, then the session's own, then the other badges'. Only a close of the session closes the session's own badge. A channel's drop alone doesn't.
  - **A session that is dropped, and whose own close fails, isn't given up.** Its thread's `Space` keeps the badge, and with it which grant the session was bound through. When a bind of that thread is refused with `resource_limit`, it closes those of the same grant, in equal shares of a second. Only if that ends none, it closes those whose grant it doesn't know, such as sessions that a method gave. If any is closed then, it binds once more, with a new request ID. Otherwise a server that was slow a few times would hold every badge that its grant may have, and refuse the client for good, also once it is quick again. Only the client's own dropped sessions are closed, never one in use, and no server ends a client's session to make room for another. A thread doesn't close what another thread kept.
  - **A thread keeps at most 8 such sessions, whatever their servers.** When it has more, the grant with the most loses its oldest. So a server that never answers takes neither the places of other grants' sessions nor time from their binds, and up to 8 grants in trouble at once each keep a place. Three limits stay. With more than 8, some grant has none, and can be locked out until its sessions end. Sessions whose grant isn't known count as one grant's. And a hung server's sessions of that sort can cost a refused bind on another server its second.
  - **To wait for nobody else.** A caller that may wait for nobody but the server it calls, such as the thread that shuts the node down, sets its session to take nothing: whatever capabilities come with an answer are then deleted unread, and a badge among them stays until its session ends (C72).
- **The end of a stream is no part of a request.** A message can end other clients' idle streams, before the server has looked at its badge or its deadline. So a server's `Source::ended` runs with no served deadline, and a call that it makes there needs a deadline of its own (C18, `aspis-session`).
- **After an `indeterminate` envelope** the same holds, though code 17's advice also says "retry later with the same request ID": an answer came, so the ID is spent, and in protocol version 1 trying again means a new call, which may run the method a second time. Only an idempotent method can take that. Network server A never has such an ID sent again either (C29, Claude's default; [0093](../decisions/0093-the-secure-rpc-transport.md), rule 14, Proposed) ([L07](#l07-sessions-across-reconnection)).
- **After `deadline_passed`** only a new call is possible, though code 14's advice says "retry later": a retry with the same ID and deadline can't arrive in time.

### Replies, errors and stream messages

A reply, error reply, stream item or stream end is word 0, with header words 1, then the body: up to 952 octets on IPC.

- **No request ID is needed.** An IPC reply goes through the call's reply object, and an RPC reply goes on the call's own QUIC stream.
- **No extensions.** In protocol version 1, these messages carry none.

### Cancel

A cancel is IPC only, 24 octets: word 0 (type `%x04`, the canceled call's method, header words 3), then the 16-octet request ID of the canceled call. It has no body. No must-understand flag is defined for it. A sender sets no informational flag, and a receiver ignores one, as on every message ([Flags](#flags)).

- **When.** After a call returns "canceled" or "timed out" following delivery, the library sends a cancel with the non-blocking send, on the same session capability, so with the same badge.
- **It is advisory.** The guarantee is still the invalidated reply object ([0054](../decisions/0054-ipc-endpoints.md), rule 6): a server whose reply fails with "no caller" stops. A busy server may never receive the cancel. Network servers always keep a receiver waiting, so cancels to proxy endpoints get through.
- **The server.** A server that receives a cancel for a request it is running may stop. It ignores a cancel for a request it doesn't know. Either way its runtime answers the cancel itself, with an empty reply that echoes its method: a client may call a cancel rather than send it, a server can't tell which, and a call left unanswered would keep its reply object in use (C18). The kernel drops the reply when no caller waits.
- **Over QUIC** there is no cancel message: the client resets the stream ([QUIC resets](#quic-resets)).

### Protocol methods

Protocol methods use the numbers `0xFF00` to `0xFFFF`. They are defined only here and in [the call-header grammar](#the-call-header-grammar), never in an IDL file, so no IDL method has these numbers ([Method numbers](#method-numbers)). Text forms name them under the `aspis.rpc` prefix, with the names below, but `aspis.rpc`'s IDL declares no methods. They aren't Cedar actions: they ride the session they are sent on. Every interface's sessions accept them.

| Method | Name | Body | Reply | Notes |
|---|---|---|---|---|
| `0xFF01` | `stream_next` | stream ID (u32), after (u64), max items (u32, at least 1) | a stream item (possibly empty), a stream end, or an error reply | The local pull and its credit. It never blocks: the server answers at once ([Local pull with credit](#local-pull-with-credit)). |
| `0xFF02` | `stream_close` | stream ID (u32) | empty | A call, detached, with at most 1 s ([Deadlines in nested calls](#deadlines-in-nested-calls)) |
| `0xFF03` | `stream_ready` | stream ID (u32) | one capability, an eventcount with read (`cap-ref`), then an empty tail | Local only. Network server A answers it for remote streams ([Remote push within QUIC's credit](#remote-push-within-quics-credit)). |
| `0xFF04` | `session_close` | empty | empty | A call, detached, with at most 1 s. It releases the badge it is sent on, and only that badge. The binding sends it when the last local handle to a badge it owns goes. The session ends when its last badge is released ([Sessions, badges and proxies](#sessions-badges-and-proxies)). |
| `0xFF05` | `export_release` | export ID (u64), wire delta (u32, at least 1) | none (one-way) | Importer to exporter, between network servers only, on session ID 0 ([Translation between nodes](#translation-between-nodes)). A delta of more than was sent ends the connection, since only a broken node sends it (C29) |
| `0xFF06` | `export_read` | export ID (u64), offset (u64), length (u32, at most 65,536) | the octets (`octets`), then an empty tail | Importer to exporter, on session ID 0: a page fetch for an immutable memory object. C29b builds it. Until then it is `capability_not_remotable` |
| `0xFF07` | `export_ended` | export ID (u64) | none (one-way) | Exporter to importer, on session ID 0: the exported capability is gone. For an export that the importer doesn't know, or doesn't know any more, it does nothing: the two may cross on the way (C29) |
| `0xFF08` | `session_dup` | empty | one capability, a new badge of the same session (`cap-ref`), then an empty tail | The sending stub calls it before passing a copy of a session capability as a parameter. The importer's network server answers it itself for its proxies, as it answers `session_close`. Neither crosses to another node: from there, both are `no_such_method` (C29). The new badge is as remote as the one it was asked on. |
| `0xFF09` | `session_exported` | 32 octets: the object ID of the node that uses the badge from now on | empty | A call that a network server makes before a session leaves the node. It marks the badge it is sent on, for good, and no other badge of the session: `[local]` methods are refused on it, and answers to it are kept for their full time ([Local methods and interfaces](#local-methods-and-interfaces)). Anyone who has the badge may send it, because it only takes from what the badge can do. The server believes the node's name only on a session bound through a grant for a network server, and there the first name stays. On a session of a `[local]` or `[kernel]` interface it is `local_only`. It never crosses to another node. The method, its number and these rules are Claude's defaults (C29). |
| `0xFF0A` | `peer_hello` | 16 octets: the sender's number for what it holds of the peer | none (one-way) | Between network servers only, on session ID 0: the first message of each end of a connection. A number that has changed says that the sender has lost what it held. It is alone on that end's first one-way stream. [0093](../decisions/0093-the-secure-rpc-transport.md), rule 5 (Proposed) says what a node does with it. The method and its number are Claude's defaults. |
| `0xFF0B`-`0xFFFF` | | | | Reserved |

The one-way protocol methods, `export_release`, `export_ended` and `peer_hello`, go between network servers only. They still carry a nonzero request ID, and use a unidirectional stream opened by the sender. A bind capability is no session, so a protocol method on one is `no_such_method` (C18).

### Messages the kernel sends

Faults, page requests and memory requests ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md); [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 6; [0058](../decisions/0058-jobs-and-budgets.md), rule 6) are ordinary requests on the common header:

- **Header.** Type `%x01`, flags 0, header words 4, deadline 0, and a request ID of all zeros.
- **Method.** The method number comes from an IDL interface under the reserved authority, which the receiving server implements: `aspis.kernel.fault/1` (one method per fault kind, so the method number is [0056](../decisions/0056-faults-and-page-fetch-deadlines.md) rule 3's "kind"), `aspis.kernel.pager/1` and `aspis.kernel.memory_request/1`. All three are `[local]` interfaces with wire grammars, not `[kernel]` ones ([Kernel interface names](#kernel-interface-names)).
- **Body.** The body is that method's request struct, generated like any other, so fault handlers and pagers are generated from the IDL ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2).
- **Badge.** The badge identifies the faulting thread or the memory object, as ADRs 0056 and 0057 say, or the paying job, for a memory request: it is the badge of the kernel's copy of the job's memory endpoint ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). The runtime's copy is badged apart, so a runtime can't send what only the kernel sends ([0074](../decisions/0074-the-memory-server.md), rule 5). C16's `memory_request` also names the job whose limit binds by its memory endpoint's badge, never by an ID ([kernel specification](kernel-specification.md#memory-requests-and-reclaim)).
- **Read tolerantly.** These requests never cross the network. No bind fixes their minor version, so the receiving server reads them tolerantly: it skips tail fields it doesn't know, unlike other requests ([Rules for readers](#rules-for-readers)). The kernel and its interfaces are built together. How a handler that speaks an older major would be served is open ([L21](#l21-older-majors-of-the-interfaces-the-kernel-calls)).

**Which ones get a reply.**

- **Page requests and memory requests are `[oneway]`.** The pager answers with Supply or Fail through its pager capability, not with a reply ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rules 6 and 7). The memory server answers through its job-memory capability to the job, by lending, freeing or refusing, naming the request's sequence number ([kernel specification](kernel-specification.md#memory-requests-and-reclaim); [L45](#l45-the-memory-servers-answers)). Their dispatchers never reply.
- **Fault methods are ordinary two-way methods.** The handler's reply resumes the thread; not replying leaves it stopped ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 2). So the generated server's method returns an `Option`: `None` sends nothing (C18).
- **The kernel reads no reply contents.** A handler that changes the faulting thread's registers does it through the thread's capability ([0061](../decisions/0061-debugging.md)) before it replies, and the reply only resumes the thread. That keeps [0054](../decisions/0054-ipc-endpoints.md), rule 4 ("the kernel doesn't read message contents") true, and keeps every message decoder out of the kernel. It departs from seL4, whose fault replies carry register values. [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3 records the departure.

**Their dispatchers never send an error reply.** For these three interfaces, the generated dispatcher makes none of the refusals of [Refusing what is too new](#refusing-what-is-too-new). An unknown method number, a method newer than the handler knows, or a body that doesn't decode is handed to the handler as an `unknown` event, with the method number, the badge and the raw octets. The generated default for `unknown` sends nothing.

- **For a fault,** the thread stays stopped, so an unknown kind is fatal, as the [kernel specification](kernel-specification.md#fault-delivery) requires ("A handler that doesn't know a kind treats it as fatal"). The handler then acts on the thread through its capability, as ADR 0056, rule 2 allows: it suspends it, or has its job ended. A reply would resume the thread, and the fault would repeat forever.
- **For a page or memory request,** nothing is supplied. The waiting thread's fetch timeout ends its wait with a page-deadline fault, or a memory fault marked timed out ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 4). The handler logs the event.

### Header extensions

Each extension block is a whole number of words.

| Octet | Field |
|---|---|
| 0 | Kind. Bit 7 set means critical: a receiver that doesn't know a critical kind rejects the request (`aspis.rpc/1!malformed`, outcome refused). Unknown non-critical kinds are skipped. Kind 0 is never assigned (below). |
| 1 | The number of words that follow the block's first word |
| 2 and up | Kind-specific, padded with zero octets to a word boundary. A receiver checks the padding only of the kinds it knows, since it can't find it in the others. |

| Kind | Name | Size | Layout |
|---|---|---|---|
| `%x00` | | | Never assigned. A request that carries it is malformed (`aspis.rpc/1!malformed`, outcome refused), so a header of zeros isn't read as extensions. |
| `%x01` | trace context | 4 words, 32 octets | kind `%x01`, `%x03`, traceparent version `%x00`, trace-flags (1 octet), 4 zero octets, trace-id (16 octets, not all zero), parent-id (8 octets, not all zero) |
| `%x02` | tracestate | variable | Reserved. Its layout and size are D84's. |
| others | | | Unassigned. New kinds are added by a minor revision of `aspis.rpc`. |

- **Trace context** carries the traceparent fields of W3C Trace Context Level 1 (Recommendation, 2021-11-23), in binary. Trace-flags also takes Level 2's `random` bit (`0x02`) beside `sampled` (`0x01`). Level 2 is a draft: a Candidate Recommendation Draft of 2024-03-28.
- **When trace context is set and sampled**, and whether it is stripped at the realm edge, are D84's ([L09](#l09-tracing)). C74 implements an OpenTelemetry propagator whose carrier is this extension.
- **Requests only.** In protocol version 1, extensions appear only on requests, and a request's header is at most 32 words.
- **A kind may appear more than once.** The grammar allows it. C18's codec keeps every block, and the first trace context is the one it reads.

### Spilling

Spilling moves a large body into shared memory. It happens on IPC only.

- **The spilled flag.** If a request, reply or stream item doesn't fit in 960 octets, the library sets the spilled flag. The inline body is then exactly 16 octets: the offset (u64) and length (u64) of the body inside a memory object. The memory object travels as the **last** capability of the message. The body's own capability parameters take the positions before it, so their indexes are the same whether or not the body spilled.
- **The limit counts the header.** A spilled body's length, plus the header of its message, is at most 2^24 octets ([Size limits](#size-limits)). The grammar's `spill-length` bounds the length alone, so a receiver checks the sum, and refuses a message over it as `too_large`. The compiler leaves the room: a request body is at most 2^24 - 256 octets, and a reply body 2^24 - 8 (C07). A spilled message's inline body is exactly the 16 octets of the descriptor, and anything else is malformed.
- **Error replies and stream ends never spill.** An error envelope is at most 768 octets ([The error envelope](#the-error-envelope)), and a stream end is one octet plus at most one envelope, so both always fit beside their 8-octet header.
- **The compiler makes spilling safe statically.** It knows every method's worst-case encoded size, since every bound is declared ([Types](#types)). "May spill" is judged against the largest header the message can carry:
  - for a request, 32 words ([Header extensions](#header-extensions)), which leaves an inline body of **704 octets**;
  - for a reply or stream item, which carries no extensions in protocol version 1, 1 word, which leaves **952 octets**.
- **Two capabilities when a body may spill.** A method whose worst-case request body exceeds 704 octets may declare at most two capability positions in its request. One whose worst-case reply or item body exceeds 952 may declare at most two in its reply. So no extension that a client or network server adds at run time can force a spill with no free position.
- **Spill buffers are reused** (C18). Each spilled message still names its memory object, but the object is the sender's, made once and used for one body after another (`aspis_session::buffer::Buffer`), so a message needs no new page.
  - **Who has them.** A client has at most one for each session, given with the room for long answers (`Session::set_long`). A server has several, up to 255 (`LongParts`): each client account keeps `floor` of them, and may borrow from the rest, up to `max` in all. A `floor` of 2, with some to share, is a good start. The memory is the program's.
  - **They serve only methods whose replies the reply cache doesn't keep.** A cached reply keeps its memory object, and reusing the buffer would overwrite it ([The reply cache](#the-reply-cache)).
  - **A body is never written over while somebody can read it.** The receiver's capability is a read-only copy. The sender revokes every copy of the last body, with its mappings, before it writes the next, and writes zeros after each body, over what the last one used. So a receiver that maps whole pages has one body or none, and never another's octets. A buffer that the kernel didn't take back is never written again.
  - **A server lends a buffer for a time,** since a client never says that it is done: 50 ms, and 1 s more for each MiB of the body, from when the answer is written. After that the server takes it back when it needs one. It takes it back sooner for the same badge's next long answer, since a client makes one call at a time on a badge, and once the badge has ended. A client that is slower gets an error, and never another body.
  - **Which one is taken.** In this order: the one last lent to the badge; an idle one of the account's own; an idle shared one, while the account has fewer than `max - floor` of those on loan. A shared one whose loan is over is no longer the account's, so the badge gets it again only by the third rule. If there is none, the request is refused with `overloaded`, and `retry_after` says when the first that the account could use is idle.
  - **The place comes before the method.** An uncached method whose reply may spill needs a free buffer before it runs, however short its answer then is. So a client whose answer has no place is refused, and nothing ran.
- **The receiver reads a private copy** (C18). It maps only the pages that hold the body, read-only, has the kernel read them, 512 octets a call ([kernel specification](kernel-specification.md#debugger-access-to-threads-and-memory)), and unmaps them. It never reads the mapping itself, so a sender that takes its memory back, or never wrote it, causes an error and not a fault. Its address space capability needs the read right for that (`aspis_rt::window::Copier`). So a spilled body's object needn't be immutable: one that is written over in the middle of its copy gives the receiver some octets of each, and the method, the digest and the cache all see that one copy.
- **The order of a server's checks.** Every check that needs no copy comes before the copy: the session, the header, the deadline, the method and its grant, whether its request may spill, its length, and a free buffer for its answer. The digest and the reply cache come after it. A copy has 1 s for each MiB begun, and never more than the request's deadline allows.
- **Who gets which error** (C18). A request that is refused ran nothing:
  - **`malformed`:** a request that spills though its method's metadata says that it can't, or that is longer than the method's longest, or whose object can't be read, whatever the reason. The protocol's own methods, a bind and the grant minter take no spilled request.
  - **`overloaded`:** a request that the server has no memory to map, or no buffer to answer. One whose copy ran out of time is answered as one that came too late is ([Deadlines in nested calls](#deadlines-in-nested-calls)).
  - **`too_large`:** at the client, a request that is longer than the session's room, or that has no buffer. It is never sent.
  - **A long answer that the client can't read** is unusable: `malformed`, with the outcome indeterminate, since the method ran. So is one longer than its room, or one that comes to a session with none. The sessions that came with it are closed in the channel's next operation, and the rest is deleted.
- **A one-way request never spills.** Its send returns once the server has the message, which is before the server has copied a body in memory, and nothing says when it has. The client could take the body back unread. So the client's channel refuses one that doesn't fit in its message, with `too_large`. A server does take one, from a client that keeps the memory itself.
- **A stream's long entry comes alone.** An entry that doesn't fit in a message goes in a buffer, one a batch, whatever the credit. So a client whose room is the stream's worst-case entry (`entry_max`) and 4 octets more, for the count, can read every batch. A pull that finds every buffer lent is refused with `overloaded`, the stream stays open, and the next pull asks for the same position.
- **What a server needs.** Two slots for each buffer, beside those that its limits count: 16 grants with a `floor` of 2, and 8 shared, take 80. Room for the longest request, and buffers as long as the longest answer. A server doesn't start without room for its methods' longest messages. A passive server takes no long messages: `Server::start_passive` refuses them.
- **Network server B** keeps every extension when it turns an RPC request back into IPC ([What network servers translate](#what-network-servers-translate)). The RPC header is at most 32 words, so the IPC header it makes is at most 31, within the bound the compiler assumed.
- **What spills in practice.** Nothing that a program calls yet. The generated metadata says which methods may spill (`may_spill`), and today only the example `aspis.catalog` has any, besides `[kernel]` interfaces, whose calls send no message. C39's bind with credentials will (about 20 KB of them; [Binding](#binding)), and AuthZEN JSON ([0019](../decisions/0019-authzen-decision-protocol.md), rule 2).
- **Tested on QEMU** by the test root program's step R40, with an interface of its own (C18): long requests and long answers of up to 16,008 octets between two processes. A body that is taken back before the first, the second, the middle or the last piece of its copy runs nothing, and the server's window works for the next one. One that is written over in the middle runs once, on what the server read. An answer whose memory isn't there is `malformed` and indeterminate. No slot is lost. It doesn't show a pager's object, a revoke after thousands of copies, a stream's long entry or a kept long answer. The last two have host tests.

### The RPC request

On QUIC, a request carries one more word than on IPC: the session ID. The header is 40 octets plus extensions.

| Word | Field | Width | Meaning |
|---|---|---|---|
| 0 | word 0 | 8 | Type `%x01`; header words at least 5 |
| 1 | time remaining | u64 | Nanoseconds until the deadline, at least 1. Between nodes a deadline is a duration, never a count ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5). |
| 2-3 | request ID | 16 octets | As on IPC; never all zero |
| 4 | session ID | u64 | Minted by the remote network server at bind, from the CSPRNG (so after the entropy gate). It is scoped to the authenticated peer node, and never reused while that peer's connections live. 0 addresses the peer network server's own interface, for bind forwarding and export release (D66). Clients never write it. |
| 5 and up | extensions, then the body | | As on IPC |

### QUIC framing

Each message on a QUIC stream (RFC 9000) is one frame.

| Octets | Field | Width |
|---|---|---|
| 0-3 | frame length | u32: the octets that follow, at most 4 + 72 + 2^24 |
| 4 | capability count | u8, 0 to 3 |
| 5-7 | reserved | `%x00.00.00` |
| 8 and up | capability descriptors | 24 octets each ([Translation between nodes](#translation-between-nodes)) |
| then | the message | word 0 onward; at most 2^24 octets |

**Streams.**

- **One bidirectional QUIC stream per call, opened by the caller.** Calls go both ways on one connection, so the caller may be QUIC's server. The caller writes one request frame, then FIN. The other end writes one reply or error frame; or a reply with the stream flag, then stream-item frames, then one stream-end or error frame; then FIN.
- **One-way protocol methods** go on a unidirectional stream opened by the sender.
- **Calls on one session are unordered**, unless the client waits for each reply.
- **Long frames go one at a time** (C29, Claude's default; [0093](../decisions/0093-the-secure-rpc-transport.md), rule 11, Proposed). A frame is long when its body is over 952 octets. An end writes one of them at a time on a connection, and starts no second before the first is written. A receiver has one place for each peer, and lets the others wait in QUIC's window. So long frames can't take each other's credit and stop half-way. Short frames pass by. One that isn't complete 30 seconds after it got the place is given up. A peer may have 2 long requests without an answer.
- **The head comes first.** A receiver checks the length, the reserved octets, the descriptors and word 0 before it reads the rest, so it takes no memory for a length it doesn't admit. C29's network server admits a body of at most 256 KiB, which is Claude's default: a longer one is `ASPIS_TOO_LARGE`. The limit is for the body, whatever the header holds.
- **What a receiver refuses beyond the grammar:** a request ID of zeros; a critical extension it doesn't know; rights or a size that a descriptor's kind doesn't have; and capabilities on an error reply, a stream item or a stream end. `aspis_rpc::Error` lists them.
- **No spilling.** The spilled flag never appears on QUIC: the network server inlines spilled bodies ([What network servers translate](#what-network-servers-translate)).

**A node's first call** (C36, Claude's default; [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 6, Proposed). A node that has no certificate yet makes one call to its realm's CA, on a connection with the ALPN identifier `aspis-enroll/1`, on which only the server shows certificates. It uses the frame above and little else: one bidirectional stream, on session ID 1, with method 1, `enroll` of `aspis.ca/1`, and no capability. There is no `peer_hello` and no bind. The request has at most 32 KiB and must be whole 10 seconds after the handshake, the answer has at most 192 KiB, and all is over after 60 seconds. Extensions and the request ID stay at the network server, which gives the CA a request ID of its own. Whatever else comes on the connection ends it.

### QUIC resets

Resets use QUIC application error codes, in the space of RPC's ALPN identifier. The names and meanings are fixed here. `aspis_rpc::codes` has these values, as Claude's defaults, until D65 confirms them with the ALPN ([L06](#l06-the-alpn-identifier-and-reset-codes)).

| Code | Name | Use | The caller's outcome |
|---|---|---|---|
| `0x00` | `ASPIS_NO_ERROR` | Closing a connection normally | |
| `0x01` | `ASPIS_CANCELED` | The client cancels: STOP_SENDING and RESET_STREAM | `canceled`: unreachable if no part of the request was delivered, otherwise indeterminate |
| `0x02` | `ASPIS_REJECTED` | The server's network server didn't deliver the request to the manager | unreachable (`aspis.rpc/1!unreachable`) |
| `0x03` | `ASPIS_ABANDONED` | The server's network server stopped after delivering it | indeterminate (`aspis.rpc/1!indeterminate`) |
| `0x04` | `ASPIS_MALFORMED` | A frame or header that doesn't parse | refused (`malformed`), when the server's node sends it, which it does only for a request |
| `0x05` | `ASPIS_TOO_LARGE` | A frame over the limit | refused (`too_large`), as for `ASPIS_MALFORMED` |

These close a connection, beside `0x00`. Their names, values and meanings are Claude's defaults (C29):

| Code | Name | Use |
|---|---|---|
| `0x10` | `ASPIS_DUPLICATE` | The peer has another connection, which stays |
| `0x11` | `ASPIS_NOT_IN_FORCE` | The peer's certificate has ended or was revoked |
| `0x12` | `ASPIS_BUSY` | There is no place for another peer |
| `0x13` | `ASPIS_PROTOCOL` | The peer broke a rule that a working one can't |

Losing the connection before the request frame was fully written means unreachable; after it, indeterminate. A reset with a code that isn't one of the six, or with one that says nothing about a call, counts as a lost connection. This maps HTTP/3's REQUEST_REJECTED and REQUEST_CANCELLED (RFC 9114) onto [0004](../decisions/0004-network-transparency-and-failure.md)'s four outcomes. QUIC multipath (RFC 10069, November 2026) doesn't change the framing, and isn't used. 0-RTT, stream limits and idle timeouts are D67's ([L08](#l08-quic-transport-settings)).

### What network servers translate

**Requests, outbound: network server A, on the client's node.**

1. Maps the proxy endpoint's badge to a connection and a session ID, and writes word 4.
2. Converts the absolute count to nanoseconds remaining. A local call with no deadline gets A's node default, which is configurable and starts at 30 seconds, or the per-channel default its binding sets. A repeat gets what is left of the first sending's time: A remembers the ID until its deadline, or for 60 s when it has none (C29). **A sends no repeat later than 60 s after the first sending, if that may have run,** and answers `indeterminate`: B runs a request for no longer, and its manager forgets the ID soon after (C29). A then subtracts the connection's smoothed round-trip time (RFC 9002, §5.3). A deadline already past, or one with nothing left after the subtraction, fails locally: `deadline_passed`, outcome unreachable, so a retry is safe. That is [0071](../decisions/0071-the-call-runtime.md), rule 7. The 30 s is what C29 built. Nothing was measured on the target yet.
3. Inlines a spilled body, drops the spill capability, and clears the spilled bit.
4. Translates each capability in the message into a descriptor ([Translation between nodes](#translation-between-nodes)), all or nothing. If any can't be translated, the call fails locally with `capability_not_remotable`, outcome unreachable.
5. Passes the method, request ID, flags, extensions and body through unchanged, except the spilled bit (step 3) and the header-words octet, which grows by one for word 4. A header that already has 32 words, the most there are, can't grow: the call fails locally with `too_large`, outcome refused (C29, Claude's default). An ID that begins with `SPWN` doesn't leave the node: the first processes of every node have the same ones ([0071](../decisions/0071-the-call-runtime.md), Consequences). The call is `unreachable`, cause `no_route` (C29, Claude's default).
6. Adds the frame length and the capability table.
7. On a reset or a lost connection, makes the error reply from [QUIC resets](#quic-resets).
8. Turns a local cancel into STOP_SENDING and RESET_STREAM with `ASPIS_CANCELED`. A may go on reading what was already on its way, because an answer that nobody reads could have carried sessions, which A gives back (C29).
9. Answers `session_close` and `session_dup` on its proxy badges itself ([Sessions, badges and proxies](#sessions-badges-and-proxies)).

**Requests, inbound: network server B, on the server's node.**

1. Checks the frame, and that the session ID belongs to this peer (`session_ended`, refused). Rejects a zero request ID as malformed. Refuses every protocol method on a session with `no_such_method` (C29).
2. Converts the duration to `now + duration` in the local count. B adds no allowance: A has subtracted the round-trip time. B runs no request for longer than 60 s, whatever it carries, which is Claude's default (C29). A request that comes again while B still runs it gets `overloaded` from B (C29).
3. Strips word 4, and turns the RPC request into an IPC request: the header-words octet shrinks by one, and everything else in the header and the extensions is unchanged.
4. Turns descriptors into local proxies, or into new badges of what this node exported ([Translation between nodes](#translation-between-nodes)), and spills a body that doesn't fit inline, setting the spilled bit and putting the memory object last.
5. Calls the manager through the session's badged capability, with that deadline.
6. Turns STOP_SENDING into an IPC cancel. For a call on a third node's session, B gives up its own call there instead, so a cancel goes along a chain (C29).

**What network servers read of a body** (C29; [0093](../decisions/0093-the-secure-rpc-transport.md), rule 13, Proposed): the outcome of an error, which says who owns the sessions that went with the call; the first 12 octets of a reply that opens a stream, the stream's ID among them, because B has to close a stream that can't cross; and the bodies of the protocol methods between them and of `aspis.rpc.node/1`, whose server and client they are. Everything else passes as it is.

**Replies, error replies and stream messages, the other way.**

1. **B** receives the manager's reply on IPC. If it spilled, B inlines the body, drops the memory object and clears the spilled bit. B translates each capability in the reply into a descriptor. If a reply capability can't be translated, B sends the error reply `capability_not_remotable` instead, with outcome **failed**, because the method ran. The compiler makes this rare: a method that returns a non-remotable kind is local, and the manager refuses it on a remote session before it runs ([Local methods and interfaces](#local-methods-and-interfaces)). A reply that B can't send for another reason, such as a body over its limit, becomes `internal`, outcome **failed**, and never `too_large`, which says that nothing ran: the caller would send the call again (`aspis_rpc::translate::AnswerError`; Claude's default, C29). Then B frames the message on the call's QUIC stream.
2. **A** turns each descriptor in the reply into a local proxy, or into a new badge of the session that it exported. If the body exceeds 952 octets, A spills it for its local client: the body goes into a memory object of A's, which is the reply's last capability. If A can't give its client the reply, because it is malformed, over a limit, or has no place for a spilled body's object, the client gets `malformed`, outcome **indeterminate**, as for any reply that doesn't decode. Then A replies through the call's reply object.
3. **Error replies and stream ends** carry no capabilities and never spill, so both servers pass their octets through.
4. **Streams** (C29b, not built: until then B closes the stream and answers `capability_not_remotable`, outcome failed). A buffers items, and answers local `stream_next` and `stream_ready` calls itself. It rewrites the stream ID in the opening reply with one it allocates for the local client, and passes the start position unchanged. B pulls from the local server, and pushes items within QUIC's credit ([Remote push within QUIC's credit](#remote-push-within-quics-credit)).

A differential test checks exactly this ([Differential tests](#differential-tests)): after IPC to RPC to IPC, the method, request ID, flags other than spilled, extensions and body are unchanged, and the header-words octet is restored. Network servers keep no reply cache: the manager's runtime keeps it ([The reply cache](#the-reply-cache)).

### Size limits

| Limit | Value | Enforced by |
|---|---|---|
| IPC message, inline | 960 octets, header included | the kernel ([0054](../decisions/0054-ipc-endpoints.md), rule 3) |
| IPC request body, inline, no extensions | 928 octets | the library |
| IPC request body, inline, largest header | 704 octets | the compiler, for "may spill" |
| IPC reply, error, item or end body, inline | 952 octets | the library |
| Request header | 32 words (256 octets) | every receiver |
| Error envelope | 768 octets, causes included | every encoder and decoder |
| Largest message, either transport | 2^24 octets (16 MiB), header and body, a spilled body's length included | the compiler, statically; every receiver |
| QUIC frame | 4 + 4 + 72 + 2^24 octets | network servers (`ASPIS_TOO_LARGE`) |
| Body of a message between nodes | 256 KiB (C29, Claude's default) | network servers, before they send it (a request: `too_large`; a reply: `internal`, outcome failed, since the method ran) and when a request's head comes (`ASPIS_TOO_LARGE`; a reply's: indeterminate) |
| Streams that a peer may have open on a connection | 32 in both directions, 8 in one (C29, Claude's defaults, as are the next two) | QUIC, in `aspis_quic::config` |
| Octets that a peer may send before they are read | 64 KiB on a stream, 128 KiB on a connection | QUIC, the same |
| Long frames that an end writes at once on a connection, and a receiver takes at once from a peer | 1 (C29, Claude's default, as are the next two) | `aspis_rpc::calls` |
| Long requests of a peer without an answer | 2 | `aspis_rpc::calls::limits`, before a worker has them: `overloaded` |
| Sessions of one peer that a node imports, and exports to it | 32 each, of 128 each on a node | the same: `resource_limit` for a request, `no_memory`, outcome failed, for a reply |
| Peers, and connections of a node | 8, and 10 | `aspis_rpc::peers::limits`. [0093](../decisions/0093-the-secure-rpc-transport.md), rules 8 and 9 have the others |

Bulk data beyond 16 MiB goes through memory objects or streams. Raising the limit needs a new protocol version ([L25](#l25-the-message-size-limit)).

### The call-header grammar

C18 commits this file as `grammars/call-header.abnf`. It is hand-written, and C18's tests hold `aspis-call` and `idl-rt`'s envelope codec to it. It also holds the error envelope, given under [The error envelope](#the-error-envelope). `cargo xtask grammars` checks that the file is the block below, with its last line replaced by the envelope's block, octet for octet, as it checks `core.abnf` and `names.abnf`, so a change to either block changes the file in the same commit.

```abnf
; SPDX-FileCopyrightText: 2026 Nicole Roy
; SPDX-License-Identifier: MPL-2.0
; uses: core
;
; The ASPIS call header, framing and protocol methods (ADR 0064),
; stream entries (ADR 0066) and the error envelope (ADR 0065).

; ---- Messages on kernel IPC -------------------------------------------
ipc-message   = ipc-request / response / ipc-cancel
ipc-request   = %x01 %x01 req-flags method hwords %x00 deadline-count
                request-id *extension body
                ; constraint: header words hwords
deadline-count = u64                       ; absolute virtual count; 0 = none
ipc-cancel    = %x01 %x04 OCTET %x00 method %x03 %x00 request-id

response      = %x01 ( %x02 reply-flags method / %x03 OCTET %x00 error-method
                     / %x05 item-flags method / %x06 OCTET %x00 method )
                %x01 %x00 body

req-flags     = OCTET ( %x00 / %x01 )      ; informational octet, then spilled
reply-flags   = OCTET %x00-03              ; spilled, stream
item-flags    = OCTET ( %x00 / %x01 )      ; spilled
method        = u16
                ; constraint: not 0
error-method  = u16                        ; 0: the request's is 0 or missing
hwords        = u8
                ; constraint: in 1..32
request-id    = 16OCTET
body          = *OCTET                     ; per method, generated (ADR 0067)
                ; constraint: remaining octets
spill-ref     = u64 spill-length           ; offset, length, in the last capability
spill-length  = u64
                ; constraint: at most 16777216

; ---- Header extensions ---------------------------------------------------
extension     = trace-ext / other-ext
trace-ext     = %x01 %x03 %x00 trace-flags 4%x00 trace-id parent-id
trace-flags   = OCTET
trace-id      = 16OCTET
                ; constraint: not 0
parent-id     = 8OCTET
                ; constraint: not 0
other-ext     = ext-kind ext-words 6OCTET ext-rest
ext-kind      = %x02-7F / %x80-FF          ; bit 7: critical
ext-words     = u8
ext-rest      = *OCTET
                ; constraint: exactly ext-words words

; ---- Messages on QUIC streams --------------------------------------------
rpc-frame     = frame-length frame-rest
frame-length  = u32
                ; constraint: at most 16777292
frame-rest    = cap-count %x00.00.00 cap-table rpc-message
                ; constraint: exactly frame-length octets
cap-table     = *3cap-desc
                ; constraint: exactly cap-count cap-desc elements
cap-count     = %x00-03                    ; a closed code, not a growing count
rpc-message   = rpc-request / rpc-response
rpc-request   = %x01 %x01 rpc-flags method hwords %x00 time-remaining
                request-id session-id *extension body
                ; constraint: header words hwords
rpc-response  = %x01 ( %x02 rpc-reply-flags method / %x03 rpc-flags error-method
                     / %x05 rpc-flags method / %x06 rpc-flags method )
                %x01 %x00 body
rpc-flags     = OCTET %x00                 ; no spill on QUIC
rpc-reply-flags = OCTET ( %x00 / %x02 )    ; stream
time-remaining = u64                       ; nanoseconds
                 ; constraint: not 0
session-id    = u64                        ; 0 = the peer network server

; capability descriptors (ADR 0066)
cap-desc      = cap-kind rights 6%x00 export-id object-size
cap-kind      = %x01                       ; sender export
              / %x02                       ; receiver export: returned to its exporter
              / %x03                       ; immutable memory object, read-only
rights        = %x00-0F                    ; bit 0 read, 1 write, 2 grant, 3 grant-reply
export-id     = u64
object-size   = u64                        ; octets, for kind %x03; otherwise 0

; ---- Protocol method bodies -------------------------------------------------
stream-id     = u32
                ; constraint: not 0
stream-next   = stream-id u64 max-items    ; method 0xFF01
max-items     = u32
                ; constraint: not 0
stream-close  = stream-id                  ; method 0xFF02
stream-close-rep = ""                      ; its reply: empty
stream-ready  = stream-id                  ; method 0xFF03
stream-ready-rep = cap-ref one-field-tail  ; its reply
session-close = ""                         ; method 0xFF04: empty body
session-close-rep = ""                     ; its reply: empty
export-release = export-id wire-delta      ; method 0xFF05
wire-delta    = u32
                ; constraint: not 0
export-read   = export-id u64 read-length  ; method 0xFF06
read-length   = u32
                ; constraint: in 1..65536
export-read-rep = octets one-field-tail    ; its reply
export-ended  = export-id                  ; method 0xFF07
session-dup   = ""                         ; method 0xFF08: empty body
session-dup-rep = cap-ref one-field-tail   ; its reply
session-exported = object-id               ; method 0xFF09: the node that uses the badge
session-exported-rep = ""                  ; its reply: empty
peer-hello    = 16OCTET                    ; method 0xFF0A: the sender's number for
                                           ; what it holds of the peer

; The tail of a protocol reply struct with one required field (position 1):
; no optional field is known, so every tail tag is 2 or above.
one-field-tail = tail-count *later-field
                 ; constraint: ascending tags
                 ; constraint: exactly tail-count later-field elements
later-field   = tag-after-1 octets
tag-after-1   = u16
                ; constraint: at least 2

; ---- Stream messages (ADR 0066) ------------------------------------------------
stream-open   = stream-id position         ; prefix of an opening reply's body
stream-batch  = entry-count *stream-entry  ; body of a stream item
                ; constraint: exactly entry-count stream-entry elements
                ; constraint: ascending position
entry-count   = u32                        ; 0: nothing yet (an empty batch)
stream-entry  = item-entry / progress-entry / lost-entry
item-entry    = %x01 position octets       ; the item, encoded per the IDL
progress-entry = %x02 position             ; nothing for this stream up to position
lost-entry    = %x03 position u64          ; that many items before position are lost
position      = u64
stream-end    = %x04 error                 ; error: an envelope follows
              / %x00-03 / %x05-FF          ; 0 complete, 1 closed, 2 expired,
                                           ; 3 session ended, 5 superseded;
                                           ; others: unknown, read as closed

; ---- The error envelope (ADR 0065) follows ------------------------------------
```

`session-close = ""` is ABNF's empty string, which RFC 5234's char-val allows. The Python checker (abnf 2.9.1) accepts it, and so does C06's Rust checker.

`grammars/call-header.vectors` covers at least: every message type, on both transports; a trace extension; an unknown non-critical extension (`ok`); an unknown critical kind (`ok` to the grammar, refused by the receiver); an unknown informational flag on every type, a cancel's included (`ok`); kind 0 (`errc`); must-understand flag bit 2 set (`err`); the spilled bit on an error reply or a stream end (`err`); header words that disagree with the extensions (`errc`); method 0 (`errc`), but on an error reply (`ok`); a zero time remaining (`errc`); a frame length that disagrees (`errc`); a capability count that disagrees with the table (`errc`); each descriptor kind; an empty batch; each stream entry; positions out of order (`errc`); each end reason; and an unknown end reason, `%x09` (`ok`).

**What a receiver refuses beyond the grammar.** `ipc-message` matches three kinds of message that a receiver refuses: one with an unknown critical extension, a spilled one whose inline body isn't exactly a `spill-ref`, and a spilled one over the limit that [Spilling](#spilling) gives. A differential test against the grammar allows for these three, and for an error envelope whose cause isn't one, or is nested 4 deep, which the grammar leaves to prose ([The error envelope](#the-error-envelope)). The vector file holds each as `ok`, under a comment that says the decoder refuses it, and C18's tests list them.

**The envelope's limits.** [Evolution vectors](#evolution-vectors) puts the envelope's cases here. Error code 0 and a cause nested 4 deep are vectors; an envelope over 768 octets can't be one. The Python checker (abnf 2.9.1) tries every split of the octets between the detail and the tail, so its time grows with about the fourth power of the length: 5.5 s at 274 octets, 45 s and 350 MB at 450, and not finished after 100 s at 768. So `crates/call/tests/grammar.rs` holds the Rust checker and the decoder to 768 and 769 octets, and both envelopes are seeds of `call-stream`.

## Typed errors

[0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md) settles these, with the minor-version rules of [Evolution on the wire](#evolution-on-the-wire). C07 and C18 build them.

### The error envelope

One error envelope is the body of every error reply. It is also the value carried as a cause, and in a stream end.

- **An error names its interface by ID**, never by a name: the interface ID (32 octets), the major (u16) and the code (u16). These three are the **error key**, always explicit. This is the AEGIS structure (who, plus a code, kept across RPC), with the 32-octet interface ID in place of AEGIS's small, centrally assigned subsystem numbers, which would break parity ([0027](../decisions/0027-applications-extend-the-system.md), rules 3 and 7). So an error describes itself when it is forwarded, logged, copied into a fault, or proxied by a network server that doesn't parse it.
- **Codes are u16, per interface major**, starting at 1. 0 is reserved. A code is never reused or renamed within its major.
- **No free text.** An error's description is its IDL doc comment, fetched from the interface object ([0014](../decisions/0014-versioned-object-apis.md), rule 2), and rendered by dm and logs. Facts are typed detail fields. The envelope's tail leaves room for a bounded note in a later minor of `aspis.rpc`, if C18's experience shows the need ([L23](#l23-error-size-limits-and-free-text)).
- **The system's own errors live in an ordinary IDL interface**, `aspis.rpc` major 1, under the reserved authority ([The system errors](#the-system-errors)). Its well-known number is `0x0001` ([0070](../decisions/0070-the-object-id-format.md), rule 5). There are no reserved code ranges inside other interfaces.
- **Errors carry no capabilities.** Network servers forward them as opaque octets.
- **Unknown codes are preserved.** A binding that doesn't know an error key keeps the envelope's octets whole, exposes the key and the raw detail, and re-encodes them unchanged when it forwards the error as a cause.
- **The kernel carries only the key.** A pager's Fail, and the page-unavailable fault it causes, carry only the 36-octet error key, never a whole envelope. The kernel must keep that value until each waiting thread's fault is delivered, and it has no heap ([0056](../decisions/0056-faults-and-page-fetch-deadlines.md), rule 3; [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 7). The detail stays with the pager. A handler that wants it asks the pager with an ordinary call of `aspis.page_error/1`, which C22 wrote ([0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 8; [L43](#l43-keeping-a-fails-error-key)); C15 keeps the key in the pending-page record until each fault has it.

The envelope is itself an open struct ([The struct encoding](#the-struct-encoding)): six required fields, then a tail whose tags are the positions of its optional fields.

| Position | Field | Type | Meaning |
|---|---|---|---|
| 1 | outcome | u8, closed | `1` refused: delivered, and the server guarantees the method didn't run. `2` failed: the server ran it, or may have, and answers with an error. `3` unreachable: never delivered. `4` indeterminate: may have run, and no answer came. |
| 2 | disposition | u8, open | `0` don't retry unchanged. `1` retry later with the same request ID. `2` bind again (a fresh token or session), then retry. `3` retry at a higher level: re-read state, then decide. A client treats an unknown value as `0`. |
| 3 | interface | `id` (32 octets) | The interface the code belongs to |
| 4 | major | u16 | That interface's major version |
| 5 | code | u16, not 0 | The error's code |
| 6 | detail | `octets` | The error's detail struct, encoded as any open struct. An error with no fields still carries an empty struct: `%x00.00.00.04 %x00.00.00.00`. |
| 7 (tail) | cause | `octets`, optional | Another envelope, nested at most 3 deep |
| 8 (tail) | retry_after | u64, optional | A duration in nanoseconds, never a count ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 5) |

The encoded envelope, causes included, is at most **768 octets**. It always fits one IPC message beside a reply header (8 octets) or a stream end's reason octet, so it never spills. The error key alone (interface, major, code: 36 octets) is the closed struct `aspis.rpc/1.error_key`, which the kernel interfaces use for Fail and the page-unavailable fault.

So an error's detail is at most **708 octets** in the worst case, and the compiler refuses a larger one (C07). That is 768, less the envelope's 46 octets of fixed fields and empty tail (outcome, disposition, the 32-octet interface, major, code, the detail's length and the tail count), less the 14 octets of a `retry_after` (tag, length and u64), which the runtime may add to any error. Causes are what the runtime drops or truncates to stay within 768.

These rules end `grammars/call-header.abnf`:

```abnf
; ---- The error envelope (ADR 0065) ------------------------------------------
error         = outcome disposition object-id u16 error-code octets error-tail
                ; constraint: length at most 768
outcome       = %x01-04
disposition   = OCTET                      ; open: unknown values mean "don't retry"
error-code    = u16
                ; constraint: not 0
error-tail    = tail-count *error-opt
                ; constraint: ascending tags
                ; constraint: exactly tail-count error-opt elements
error-opt     = error-cause / error-retry-after / error-unknown
error-cause   = %x00.07 octets             ; holds an error; at most 3 nested (prose)
error-retry-after = %x00.08 %x00.00.00.08 u64   ; nanoseconds
error-unknown = error-unknown-tag octets   ; a field a later aspis.rpc minor adds
error-unknown-tag = u16
                ; constraint: at least 9
error-key     = object-id u16 error-code   ; 36 octets: Fail and page-unavailable faults
```

Every decoder enforces the nesting limit and the 768-octet limit. The outermost cause is 1 deep, so a chain holds at most four envelopes, and a cause 4 deep is malformed (C07). C06's vocabulary carries the length limit. The nesting depth is a prose constraint in this hand-written grammar, checked by the decoder and its tests.

Every encoder keeps both limits too, so forwarding a valid error never makes a malformed one (C07). The encoder refuses a cause that isn't a valid envelope. It keeps at most three envelopes of the cause's chain, so forwarding a full chain of four drops its innermost envelope. Then, while the whole is over 768 octets, it drops the next innermost. A cause kept whole is copied octet for octet. A truncated one is re-encoded with each kept envelope's own fields and preserved tail.

### Outcomes

- **A server's runtime sends only refused or failed.**
- **Unreachable and indeterminate** are made only by the caller's runtime, from kernel results ([Kernel results](#kernel-results)), or by a network server for the hop it controls.
- **A server that forwards an error** from a call it made puts that error in the `cause` of its own error. It never forwards the inner outcome as its own.
- **An interface's own error is failed**, unless the IDL declares it `[refused]` ([Attributes](#attributes)). A refused error promises that nothing ran, so a declared `[refused]` error returned after the call changed something is failed, as a kernel library function marks it ([Kernel results](#kernel-results)).
- **The reply cache.** Refused errors never enter the reply cache, since nothing ran. Failed errors are cached and replayed like replies ([The reply cache](#the-reply-cache)).

[0004](../decisions/0004-network-transparency-and-failure.md), rule 3's outcome classes are carried like this:

| 0004 class | On the wire |
|---|---|
| success | a reply (type `%x02`), or a stream that ends `complete` |
| an application error | an error reply whose outcome is refused or failed, whatever interface its key names |
| unreachable | an error reply whose outcome is unreachable |
| indeterminate | an error reply whose outcome is indeterminate |

Refused and failed are both ADR 0004's "error". Refused adds the guarantee that a retry is safe. That is DCE's split between a reject and a fault.

### The reply cache

The reply cache lets a server run each request at most once and replay its reply ([0004](../decisions/0004-network-transparency-and-failure.md), rule 3). [0071](../decisions/0071-the-call-runtime.md), rules 2 to 4 settle it, and C18 builds it.

- **Each manager's server runtime keeps it**, keyed by the badge a request arrives on and the request ID. The runtime knows from each method's metadata which methods are idempotent, and the manager owns the session table. Network servers keep none, since they never parse a body. NFSv4.1 (Network File System version 4.1) and DCE keep at-most-once state at the server in the same way.
- **What it keeps.** The replies and failed errors of methods that are neither `[idempotent]` nor `[readonly]` ([Attributes](#attributes)), each with a SHA3-256 digest (the 256-bit function of the SHA-3 family of Secure Hash Algorithms) of the request. A request whose ID matches an entry but whose digest doesn't gets `request_id_conflict`. A replayed answer sets the `replayed` flag ([Flags](#flags)). A reply that carries capabilities keeps derived copies of them, and a spilled reply keeps its memory object.
- **What the digest covers:** the method number, the number of capabilities and the body as the method reads it, after a spilled body is copied. Never the header or where a body was spilled, since a retry may carry other extensions or spill differently. Two requests that differ only in *which* capabilities they carry have the same digest.
- **What it never keeps:** refused errors, since nothing ran; requests the kernel sends, whose request ID is all zero ([Messages the kernel sends](#messages-the-kernel-sends)); and protocol methods ([Protocol methods](#protocol-methods)). A `[oneway]` method's request is recorded as seen, so a duplicate doesn't run again, and is answered with an empty reply.
- **A duplicate of a request that is still running** is refused at once with `overloaded`: outcome refused, disposition 1 (retry later with the same request ID), with a `retry_after` of 1 ms (C18), since the server can't tell when the method will end. The duplicate itself didn't run, so "refused" is true of it. A client that then gives up reports the call indeterminate, since the first copy may have run. NFSv4.1 answers the same case with NFS4ERR_DELAY (RFC 8881, §2.10.6.2).
- **No server parks a duplicate.** Parking one would mean holding a second caller's reply capability, and a passive server answers every call without waiting for an event ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3).
- **How long a reply is kept.** Until the request's deadline plus 1 second, or, for a call with no deadline, 60 seconds after the reply. By then the caller's kernel call, and network server A for a remote call, have already failed the call locally, and the kernel has withdrawn a queued retry of a call with no deadline at 55 seconds ([Request IDs](#request-ids)). So no valid retry can arrive.
- **Or until a local caller has it.** When the kernel confirms that the reply reached a caller on the same node, the entry goes at once ([0071](../decisions/0071-the-call-runtime.md), rule 4). That is safe because a client never sends an ID again once an answer came back, unless the answer said nothing ran (rule 5). An active server answers a cached method with `reply` and then `recv`, since `reply_recv` hides "no caller": one more kernel call, for those methods only. **A passive server can't**, since after a plain `reply` it has no context to run on. It answers with `reply_recv`, and learns the same from its guardian, which counts each time that it had to lend the worker the spare context ([kernel specification](kernel-specification.md#passive-servers-and-taking-a-context-back)). If the count hasn't moved since just before the `reply_recv` that brought the request, the worker still ran on its caller's context when it answered, so the caller has the answer, and the entry goes. The count is read before the request comes, not after, since a caller can leave between the delivery and the worker's first instruction. The rule errs on one side only: when the *next* caller's budget ends just as its request arrives, the count has moved too, and the server keeps the last answer although it arrived. That entry stays until it expires, and costs the last caller a cell (C21). Remote sessions, one-way requests and answers whose arrival the server can't confirm keep the full time. **An exported session must too, before C29 exports the first one:** its calls come from the node's own network server, so the kernel confirms their replies before they cross to the other node, and a client that lost one may send the ID again ([L07](#l07-sessions-across-reconnection)).
- **The order.** Before the method runs, a cell is reserved, with room for every capability its reply may hold and for a spilled reply. Then the answer is stored, and then it is sent. So an answer always has its place, and a method whose answer might not fit doesn't run: it is refused with `overloaded`.
- **A replay gives the first reply's rights.** The entry records with which rights each capability went out, and a replay copies with exactly those. The manager's kept copy of a badge has all four, read included, and is never what a client gets.
- **Bounds** ([Stream limits and rundown](#stream-limits-and-rundown)). A badge has at most 16 cells, each of 960 octets, the longest message on kernel IPC, and a grant 32, of which 2 are kept for each grant whatever others do. A capability an entry keeps counts against its grant's slots. An entry whose deadline is more than 60 seconds ahead counts only against the 2 kept; the capabilities it keeps don't follow that rule, and past the first use slots that grants share. A cached reply that spilled keeps its own memory object, against a bound in octets that the server declares for each grant, and a server without one whose cached methods may spill replies refuses to start.
- **No server supports a cached method with a long reply yet.** `aspis-session` has no memory to keep one in, so it takes no limits that would (`NotServing::KeptLong`), and without them the core refuses the method by name (`StartError::ReplyNeverFits`). Such a method must be `[idempotent]` or `[readonly]`, or keep its reply within 952 octets.
- **An answer that nobody got** (C18). The kernel says when no caller was left to take an answer, and then nobody has the badges that it gave, and nobody would ever close them. The runtime ends the server's own badges among them itself: those of an answer that isn't kept, with the next message; those of a kept one, once no retry can ask for it, or when the badge that asked is released. If a retry's answer goes out in the meantime, they stay, unless the kernel says that nobody got that one either. A bind grant that a mint gave ends in the same way, and its row and its number are free again, unless it was allowed an interface since: whoever does that knows the grant by its number. New badges of other servers' sessions, in an answer that isn't kept, are closed at once. A kept answer keeps those for its retry, until their sessions end. **On a remote session,** a badge in an answer that isn't kept ends like any other. A kept answer's doesn't, since the runtime gives the transport nothing to name that answer by: its client is on another node, and may still ask again. Such a badge stays until its session ends, and what C29 does about it is open ([L07](#l07-sessions-across-reconnection)).
- **When the cells are full** of live entries, a new call of a method that would be cached is refused with `overloaded`, and a `retry_after` of when the oldest entry in the way expires. Nothing is evicted: evicting a live entry could let a late retry run twice. Expired entries are found as messages arrive, a few each time, and a freed cell is zeroed.
- **One-way requests** keep a mark, not a cell: at most 32 a badge and 32 a grant. When they are full, a new one-way request isn't run, and is answered `overloaded`. A client that sent it, and didn't call it, never sees that.
- **A method that ran is never answered "refused".** When its reply can't be built, the runtime answers and keeps a failed error, so that no client sends the call again by itself.
- **A method stopped half way**, in a thread that was abandoned, becomes a cached failed `internal`. It never goes back to "not seen".
- **A replayed reply whose session capability has since been released** answers `session_ended`, outcome failed, since the method ran.
- **`aspis.rpc` 1.0 needs no new minor.** `overloaded` already means "retry later". `resource_limit` would be wrong: its disposition is 0, "don't retry unchanged", and its `limit_kind` has no value for the reply cache.
- **A restarted manager** answers old badges with `session_ended`, so nothing runs twice. Supervision (C73) restores no session table: the root server only mints the grants again, and the clients bind anew ([0082](../decisions/0082-supervision-of-system-servers.md), rule 4). If that ever changes, the reply cache must come back with the sessions.
- **Checked** by a TLA+ model, `specs/ReplyCache.tla`, and by traces of the code that TLC validates against it ([Model checking](#model-checking)).

### The system errors

The system errors are `aspis.rpc` 1.0. C07 wrote it as `interfaces/aspis/rpc/v1.idl` and published 1.0: its lock holds 1.0's hash. Its `error_key` struct refuses code 0, as the envelope's `error-key` rule does ([The error envelope](#the-error-envelope)): the field is `[nonzero] code: u16` ([Attributes](#attributes)), so the generated `t-error-key` carries `not 0`, and its binding refuses a key whose code is 0. `no_such_method`'s `method` is `[nonzero]` too, since it is the request header's method, which is never 0 ([Word 0](#word-0)). `field_too_new`'s tags are never 0 either, but they are a sequence's elements, which can't carry the attribute. No other field of `aspis.rpc` is one this note says is never 0. The codes, detail fields and enum values below are fixed; anything added, such as L23's tuning, comes in a later minor. Every method may return any of them, and methods don't list them ([Example: the eventcount interface](#example-the-eventcount-interface)). Detail fields use the IDL's types, and every enum below is open.

| Code | Name | Outcome | Disposition | Detail fields | Notes and analogs |
|---|---|---|---|---|---|
| 1 | `malformed` | refused, or indeterminate (made by the caller's runtime when a reply or error envelope doesn't decode; C07, [Back ends](#back-ends), Stubs) | 0 | none | A header, frame or body doesn't parse, or breaks a constraint. DCE `nca_proto_error`; gRPC INVALID_ARGUMENT |
| 2 | `too_large` | refused | 0 | `limit: u32` | Over a size limit ([Size limits](#size-limits)). DCE `nca_out_args_too_big` |
| 3 | `protocol_unsupported` | refused | 0 | `highest: u8` | An unknown protocol version in word 0 |
| 4 | `version_unsupported` | refused | 0 | `served: seq<version_range, 16>`, where `version_range` is the closed struct `{ major: u16, highest_minor: u16 }` | A bind to a major that isn't served, or a minimum minor above what is served. The detail lets the client choose without another discovery call. |
| 5 | `no_such_interface` | refused | 0 | none | The object doesn't implement it. DCE `nca_unk_if` |
| 6 | `no_such_method` | refused | 0 | `method: u16` (not 0), `session_minor: u16`, `since_minor: u16?` | An unknown method number, or one newer than the session's minor. DCE `nca_op_rng_error`; FIDL UNKNOWN_METHOD |
| 7 | `field_too_new` | refused | 0 | `tags: seq<u16, 8>` | A request field newer than the session's minor |
| 8 | `no_such_object` | refused | 0 | none | No such object, **or** a bind the caller may not make on an object it may not `discover` ([A denied bind](#a-denied-bind)) |
| 9 | `bind_refused` | refused | 0 | `acr_values: string<255>?`, `max_age: u64?` | Policy denied a bind the caller may see. The two fields are RFC 9470's, present only when the decision context carries step-up hints ([0019](../decisions/0019-authzen-decision-protocol.md), rule 7). |
| 10 | `token_rejected` | refused | 2 | `reason: token_problem` (`expired` 1, `bad_proof` 2, `wrong_audience` 3, `unknown_issuer` 4, `other` 5) | The values follow the token profile, which is D85's ([L13](#l13-token-rejected-reasons)) |
| 11 | `tree_too_stale` | refused | 1 | none; `retry_after` in the tail | A bind refused because the node's signed root is too old ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 7; [0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6). Given before any existence check, so it reveals nothing. |
| 12 | `session_ended` | refused, failed, unreachable or indeterminate | 2 | `reason: session_end` (`expired` 1, `revoked` 2, `closed` 3, `unknown` 4) | A revoked session is `reason = revoked` ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1; [0019](../decisions/0019-authzen-decision-protocol.md), rule 8). Refused when the manager answers it, but failed for a replayed reply whose session is gone ([The reply cache](#the-reply-cache)); otherwise by delivery state ([Kernel results](#kernel-results)). Cap'n Proto "disconnected" |
| 13 | `method_not_granted` | refused | 0 | none | The method is outside what the bind authorized. gRPC PERMISSION_DENIED |
| 14 | `deadline_passed` | unreachable or indeterminate | 1 | none | Unreachable if it passed before delivery, indeterminate after. gRPC DEADLINE_EXCEEDED |
| 15 | `canceled` | unreachable or indeterminate | 0 | none | As for `deadline_passed`. DCE `nca_s_fault_cancel` |
| 16 | `unreachable` | unreachable | 1 | `cause: unreachable_cause` (`no_route` 1, `location_unknown` 2, `peer_authentication_failed` 3, `connection_failed` 4, `manager_not_running` 5) | Made by a runtime or a network server |
| 17 | `indeterminate` | indeterminate | 1 | `cause: indeterminate_cause` (`connection_lost` 1, `server_exited` 2, `abandoned` 3) | Made by a runtime or a network server |
| 18 | `overloaded` | refused | 1, or 0 for a request that arrives past its deadline (C18) | none; `retry_after` in the tail | DCE `nca_server_too_busy`; gRPC RESOURCE_EXHAUSTED |
| 19 | `no_memory` | refused or failed | 1 | none | The server, or the runtime, couldn't get memory for the call within its job's budget ([0058](../decisions/0058-jobs-and-budgets.md)) |
| 20 | `resource_limit` | refused | 0 | `limit: limit_kind` (`streams_per_session` 1, `imports_per_session` 2, `sessions` 3, `pending_calls` 4, `badges_per_session` 5), `maximum: u32` | A per-session or per-server limit ([Stream limits and rundown](#stream-limits-and-rundown)) |
| 21 | `capability_not_remotable` | unreachable or failed | 0 | `position: u8` | Unreachable when network server A refuses the whole call before sending it; failed when network server B can't export a capability in a reply, after the method ran ([Translation between nodes](#translation-between-nodes)) |
| 22 | `capability_rights` | refused, or indeterminate (made by the caller's runtime for a capability in a reply, since the method ran; C18) | 0 | `position: u8`, `missing: u8` (rights bits: read 1, write 2, grant 4, grant-reply 8, the kernel's order) | A received capability lacks the declared rights, or isn't of the declared kind ([Capability types](#capability-types)) |
| 23 | `local_only` | refused | 0 | none | A bind through a network server to an interface declared `[local]` or `[kernel]`, or a call on a remote session to a local method. Refused before the method runs ([Local methods and interfaces](#local-methods-and-interfaces)). |
| 24 | `stream_expired` | refused | 3 | `oldest: u64?` | A stream opened or pulled `after` a position older than the server keeps: list again ([Local pull with credit](#local-pull-with-credit)) |
| 25 | `no_such_stream` | refused | 0 | none | `stream_next`, `stream_close` or `stream_ready` names a stream the session doesn't have |
| 26 | `request_id_conflict` | refused | 0 | none | The same request ID arrived with a different body (the reply cache, C18) |
| 27 | `internal` | failed | 0 | none | gRPC INTERNAL |
| 28 | `value_too_new` | refused | 0 | `since_minor: u16` | A request carries an enum value, flag bit or union arm that the server knows but that is newer than the session's minor |

Later minors of `aspis.rpc` may add codes. The same interface holds the extension-kind registry ([Header extensions](#header-extensions)) and the closed struct `error_key`. It declares no methods: the protocol methods (`0xFF01` to `0xFF0A`) are defined with the call header, and only their text forms use the `aspis.rpc` prefix ([Protocol methods](#protocol-methods)).

### A denied bind

A bind is a call of `aspis.bind/1` ([Binding](#binding)). A manager, the catalog, or a network server forwarding a bind answers a bind that fails like this:

- **`no_such_object`** when the object doesn't exist, **or** when policy denies the bind and the caller may not `discover` the object ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 8);
- **`bind_refused`** when policy denies the bind and the caller may `discover` the object, with step-up hints when the decision context has them.

Below the bootstrap line no policy says who may `discover`. A bind outside its grant gets `bind_refused` when the grant names the object, since its holder then knows of it, and `no_such_object` otherwise ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4; C18).

The manager asks for `discover` in the same AuthZEN batch as the bind's decision ([0019](../decisions/0019-authzen-decision-protocol.md), rule 1), or in the first of several that it sends whatever they answer, when the bind covers more than 63 methods ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 3). So both answers take the same round trip, and timing doesn't tell them apart. Interfaces and types are visible to every principal in the realm by default ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 8), so a denied bind to an interface object normally gets `bind_refused`. `tree_too_stale` comes before either check.

### Kernel results

The kernel interface library turns kernel results on IPC into `aspis.rpc` errors, for `aspis.kernel.endpoint`'s `send`, `nb_send` and `call` (C17a; `kinterface::status`), and `aspis-rt` hands them to C18's call runtime. The last two rows are that runtime's own (`aspis_session::kernel::stopped`):

| Kernel result ([0054](../decisions/0054-ipc-endpoints.md)) | Error | Outcome |
|---|---|---|
| "timed out" before delivery | `deadline_passed` | unreachable |
| "timed out" after delivery | `deadline_passed` | indeterminate |
| "canceled", before or after delivery | `canceled` | unreachable or indeterminate |
| an invalid session capability (revoked), or a send canceled in the queue | `session_ended`, reason `unknown` | unreachable |
| "object destroyed" before delivery: the endpoint destroyed while the call was queued | `session_ended`, reason `unknown` | unreachable |
| "object destroyed" after delivery: the server's reply object destroyed, or, for a donated call, the server's thread, because the server exited | `indeterminate`, cause `server_exited` | indeterminate |
| the kernel's own refusal of the call: "wrong kind", "missing right", "invalid argument" or "busy" | `internal` | refused: the kernel says so before anybody has the message, so nothing ran |
| a status the library doesn't know | `internal` | indeterminate: the library doesn't say whether the message had been delivered |

This needs the kernel's "timed out", "canceled" and "object destroyed" results to say whether the message had been delivered: bit 8 of the status says so ([K28](kernel-specification.md#k28-message-and-buffer-layout); [K30](kernel-specification.md#k30-results-and-error-names), settled in part with C14). [0054](../decisions/0054-ipc-endpoints.md), rules 5 and 6 carry that bit for "timed out" and "canceled", and the kernel specification's [IPC deadlines and cancellation](kernel-specification.md#ipc-deadlines-and-cancellation) and [K30](kernel-specification.md#k30-results-and-error-names) for all three.

**The copy of a long body** uses three operations that no other call does: `map` and `unmap` on the receiver's own address space, and `read_memory` on it ([Spilling](#spilling)). Their results come to three (`aspis_rt::window::CopyError`): the object can't be read there, which is the sender's doing (`Theirs`); the receiver has no memory for the mapping, or no room (`Ours`); or its time was up (`Stopped`). A server answers `malformed`, `overloaded` and `overloaded`. At a client, each makes the answer unusable.

**An answer that can't be read is still an answer.** The server has forgotten it by then, so the runtime reports the call indeterminate, `malformed`, and never sends its request ID again ([0071](../decisions/0071-the-call-runtime.md), rule 5). A retry would run the method twice.

Kernel interfaces' own failures are typed errors of their `aspis.kernel.*` interfaces, declared in their IDL. The raw status numbers stay private ([0059](../decisions/0059-the-kernel-interface-library.md), rules 1 and 2). Each error's code is the kernel's status number, one catalog for every `[kernel]` interface, and `cargo xtask idl` checks each declaration against it; a status a method doesn't declare reaches the caller as `aspis.rpc`'s `internal` ([kernel specification](kernel-specification.md#the-private-abi)). An own error takes the outcome its IDL declares, except that one returned after the call changed something, such as `cnode/copy_table` refused after it made a CNode or copied a slot, is failed even when declared `[refused]`, with no retry: the return word's delivered bit says so ([kernel specification](kernel-specification.md#the-entry-table)).

### Errors in bindings and text

- **Rust.** A call returns `Result<Reply, CallError>`. `CallError` holds the outcome, the disposition and a kind. The kind is one of:
  - `App(E)`, where `E` is a generated `#[non_exhaustive]` enum of the interface's own errors, with an `Unknown_ { code, detail }` arm for a code the binding doesn't know, or one newer than the session's minor;
  - `Rpc(RpcError)`, for `aspis.rpc` errors;
  - `Foreign(RawError)`, for the keys of any other interface, and for a known key whose detail doesn't decode.

  Every variant keeps the raw octets, for re-encoding. An error the caller's own runtime made, a stub's refusal or a channel's kernel result, has none: its `raw` is empty (C07). `CallError`, `RawError` and the envelope's codec are idl-rt's, so stubs and dispatchers have them; C18 adds the envelope's rules to `call-header.abnf`, with their vectors and fuzz targets.
- **Canonical text:** an `error-ref` ([The names grammar](#the-names-grammar)), such as `aspis.catalog/1!stream_expired`, or `<object-id-text>/1!#17` when the name isn't known.
- **JSON** ([The JSON mapping](#the-json-mapping)): `{"interface":"<object-id-text>","name":"aspis.rpc","major":1,"code":14,"error":"deadline_passed","outcome":"indeterminate","disposition":1,"detail":{...}}`, with `name` and `error` omitted when they aren't known.
- **errno** ([POSIX note, §4.19](posix-compatibility.md#419-errors)): D96 maps the outcome and code to errno, and keeps the original envelope retrievable ([L14](#l14-errno-mapping)).
- **HTTPS:** D116 maps the envelope to RFC 9457 problem details. Its `type` URI derives from the error key, never from a name ([L15](#l15-the-https-binding)).

## Evolution on the wire

[0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md) settles these. C07 builds them.

### Strict requests, tolerant reads

- **A tagged optional tail, not an extension block.** Every open struct is a positional head of its required fields, then a tail of its optional fields, each tagged and length-prefixed. The other option, a length-prefixed block per minor, needs a presence bitmap inside each block, makes a field's location depend on the minor that added it, and forces empty blocks for every minor in between.
- **Types are open unless declared `closed`.** Generated bindings accept values they don't know (struct fields, union arms, enum values, flag bits, error codes), and preserve them. A `closed` type never changes within its major, and an unknown value in it is malformed.
- **What a minor version may add**: methods, optional fields, error codes, union arms, enum values and flag bits (to open types), and new types, constants, action groups and deprecation marks. Docs may change too, since they are outside the canonical form. [0014](../decisions/0014-versioned-object-apis.md), rule 3 says so, as edited with ADR 0065. A field or arm added in a minor never holds a capability ([The compatibility check](#the-compatibility-check)).
- **Requests are strict to the session's minor; everything a client reads is tolerant.** A conforming client knows the minor fixed at bind, so it never sends anything newer. The exception is every capability that no bind made, such as a bind capability, the manager session or a route the boot manifest names: it speaks the highest minor its server serves, and a client learns that a field is newer only from `field_too_new` ([Binding](#binding); [0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 11). A server may speak a newer minor than the client was built for. So message bodies need no critical bit; only the header has must-understand flags and critical extensions ([Flags](#flags); [Header extensions](#header-extensions)). (CoAP needs one only because it has no version negotiation.)
- **Encoding is canonical.** Each value has one encoding: tags strictly ascending, no duplicates, absent fields omitted (never encoded as empty), no padding, strict booleans, the canonical NaN. A decoder rejects anything else as `malformed`. Reply caches, signatures and the fuzzing gate's round-trip property rely on it.

### The struct encoding

**An open struct** (the default) is a head, then a tail:

- **The head** is each required field's encoding, in declaration order, unpadded.
- **The tail** is `tail-count` (u32), then that many tail fields. Each tail field is a `tag` (u16), then the field's encoding as `octets` (a `len32`, then the field). These are the core rules of [The core grammar](#the-core-grammar).

The rules:

- **A field's tag is its position**: the 1-based index of the field among all the struct's fields, required and optional, in declaration order. Required fields have positions too, but never appear in the tail. A struct's fields are only ever appended within a major, and the compatibility check refuses any reorder, rename, removal or retyping, so a position never changes. The IDL source writes no field numbers; the lock file ([The lock and the canonical form](#the-lock-and-the-canonical-form)) keeps positions as stable as written numbers.
- **Only optional fields (`T?`) go in the tail.** A present field appears once; an absent one is omitted. Tags ascend.
- **New fields in a minor are optional, appended, and carry `[since(M.n)]`.** They take the next positions, so their tags are higher than every older tag.
- **Overhead:** 4 octets per open struct (an empty tail is `%x00.00.00.00`), and 6 octets per optional field present. The count is u32, the width of every count, though tags being u16 bound it to 65,535.
- **The same rule applies to every open struct:** method requests and replies (a method's parameters and its results each form a struct), error details, stream items, and the error envelope.

**A closed struct** (`[closed]`) is the head only, fixed for the life of the major. An optional field inside a closed struct is `presence`, then the value. A closed struct whose fields are all fixed-width is itself fixed-size. Register-sized kernel records and fixed-size array elements use those.

**Example.** This is the generated grammar for `struct change { seq: u64, kind: change_kind, entry: id, [since(1.1)] publisher: id? }`. Its fields have positions 1 to 4, and tag 4 is the only tail field.

```abnf
; change (interfaces/aspis/catalog/v1.1.abnf)
t-change = u64 t-change-kind object-id t-change---tail
t-change--publisher = %x00.04 %x00.00.00.20 object-id     ; tag 4, since 1.1
t-change---unknown = t-change---unknown-tag octets
t-change---unknown-tag = %x00 %x05-FF / %x01-FF OCTET     ; 5 and above
    ; constraint: at least 5
t-change---tail = tail-count *t-change---opt
    ; constraint: ascending tags
    ; constraint: exactly tail-count t-change---opt elements
t-change---opt = t-change--publisher / t-change---unknown

; change_kind
t-change-kind = u8                                        ; an open enum
```

- **Helper rules are scoped to their struct** (`t-change---...`), so two structs in one file never define the same rule ([Generated grammars](#generated-grammars)).
- **A value whose size varies**, such as a tail field `bytes<64>?` or an open union's arm, is `%x<tag> X---len X---body`. `X---len` is a `len32`, constrained `in min..max` when the value can't grow (it holds no open struct or union). `X---body` is always exactly one rule reference, constrained `exactly X---len octets`. Its target is then its whole match, and R is found in the rule that calls it, as `frame-rest` finds `frame-length` ([How constraints bind](#how-constraints-bind)). A value whose size is fixed takes its literal length instead, as `publisher` does (C07).
- **An unknown tag is bounded below** by the position after the last field known at that minor, so it can never be a required field's position. That keeps one encoding per value, and the decoder and the grammar agree exactly ([The gate for each target](#the-gate-for-each-target), item 3).
- **At 1.0** the same struct's grammar has no `t-change--publisher`, and its unknown tag is "at least 4". So every 1.1 reply vector still matches the 1.0 grammar, which is what the compatibility check runs.
- **In a request grammar**, which is strict, the unknown alternative is absent.

### Rules for readers

| What is read | An unknown tail field | An unknown union arm, enum value, flag bit or error code in an open type |
|---|---|---|
| a reply, an error detail, a stream item | skipped by its length, and preserved | accepted, and preserved |
| a request from a client | refused: `field_too_new`, outcome refused | If the server knows it, but it is newer than the session's minor: refused, `value_too_new`. If even the server doesn't know it (an open type's value from no minor it knows): accepted and preserved by the binding, and handed to the implementation as unknown. |
| a request the kernel sent ([Messages the kernel sends](#messages-the-kernel-sends)) | skipped, and preserved | accepted, and preserved |
| anything in a closed type | not applicable | `malformed` |

**Preserved** means the binding keeps the raw tag and octets (or the raw arm, value or bits), exposes them as unknown, and re-encodes them unchanged and in order when the value is written back. A read-modify-write by an older client then doesn't drop a newer client's fields. The JSON mapping preserves them too ([The JSON mapping](#the-json-mapping)).

**Preserved octets never hold a capability.** A field or arm added in a minor may not contain a capability type, directly or nested. So an unknown tail field or arm is pure data:

- a reader never meets a `cap-ref` it can't see;
- every capability in a message is named by a field the reader knows;
- re-encoding preserved octets can't carry a stale index.

New capability-bearing data comes only with new methods, whose capability counts are fixed from the minor that adds them.

### Refusing what is too new

- **The bind fixes the minor**, M.s ([0014](../decisions/0014-versioned-object-apis.md), rule 4). For a session that no bind made, s is the highest minor the manager serves ([Binding](#binding)). The manager records s in its session table, keyed by badge locally ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 5) and by session ID at network server B.
- **The client stub refuses locally, without sending.** On a session that no bind made, the stub's s is the newest minor it knows, since nothing tells it the server's, and the server checks the rest. A method whose `since` is newer than s returns `no_such_method`, outcome refused. The stub never encodes a field whose `since` is newer than s: if the caller set one, it returns `field_too_new` with that field's tag, and if the caller set an enum value, flag bit or union arm newer than s, it returns `value_too_new`, both outcome refused, the errors the server would give (C07). It checks with the same `since` walk the decoder uses. A value the binding doesn't know at all, such as a preserved unknown arm, is sent as it is.
- **The server runtime refuses, as a check before dispatch:**
  - an unknown method number, or one whose `since` is newer than s, gets `no_such_method`;
  - a request field whose tag is unknown or newer than s gets `field_too_new`, with the offending tags;
  - an enum value, flag bit or union arm that the server knows, but whose `since` is newer than s, gets `value_too_new`.

  All three are refused, so nothing ran and a retry is safe. A value the server doesn't know at all isn't refused ([Rules for readers](#rules-for-readers)).
- **Interfaces the kernel calls** make none of these refusals. Their dispatchers hand anything unknown to the handler ([Messages the kernel sends](#messages-the-kernel-sends)).
- **A bind** to a major the manager doesn't serve, or with a minimum minor above what it serves, gets `version_unsupported`, listing what is served. What else the bind carries is in [Binding](#binding).

### Open and closed types

| Type | Open (the default) | Closed (`[closed]`) |
|---|---|---|
| struct | head and tail; grows by optional fields | head only; never grows |
| union | `arm-tag` (u16, not 0), then the arm's value as `octets`, so a reader can skip an unknown arm | `arm-tag`, then the arm's value, unprefixed |
| enum | the declared width (u8, u16 or u32); any value is valid, and unknown ones are preserved | only declared values; anything else is malformed. It needs a value, as a closed union needs an arm: a reserved value isn't one |
| flags | the declared width (u8 to u64); unknown bits are preserved | unknown bits are malformed. With no bits declared, its one value is 0, the empty set |
| error set | always open: an interface's errors grow by minors, and every binding carries unknown codes | errors can't be closed |

An optional (`T?`) union arm, sequence element or array element is `presence`, then the value.

**What a closed type may hold.** A closed type holds only types that can't grow within the major: integers, `bool`, floats, `id`, `uuid`, enums and flags, `string<N>`, `bytes<N>`, closed structs and closed unions, optionals, sequences and arrays of these, and capability types. It never holds an open struct or an open union, which could grow by a minor and so change the closed type's encoding. The compiler refuses one that does.

- **Enums and flags inside a closed type may be open.** Their width is fixed, so an open enum or flags field keeps the closed type's encoding unchanged when a minor adds a value. A reader that meets an unknown value there preserves it, as anywhere, and the closed type around it isn't malformed. Only a closed enum or flags type rejects an unknown value.
- **Fixed size.** A closed struct or array whose members are all fixed-width (integers, `bool`, floats, `id`, `uuid`, enums, flags, capability types, and closed structs and arrays of these) has a size the compiler computes. Only such types make `N × size` arrays ([Types](#types)). Other arrays are N self-delimiting elements.

### The compatibility check

C07 runs this check in the repository, and the catalog runs it on registration ([0027](../decisions/0027-applications-extend-the-system.md), rule 2). For each published minor m-1 of the major, the compiler projects the new source to m-1, and compares it with m-1's recorded canonical form ([The lock and the canonical form](#the-lock-and-the-canonical-form)). Minor m may only:

1. add a method, with a new number and `[since(M.m)]`;
2. append an optional field with `[since(M.m)]` to an open struct, including a method's parameters or results, if the field's type contains no capability type, directly or nested;
3. add a union arm (a new `@n`) to an open union, if the arm's type contains no capability type; add an enum value or flag bit to an open type;
4. add an error code to the interface, and add it to a method's `error(...)` list;
5. add types, constants and aliases, and new action groups, and add a new method to an existing group;
6. change doc comments, and add `[deprecated(...)]`.

Everything else is refused, including:

- changing a head, a type, a bound or a name;
- reordering, removing or reusing anything;
- making an optional field required, or the reverse;
- changing a closed type at all;
- adding a field or arm that contains a capability type (a method's capability count is fixed when the method is added);
- changing a method's groups once published;
- changing an error's code or outcome attribute;
- changing `[idempotent]`, `[readonly]`, `[sensitive]` or `[oneway]`, or an interface's `[local]`;
- adding or removing `[nonzero]` on an existing field, which changes which values are valid (C07).

C07's check follows from these rules in four places:

- **Newer than its container.** The rules for added fields apply to a member whose own `since` is above its container's: the type's, the method's or the error's. Such a field, parameter or result must be optional, and such a field or arm holds no capability. A type or method new in M.m may have required fields and capabilities, since new capability-bearing data comes with new methods.
- **Error lists.** Edition 2026's `error(...)` list has no `since` per entry. So a minor adds an error to an existing method's list only when that error is new in the same minor; projection drops it from older minors.
- **Groups exist where a method names them.** Every declared group needs a method, and projection drops a group none of whose methods exists yet. A minor may add a group, never remove one.
- **Imports only grow.** A name a minor imports keeps its interface and minor for the rest of the major. A later minor may add a name to a line, or add a line. Add a new line last, so the existing lines keep their places (`u<k>` in [Generated grammars](#generated-grammars)): the step check refuses a line of M.(m-1) that isn't at the same place in M.m (C07). Projection drops the imported names a minor doesn't use, so an import added for a later minor changes no earlier minor's canonical form.

The check also runs on vectors. Every reply, error-detail and stream-item vector of M.m must match M.(m-1)'s grammar. Every request vector of M.m that uses no method or field newer than m-1 must match it too. C07's `idlc check` decides which request vectors those are with the decoder at M.(m-1): each request vector must get the same answer from M.(m-1)'s grammar as from that decoder.

### Evolution vectors

Every generated grammar's vector file carries at least:

- **ok:** a reply with an unknown tail field; a reply with an unknown arm of an open union and an unknown value of an open enum; an unknown enum value inside a closed struct;
- **err or errc:** tail tags out of order or duplicated; tag 0; an unknown tag that is a required field's position (`errc`); error code 0; a cause nested 4 deep; an envelope over 768 octets; a request with a field newer than the minor (in the request grammar); an unknown arm of a closed union;
- The envelope's cases (error code 0, a cause nested 4 deep, an envelope over 768 octets) belong to C18's `grammars/call-header.vectors`, beside the envelope's grammar. The generated vector files cover the rest ([Generated grammars](#generated-grammars)).
- **capabilities**, for every method with capability positions, under the matching `# caps:` directive ([Vector files](#vector-files)): each optional capability present and absent (`ok`); an index not less than the count, a repeated index, and a count with a capability no index names (`errc`); and, under `# unwrapped:`, a position delivered unwrapped (`ok`).

## Capability parameters and server streams

[0066](../decisions/0066-capability-parameters-and-server-streams.md) settles these. C07, C18 and C29 build them.

### Capability types

A capability parameter is typed in the IDL: by interface, and for kernel objects by rights too. It is a resource type. It can't be copied implicitly (sharing a session capability is an explicit `session_dup`), compared, or rendered by value, and it can't be placed in a sequence, an array, a stream item or an error.

| Form | Meaning | Rights sent |
|---|---|---|
| `cap<org.example.sql.table/1.2>` | A session capability: an endpoint capability to a session speaking that interface, major 1, minor 2 or later. It names an interface, never an object ([0050](../decisions/0050-ids-for-kernel-objects.md), rule 5). | Computed by the compiler ([Rights a session needs](#rights-a-session-needs)) |
| `cap<session>` | A session capability whose interface the call names at run time, as a bind's request does ([Binding](#binding)). It takes no qualifiers (C18). | Those the named interface's metadata says |
| `cap<aspis.kernel.memory/1, read>` | A kernel object capability, typed by its kernel interface and the rights it must have, from [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2's four: `read`, `write`, `grant`, `grant_reply` | Exactly those listed |
| `cap<aspis.kernel.memory/1, read, immutable>` | As above, and the memory object must be immutable ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md)). The only memory capability that can cross nodes. | read |
| `slot<aspis.kernel.eventcount/1, read>` | Kernel interfaces only: a capability address in the caller's own capability space (a u64), not a transfer | none move |

- **Declared rights are a ceiling and a floor.** The sending stub attenuates each capability to exactly the declared rights. It copies it with fewer rights into a scratch slot, sends the copy, and deletes the scratch slot. The receiver's child copy survives the delete, as in seL4.
- **The receiving stub checks each capability's kind and rights** with the kernel's identify operation, and refuses the call with `capability_rights` if they fall short. A kernel object capability must be that kernel interface's object, with the declared rights (and immutable, if declared). A session capability must be an endpoint with write and grant-reply. A capability of the wrong kind lacks all the rights it should have, and `missing` says so (C07). [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3 records identify as a departure from seL4, which offers it only as a debugging aid ([L41](#l41-the-identify-operation)). The kernel can't check that a session capability speaks the declared interface. A mismatch shows as `no_such_method` or `version_unsupported` on first use.
- **What a server received is the runtime's to release.** The kernel copies a request's capabilities into the server's receive slots before the dispatcher looks at them, and the dispatcher only reads them. So after the dispatcher returns, the runtime deletes every received capability in a slot that the method didn't keep, a refused request's included. An unwrapped one (below) holds no slot, and is never deleted. Otherwise a client that sends three capabilities with a malformed body on every call would fill the server's capability space (C18). A method keeps a received capability by moving it out of its receive slot. The runtime then deletes all three receive slots, and deleting an empty one does nothing.
- **A reply's capabilities** are checked in the same way by the client's stub, before its caller gets any of them. If one falls short, the call fails with `capability_rights`, outcome indeterminate, since the method ran, and the channel releases them all (C18).
- **A `cap<session>` is checked twice.** Its type names no interface, so the stub checks only that it is a session: an endpoint, with write and grant-reply. The caller then takes it as a session of the interface it asked for, with that interface's metadata and the minor the call returned, and the binding checks every right a session of that minor needs (`CapsIn::take_session`). So a manager that left out grant is caught at the bind, not at the first call that sends a capability (C18). The binding takes a `cap<session>` no other way, and takes none as a session of a `[kernel]` interface, which has no sessions. A bind's reply is also held to the minimum minor the bind asked for ([Binding](#binding)).
- **Any capability type may be optional**, `cap<...>?`. As an open-struct field it is a tail field; elsewhere it is `presence`, then the index.
- **The interfaces the kernel calls are sessions.** A capability to `aspis.kernel.fault`, `aspis.kernel.pager` or `aspis.kernel.memory_request` is a session capability, like any server interface's: it takes no qualifiers, and it doesn't make a method local. Only the other `aspis.kernel.*` interfaces name kernel objects (C07).
- **In `[kernel]` interfaces** (C17a). A `[kernel]` interface takes `slot<...>`, never `cap<...>`: its calls name capabilities by address ([0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 1). `cap<aspis.kernel.endpoint/...>` is refused anywhere, since a transferred endpoint is a session, `cap<I/M>`. `slot<>` and `cap<>` to `aspis.kernel.clock` are refused, since it names no object. A reference to a kernel object's interface is checked against [0070](../decisions/0070-the-object-id-format.md)'s table, by name and major 1, with no file loaded. A capability address of no one kind, such as the slot a CNode operation names or a message's capabilities, is a `[sensitive] u64`, rendered as `null` as a `slot<>` is.
- **`immutable` isn't a right.** Identify reports a capability's kind and rights only, so `aspis-rt`'s check of `cap<aspis.kernel.memory/1, read, immutable>` reads the memory object's flags through `aspis.kernel.memory`'s `info`, and a failed `info` counts as not immutable (C17a).
- **Unwrapped capabilities.** A capability that names the endpoint the message travels through arrives unwrapped, as its badge ([0054](../decisions/0054-ipc-endpoints.md), rule 7). It still occupies its position in the list, and the binding exposes it as `Own(badge)` instead of a received slot. The dispatcher takes it for a session capability, and refuses it where a kernel object belongs. The server looks its badge up in its session table before the method runs, and one that isn't a live session of the parameter's interface is `capability_rights` (C18). This happens only in requests: a reply travels through no endpoint, so a client's stub gives plain capabilities (C18).

### Capability indexes

On the wire, a capability parameter is a one-octet index into the message's capability list, the core rule `cap-ref` (`%x00-02`, with the constraint `capability index`). The body is the same on kernel IPC and on QUIC, so one generated grammar serves both.

- **The capability list.** On kernel IPC, it is the capabilities the kernel moved, in the order the sender named them, with the kernel's unwrapped mask. On QUIC, it is the frame's descriptor table ([QUIC framing](#quic-framing)). A spilled message's memory object is last in the list, and no `cap-ref` names it.
- **Up to three per message, in each direction.** These are three real transfers, with the receiver naming up to three receive slots. This departs from seL4, which transfers one capability plus unwrapped badges; [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 3, [0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 6 and [0054](../decisions/0054-ipc-endpoints.md), rule 7 say so. A body that may spill gets two ([Spilling](#spilling)).
- **Each index appears exactly once** in a message, and indexes appear in ascending order in the body's encoding order: the stub assigns them as it encodes. A decoder rejects a message with an index not less than the count, a repeated index, or a capability that no index names.
- **The count is static.** The compiler counts capability positions per direction over the worst case: an optional capability counts, and a union counts its largest arm. More than three (two if the body may spill) is a compile error.
- **No sentinel.** There is no "absent" index value. Optional capabilities use the tail or `presence`.
- **Text.** A capability renders as `{"cap":N}` in the JSON mapping, its index. Never a badge or an export ID.

### Rights a session needs

These follow [0054](../decisions/0054-ipc-endpoints.md), rule 7 and the [kernel specification](kernel-specification.md#rights-by-object-type).

- **Write and grant-reply always.** A call needs grant or grant-reply on the caller's endpoint capability. Without either, seL4 makes the caller inactive, and no reply ever comes. So every session capability carries write and grant-reply.
- **Grant when requests carry capabilities.** The compiler adds grant when any request of the interface carries capabilities, since sending capabilities needs it. A spilled body's memory object is a capability too ([Spilling](#spilling)), so a request that may spill also adds it, even in an interface whose requests declare none (C18). A `[kernel]` interface's calls send no message, so they never spill.
- **Reply capabilities need grant on the server's side.** Whether a reply may carry capabilities depends on the endpoint capability the manager receives on. That is server configuration. Every manager needs it, because the protocol method `session_dup` replies with a capability. So the generated server runtime refuses to start on a receive capability without grant.
- **The metadata records it.** The compiler records in the interface's metadata which requests and replies carry capabilities, and a manager hands out session capabilities with exactly the rights the metadata says.
- **A later minor may add grant** (C18), with a method whose request carries a capability, or with a field that lets a request spill. The metadata says from which minor sessions need it (`InterfaceMeta::rights_at`). So a client built for the newer minor still accepts an older manager's session without grant. On a session that a bind made, it never sends what would need it. On a capability that no bind made, it can't know the server's minor, so it may. What the server then answers depends on what is new ([Binding](#binding)).
- **The cancel message**, a non-blocking send, needs only write. `stream_close` and `session_close` are calls, so they need grant-reply, which every session has.

### More than three capabilities

A call that needs more than three capabilities uses a **builder session**. A method returns `cap<...builder/1>`; each `add` call carries up to three named capabilities; and a `commit` call finishes. Native spawn's named initial capabilities ([0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 2) are the first case: begin, add, then start.

### Translation between nodes

Across nodes, capabilities are proxied, with object-capability semantics. The session stays bound to its original channel, calls route back through the exporting node, and ending the session kills every proxy. Raw capabilities never leave a node ([0002](../decisions/0002-capability-security-model.md), rule 5). Network servers translate capabilities without ever parsing a body.

Each network server serves all its proxies on one endpoint, told apart by badge. So seL4 unwrapping shows, at no cost, when a capability sent through one of its proxies is one of its own proxies.

For each capability in an outbound message, network server A learns its kind and rights: from the badge, for its own proxies (unwrapped); from the kernel's identify operation, for anything else. Then:

| The capability is | A sends | B does |
|---|---|---|
| a session or endpoint capability with write, served on A's node | kind `%x01`, sender export. A keeps a copy in its export table for this peer, under an export ID. The rights are those after attenuation, never read, which would let B receive on it. | Mints a proxy (a badged copy of its proxy endpoint) with those rights, and puts it in the same list position |
| one of A's proxies, for an export that B made | kind `%x02`, receiver export, with B's export ID | Makes a new badge of the session behind that export with `session_dup`, with the descriptor's rights at most, and puts it in the same place. So whoever gets it can close it without closing the export's own badge (C29, Claude's default). No proxy of a proxy is ever built. |
| one of A's proxies, for an export from a third node C | kind `%x01`, exporting the proxy | Mints a proxy. Calls then route B to A to C, a proxy chain. Built and tested on the host over three nodes (C29). There is no three-party handoff ([L26](#l26-three-party-handoff)). |
| an immutable memory object with read | kind `%x03`, immutable export, with its size | Creates an immutable, pager-backed memory object whose pager is B's network server. It fetches pages from A with `export_read`, under the mapping's fetch timeout ([0057](../decisions/0057-memory-objects-and-the-pager-protocol.md); [0056](../decisions/0056-faults-and-page-fetch-deadlines.md)). The content never changes, so there is no coherence problem. |
| anything else: writable memory, an eventcount, a thread, an address space, a capability space, untyped memory, a job, an interrupt, a pager object, a reply object, a scheduling context, a wait set, an endpoint's receive right | nothing: A refuses the whole call before sending, with `capability_not_remotable`, outcome unreachable ([L27](#l27-writable-memory-across-nodes)) | |

- **All or nothing**, as Zircon's channel write is. A call whose capabilities can't all be translated isn't sent, so it is safe to retry.
- **Export IDs** are u64, unique per peer and direction, and never reused while any connection to the peer lives. They are numbered for the peer and not for a connection, because a session goes on over the connection that takes over (C29; [0093](../decisions/0093-the-secure-rpc-transport.md), rule 5, Proposed). They are drawn at random, and never 0. A session ID is the export ID of the session.
- **Exports are reference-counted.** Each send raises the count, and releases carry a wire delta (`export_release`), after CapTP's `op:gc-exports` and Cap'n Proto's Release. So a release can't race a send in flight.
- **Who owns a session that a call carried** follows the outcome (C29, Claude's default). The call ran, by a reply or the outcome failed: the receiver has it, and gives it back with a release. Refused or unreachable: nothing arrived, so neither end counts it, and the sender's client still owns its badge. Indeterminate: A keeps the export until no repeat can come, and then closes it and sends `export_ended`.
- **A repeat brings the same sessions.** An export remembers the request ID and the place that brought it. So a repeat raises the count of the same export and makes no second one (C29).
- **A session is marked before it leaves.** Its manager is told with `session_exported`, for up to 2 s for all the sessions of a message. A manager that doesn't take the mark keeps its session at home: `capability_not_remotable`. A bind capability never crosses (C29).
- **Authority and audit.** A proxy carries the exporting session's authority. The manager's PDP decided once, for the original principal, at bind. It doesn't see the node that now uses the session. That is capability delegation by design. A party that needs its own authority, or one that outlives the session, takes the object ID and binds itself, with a delegated token from RFC 8693 token exchange where needed ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rules 1 and 4). ADR 0015, rule 1 and ADR 0002, rule 5 are edited with ADR 0066 to say that a capability passed as a parameter crosses as a proxy, not as a delegation that needs a token.

### Local methods and interfaces

Locality is per method, so adding a method in a minor never changes whether an interface can be reached remotely.

- **A method is local** when its parameters or results contain a non-remotable capability kind. The compiler infers it, and records it in the interface's metadata. `[local]` may also be written on a method, to make it local by choice.
- **A manager's generated dispatcher refuses** a call to a local method, on a session that came through a network server, with `local_only`, before dispatch, so nothing ran. Network server A is IDL-unaware and can't make this check. It already refuses any request that carries a non-remotable capability, with `capability_not_remotable`.
- **An interface is local** only when it declares `[local]` or `[kernel]` explicitly. The catalog records the mark. A manager refuses a bind that arrives through a network server to a local interface, with `local_only`.
- **A session's remoteness is bind state.** The manager knows whether the bind came through a network server from the capability the bind arrived on, never from a field a client writes, and records it beside the minor ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 6). A badge of any other session becomes remote with `session_exported`, and that badge alone. A session that a method makes for a remote caller is remote too. A network server holds one bind grant for each peer at each manager that peers may reach, minted with `remote` ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 6). The boot manifest gives them, which isn't built yet (C29).
- **Some local sessions need no bind.** The runtime's `aspis.memory/1` badge, which the spawner writes in the startup block, reaches the memory server without one, and the spawner makes each process's manager session as it spawns it. The memory server's other sessions need none either: `register` of `aspis.memory.manage/1` returns the two that a job needs, and a pager hands over its `aspis.memory.reclaim/1` session when it registers ([0074](../decisions/0074-the-memory-server.md), rules 6 and 7). Each speaks the highest minor its server serves ([Binding](#binding)).

### Binding

A client gets a session from an object's manager by a bind ([0014](../decisions/0014-versioned-object-apis.md), rule 4). [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md) settles the bind's shape. C18 built it, and the root server hands out the first grants (C19).

- **A bind is a call of `aspis.bind/1`** (`0x0003` in [0070](../decisions/0070-the-object-id-format.md), rule 5's table) on a badged bind capability. A manager never hands out its unbadged endpoint capability. `aspis.bind` is an ordinary IDL interface, so it gets generated grammars, vectors, fuzzing and compatibility checks. C18 wrote `interfaces/aspis/bind/v1.idl`, published its 1.0 once a real bind had used it, and added its request to the fuzz targets ([Trust-boundary parsers](#trust-boundary-parsers)).
- **The request** names the object (optional when the capability already names it), the interface, the major, the minimum minor, the action groups, optional credentials, and a label for logs. No field says that the bind is remote.
  - **Bounds** (C18): at most 8 group names, and a label of at most 64 octets. So without credentials, the largest request is 692 octets of the 704 that always fit one message, and a server that takes no spilled body can serve binds ([Spilling](#spilling)).
  - **Credentials** are an open union with no arm until C39 adds one. A manager refuses an arm it doesn't know, and never ignores one: the client may count on what it shows. It answers `token_rejected`, reason `other`, when the request came in one message. A real token makes the request spill. A 1.0 request never spills, so the bind capability of a manager that serves only 1.0 has no grant right. The memory object then stays behind, and the manager's runtime answers `malformed` before the manager sees the arm. Nothing ran either way. They are `[sensitive]`, so logs and the canonical text never show them.
  - **The object** may be left out when the grant names one. A manager that presents no object by ID, such as a driver ([0070](../decisions/0070-the-object-id-format.md), rule 5), serves one object, itself, and a bind leaves the field out to name it. On a grant that names no object, a bind that names one reaches it only if the manager serves it (C18).
- **The reply** gives the session's first badge ([Sessions, badges and proxies](#sessions-badges-and-proxies)) and the minor spoken. The client takes the session with the named interface's metadata at that minor ([Capability types](#capability-types)). A session for requests longer than a message needs a longer buffer, which `Binder::bind_with` gives it. The bind itself doesn't spill (C18).
- **Which minor a capability speaks that no bind made:** the highest its server serves ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 1). That holds for a bind capability, the manager session, the grant minter, the runtime's `aspis.memory/1` badge, every other route the boot manifest names, and a session that a method returns or takes. The server's runtime takes the minor from the list of what it serves, so a server can't choose another (C18). Nothing tells the client which it is. A request with a field the server doesn't know is refused with `field_too_new`, and nothing ran, so the client calls or binds again without it. There is one exception, when the newer field, or a newer method, makes the request spill, and no request of the server's minor needs the grant right ([Rights a session needs](#rights-a-session-needs)). The capability then lacks that right, so the kernel leaves the body's memory object behind. The server can't read the body, and answers `malformed`, refused. Nothing ran, but nothing tells the client that a field was too new. Whether a client should do better, such as by never spilling on these capabilities, is open. A bind's credentials are the first case (C39; [L05](#l05-the-bind-message)). These capabilities are the exception to the rule that a client never sends anything newer than its session's minor ([Rules for readers](#rules-for-readers); [0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 11).
- **The client holds the reply to the minimum minor it asked for.** A reply whose minor is below it is unusable, as a reply's wrong capability is: the bind ran, so the outcome is indeterminate, and the client closes the session (`CapsIn::take_bound`). Otherwise the client speaks the lower of the reply's minor and the newest it knows, and checks the session's rights at that minor (C18).
- **Action groups.** A bind lists the action groups it needs, or asks for "all" by leaving the list out. A method in no group is reached only through "all". The manager expands them to methods at the session's minor, evaluates those methods in one AuthZEN batch, all or nothing, and records the granted set with the minor. A later call outside the set gets `method_not_granted`. An undeclared group, and groups that hold no method at the session's minor, are refused as a policy denial is (C18). Whether a group that grows in a later minor widens a session stays open ([L11](#l11-groups-that-grow-in-a-minor)).
- **Below the bootstrap line**, before any PDP runs, the root server hands each client one bind grant, a badged bind capability, for each manager the client's boot manifest entry allows ([0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rule 2). The client makes the same bind with no credentials, and the manager authorizes it by the grant's badge, never by a field in the message. A bind outside what the grant allows is refused as a policy denial is ([A denied bind](#a-denied-bind)): `bind_refused` when the grant names the object, and `no_such_object` otherwise. Grants last for the node's life. C18's bootstrap authorizer checks, in order: the credentials (`token_rejected`), the object (`no_such_object`), the interface (outside the grant), the major and the minimum minor (`version_unsupported`), and the groups (outside the grant). A served major that the grant doesn't allow is outside the grant. C39 adds credentials to the same bind, so there is one bind path from M3 on. The entropy service is reached this way too, by its consumers and its sources ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4).
- **Two capabilities reach a server without a bind.** One is the kernel's copy of a job's memory endpoint, a kernel protocol rather than a session ([0058](../decisions/0058-jobs-and-budgets.md), rule 6). The other is the runtime's `aspis.memory/1` badge in the startup block, which every process needs before it can allocate ([0074](../decisions/0074-the-memory-server.md), rule 5). Every other capability that reaches a server without a bind is a route the boot manifest names and the root server hands out, or one that such a route returns, such as the manager session below ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 4).
- **Remoteness comes from the capability** a bind arrives on, as bootstrap authority does, never from a field a client writes. A client that could claim to be local would reach `[local]` methods ([Local methods and interfaces](#local-methods-and-interfaces)). `0x0004` is `aspis.rpc.node/1`, the peer network server's own interface, which it serves on session 0 ([The RPC request](#the-rpc-request)). Its one method, `bind`, has the fields of `aspis.bind/1.bind`, octet for octet: network server A passes on the request that its client made, and never adds to it, and B's bind at the manager is what marks the session (C29). A client gets the bind capability for a node from `aspis.rpc.peers/1` (`0x022c`), `[local]`, which its own network server serves: `node` gives the capability and connects to nobody, `state` says how this node stands with another, and `wait_points` gives the eventcount to wait on.
- **The manager session.** Every spawned process holds a session to its own manager in root slot 6, of the `[local]` interface `aspis.manager/1` (`0x0206`): `ready`, `announce(grant_minter)`, `report(status, detail, waiting_for)` and `configure`, by which a process has a scheduling context it made configured ([kernel specification K64](kernel-specification.md#k64-what-a-runtime-needs-to-make-its-own-threads)). Minor 1.1 adds `offer`, by which a server hands over a session for a client that reaches it without a bind, or for the manager itself (C19). `announce` and each `offer` come before `ready`, which is refused with `method_not_granted` until what the spawner expects has come. The spawner makes it as it spawns the process, so it takes no bind. A manager hands its spawner the capability that mints its bind grants through `announce`. The root server has no manager, and no manager session ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 5).
- **The grant minter** speaks the `[local]` interface `aspis.bind.grants/1` (`0x0214`), which every manager serves ([0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), rule 5; C18).
  - `mint` makes a bind grant for one client: its number, the one object it names, if any, a role for the manager to read, a label, and whether the client is a network server, whose sessions may be used from another node (`remote`). A manager that hasn't said that it takes such sessions answers `remote_unsupported`. The bind on such a grant is remote itself, so its answer is kept for its full time too. The grant allows nothing yet.
  - `allow` lets the grant bind one more interface, with its major and the groups it allows, up to four interfaces. The caller allows each before it hands the grant to the client.
  - The grant's badge follows from its number, so minting the number again after the manager restarts, and allowing the same interfaces, makes the client's capability work again. A number in use, an undeclared group, an interface already allowed, and an interface or major the manager doesn't serve are refused, so a manifest's mistake shows when the grant is made.
  - `end_sessions` ends every session bound through a grant, and keeps the grant.
  - No request of the minter spills: `allow`'s largest is 592 octets. So a manager that takes no spilled body, such as a passive one, serves the minter as it serves binds. That is why a grant's interfaces come one call each.
- **Publishing.** C19 published `aspis.manager` 1.0 and `aspis.bind.grants` 1.0, since its root server is the first to serve the one and call the other. C83 published `aspis.manager` 1.1, with `offer`, whose first user is its memory server.
C73 published `aspis.watchdog` 1.0, which C20b wrote, once its root server had armed and petted a watchdog with it.
- **Still open:** the token-carrying form of the bind and its size (C39) ([L05](#l05-the-bind-message)).

### Sessions, badges and proxies

seL4 doesn't tell a server when a client deletes a capability, and capabilities are copied freely: every IPC transfer is a copy, and passing session capabilities as parameters is the point of 0066. So a close must never end the session for another holder. **Each holder closes only its own badge.**

- **A session has one or more badges.** The bind returns the first ([Binding](#binding)). `session_dup` returns another badge of the same session: the same object, interface, minor, authority and remoteness, with rights no greater than the badge it was sent on. The manager keeps a parent copy of each badge it minted, so it can revoke one badge, or all of them. A badge's value and its place in the table are used again once it is gone, so neither says which of two sessions is the newer. The runtime therefore numbers a server's sessions as they open, from 1 in each run, never using a number twice, and gives a method its session's number with the session (C24). A display driver needs it: a client's newer session takes the output over from its older one ([0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md)).
- **`session_close` releases the badge it is sent on, and only that badge.** The manager revokes its kept copy of that badge, which deletes every copy made from it. The session itself ends when its last badge is released; or at once when its token expires, when it is revoked ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1), or when its manager ends its grant's sessions ([Binding](#binding)).
- **The binding owns badges, and closes only what it owns.** A session handle in a generated binding owns one badge. When its last local handle goes, the binding sends `session_close` on that badge.
  - **Moving** a session capability as a parameter (the Rust stub takes it by value) sends that badge and gives it up. The sender's binding then never closes it, and the receiver's binding owns it.
  - **Sharing** one (the stub takes it by reference) makes the stub call `session_dup` first, within the deadline of the call it is for, and send the new badge. The sender keeps its own, and each holder closes only its own. A dup is one local call, to the manager, or to network server B for a proxy.
  - A capability received as a parameter is owned by the receiver's binding, like one from a bind.
  - If a call that carried a new badge comes back unreachable, the stub releases that badge itself. If it comes back indeterminate, the badge may have arrived, so it is left until the session ends.
  - A program that copies a session capability with raw capability-space operations, outside the binding, gets no such protection: closing any copy's badge deletes them all. The runtime's spawn and initial-capability paths use the binding.
- **Limits.** At most 64 badges per session, the protocol's maximum (`resource_limit`, `badges_per_session`). A server may declare fewer, and its limits per grant usually bind first ([Stream limits and rundown](#stream-limits-and-rundown)).
- **Proxies follow the same rule.** When B mints a proxy for an imported descriptor, it is a badge of B's proxy endpoint, owned by the receiving process's binding.
  - `session_dup` on a proxy badge is answered by B itself: it mints another badge for the same import, and counts it.
  - A proxy that a call sends back to the node that it came from is given up like any other badge. B counts what it owes A in the release.
  - `session_close` on a proxy badge is also B's: it revokes that badge. When the last local badge of an import is released, B sends `export_release` with the wire delta to A. A then sends `session_close` on the badge it kept in its export table. That badge was one only A held, since the sending stub moved or duplicated it.
- **A proxy lives until the first of:** the release of its last local badge on B; the end of the session the export came from (closed, revoked or expired); or the loss of the last connection to the peer. On the second and third, B revokes its kept parent of every badge of the import, which deletes every copy it passed on ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 4).
- **Revoking the session kills every proxy.** When the manager ends the session, every badge of it dies, and calls through A's exported copy fail with `session_ended`. A then drops the export and sends `export_ended` to the importer. The importer revokes every badge of its proxy, and does the same for anything it re-exported. A call that reaches a dead session fails with `session_ended`, so no call outlives the revocation. A learns of a revocation on the next use, when the kernel says that its badge is gone. A manager that answers `session_ended` itself is passed on, and that export stays until the importer releases it (C29). Prompt notice without a call is open ([L07](#l07-sessions-across-reconnection)).
- **No idle rundown in M3.** The kernel doesn't tell a server when a client dies. So when a client's process ends, the root server, which started it, has each of its managers end every session bound through the client's grant, with the grant minter's `end_sessions` ([0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 5; C19). That ends the sessions' streams too, and drops the answers kept for the grant's own badge. A session that no bind made, which a route of the boot manifest names, isn't among them: the root server gives each run of a client a duplicate of it, and closes the duplicate with `session_close` when the run ends (C19). A client that keeps running but loses track of a badge holds it until its session ends. Two losses that no client can help are made good (C18): the badges of an answer that nobody got end by themselves ([The reply cache](#the-reply-cache)), and a dropped session whose close failed is closed when its client needs the room for another through the same grant ([Deadlines in nested calls](#deadlines-in-nested-calls)). Sessions whose token expires end then ([0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), rule 1; C39).
- **Imports.** At most 256 live imports per session was the first default. C29's network server doesn't count by session: it holds 128 for all, at most 32 for one client's grant, and 8 kept free for each (Claude's default). B refuses a call that would exceed it with `resource_limit`, and releases what it received.

### Server streams in the IDL

Streams are server streams only: one construct, a method's result `stream<T>`. It is pulled with credit on kernel IPC, pushed within QUIC's credit between nodes, and resumable from a 64-bit position. Client and bidirectional streams are left out ([L29](#l29-client-and-bidirectional-streams)); uploads use `bytes` and spilling.

```
/// Streams every change matching `query` after `after` (ADR 0028, rule 6).
[group(discover), readonly]
@2 watch(query: query, after: u64?) -> (at: u64) stream<change> error(query_too_broad);
```

- **`stream<T>` appears only as a method's result**, after the optional ordinary results. It is DCE's pipe made resumable: top level only, never nested.
- **`T` is a struct type with no capabilities in it.** Items are pure data, so network servers forward them without exporting anything. A credential rotation stream says "generation g is ready", and the client fetches the read-only object with an ordinary call.
- **Every stream method has a resume parameter, `after: u64?`.** Absent means "from now", or as the method's doc says. Present means "every item with a position greater than this". The compiler requires it, so the binding can resume any stream.
- **`after` and `T` are as old as the method.** Neither may have a `since` above the method's, so every minor that has the method can resume it and names its item. The checker refuses a newer one with the `since` code. Without the rule, a file could check while its projection to the method's first minor didn't (C07, found by C71's coverage review). An imported `T` is read at its `use` line's minor at every minor of the importer, so it is never newer. `T`'s fields may still grow by minors, as any open struct's do.
- **Kinds**, as a method attribute:
  - lossless, the default. When history is gone, the stream ends `expired`, which means list again. Catalog and enumeration watches are lossless;
  - `[lossy]`: reports a lost entry, and continues. Log tails are lossy;
  - `[coalescing]`: always delivers the newest item, and skips older ones. Credential generations coalesce.
- **Opening is the authorized action.** `aspis.catalog/1/watch` is the Cedar action, with its request ID and deadline. Pulls ride the session.
- **The opening reply** has the stream flag. Its body is the stream ID (u32, not 0, unique within the session), then the **start position** (u64), then the method's reply struct. The start position is the position the first pull continues after: the `after` the client passed, or, when it passed none, the server's current position for "from now". So the binding always knows where it is, for any stream, and can resume it generically.

### Stream messages

The grammar is in [the call-header grammar](#the-call-header-grammar).

- **A stream item** (`%x05`) is a batch of entries. It is empty only in a local pull's immediate answer ([Local pull with credit](#local-pull-with-credit)). An entry is one of:
  - `item`: a position, then the item as `octets`;
  - `progress`: a position only, meaning nothing for this stream up to there. It is a bookmark;
  - `lost`: a position, and how many items before it are gone.
- **Positions** are u64, strictly increasing within a stream, and not necessarily contiguous: the catalog's sequence number ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6), a position in the kernel's log ring ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 5), a credential generation.
- **Every entry is length-delimited**, so a network server can split or merge batches at entry boundaries without the IDL. Network server A then answers local pulls of any size from its buffer.
- **A stream end** (`%x06`) is an end reason: complete, closed, expired, session ended, error or superseded. With `error`, an error envelope follows. The end reason is an open enum, written context-free in the grammar. A reason the receiver doesn't know carries no envelope, and is read as `closed`: reopen, or give up.
- **Lossless streams send progress entries** when a filter skips positions, so a quiet watcher can resume without re-listing after history is compacted. This is the lesson of Kubernetes' bookmarks.

### Local pull with credit

On kernel IPC, a stream is pulled.

- **The pull.** The client calls `stream_next(stream ID, after, max_items)`, with its own deadline. **`max_items` is the credit.** The server sends at most that many entries, and only in reply to a `stream_next`. It never pushes.
- **A pull never blocks.** The server answers at once: with a stream item holding up to `max_items` entries, or an empty batch (entry count 0) when nothing is ready; or with a stream end. A server that held a pull until an item arrived would keep the caller's donated scheduling context while serving others. Every idle pull whose deadline passed would then give the server a context-withdrawn fault ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3). The catalog replica and the network servers' client-serving threads are passive, so pulls must return.
- **Waiting is on the readiness eventcount**, the pattern [0053](../decisions/0053-eventcounts.md) provides. `stream_ready` returns an eventcount with read, and the server advances it once for each item it makes available. The binding reads the count v, pulls, and, given an empty batch, waits for the count to pass v with the caller's deadline, then pulls again. An item that arrives between the read and the pull advances the count, so no wakeup is lost. The binding fetches the eventcount once per stream, on the first empty batch, with a call that has a deadline as any other. It waits at most half the 60 seconds of [a stream's idle rundown](#stream-limits-and-rundown) at a time, then pulls again, so a client that waits on a quiet stream keeps it open (C18). A program that waits on the eventcount itself must pull at least that often.
- **Pulls are idempotent.** `after` names the position the client continues from, so a retried pull is idempotent, and the server keeps only the stream's filter, not a per-client buffer.
- **An `after` older than the server keeps.** A lossless stream ends `expired`. A lossy one sends a `lost` entry, and continues. Opening with such an `after` fails with `stream_expired`.
- **Close** the stream with `stream_close`. A pull returns at once, so there is no blocked pull to cancel. A wait on the eventcount is canceled as any kernel wait is ([0054](../decisions/0054-ipc-endpoints.md), rule 6).
- **Many streams.** A program waiting on many streams waits on their eventcounts, up to 60 in one wait set ([0053](../decisions/0053-eventcounts.md), rule 4), then pulls. A server with many watchers of one collection may share one eventcount per collection. The catalog replica's eventcount then mirrors its sequence numbers, which is [0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6's local delivery.

### Remote push within QUIC's credit

Between nodes, a stream is pushed.

- **One ASPIS stream is one QUIC stream**: the opening call's own. After the opening reply, B's network server pushes stream-item frames, then a stream-end or error frame, then FIN.
- **B pulls** from the local server as a local client, after the last position it pulled. It waits on the stream's eventcount between pulls, on a thread with its own scheduling context, since that is work with no caller present ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3). It writes entries only while QUIC's MAX_STREAM_DATA credit allows. **QUIC's credit is the flow control**: ASPIS adds no credit messages on the wire. B never sends an empty batch.
- **A buffers** at most the window it advertises, and raises MAX_STREAM_DATA only as its local client consumes. It answers the local client's `stream_next` from the buffer, at once, splitting batches at entry boundaries. It answers `stream_ready` with an eventcount of its own, advanced per item. That is the bridge [0053](../decisions/0053-eventcounts.md), rule 9 describes.
- **The window always fits a whole entry.** The compiler records each stream method's worst-case entry size: the item type's maximum encoded size, plus 13 octets (kind, position, length). A advertises a per-stream window of at least the larger of 64 KiB and that worst case plus 20 octets of framing (the frame header, word 0 and the entry count). So B can always send one whole entry, and A can always hand one whole entry to its client; neither waits on the other. The 16 MiB message limit bounds the window, and A charges its buffers to its own job ([0058](../decisions/0058-jobs-and-budgets.md)).
- **Close.** A local `stream_close` becomes STOP_SENDING and RESET_STREAM with `ASPIS_CANCELED`. B then sends `stream_close` to the server.
- **A lost connection.** A ends the local client's stream with `unreachable` or `indeterminate`. The generated binding reopens the stream with `after` set to the last position it delivered (or the start position, if it delivered none), unless the caller opted out. Opening a watch has no side effects, so this is safe. For a lossless stream, the application sees nothing, or `expired` if history is gone (list again). That gives [0028](../decisions/0028-discovery-and-realm-catalog.md), rule 6's "misses no change and sees none twice".
- **Deadlines.** The opening call's deadline crosses as a duration. The stream itself has no deadline. Each local pull has its own, which A answers.

### Stream limits and rundown

| Limit | Default | Owner of the value |
|---|---|---|
| Capability positions per message, each direction | 3, or 2 when the body may spill | 0066 (fixed) |
| Live imports | 128 a network server; at most 32 of one client's grant; as many exports, at most 32 to one peer | C29 |
| Badges per session | 64, the protocol's maximum; a server may declare fewer | C18 |
| Grants a server holds | 16; the server declares it | C18 |
| Badges per grant | at most 8; 2 kept for each grant | C18 |
| Capabilities kept in cache entries, per grant | at most 4; 1 kept for each grant | C18 |
| Open streams per grant | the server declares it, with at least 1 kept for each grant when it serves a stream method; each takes a slot, for its eventcount | C18 |
| Reply-cache cells | 960 octets each; 128 a server; at most 16 a badge and 32 a grant, 2 kept for each grant | C18 |
| Reply-cache marks of one-way requests | 128 a server; at most 32 a badge and 32 a grant, 2 kept for each grant | C18 |
| Reply-cache retention | the request's deadline plus 1 s; for a call with no deadline, 60 s after the reply; or until a local caller has the reply | C18 |
| Open streams per session | 16 (`resource_limit` beyond) | C18 |
| A stream's idle rundown: no pull for | 60 s, then the stream ends `closed`; a waiting client pulls every 30 s | C18 |
| Buffers for long answers | up to 255 a server, which declares `floor`, `max` and `total`; `floor` are kept for each grant | C18 |
| A buffer's loan | 50 ms, and 1 s for each MiB of the body | C18 |
| The copy of a long request | 1 s for each MiB begun, and the request's deadline | C18 |
| Closes of one client operation | 1 s together; a channel keeps 8 for the next one | C18 |
| Dropped sessions a thread keeps to close later | 8 | C18 |
| QUIC window per stream | the larger of 64 KiB and the stream's worst-case entry plus 20 octets | C29 (the 64 KiB floor) |
| Open streams per connection | QUIC's MAX_STREAMS | D67 |

The slots a server's limits name must add up to what its capability space holds: a spawned process has 128 free slots for life, unless its spawner gives it a larger table ([kernel specification](kernel-specification.md#the-startup-block), "A spawned process's slots"), of which the defaults give 32 to the runtime and the server, 4 to each of 16 grants (its badge, 2 sessions and 1 kept capability) and 32 to a pool every grant draws on. A server that serves streams, or sessions no bind made, takes theirs from these. Buffers for long answers take two slots each, on top ([Spilling](#spilling)). A server whose limits don't add up doesn't start. More than 16 grants needs a way to keep more badges, which C18 leaves out ([design backlog, D159](design-backlog.md)).

A server must end every stream of a session, with `session_ended`, when the session ends. A network server ends the local half of every stream on a lost connection. The defaults are tuned by C18 and C29 ([L24](#l24-per-session-defaults)).

### Worked fits

- **The catalog watch,** `aspis.catalog/1/watch(query, after) -> stream<change>`: lossless, with one readiness eventcount per replica.
- **The kernel log ring** ([0042](../decisions/0042-log-ring-and-panic-path.md), rule 5): `aspis.kernel.log_ring/1/read(after) -> stream<log_record>`, `[lossy]`, served by the kernel through the interface library. As a kernel interface it has no wire form. `aspis-rt`'s stream handle reads one record a call, without blocking, from a ring position: `after` is the position the last item ended at, the stream's resume token, since a position finds its record in constant time and a sequence number doesn't. The wait between reads is the ring's own `wait`, on an event count, with a deadline (ADR 0042, rule 5; [0053](../decisions/0053-eventcounts.md), rule 7). The eventcount is the kernel's own, and no capability names it, so the library hands none out through `stream_ready` (C17a; [kernel specification](kernel-specification.md#the-log-ring)). Lost entries carry ADR 0042's gap. From minor 1.1, `write(level, text)` adds a record, with the write right (C19a).
- **Workload credentials** ([0025](../decisions/0025-twelve-factor-app-contract.md), rule 5): `watch_credentials(after) -> stream<generation>`, `[coalescing]`. Locally it uses the same eventcount that ADR 0025, rule 5 describes.

## The IDL

[0067](../decisions/0067-the-aspis-idl.md) settles the ASPIS IDL. C07 builds it, then C31 and C52 add their back ends.

### The lineage

- **A new IDL in the NCS/DCE lineage.** It keeps the lineage's interface header (an ID and `version(M.m)` in bracketed attributes), bracketed attributes on declarations, at-most-once calls with `[idempotent]` as the exception, and tagged unions. Its bodies are modern: `name: type` declarations, `->` results, explicit `@n` method numbers, and bounded generic types.
- **What it leaves out of C706 (DCE 1.1 RPC):** pointer classes, `size_is` and `length_is` expressions, NUL-terminated `[string]` arrays, operation numbers implied by order, and the separate ACS file.
- **The IDL is the source of truth** ([0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 3). The compiler generates the wire grammar, the canonical-text grammar, the Rust bindings, the Cedar schema fragment and the HTTPS binding from it.
- **Every variable-length type declares its maximum.** So the compiler knows each method's worst-case encoded size and capability count, and checks them statically against [Size limits](#size-limits) and [Capability indexes](#capability-indexes). Decoders never allocate without a bound.
- **The JSON mapping is part of the IDL**, defined now, because the canonical call text uses it ([The JSON mapping](#the-json-mapping)). The HTTPS bindings (D116, C52) inherit it.
- **The attribute set is closed.** The compiler knows every attribute, and an unknown one is an error. There are no user-defined annotations in edition 2026.
- **The compiler is a Rust host tool and a `no_std` library**, MPL-2.0, with a hand-written parser, so the catalog can run the same checks ([0027](../decisions/0027-applications-extend-the-system.md), rule 2; [Crates](#crates)).

### Files and the interface header

- **One file per interface major version**, UTF-8, extension `.idl`, under a new top-level `interfaces/` directory that mirrors the dotted name: `interfaces/aspis/catalog/v1.idl`. Beside it, committed and checked:
  - `v1.0.abnf`, `v1.1.abnf`, …: the wire grammar of each minor, except for a `[kernel]` interface, which has no wire form;
  - `v1.0.vectors`, `v1.1.vectors`, …: each wire grammar's vectors;
  - `v1.0.text.abnf`, `v1.0.text.vectors`, …: the canonical-text grammar of each minor, and its vectors;
  - `v1.cedarschema`: the major's Cedar schema fragment, where it has one ([Back ends](#back-ends); C31);
  - `v1.idl.lock` ([The lock and the canonical form](#the-lock-and-the-canonical-form)).
  - Each generated file starts with the IDL file's own SPDX lines, as `;` or `#` comments, so an application's generated files carry its notice. A line then names the source and says idlc generated it ([Generated grammars](#generated-grammars)).
- **SPDX tags** are `//` comments on the first two lines. The IDL is code, so it is MPL-2.0.
- **`edition 2026;`** is the first declaration. Later editions may change defaults without breaking old sources, as protobuf editions do.
- **Imports.** `use aspis.base/1.{object_info, interface_req};` brings named types of another interface's major into scope. Types are namespaced by interface and major, as `aspis.base/1.object_info`.
  - The importer reads an imported type at the minor its `use` line names (`.0` if none), never at a later one. So a later minor of the imported interface never changes the importer (C07).
  - Every name a `use` line imports must be a type the interface declares at that minor. The checker checks each line's names, also on a second line for an interface, major and minor that an earlier line already loaded, and refuses a missing one with the `import` code (C07; C71's coverage review found the second line unchecked).
  - The names are types: structs, unions, enums, flags and aliases. An object type is a Cedar entity type, and no field holds one.
- **Unpublished interfaces.** A file whose lock has no entries can still change in any way. Nothing published imports one, since a published minor may only use published minors ([The lock and the canonical form](#the-lock-and-the-canonical-form)). `aspis.kernel.boot_framebuffer` is such a file until C24's `bootfb` has used it, `aspis.display`, which C20b drafted and C24 completed, until its first real client or hardware driver has (C45 or C48; [0080](../decisions/0080-the-display-driver-interface-and-the-console-handoff.md), rule 1), and `aspis.boot.manifest` through M3, since an image and its root server are built together. C23's four are too: `aspis.collection` and `aspis.directory` until their first real client, `aspis.base` until the first manager whose objects have typed attributes, and `aspis.directory.record`, the types of a stored directory, until a node stores one ([build plan](build-plan.md#m3-node-user-space-and-the-entropy-gate), C23). A stored directory is such an object and only host tests have one yet, so C23b publishes both of the last two. `aspis.tree.record`, the authorization tree's records (C27), is until C35 has founded the first realm that is kept, C30a's three, `aspis.tree`, `aspis.authz` and `aspis.audit`, are until C32 and C35 have used them, and C34a's three are until they have been used ([0088](../decisions/0088-time-on-a-node-and-between-nodes.md), Proposed): `aspis.time` by C29, `aspis.time.control` by C35, and `aspis.time.date`, the type of a date, by the first published interface that imports it. [0070](../decisions/0070-the-object-id-format.md), rule 5 lists every unpublished file with what it waits for. The key service's five, `aspis.keys`, `aspis.keys.manage`, `aspis.keys.record` and `aspis.store.genesis` (C25) and `aspis.keys.root` (C35), and the ceremony's `aspis.ceremony.record` (C35), are until C36 has used them, and `aspis.net.udp`, a node's UDP (C75), is until C29 has used it. C29's two, `aspis.rpc.node` and `aspis.rpc.peers`, are until C36 has used them. C36's own two, `aspis.ca` and `aspis.identity`, are until a node has joined a realm through them ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), Proposed). `aspis.rpc` 1.0 ([The system errors](#the-system-errors)), `aspis.bind` 1.0, `aspis.bind.grants` 1.0 and `aspis.manager` 1.0 are published. `aspis.manager` 1.1 isn't yet ([Binding](#binding)).
- **Examples.** An interface that only exercises the compiler, such as `aspis.catalog` today, says so in its `//!` comment, with the chunk that replaces it. `aspis.kernel.eventcount`, this note's other example, became the real interface with C17a, and the note's example is a trimmed copy of it ([Example: the eventcount interface](#example-the-eventcount-interface)). Examples are never registered with a catalog, so the chunk that replaces one rewrites its lock in the same change. The compiler's own test interfaces live under `crates/idl/tests/data/interfaces/`, a second root with the same layout.

**The header** uses DCE's bracketed attributes:

```
[id(aspis.kernel.eventcount), object_id(reserved(0x0103)), version(1.0)]
interface eventcount { ... }
```

- **`id(...)` is required**, and holds the interface's full dotted name ([Interface and type names](#interface-and-type-names)). Cedar actions, scopes, the call text and `use` lines need the name.
- **`interface` takes the name's last label**, and the checker requires the two to match. Inside the file, types and members are named relative to it.
- **`object_id(...)` holds the interface's 32-octet object ID**, which bindings need at build time, since binding always uses IDs ([0027](../decisions/0027-applications-extend-the-system.md), rule 7). It is written `reserved(n)`, the reserved authority with the well-known number n, or in the object ID's text form ([0070](../decisions/0070-the-object-id-format.md), rule 2). Who mints an application's interface IDs is D110's. If D110 derives IDs from names, the compiler computes the ID, and the attribute becomes optional ([L03](#l03-minting-application-ids-and-prefix-ownership)).
  - `reserved(n)` stands for the reserved authority, RFC 9562's Max UUID, then n as the sequence number (u64), version 1, class `interface` (`0x0006`) and a zero random part ([0070](../decisions/0070-the-object-id-format.md), rules 3 to 6). One function, `idl::ids::reserved`, holds them. The canonical form keeps `reserved(n)`, not the octets, so the octets change no lock.
  - n must be an interface number in 0070's table, `0x0001` to `0x0fff`. An interface in `interfaces/` takes a number the table binds to its name, or one it holds. A spare number is added to the table first (rule 5).
  - **What the checker refuses** (C09), with the `header` code: `reserved(n)` with any other n, so n is always below 2^16; and an ID in the text form whose sequence is below 2^16 (under the reserved authority a well-known number, which is written `reserved(n)`, and under any other one a number no minted ID uses), whose authority isn't a version 8 UUID, whose version isn't 1, or whose class isn't `interface`.
  - **What `cargo xtask idl` checks** (C09): each interface in `interfaces/` that is written `reserved(n)` takes a bound or held number, a bound number carries its name, and a name the table binds takes its number. In each interface root, every major of a name has one ID, and no two names share one. It also checks that 0070's two tables equal `aspis-object-id`'s (rule 11).
- **`version(M.m)`** is the newest minor the file describes. M is 0 to 65,535, and m is 0 to 1,023 ([Types](#types), Limits).

### Types

Integers are big-endian ([Core rules](#core-rules)). Nothing is padded or aligned inside a body.

| IDL type | Encoding | Size in octets | Bounds and rules |
|---|---|---|---|
| `bool` | `bool` | 1 | `%x00` or `%x01` only |
| `u8` `u16` `u32` `u64` | core rule | 1, 2, 4, 8 | |
| `i8` `i16` `i32` `i64` | core rule, two's complement | 1, 2, 4, 8 | |
| `f32` `f64` | core rule, IEEE 754-2019 | 4, 8 | The canonical NaN. Not allowed in an object type's attributes or in Cedar context, since Cedar has no float. |
| `id` | `object-id` | 32 | any ID version |
| `uuid` | `uuid` | 16 | RFC 9562 |
| `string<N>` | `text` | 4 + at most N | UTF-8, no U+0000, no noncharacter, no normalization; N counts octets; 1 ≤ N ≤ 2^32 - 1 |
| `bytes<N>` | `octets` | 4 + at most N | 1 ≤ N ≤ 2^32 - 1 |
| `seq<T, N>` | `count32`, then the elements | 4 + at most N elements | 1 ≤ N ≤ 2^32 - 1 |
| `array<T, N>` | exactly N elements, no prefix | N × size when T is fixed-size ([Open and closed types](#open-and-closed-types)); otherwise the sum | 1 ≤ N ≤ 65,535 |
| `T?` | a tail field in an open struct; `presence`, then T, elsewhere | | [The struct encoding](#the-struct-encoding) |
| `struct` (open) | head, then tail | | [The struct encoding](#the-struct-encoding) |
| `[closed] struct` | head only | | never grows |
| `union` (open) | `arm-tag`, then the arm as `octets` | 6 + the arm | arms `@1`, … are explicit |
| `[closed] union` | `arm-tag`, then the arm | 2 + the arm | |
| `enum name: u8` (or `u16`, `u32`) | the declared width | 1, 2 or 4 | values explicit; open unless closed |
| `flags name: u8` (to `u64`) | the declared width | 1 to 8 | bit values explicit; open unless closed |
| `cap<...>`, `cap<session>` | `cap-ref` | 1 | [Capability types](#capability-types); at most 3 per message in each direction |
| `slot<...>` | `u64` | 8 | `[kernel]` interfaces only: a capability address, no transfer |
| `stream<T>` | [Stream messages](#stream-messages) | | a method result only |
| `const name: u32 = 60;` | none | | integer constants, for bounds and docs |
| `alias name = type;` | as the type | | |
| `[format(json)] string<N>` | `text` | | JSON text carried as a string, such as AuthZEN's ([0019](../decisions/0019-authzen-decision-protocol.md), rule 2). The JSON mapping embeds it as JSON. |

- **Element types** of `seq` and `array` are any type except `cap<...>`, `stream<...>` and an error. Every element is self-delimiting, so a sequence needs only a count. An element also encodes to at least one octet, so a decoder's work follows the input's length, never a count the sender picks: the checker refuses an element that can encode to none, such as a closed struct with no fields (C07).
- **Not in edition 2026:** maps, user-defined generic types, recursive types and interface inheritance. Objects implement several interfaces instead, as AEGIS traits and COM's `QueryInterface` did ([0014](../decisions/0014-versioned-object-apis.md), rule 5).
- **Limits.** Identifiers are 1 to 63 octets. Type nesting is at most 32 deep, counted through named types, because every encoder, decoder and generator recurses once a level (C07). Each type expression is a level, and a named type adds its own levels: an alias its target's, a struct its deepest field's, a union its deepest arm's. So `seq<u8>` is 2 deep, and a struct whose deepest field is `seq<u8>` is 2 deep too. Each declared type, each method's parameters and results, and each error's detail is at most 32 deep. A method's worst-case request and reply are each at most 2^24 octets with the largest header. So is every declared type's worst case, used or not, since each type has its own rule and vectors: at most 2^24 - 8 octets, the largest reply body. At most 3 capability positions in each direction, or 2 if the body may spill, judged against the largest header: 704 octets of request body, or 952 of reply or item body ([Spilling](#spilling)). A stream method's opening reply carries 12 more octets, the stream ID and the start position, and they count for spilling and for the size limit. A stream item is at most 2^24 - 8 - 4 - 13 octets, so one entry, in a batch of one, fits a message (C07). A file is at most 1 MiB (`idl::Limits::source`), and so is its canonical form at each of its minors ([The lock and the canonical form](#the-lock-and-the-canonical-form)). The form writes out every field's position and space, so it can be longer than its file, about twice as long for a dense file of short fields. The checker refuses a file whose form at its version is over the limit, with the `limit` code. Projecting to a later minor only keeps more, so the form at the file's version is the longest, and one form bounds them all. So a stored canonical form checks again under the limits its file did, and the check stays linear in the file (C07). A major has at most 1,024 minors: `version(M.m)` names m up to 1,023 (`idl::Limits::minor`), and a major that needs more starts a new major. idlc and the catalog do work for each minor: the grammars of each projection that changes, the step check, and one lock hash for each published minor. So the limit bounds a file's whole cost, as the other limits bound one minor's. The lock reader refuses a lock of more than 1,024 entries. The wire's u16 minor fields stay as they are, wider than what a file may declare (C07).

### Object types

[0018](../decisions/0018-cedar-policy-language.md), rule 4 has the compiler turn object types into Cedar entity types, so the IDL declares them. An object type is declared inside the interface file of the manager that serves it:

```
/// A file in a directory.
[type(aspis.file), parents(aspis.directory), implements(aspis.file/1)]
object file {
    [entity(aspis.principal)] owner: id,
    size: u64,
    [since(1.1)] labels: seq<string<63>, 16>?,
}
```

- **`type(...)`** holds the full dotted type name, whose last label matches the name after `object`. It is the Cedar entity type `aspis::file` and the AuthZEN `resource.type` ([One string everywhere](#one-string-everywhere)).
- **`parents(...)`** lists the types that an entity of this type may have as parents: Cedar's `memberOfTypes`.
- **`implements(...)`** names the interface majors that objects of the type serve, so that the compiler can say which types each Cedar action applies to. The file's own interface isn't implied. Leaving it out fails closed: no policy can then allow the interface's actions on the type. The list is fixed once published.
- **Attributes** are what the manager reports to the PDP for an object. They grow by the struct rules: only optional attributes, appended in a minor. They take `since`, `deprecated` and `entity`, and no other IDL attribute.
- **`[entity(type)]`**, on an attribute of type `id` or `seq<id, N>`, makes each ID an entity of that type, so a policy can say `resource.owner == principal`. Any other ID is a string to Cedar.

What each attribute type becomes ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 3, proposed):

| IDL | Cedar | In an AuthZEN request |
|---|---|---|
| `bool` | `Bool` | `true` or `false` |
| `u8` to `u32`, `i8` to `i32` | `Long` | a number |
| `i64`, `u64` | `Long` | A string of decimal digits. A `u64` over 2^63 - 1 is refused. |
| `string<N>` | `String` | a string |
| `uuid`, and `id` without `[entity(...)]` | `String` | its text form |
| `id` with `[entity(t)]` | the entity type | `{"type":"t","id":"..."}` |
| `enum` | `String` | the value's name, or `"@7"` for an unknown one |
| `flags` | `Set<String>` | the names, and unknown bits together as one `"@<bits>"` |
| `seq<T, N>` | `Set<T>` | an array. Order and repeats are lost to Cedar. |
| a struct | a record, written in place | an object |
| `T?`, as a field | an optional attribute | left out when absent |

- **Refused by the compiler**, wherever they sit, through aliases, structs and imports: floats, `bytes`, `array`, unions, capabilities, slots, a sequence of optional elements, and a struct with a `[sensitive]` field. So is an object type that no request could hold: over 63 attributes, a struct of over 64 fields, or structs and sequences nested over 8 deep in one attribute (`idl::cedar`'s `MAX_ATTRIBUTES`, `MAX_FIELDS` and `MAX_NESTING`).
- **Names of values** are in the fragment, but Cedar doesn't check them. An annotation before each attribute or field that holds them lists them: `@values("1=red,2=green")` for an enum, `@flags("1=read,2=write")` for flags, also in a sequence (rule 3). An enum's value and a flag are plain strings to Cedar, so a misspelled one in a policy never matches, and nothing says so. C33 will refuse one, by the annotation. `aspis-policy-load` already turns `"@7"` and `"@<bits>"` into the names that a newer minor declares.
- **Entity tags** aren't used.
- **The manager writes its attributes** with `aspis-authzen` ([Crates](#crates)), which has one method for each row, and sends the object's direct parents as `@parents` beside them ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 6, proposed). It isn't the JSON mapping of [the call text](#the-json-mapping): an unknown enum value, unknown flag bits and an entity's ID are written another way.

### Example: the eventcount interface

A kernel interface, with doc comments and the kernel attributes:

```
// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
edition 2026;

//! Eventcounts: the kernel's asynchronous primitive (ADR 0053).

[id(aspis.kernel.eventcount), object_id(reserved(0x0103)), version(1.0), kernel]
interface eventcount {
    /// The count is already 2^64 - 1, its maximum.
    [refused]
    error overflow = 11;

    /// Adds one to the count, and wakes every waiter whose target it reaches.
    [requires(write)]
    @1 advance() -> u64 error(overflow);

    /// Blocks until the count reaches `target`, or until `deadline`,
    /// an absolute value of the node's virtual count (ADR 0051, rule 5).
    [requires(read), readonly]
    @2 wait(target: u64, deadline: u64?) -> u64;

    /// Returns the count.
    [requires(read), readonly]
    @3 read() -> u64;
}
```

- **The target object is implicit.** For a `[kernel]` interface it is the capability the call is made through; for a server interface, the session.
- **`[kernel]`** means the interface is reached through the interface library's function tables ([0059](../decisions/0059-the-kernel-interface-library.md), rules 1 and 5). The compiler emits types, signatures, the canonical-text grammar and the function-table types, but no wire grammar. Every `[kernel]` interface is also `[local]`.
- **A `[kernel]` method's layout freezes with it** (C17a). Its request and result words, and the layouts of its values in the IPC buffer, are the library's public ABI ([kernel specification, "The entry table"](kernel-specification.md#the-entry-table)), so a later minor can't change them. The checker refuses, in a `[kernel]` interface, a struct that isn't `[closed]`, a parameter or result field whose `since` is newer than its method's, an error with detail fields listed by a method older than the error, and an error's detail field newer than the error.
- **A `[kernel]` method's shape** (C17a; `crates/idl/src/kernel.rs` lists the rules). Each value travels as words of the request or result struct, in one of K28's regions (a message, a delivery, receive slots), or as the one value each way in the IPC buffer. The checker refuses a float, an ID, a UUID or a union anywhere in a call; an optional other than a slot, a `deadline: u64?` or a stream's `after: u64?`; a region in the wrong direction, twice, beside a buffer-borne value, or without K28's fields and their types; a stream method that is `[static]`, with any parameter but `after: u64?` or any result but its stream, or whose item doesn't end in a string or bytes, whose other fields leave a piece no word of octets, or whose largest encoding is over 4 KiB, the scratch `aspis-rt`'s stream handle holds a whole item in (`idl::kernel::STREAM_ITEM_MAX`); an error detail field that isn't one word (an optional integer counts, 0 for none); an error code of 64 or more, past the library's mask of declared codes; an array longer than 32 elements as a sequence's or an array's element; two request or result words with one name; and two methods whose generated codecs share a function's name. The conformance corpus, `crates/idl/tests/data/kernel/`, holds a `[kernel]` interface for each group of shapes the checker takes, whose bindings, ABI modules and glue idl-fixtures and aspis-rt compile and test, and a file for each shape it refuses, with the message it must give.
- **`requires` matches the kernel.** `cargo xtask idl` checks each `[kernel]` method's `[requires(...)]` against `kabi::NEEDS`, the rights each method's kernel call checks on its target, both ways, so `META.requires` never tells a stub or a fuzzer that a right isn't needed when the kernel refuses the call without it.
- **`deadline` is optional**: absent means wait without one. As an optional parameter it is tail position 2 in the request struct. For a kernel interface that matters only to the JSON mapping and the text form, since there is no wire form.
- **System errors are implicit.** "Timed out", "canceled" and the other system errors may come from every method ([The system errors](#the-system-errors)). `error(...)` lists only the interface's own.
- **Canonical text:** `aspis.kernel.eventcount/1/wait - {"target":"42"}`.

The `0x0103` here, and the catalog's `0x0201` below, are the numbers [0070](../decisions/0070-the-object-id-format.md)'s well-known table gives them (rule 5). `overflow`'s code, 11, is the kernel's status for it, `count_at_maximum`, since a `[kernel]` interface's error codes are the kernel's status numbers. The real file, `interfaces/aspis/kernel/eventcount/v1.idl`, also declares `object_destroyed` (3), which `wait` returns when the eventcount is destroyed while it waits ([kernel specification K30](kernel-specification.md#k30-results-and-error-names)), and the capability errors its methods return. This example leaves them out (C17a).

### Example: the catalog across two minors

`aspis.catalog` at 1.1 shows an open enum, a closed struct, an open union, an error set with detail, a capability parameter, a sensitive field, a stream method, and optional fields added in minor 1.1. It is illustrative: the catalog's real interface is C51's, with D111 to D114.

```
// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0
edition 2026;

//! The realm catalog (ADR 0028).

[id(aspis.catalog), object_id(reserved(0x0201)), version(1.1), groups(discover, register)]
interface catalog {
    /// Most entries in one page.
    const max_page: u32 = 256;

    /// What happened to an entry.
    enum change_kind: u8 {
        registered = 1,
        withdrawn = 2,
        available = 3,
        unavailable = 4,
    }

    /// One change, at a catalog sequence number.
    struct change {
        seq: u64,
        kind: change_kind,
        entry: id,
        /// The entry's publisher, where it has one.
        [since(1.1)]
        publisher: id?,
    }

    /// An interface and the versions acceptable.
    [closed]
    struct interface_req {
        interface: id,
        major: u16,
        min_minor: u16,
    }

    /// What a query selects by.
    union selector {
        @1 by_id: id,
        @2 by_name: string<255>,
        @3 by_interface: interface_req,
    }

    struct query {
        select: selector,
        limit: u32?,
    }

    /// The query selects more than one watch may follow.
    error query_too_broad = 1 { limit: u32 };

    /// That interface version is already registered.
    [refused]
    error already_registered = 2;

    /// Lists the entries matching `query`, a page at a time, at one sequence number.
    [group(discover), readonly, idempotent]
    @1 list(query: query, page: bytes<64>?)
        -> (at: u64, entries: seq<id, max_page>, next_page: bytes<64>?)
        error(query_too_broad);

    /// Streams every change matching `query` after `after` (ADR 0028, rule 6).
    [group(discover), readonly]
    @2 watch(query: query, after: u64?) -> (at: u64) stream<change> error(query_too_broad);

    /// Registers an interface version from its signed definition.
    [group(register)]
    @3 register(
        definition: cap<aspis.kernel.memory/1, read, immutable>,
        length: u32,
        [sensitive] proof: string<8192>,
        [since(1.1)] dry_run: bool?,
    ) -> u64 error(already_registered);
}
```

What the compiler derives from it:

| Item | Derived |
|---|---|
| `change` | An open struct. Head `seq`, `kind`, `entry` (41 octets); tail tag 4, `publisher`, since 1.1. |
| `interface_req` | Closed, 36 octets, usable in arrays. |
| `selector` | An open union. Unknown arms are preserved. |
| `query` | An open struct. Head `select`; tail tag 2, `limit`. |
| `register` request | Head `definition` (1 octet, capability index 0), `length`, `proof`; tail tag 4, `dry_run`, since 1.1. Its worst case is over 704 octets, the inline body beside the largest header, so the request may spill: at most 2 capabilities, and it uses 1. It needs the grant right on the session capability, and grant-reply, as every session does ([Rights a session needs](#rights-a-session-needs)). |
| `watch` | A stream method, lossless, with the required `after: u64?`. |
| Cedar actions | `aspis.catalog/1/list`, `/watch` and `/register`; the groups `aspis.catalog/1/@discover` (list, watch) and `/@register` (register). |
| Canonical text, arguments on | `aspis.catalog/1/register <object-id-text> {"definition":{"cap":0},"length":5120,"proof":null}` |

At 1.0, the same file without the two `[since(1.1)]` members projects to the 1.0 canonical form, whose hash `v1.idl.lock` keeps. The compatibility check confirms that 1.1 only appended optional fields.

### Attributes

The attribute set is closed.

| Attribute | On | Meaning |
|---|---|---|
| `id(...)` | interface | Required. The interface's full dotted name. `interface` takes its last label. |
| `object_id(...)` | interface | The interface's 32-octet object ID. Required until D110 says whether IDs derive from names. |
| `type(...)`, `parents(...)` | object | The object type's full dotted name, and the types its entities' parents may have ([Object types](#object-types)). |
| `implements(name/M, ...)` | object | The interface majors that objects of the type serve, each without a minor. The file's own isn't implied. Fixed once published ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 2, proposed). |
| `version(M.m)` | interface | Required. The newest minor described. |
| `kernel` | interface | Reached through the kernel interface library. No wire grammar. Implies `local` ([0059](../decisions/0059-the-kernel-interface-library.md)). |
| `local` | interface, method | On an interface: never reached across nodes; a bind through a network server is refused. On a method: refused on a remote session. The compiler also infers it for any method whose parameters or results hold a non-remotable capability kind ([Local methods and interfaces](#local-methods-and-interfaces)). |
| `oneway` | a method of a `[local]` interface | No reply of any kind, not even an error. The request is sent with send, not call, and the method has no results and no `error(...)` list. In edition 2026 only `[local]` interfaces may use it; `aspis.kernel.pager` and `aspis.kernel.memory_request` do ([Messages the kernel sends](#messages-the-kernel-sends)). Its request ID may be zero only in kernel-sent requests. |
| `groups(g, ...)` | interface | Declares action groups. Each becomes the Cedar action group `iface/major/@g` ([0018](../decisions/0018-cedar-policy-language.md), rule 4). |
| `group(g, ...)` | method | The groups the method belongs to. Fixed once published ([Action groups](#action-groups)). |
| `idempotent` | method | Safe to run more than once with the same effect, so a client may retry after the reply cache expired. From DCE. |
| `readonly` | method | Changes no state. Feeds retries and the HTTPS method mapping (D116). |
| `lossy`, `coalescing` | stream method | The stream kind; lossless otherwise ([Server streams in the IDL](#server-streams-in-the-idl)). |
| `requires(rights)` | a method of a `[kernel]` interface | The rights the invoked capability needs ([0049](../decisions/0049-capability-spaces-rights-and-revocation.md), rule 2). |
| `static` | a method of a `[kernel]` interface | No target capability. |
| `since(M.m)` | any member, field, arm or value | The minor that added it. Absent means M.0. |
| `deprecated(M.m)` | any member, field, arm or value | Deprecated as of that minor. The text goes in the doc comment. |
| `sensitive` | field, parameter, result | Redacted in the canonical text and in logs, and in the generated types' `Debug` ([Back ends](#back-ends), Types); never in a span attribute ([The canonical call text](#the-canonical-call-text)). |
| `nonzero` | a field, parameter, named result or error-detail field whose type is written as an integer, `u8` to `u64` or `i8` to `i64`, optional or not | The value 0 is invalid. The generated grammars write the value's rule with `; constraint: not 0`, and a decoder refuses 0 as malformed. An encoder refuses to write 0 rather than send an invalid body. An absent optional field is still absent. Not on an alias, an enum or flags type, a union arm or a sequence element: so `aspis.rpc`'s `field_too_new` can't mark its tags, which are never 0 ([The system errors](#the-system-errors)). Not on an object attribute either, which has a Cedar mapping and no wire or text grammar, so the attribute would change nothing there: the checker refuses it. In the canonical form it comes after `sensitive`, as this table orders it. Adding or removing it on an existing field is a change no minor may make ([The compatibility check](#the-compatibility-check)) (C07). |
| `entity(type)` | an object type's own attribute of type `id` or `seq<id, N>`, optional or not | Each ID is a Cedar entity of that type ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 2, proposed). |
| `closed` | struct, union, enum, flags | Never grows within the major ([Open and closed types](#open-and-closed-types)). |
| `refused` | error | The error promises that the method didn't run ([Outcomes](#outcomes)). |
| `retry(never \| later \| rebind \| higher)` | error | The error's default disposition, 0 to 3 ([The error envelope](#the-error-envelope)). `never` if absent. |
| `format(json)` | `string<N>` | The string holds JSON text. |

### Doc comments

- **Syntax.** `///` documents the item that follows, and `//!` the file. They use a CommonMark subset: paragraphs, lists, code spans, fenced code and links, with cross-references written `[aspis.catalog/1.watch]`.
- **An error's doc comment is its description** ([The error envelope](#the-error-envelope)).
- **The compiler emits a doc model.** How dm renders it is the dm design's ([0011](../decisions/0011-dm-window-system.md), rule 6; [L32](#l32-rendering-doc-comments)).
- **The doc model is `idl::doc`, an API** (C07). It reads each comment into blocks (paragraphs, lists, fenced code) and inlines (text, code spans, links, cross-references), and lists every item of a file with its comment: the interface, each member, and each field, parameter, result, arm and value. A method's single unnamed result is `result`, as in JSON. Syntax it doesn't recognize stays text. It has no file format until dm's renderer needs one. The Rust back end writes comments as rustdoc, with each cross-reference as a code span.
- **Cross-references.** `[name/major]` names an interface, and `[name/major.member]` or `[name/major.member.part]` something in it. The checker refuses a cross-reference into the file's own interface, or into an interface its `use` lines import, that names nothing. An import is read at the minor its `use` line names, so a reference to a member added later is refused. A reference to any other interface isn't checked, since the compiler doesn't have it (C07).
- **Docs aren't part of the canonical form**, so fixing one needs no new minor.
- **Support periods aren't IDL attributes.** A major's support period and deprecation dates are registration data in the catalog (D115), because dates in the source would change the interface's hash and force a new minor. The IDL carries only `[deprecated(M.m)]` ([L17](#l17-registration-documentation-revisions-and-support-periods)).

### How numbers stay stable

- **Methods:** explicit `@n`, 1 to 65,279, unique in the major, never reused. A new major that drops a method keeps `reserved @n;`.
- **Union arms:** explicit `@n`, 1 to 65,535, never reused. `reserved @n` inside the union retires one.
- **Enum and flag values:** explicit, never reused. `reserved n` inside the type retires one.
- **Error codes:** explicit `= n`, 1 to 65,535, never reused.
- **Struct fields:** by position ([The struct encoding](#the-struct-encoding)). Fields are only appended. The compiler refuses a reorder, removal or rename against the lock file.

### The lock and the canonical form

- **The canonical form** of one minor is the source projected to that minor, with comments and docs removed, every derived number written out (field tags as `@n`), attributes in a fixed order, and fixed whitespace. Its octets are what the lock and the catalog hash ([0028](../decisions/0028-discovery-and-realm-catalog.md), rule 2). Where documentation revisions live, beside that hash, is D111's and D114's. C07 fixed its layout (`idl::canon`):
  - `edition 2026;`, then the `use` lines, then the header attributes and `interface name {` on one line, one member per line, and `}`. LF line ends, no indentation, no blank lines, and a final LF. It is itself a valid `idl-file`, so it parses back. It checks under the same limits as its file, since the checker refuses a file whose form at any minor is over the source limit ([Types](#types), Limits).
  - One space after `,` and `:`, around `=` and `->`, after `]`, between words, and before `{`, `stream<...>` and `error(...)`; none elsewhere. The bodies of structs, unions, enums, flags, errors and objects stay on their member's line, and every field writes its position.
  - Attributes in the order of [the attribute table](#attributes). Set-valued lists are sorted: `groups`, `group`, `requires`, `parents`, `implements`, a capability's qualifiers, and a `use` line's names. So reordering a set is no change.
  - Integers in decimal, `reserved(n)` included; an object ID's text form as written. Interface references always carry their minor (`aspis.kernel.memory/1.0`). Bounds keep a constant's name. An imported type is written by its bare name, which its `use` line brings into scope.
  - What means the same is written the same. A `since` no later than its container's, `retry(never)`, `[local]` beside `[kernel]` and an empty detail block are left out, and results that are one field named `result` are written as the bare type.
- **Projection** to M.m drops every item whose `since` is above M.m, every `deprecated(M.k)` with k above m, every entry of an `error(...)` list that names a dropped error, and every declared action group that no remaining method names. It also drops every imported name that nothing left references, and a `use` line left with no names. A method whose results all came later is left with none, as it had before them, never `-> ()`, which isn't IDL (C07). It sets `version(M.m)`. A member's effective `since` is its own, or its container's when it has none; it is never earlier than its container's.
- **The lock file**, `v1.idl.lock`, records, for each published minor, the SHA3-256 hash of that minor's canonical form. SHA3-256 is the authorization tree's hash function ([0016](../decisions/0016-authorization-sparse-merkle-tree.md); C27). C07 fixed its format, whose grammar is `grammars/idl-lock.abnf` (`idl::lock`):
  - the IDL file's SPDX lines and a title, as `#` lines, then one line per published minor, `1.0 sha3-256 <64 lowercase hex digits>`;
  - the entries are minors 0 to p, in order, one each. A lock with no entries means nothing is published, and a lock holds at most 1,024, since a major has at most that many minors ([Types](#types), Limits);
  - the file's version is p (every minor published) or p + 1 (one minor in development). Anything else fails;
  - a published minor's `use` lines name only minors published in the imported file's lock, so a published importer can't change under it.
- **`idlc check`**, and the catalog on registration, does this for each published minor m-1 below the file's version:
  1. projects the source to m-1, computes the canonical form's hash, and compares it with the lock (or the catalog's stored version). A mismatch means a published minor was edited, and fails;
  2. checks that the step from m-1 to m makes only the changes [The compatibility check](#the-compatibility-check) allows;
  3. runs that section's vector check.
- **Publishing a minor** adds its hash to the lock, in the same change: `idlc lock FILE` publishes the file's version, after `idlc check` passes, and never rewrites an entry. Changing a published hash is a hand edit, visible in review. `cargo xtask idl` runs `idlc check` over every IDL file the repository holds.
- **The step check is a structural diff** of two projected files (`idl::compat::step`). It works on two projections of one source, as `idlc check` makes them, and on a stored canonical form parsed back beside a new source, as the catalog will. The hash catches any edit to a published minor; the diff says what m adds, and refuses the rest. It compares what means the same as the canonical form writes it: `[local]` beside `[kernel]` is no change, and a method with no results has an empty list of them, to which a minor may append an optional one (C07).

### The JSON mapping

One mapping serves the canonical call text (output only, in M2) and the HTTPS bindings and OpenAPI (D116, C52, which add the parsing side). It produces I-JSON (RFC 7493) over RFC 8259. That holds for strings too: RFC 7493, §2.1 forbids surrogates and noncharacters, and wire text holds neither, since `text-char` excludes both and every decoder refuses them ([What the core rules define](#what-the-core-rules-define)). So every string the mapping writes from a decoded value is I-JSON. The writer also writes any noncharacter in a value a caller built as U+FFFD, and no encoder sends such a value, so the output is I-JSON whatever it is given (C07).

| IDL type | JSON |
|---|---|
| `bool` | `true` or `false` |
| `u8` `u16` `u32` `i8` `i16` `i32` | a number |
| `u64` `i64` | a string of decimal digits, no leading zeros, with `-` for a negative `i64`. I-JSON can't carry them exactly as numbers (RFC 7493, §2.2). |
| `f32` `f64` | A number. For `f64`, RFC 8785 §3.2.2.3's serialization, except that negative zero is written `-0`: RFC 8785, following ECMAScript, writes `0`, which would lose a value the wire keeps distinct. For `f32`, the shortest decimal that round-trips to the same binary32, with the same exception. NaN and the infinities are the strings `"NaN"`, `"Infinity"` and `"-Infinity"`. |
| `id` | a string: the object ID's text form, 72 characters ([0070](../decisions/0070-the-object-id-format.md), rule 2) |
| `uuid` | a string: RFC 9562's 36-character lowercase form |
| `string<N>` | a string, escaped as RFC 8785 §3.2.2.2 does (only `"`, `\` and control characters) |
| `[format(json)] string<N>` | the JSON value itself, embedded |
| `bytes<N>` | a string: base64url without padding (RFC 4648, §5) |
| `seq`, `array` | an array |
| struct | An object. Keys are field names, in declaration order. An absent optional field is omitted. An unknown tail field is the key `"@<tag>"`, with its raw octets as base64url. |
| `T?` outside a struct field | the value, or `null` when absent |
| union | an object with exactly one key, the arm's name. An unknown arm is `{"@<tag>":"<base64url>"}`. |
| enum | a string, the value's name. An unknown value is its number (enums are at most `u32`). |
| flags | An array of the set bits' names, in value order. Unknown bits come as one value at the end, written as the integer of that width is: a number up to `u32`, and a decimal string for `u64`, so it stays within I-JSON. |
| `cap<...>` | `{"cap":N}`, the capability index |
| `slot<...>` | `null`: a capability-space address is never rendered ([The canonical call text](#the-canonical-call-text)) |
| an error envelope | [Errors in bindings and text](#errors-in-bindings-and-text) |
| a redacted (`[sensitive]`) field | its key, with the value `null` |

- **The call text** uses the mapping's compact form: no whitespace, keys in declaration order, a method's parameters as one object (`call-args`) and its results as another (`reply-results`). A single unnamed result, `-> T`, is the key `result`.
- **Redaction** never shows whether a value was given: a `[sensitive]` field, and a `slot<...>`, always write their key with `null`, present or absent (C07).
- **Floats** take ECMAScript's layout: with n the decimal exponent, decimal notation for -6 < n ≤ 21, and exponent notation otherwise, with an explicit sign. So `1e-7` and `1e+21`, but `0.000001` and `100000000000000000000`.
- **`[format(json)]`** text is embedded when it is an RFC 8259 value that is also I-JSON: no member name twice in one object (compared after unescaping), no unpaired surrogate escape, no noncharacter written as an escape, nesting at most 32 deep, and at most 64 members in any object. It is re-written without insignificant whitespace, its tokens otherwise unchanged. Any other text is written as a JSON string, so the output is always I-JSON. The bare literal `null` is written as the string `"null"` too, since `null` under a key means redacted; its text rule is `json-embedded`, any value but a bare `null`. The member limit bounds the duplicate-name check, so checking the text takes one pass, in time linear in its length (C07).
- **The writer** is `idl_rt::json::JsonWriter`, `no_std`, into a caller's buffer. `grammars/json.abnf` is the grammar of what it writes, and each method's text grammar gives the exact form ([Generated grammars](#generated-grammars)).
- **Parsing** (D116): inputs may order keys freely; unknown names are an error, unless they are `"@<tag>"` forms; and `null` for an optional field means absent. D116 settles the rest, including problem details for errors (RFC 9457), and how capabilities and streams appear at the HTTPS edge (D120; [L15](#l15-the-https-binding), [L16](#l16-streams-over-https)).
- **Cedar** (C31) has a mapping of its own, in [Object types](#object-types). Every integer is a `Long`, and a `u64` over 2^63 - 1 makes the decision fail closed: `aspis-authzen` refuses to write it, and a PDP that meets one denies. Floats, `bytes`, unions and capabilities have no Cedar mapping, and can't be entity attributes or context.

### Generated grammars

C07's ABNF back end (`idl::abnf_gen`) writes these; `idl::vectors` writes their vectors.

- **Four files per minor**, beside the IDL file: `v1.1.abnf` (the wire grammar, `; uses: core`), `v1.1.text.abnf` (the canonical-text grammar, `; uses: core, names, json`), and a vector file for each. A `[kernel]` interface has no wire grammar. `cargo xtask idl` regenerates them and fails if any committed file differs, or if a generated file names a minor above the file's version. `cargo xtask grammars` and the Python checker run every one ([Checkers](#checkers)).
- **Only the constraint vocabulary, and no prose.** Both checkers load the generated grammars strictly, as the catalog does. A wire grammar never refers to `call-header.abnf`, so a change to a hand-written grammar never touches a published generated one.
- **One more generated file per major,** `v<M>.cedarschema`, is the Cedar back end's ([Back ends](#back-ends)). It isn't a grammar, and publishing a minor doesn't freeze it, since another file's new object type may change it.
- **Rule names are one to one with what they name.** Each name maps `_` to `-`, since RFC 5234 rule names can't contain `_`. Every rule carries a prefix, so none collides with the core rules, `names.abnf`, `json.abnf` or `call-header.abnf`:
  - a type is `t-<type>`, its tolerant form. A type that holds an open struct through members known at the minor also gets `r-<type>`, its strict form, which requests use. Other types have one form, used by both;
  - method bodies are `m-<method>--req`, `--rep`, `--open` (a stream's opening reply) and `--item`; error details are `e-<error>`;
  - an imported type's rules are `u<k>--t-<type>`, where k is the import's place, from 1, among the `use` lines of the file projected to the minor. A line the minor doesn't use has no place, and no prefix. An import of an import is `u<k>--u<j>--t-<type>`. An interface minor reached more than one way keeps the first prefix found breadth-first from the root, the root's lines first, in order. So the prefixes depend only on that projection, which the lock's hash covers, and on the imports, each read at its `use` minor. No edit to a later minor's imports can rename a published grammar's rules: not a line added before the others, and not an unused line added or removed, even one that names an interface minor a used line reaches through an import (C07). Imported types are read at the minor their `use` line names, so a later minor of the imported interface never changes a published grammar of the importer ([The compatibility check](#the-compatibility-check));
  - a field, parameter or arm is `<rule>--<member>`;
  - helpers take a third hyphen: `---tail`, `---opt`, `---unknown`, `---unknown-tag`, `---len`, `---body`, `---count`, `---elem`, `---value` and `---o<k>` (an octet of closed flags), and in text grammars `---digits`, `---neg`, `---number`, `---bits`, `---unknowns`, `---a<k>` and `---b<k>`. A member name starts with a letter and never holds `__`, so no member name makes a helper's name, and no word is refused for it.
- **Every open struct gets its own tail rules**, method bodies included: known optional fields as literal-tagged alternatives, and, in tolerant forms, one unknown alternative whose tag is at least the position after the last field known at that minor. Generated grammars never use the core rule `tail`, which can't bound a tag from below.
- **Tolerant and strict.** Replies, items, error details and the requests the kernel sends use tolerant forms. A client's request uses strict forms, with no unknown tail alternative. An open union's unknown arm, `not one of 0` and its known arms, is in both forms: a request may carry an arm the server doesn't know ([Rules for readers](#rules-for-readers)).
- **`[nonzero]` becomes `not 0`.** The integer's own rule carries C06's `; constraint: not 0`: a field rule such as `t-error-key--code = u16`, or the `---value` rule of an optional or tail field. In text grammars, the number's rule (or its `---digits`) carries `not 0` beside its bound (C07).
- **Bounds become constraints**, and repetitions are bounded too. `string<255>` is `X---len *255text-char`, with `; constraint: at most 255` on its `len32` and `exactly X---len octets` on the rule; `seq<id, 256>` is `X---count *256object-id`. A strict tail holds at most one of each known field. An unknown tail tag and an unknown arm tag are also written as octet ranges (`%x00 %x05-FF / %x01-FF OCTET` for "at least 5"), beside the constraint that says the same. The tighter context-free grammar has far fewer readings, which keeps the Python checker, a backtracking parser, fast.
- **Length-prefixed values** follow [The struct encoding](#the-struct-encoding)'s pattern. The opening reply is `m-<method>--open = m-<method>--open---id u64 m-<method>--rep`, with the stream ID `not 0`.

For example, for `watch`, with the `change` rules of [The struct encoding](#the-struct-encoding), from `interfaces/aspis/catalog/v1.1.abnf`:

```abnf
; method 2 "watch": the request, strict
m-watch--req = r-query m-watch--req---tail
m-watch--req--after = %x00.02 %x00.00.00.08 u64           ; tag 2: after
m-watch--req---tail = tail-count *1m-watch--req---opt
    ; constraint: ascending tags
    ; constraint: exactly tail-count m-watch--req---opt elements
m-watch--req---opt = m-watch--req--after

; method 2 "watch": the reply
m-watch--rep = u64 m-watch--rep---tail                    ; at, then an open tail
m-watch--rep---unknown = m-watch--rep---unknown-tag octets
m-watch--rep---unknown-tag = %x00 %x02-FF / %x01-FF OCTET
    ; constraint: at least 2
m-watch--rep---tail = tail-count *m-watch--rep---opt
    ; constraint: ascending tags
    ; constraint: exactly tail-count m-watch--rep---opt elements
m-watch--rep---opt = m-watch--rep---unknown

; method 2 "watch": the opening reply: its stream ID, start position and reply struct
m-watch--open = m-watch--open---id u64 m-watch--rep
m-watch--open---id = u32
    ; constraint: not 0

; method 2 "watch": a stream item
m-watch--item = t-change

; query, strict: no unknown alternative
r-query = t-selector r-query---tail
r-query--limit = %x00.02 %x00.00.00.04 u32                ; tag 2: limit
r-query---tail = tail-count *1r-query---opt
    ; constraint: ascending tags
    ; constraint: exactly tail-count r-query---opt elements
r-query---opt = r-query--limit
```

`t-change-kind` is the type `change_kind`; the field `kind` of struct `change` would be `t-change--kind`, so the two never collide.

**The canonical-text grammar** gives each method's `m-<method>--call` and `m-<method>--reply` (the `call-text` and `reply-text` of [the names grammar](#the-names-grammar), exactly), and the JSON of every body and type, under the same rule names (`m-<method>--args` and `--results` for a method's parameters and results). It uses `grammars/json.abnf`.

- **Shapes and bounds.** Objects have their keys in declaration order, optional members absent or present, `"@<tag>"` members last (in tolerant forms, tags ascending and at least the next position), and `null` under a `[sensitive]` field or a slot. Integers are bounded on rules defined as `json-uint` or `json-uint-nz`, which read as the decimal number they spell: `at most 255`, or a `"-" X---neg / X---digits` split for a signed type; a `u64` or `i64` is the same between quotes. An unknown enum value's number is `not one of` the known ones. Sequence and array lengths, and a byte string's base64url length, are repetition bounds.
- **What a text grammar doesn't check:** a string's length, which escaping changes; whether a flags type's unknown bits include a known one; and which of ECMAScript's layouts a float takes. The wire grammar holds those.

**Vectors are generated whole**, so CI regenerates each file and compares it octet for octet:

- **ok:** for every rule, a minimal value, one with every optional present and small contents, and one variant per feature: each optional present and absent, each known arm, each enum value and flag bit, integer extremes, strings (empty, ASCII, a 4-octet code point, escapes, at the bound when it is 64 or less), byte strings, sequences of 0, 1 and 2 elements, floats (both zeros, the canonical NaN, the infinities, 1.5). Tolerant rules add an unknown tail field; open types an unknown arm, enum value or flag bit. A capability vector also appears under `# unwrapped: 1`. Each value is encoded with `idl::value`, decoded back, and must re-encode to the same octets.
- **err and errc:** corruptions of the shortest ok vectors of each rule: truncated and extended; tail tags out of order, repeated, or 0; a tail tag at a required field's position; a field newer than the minor; a length one too long; a count or a string over its bound; an overlong UTF-8 form; `bool` `%x02`; a NaN payload; an open union's tag 0; an unknown arm, value or bit in a closed type; a capability index too high or repeated, or one no index names; a stream ID 0; a string holding a noncharacter, U+FFFF; and a `[nonzero]` field's 0 (C07). Each is tagged by crates/abnf's two judgments: `err` when the context-free grammar rejects it, `errc` when only a constraint does. The dynamic decoder must reject exactly what the constrained grammar rejects, or generation fails; a corruption both accept is dropped. Every kind of corruption that applies somewhere is rejected somewhere.
- **Text vectors** are the same values' JSON in their text rules, call and reply text (with a sample target in the object-ID text form, or `-` for `[kernel]`; replies with `ok`, the method's own errors, `refused aspis.rpc/1!malformed` and `indeterminate <id>/1!#17`), and corruptions the text grammar rejects: whitespace, case, a `u64` as a number, a value where a redacted `null` belongs, a number over its bound, two keys swapped, and each `[nonzero]` field's number written as 0, once per field in every form that carries its JSON (C07). Each is tagged by crates/abnf's two judgments, as the wire corruptions are. A text grammar that accepts a `[nonzero]` field's 0 fails generation.
- **Each file's vectors have one budget** (`idl::vectors::Budget`), shared by all its minors, which `idl::generate::Generator` generates lowest first, as idlc does. The samples of every rule of every minor may make 2^18 values in all (`idl::vectors::FILE_BUDGET`), and each rule's samples at most 65,536 (`idl::vectors::BUDGET`). A value costs what it allocates: itself, each element of a list, and each slot of a struct, whether its field is present or absent. Matching the samples and their corruptions against the grammars may take 2^26 of crates/abnf's steps in all (`idl::vectors::STEPS`), since a value's cost says nothing about its match: an enum of 4096 values is one value, and its rule is an alternation of 4096. A type the checker accepts can still have a huge minimal value, such as an array of 4000 arrays of 4000 octets, or a struct whose two fields are the struct below it, 20 deep. A struct of 4096 optional fields has thousands of variants, each with 4096 slots. And a file may declare 4096 types and methods, each with rules of its own, and 1,024 minors. A rule's samples stop at its budget, and those already complete are kept. Once the file's values or steps run out, the minor being generated keeps the vectors already made, and every later minor gets none. So a rule, or a minor, may get no vectors, and a file's samples cost at most 2^18 values and their matches at most 2^26 steps, whatever minor it declares.
- **A minor whose projection is the one before's reuses its files.** A projection changes only at a minor that a `since` or `deprecated` names; in between, only the header's version moves. Such a minor gets the minor before's grammars, under its own header lines, or their failure. It gets the minor before's vectors too when the budget still holds what they cost, which is taken from it again; none, when the budget was spent before the minor before began; and otherwise vectors made again from what is left. idlc compares and writes each file as its header lines and the shared rest, holds one minor's files at a time, and runs the step check and the `use` check only at minor 0 and where the projection changes. Its evolution check runs only on a minor whose grammar or vectors are new. It checks that minor's wire vectors with crates/abnf, which repeats the generator's matches, each ok line under `# unwrapped:` once more, and its matches against the minor before's grammar take one allowance for the file, crates/abnf's 500 M steps; it fails if they run out. So beyond the budget, a file costs idlc, for each projection, building its grammars and loading them, the wire grammar twice; for each minor whose vectors are new, at most twice the generator's matches of them; and for every minor, its header lines and the files it reads or writes. `idlc check` also hashes the canonical form of each minor the lock publishes. It projects each minor once, for its hash and its step check, and writes again only the lines of the members that changed since the minor hashed before it (`idl::canon::canonical_reusing`). The step check compares by text only what isn't the same as written. With at most 1,024 minors ([Types](#types), Limits), a file's whole cost is bounded: C07's worst case, a 1 MB file whose projection changes at each of 1,023 minors with 1,023 of them published, builds and checks within a test's time bound (C07).
- Lines are at most 4 KiB. The Python checker is a backtracking parser, and a long corrupt line with many readings is slow to rule out, so nested values in a "full" sample stay minimal, and corruptions start from the shortest samples.

### Back ends

In build order:

| Order | Back end | Chunk | Notes |
|---|---|---|---|
| 1 | The front end: parse, resolve, check (types, bounds, worst-case sizes, capability counts, names), project, canonical form, lock, compatibility check | C07 | `crates/idl` |
| 2 | ABNF: the wire grammar and the canonical-text grammar of each minor, and their vectors, generated whole | C07 | committed outputs |
| 3 | Rust `no_std` | C07 | Used by C17a and C18. See below. |
| 4 | Rust `alloc`: owned values for host tools and the later `std` port | C07 | Behind an `alloc` feature of the generated crate. It is a library feature, not test code, so [0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 6 doesn't apply. Owned values are the same types at `'static`: the views gain owned variants, and `idl_rt::view::IntoOwned` converts a decoded value (C07). |
| 5 | The JSON mapping's encoder, for the call text | C07 | `no_std`, into a buffer |
| 6 | The doc model | C07 | `idl::doc`, an API ([Doc comments](#doc-comments)); dm renders it later |
| 7 | Fuzz support: entry functions per crate and per generated interface, replay tests, and a structured value generator in `crates/idl` | C07, with C71 | No `arbitrary` in product crates, so the product lock file stays free of fuzz dependencies; C71's `idl-generated` target drives the generator with libFuzzer's bytes. Host only ([Fuzz entry points](#fuzz-entry-points)) |
| 8 | Cedar schema fragments | C31 | `idl::cedar`: one for each interface major, at its newest minor, committed as `v<M>.cedarschema` beside the IDL file. See below ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rules 1 to 4, proposed). |
| 9 | The HTTPS binding, the JSON decoder, and OpenAPI 3.2.1 | C52 | OpenAPI 3.2.1 (2026-09-10) is a patch release of the 3.2 that [0027](../decisions/0027-applications-extend-the-system.md), rule 10 names. |
| 10 | C headers and shims | deferred | Until a C consumer exists. relibc is Rust and builds on `aspis-rt` ([0059](../decisions/0059-the-kernel-interface-library.md), rule 8), so M2 to M5 need none ([L30](#l30-the-c-binding)). |

**The Cedar back end** (`idl::cedar`, C31) takes a whole set of interfaces, since an action lists the object types that implement its interface, and any file of the set may declare one:

- **A fragment is plain Cedar schema text.** It opens each namespace once, `aspis` first, because Cedar refuses a text that opens one twice. Each type is written with its full path. A PDP only loads the texts and joins them.
- **`idlc schema [--write] --root DIR...`** joins every file under the first root, with the others to resolve imports, and writes or compares the fragments. A stale, missing or leftover file fails. `cargo xtask idl` runs it for each interface root.
- **The join refuses** what Cedar would, and what would give a type to the wrong interface, and names the interface at fault: a type declared twice, a parent or an `[entity(...)]` type declared nowhere, `implements(...)` of an interface that isn't in the set or has no actions, one major twice, a type under `aspis.` from an interface that isn't, and any declaration of `aspis.principal` or `aspis.group`.
- **A new type rewrites other fragments:** those of the interfaces it implements, and `aspis.pdp/1`'s, whose `discover` lists every type.
- **The built-in part** is in `aspis.pdp/1`'s fragment: `aspis::principal`, `aspis::group`, the context's type and `discover`. `idl::cedar::base` writes it alone, for a set without that interface, as the fixtures are.
- **A fragment is at most 49,152 octets,** its comment lines included. The writer stops at the first octet past that, so structs inside structs, which are written in place, can't grow without end.
- **`[kernel]` interfaces, and those the kernel calls,** have no actions, and `aspis.rpc` and the boot manifest have nothing for Cedar at all, so none of them has a file.

**The Rust `no_std` back end** emits:

- borrowed decoding views over a message ([Octets and words](#octets-and-words)), and encoders into `&mut [u8]` with no allocator;
- client stubs with per-call options (a deadline, or an earlier call to send again), and the move-or-dup rule for session capabilities ([Sessions, badges and proxies](#sessions-badges-and-proxies));
- server traits, with a dispatcher that makes the refusals of [Refusing what is too new](#refusing-what-is-too-new), or, for interfaces the kernel calls, hands unknowns to the handler;
- error enums, and the outcome and `CallError` types.

C07 builds it as `idl::rust`, which writes one module per interface major, read at its newest minor:

- **The module.** `aspis.catalog` major 1 is `v1`, which a crate nests by name: `aspis_interfaces::aspis::catalog::v1`. It holds `NAME`, `MAJOR`, `MINOR`, `ID` and `META`, the metadata of [Rights a session needs](#rights-a-session-needs) and [Local methods and interfaces](#local-methods-and-interfaces) (the interface's action groups; per method: number, `since`, its groups, locality, one-way, worst-case sizes, capability counts, may-spill, stream kind and largest entry); `consts`; `types`; `errors`; `methods::<method>` (`NUMBER`, `SINCE`, `ACTION`, `Request`, `Reply`, `Item`, and `call_text` and `reply_text`, which take the request or reply as an `Option`: `None` writes the default form, without arguments or results); `Client` and `trait Server` with `dispatch`; `rule`, the codecs by generated grammar rule name, with `RULES`, their names, and `MODULE`, which the vector tests and the conformance runner drive; and `fuzz::decode`, the module's fuzz-target entry.
- **Imports.** An imported interface's types sit in `types::u<k>`, at the minor its `use` line names, so a decoder works at one interface's minor ([Generated grammars](#generated-grammars)).
- **One module, every minor.** Types are generated at the newest minor. A decoder reads at the session's minor, from its context: what is newer is unknown, so the decoder at minor m accepts what grammar m accepts. Test fixtures also get a module per earlier minor, generated from that minor's projection, so a test can read a newer minor's messages with a real older binding.
- **Types.** Structs are Rust structs, with `unknown_`, the preserved tail, on open ones. Open enums and flags are newtypes over their width with associated constants, so every value is representable and preserved; closed enums are Rust enums; closed flags reject undeclared bits. Unions are Rust enums, with `Unknown_ { tag, octets }` on open ones. **`Debug` prints `..` for a `[sensitive]` field** (C25), and, in a struct that has one, for the fields that this binding doesn't know, since one of those could be sensitive too. The raw messages of `idl_rt::channel` print their octets as they are, so a server of an interface with sensitive fields must not print one. Strings, byte strings, sequences and arrays are views (`Str`, `Bytes`, `Seq`, `Array`). A decoded sequence is lazy: decoding checks every element, and iterating reads each again.
- **Capabilities.** A type that holds a capability is generic over it: `CapRef`, the index, once decoded; `CapArg` to send, which says whether a session capability is moved or shared. The encoder hands each capability to a sink in encoding order, and writes the index the sink returns. A method whose reply may hold capabilities returns them with it, as `WithCaps`, and the caller takes each by its index (C18).
- **Action groups.** `InterfaceMeta::group` gives the methods a group covers at a session's minor, and `methods_at` those that "all" covers, for a bind's grant ([Binding](#binding)). A group the interface doesn't declare gives nothing, not an empty set (C18).
- **Stubs.** A stub encodes the request once to check it and collect its capabilities, converts each (attenuated for a kernel object, moved, or dup'd for a shared session), then sends. The refusals it makes without sending are in [Refusing what is too new](#refusing-what-is-too-new). If a call that carried a dup'd badge comes back unreachable, the stub closes that badge. A reply that doesn't decode is `malformed`, outcome indeterminate: the method may have run, and no usable answer came (C07).
- **Badges.** A dispatcher's `Request` carries the badge the runtime read from the IPC receive, and a method sees it in its `Ctx`, as `badge`. The kernel-called server's `unknown_` gets the same `Ctx`, so a fault or pager handler finds the thread or memory object an unknown request is about (C07).
- **The seams.** `idl_rt::channel` holds what a runtime implements: `Channel` (a client's session: it owns buffers, headers, request IDs, deadlines and spilling, so a stub never sizes a buffer; and a reply's capabilities until the stub takes them, releasing those it doesn't), `Responder` (a server's side of one call, with identify; its error replies carry a cause and `retry_after`), and `CapOps` (`session_dup`, attenuate, `session_close`, and deleting an unsent copy). C18 implements them over kernel IPC, C29 for proxies, and the tests over an in-memory loopback.
- **`[kernel]` interfaces** (C17a) get, in their module: `KERNEL_NUMBER`; `plain`, the interface's structs as plain values with no borrow, and the word layout of them and of its enums (`idl_rt::kernel::Words`); `buffer`, the codecs of each method's value in the IPC buffer, `encode_<method>` and `decode_<method>`, which refuse what doesn't fit without panicking. The decoders are strict, as `idl_rt::kernel` is: they read what the kernel wrote, and refuse as malformed anything its writers never make, such as a word past its field's width, a bool other than 0 or 1, or a nonzero octet in the zero padding after bytes or a string, so a decoded value re-encodes to the octets it was read from. `aspis-rt` reads the received info word as strictly ([K28](kernel-specification.md#k28-message-and-buffer-layout)); and `trait Calls`, one function per method. A `Calls` function takes `&self`, the handle, as its target, owned plain parameters (newtypes for integers, enums and flags, `idl_rt::kernel::Slot<I>` for a slot, `Option` for an optional, a slice or a reference for a value in the buffer), and no call options. It returns one value or a generated `Results` struct, with a sequence in the buffer as a fixed array and a length, and no allocator. A `[static]` method is an associated function, and a kernel stream returns a handle. `aspis-rt` implements `Calls` over the library's entry table.
- **The ABI module** of each `[kernel]` interface major, `idl::rust::abi`, which `idlc abi FILE` prints: the `#[repr(C)]` request and result structs of each table function, one 64-bit word a scalar, in parameter order ([0067](../decisions/0067-the-aspis-idl.md), rule 10). The library and `aspis-rt` both include it, so both see one layout.
- **`aspis.rpc`** is generated into idl-rt itself, as `crates/idl-rt/src/rpc/v1.rs`, committed, so `CallError` can name the system errors without a build script. idl-rt's `rpc` feature holds it and the call seams; idlc builds idl-rt without it, so a stale binding never stops the regeneration. `cargo xtask idl` checks it, and `--write` regenerates it.

Every generated interface crate is `#![forbid(unsafe_code)]`, because it decodes input from across a trust boundary ([What the gate covers](#what-the-gate-covers)). Each generated module carries `#![forbid(unsafe_code)]` itself too, so a crate made from `idlc rust` output keeps it whatever its own root says (C07). For `[kernel]` interfaces, the glue that reaches ADR 0059's entry table needs `unsafe`. It lives in `aspis-rt`, the one crate that knows the entry table ([0059](../decisions/0059-the-kernel-interface-library.md), rule 8), under `cfg(aspis_rt_glue)`, and it parses nothing: it copies octets between the IPC buffer and local arrays, and the generated codecs, in `aspis-interfaces`, decode them (C17a).

**Generated Rust names:** types in UpperCamelCase; functions and fields in snake_case, as written. A name that is a Rust keyword is emitted as a raw identifier, such as `r#type`. `self`, `super` and `crate` can't be raw identifiers, so the name grammar refuses them as member names and as labels of interface names. Two interfaces whose modules would share a path, `x` major 1 and an interface `x.v1`, both at `x::v1`, are refused by `idlc check` while both are under its roots, and a generated tree that holds both renders a `compile_error!`. Generated code names `Option`, `Result` and their variants by full path, such as `::core::option::Option`, so a type named `option` or `result` shadows nothing. The items the generator adds to a member's scope end in `_`: the field `unknown_`, the variants `Unknown_`, and the kernel-called server's `unknown_`. No member name can end in `_`, so none collides with them, and no member word is refused for it (C07).

### The conformance runner

`idl::conformance` checks a binding of one interface major against one minor's generated grammars and vectors ([0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 3; [0067](../decisions/0067-the-aspis-idl.md), rule 9). It is `no_std` with `alloc` and does no I/O, so the catalog can run it on a publisher's grammars and vectors, and an application's compiler run uses the same runner (parity, [0027](../decisions/0027-applications-extend-the-system.md), rule 3). C07 built it.

- **The subject.** A binding is an `idl_rt::conformance::Subject`: it decodes a message as a rule, at a minor, and re-encodes it or writes its JSON. Each generated Rust module is one through its `MODULE`. A binding in another language can implement the trait.
- **What it checks**, on each wire vector:
  1. an ok vector decodes and re-encodes to the same octets, and an err or errc vector is refused;
  2. the verdicts agree on the vector and on 24 deterministic mutations of each ok vector (bit flips, truncations, insertions, deletions, fixed seeds). Decoded, with or without `value_too_new`, means the grammar must accept with its constraints; `malformed` or `field_too_new` means it must reject. crates/idl's dynamic codec must agree too, and an accepted mutation must re-encode to itself;
  3. an ok vector's JSON is the dynamic codec's, and matches the text grammar in its text rule, both bare and placed in a call (`m-*--call`) or a reply (`m-*--reply ok ...`).
- **`[kernel]` interfaces** have no wire grammar. The runner feeds the subject the dynamic codec's encodings of the vector generator's samples, checks item 3, and checks item 2 against the dynamic codec alone.
- **Budgets.** A grammar match that runs out of crates/abnf's budget counts as unjudged, never as a verdict. CI fails if more than 1 percent of the checks are unjudged. A file's runs, at every minor, share one budget (`idl::conformance::budget()`): a `[kernel]` interface's samples take from its 2^18 values, as the vector generator's do, and every grammar match from its 2^28 steps (`idl::conformance::STEPS`). Every match after they run out is unjudged too. So a file's matches take at most 2^28 steps, whatever minor it declares; the rest of a run's work is linear in the vectors it is given, with 24 mutations of each ok one.
- **Old against new.** The fixtures also have a real binding of each earlier minor, generated from that minor's projection. A test reads every newer minor's tolerant messages with each older binding and re-encodes them byte for byte, and reads every older minor's messages with the newest binding ([Differential tests](#differential-tests), "Old and new minor versions").

### Crates

| Crate | Kind | Contents | Dependencies |
|---|---|---|---|
| `crates/idl` | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | The lexer, a hand-written recursive-descent parser, the resolver, the checker, projection, the canonical form, the lock, the compatibility check, the dynamic value model (`idl::value`, the seam for [L33](#l33-dynamic-invocation)), the ABNF, Rust and Cedar back ends, with vector generation, the doc model (`idl::doc`), the conformance runner (`idl::conformance`), and fuzz entry points with a structured value generator (`idl::fuzz`). The catalog runs it. Imports and shared grammars reach it through resolvers the caller gives, so it does no I/O. | `idl-rt` (the name parsers, the JSON writer); `aspis-object-id`, without `authority` (the text form and the octets of `reserved(n)`); `abnf` (loads each generated grammar and labels its vectors); `aspis-crypto`, with only its `sha3` feature, for SHA3-256 ([0069](../decisions/0069-cryptography-libraries.md), rule 2) |
| `crates/idl-rt` | `#![no_std]`, `#![forbid(unsafe_code)]`; features `rpc` (default) and `alloc` | The runtime for generated code: core-rule codecs, tails, bounded views, unknown-value carriers, capability indexes, the outcome and error types, the error envelope's codec, interface metadata, the JSON encoder with its I-JSON check and the unescaping of a checked string, the call text, the parsers for `interface-ref`, `action-ref` and `error-ref`, which the PDP, the token library and the catalog use, the conformance runner's `Subject`, and the fuzz entries of the name parsers and of any generated module. With `rpc`: `aspis.rpc`'s binding, `CallError` and the call seams. | `aspis-object-id`, without `authority`, for the object ID text form (C09) |
| `crates/interfaces` (`aspis-interfaces`) | `#![no_std]`, `#![forbid(unsafe_code)]`; feature `alloc` | The bindings of every interface under `interfaces/`, generated by `build.rs`; `aspis::rpc` re-exports idl-rt's | `idl-rt`; at build time, `idl` |
| `crates/idl-fixtures` | the same, for tests only | The bindings of the compiler's test fixtures, at every minor | the same |
| `crates/kabi` | `#![no_std]`, `#![forbid(unsafe_code)]` | The private ABI (C17a): the call numbers, `METHODS`, the table from each `[kernel]` method to its call, the ranges, the private kind codes, the rights each method needs on its target (`NEEDS`), the errors and waits each call declares (`DECLARED`, generated by `cargo xtask idl --write`) and the test trap's number. Never a dependency of `aspis-rt` ([0059](../decisions/0059-the-kernel-interface-library.md), rule 2) | none |
| `crates/kil-format` (`aspis-kil-format`) | `#![no_std]`, `#![forbid(unsafe_code)]` | The library's public formats (C17a): the entry table, with a reader that checks it, and the return word | none |
| `crates/kinterface` | `#![no_std]`, `#![forbid(unsafe_code)]` | The library's logic, tested on the host (C17a): statuses to return words, public and private kinds, the clock's arithmetic, and the capability-table copy over a trait of the calls it makes | `kabi`, `aspis-kil-format` |
| `kernel-interface/` (`aspis-kernel-interface`) | `#![no_std]`, `#![no_main]`, for `aarch64-unknown-none` at EL0 | The kernel interface library (C17a): the entry table and a stub per call in assembly, the `kinterface` entry points, and the ABI modules, generated from `interfaces/` | `kabi`, `aspis-kil-format`, `kinterface`; at build time, `idl`, `idl-rt` and `kabi` |
| `crates/rt` (`aspis-rt`) | `#![no_std]` | The user runtime (C17a): the library's installation, typed handles that implement each `[kernel]` interface's `Calls`, the IPC buffer, the clock and sleeping, the record of a process's CNodes, listings and identify. From C17b, a program's start and its own resources: the entry point (`entry!`), which copies the startup block and decodes the copy, sets `TPIDR_EL0`, installs the library and the root CNode, and calls `main`; exit and panic through `brk #0x0e00`; the ID's read from the mapped block; the slot allocator, the untyped pool, the thread builder and windows onto memory objects, among them the copier of a long message's body (C18; [Spilling](#spilling)). Its `unsafe` glue, under `cfg(aspis_rt_glue)`, parses nothing; the generated codecs in `aspis-interfaces` and the startup block's decoder in `aspis-startup-block` decode | `aspis-interfaces`, `idl-rt`, `aspis-kil-format`, `aspis-object-id`, `aspis-startup-block`; at build time, `idl` and `idl-rt` |
| `tools/idlc` | a `std` command-line tool | `idlc check`, `build`, `schema` (C31: the Cedar fragments of an interface root), `lock`, `canon`, `rust` and `abi` (C17a: a `[kernel]` interface major's ABI module); diagnostics as `path:line:col: error: ...`, with the line and a caret. No `idlc fmt` yet: a formatter must keep comments, and nothing needs one. | `idl`, `idl-rt`, `abnf` |
| `crates/crypto` (`aspis-crypto`) | `#![no_std]`, `#![forbid(unsafe_code)]`; an `alloc` feature, which `composite` turns on, because `rsa` can't be built without it, and `argon2`, whose memory is on the heap; one feature per family (`sha3`, `sha2`, `aead`, `x25519`, `ed25519`, `ml-kem`, `ml-dsa`, `composite`, `hybrid`, `sealed` and `argon2`, the defaults, and `quic` and `outside`, which are opt-in) | The cryptographic primitives ([0069](../decisions/0069-cryptography-libraries.md)): the hashes, HMAC and HKDF, HMAC_DRBG with SHA-512 (`aspis_crypto::drbg`, in the `sha2` family), the AEADs, X25519 (crate-private: only the hybrid and X-Wing use it), Ed25519 verification, ML-KEM-768, TLS 1.3's hybrid group `X25519MLKEM768` (RFC 10024; `aspis_crypto::hybrid`), X-Wing, which seals a key to a public key outside TLS (an Internet-Draft; `aspis_crypto::xwing`), ML-DSA-65, RSA-3072 (crate-private: only the composite uses it), the RFC 10073 composite of the two, Argon2id (RFC 9106; `aspis_crypto::argon2`), the algorithm identifiers, and fuzz entry points with a differential seam (`aspis_crypto::fuzz`). For C29's QUIC it also has AES-128-GCM and RFC 9001's header-protection masks (`aspis_crypto::quic`), whose AES-128 serves only Initial packets and Retry tags ([0003](../decisions/0003-hybrid-post-quantum-cryptography.md), rule 4; [0069](../decisions/0069-cryptography-libraries.md), rule 2). They are reachable only through the `quic` feature. The IDL compiler uses only its SHA3-256. | RustCrypto's and dalek's crates, and `crypto-primes` for RSA, one version each, pinned in the workspace with default features off (rule 1) |
| `crates/elf` (`aspis-elf`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `writer`, for tests and seeds | The ELF load policy (C17b; [kernel specification K79](kernel-specification.md#k79-relocations-in-user-programs)): a pure function from a static PIE to a load plan, an iterator over its relocations, and `place`, which the stub uses for the root server. Entry: `aspis_elf::fuzz::load_plan` | none |
| `crates/startup-block` (`aspis-startup-block`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | The startup block (C17b; [kernel specification, "The startup block"](kernel-specification.md#the-startup-block)): its canonical decoder and writer, and the default start layout. Entry: `aspis_startup_block::fuzz::decode` | none |
| `crates/spawn` (`aspis-spawn`) | `#![no_std]`, `#![forbid(unsafe_code)]` | The spawn engine (C17b; [kernel specification, "Native spawn and program loading"](kernel-specification.md#native-spawn-and-program-loading)), which the root server and the process manager serve over IPC | `aspis-elf`, `aspis-startup-block`, `aspis-rt`, `aspis-interfaces`, `idl-rt`, `kmem` |
| `crates/call` (`aspis-call`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `testing`, `std` only: a ledger of capabilities, a test interface and the seeded runs' reference model, for the tests and the fuzz targets | The call protocol (C18): the framing's codecs; request IDs and deadlines; sessions, badges and grants; the bootstrap authorizer; the reply cache; streams, at both ends; who has a server's buffers; the closes of a client's operation; and the server and client machines that join them. It makes no kernel call: `aspis-session` gives it a server's `Port` and a client's `Transport` | `idl-rt`, `aspis-interfaces`, `aspis-crypto` (`sha3`) |
| `crates/rpc` (`aspis-rpc`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | Calls between nodes (C29). `peers` keeps one connection to each peer, checks who it is, and never waits: what it asks goes out as numbered questions. `calls` carries binds, calls and their answers both ways, with the sessions that go along, and never waits either: what may wait comes out as a numbered job. `peers::first` and `calls::first` are a node's first call, at both ends (C36). `threads` is what each thread of the network server does in one turn, over `aspis_session::Kernel`: the engine, a worker that calls managers, and the service of `aspis.rpc.peers/1`. The other modules are pure functions and allocate nothing: frames, whose head is read before the body; capability descriptors; the RPC request; the bodies of the methods between network servers; the translation from kernel IPC and back; a deadline's arithmetic; the codes of resets and closed connections. Tested on the host. No program uses it yet | `aspis-call`, `aspis-session`, `aspis-interfaces`, `aspis-rt`, `aspis-startup-block`; `idl-rt` (`rpc`); `aspis-quic`, `aspis-x509`, `aspis-net` (the locator), `aspis-time`, `aspis-crypto`, `aspis-object-id`, `bytes`, `zeroize` |
| `crates/registry` (`aspis-registry`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | What a node's request for a certificate proves (C36; [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), Proposed, rule 2): one module, `request`. The registry and the CA themselves aren't built | `aspis-interfaces`, `idl-rt`, `aspis-keys`, `aspis-x509`, `aspis-crypto`, `aspis-object-id` |
| `crates/node-identity` (`aspis-node-identity`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | A node's own side of its place in the realm (C36; [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), Proposed, rules 7 to 13): a state machine that joins, renews, comes back and changes its key, over a trait of all that is outside; the check of what a CA answers; and the one record that it stores. Tested on the host. No program uses it yet | `aspis-interfaces`, `idl-rt`, `aspis-tree`, `aspis-tree-replica`, `aspis-x509`, `aspis-crypto`, `aspis-object-id` |
| `crates/tls` (`aspis-tls`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | What rustls takes from `aspis-crypto`, for `aspis-quic` (C29) and `aspis-network-time` (C34c): the hash, the key schedule, the hybrid group, the cipher of the records, and one seed for each handshake. It never names `aspis-crypto`'s `outside` or `quic` | `aspis-crypto`, `rustls` |
| `crates/quic` (`aspis-quic`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | TLS 1.3 and QUIC for C29: rustls's provider on `aspis-tls`, and the adapter to quinn-proto, whose handshake is run again when an answer from another server comes. By the ALPN identifier, both ends show a certificate or the server alone (C36). Built and tested on the host | `aspis-tls`, `aspis-crypto` (with `quic`), `rustls`, the vendored `quinn-proto`, `bytes`, `zeroize` |
| `crates/quic-std` (`aspis-quic-std`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | What the vendored quinn-proto takes from `std`. Nothing else uses it | `bytes`, `libm` |
| `crates/session` (`aspis-session`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `testing`, `std` only: a fake kernel, for the host tests | The call protocol over kernel IPC (C18): the kernel calls it needs, behind a trait, and what each result means ([Kernel results](#kernel-results)); a thread's slots; the process's request IDs, whose prefix comes from the startup block (C19); `Session`, which closes itself when dropped, or keeps its badge to close later; bodies of any length, both ways, when the program gives the memory, a copier, room and buffers ([Spilling](#spilling)); the bind and manager clients; `Pull`, a client's end of a stream; and a server's checks at start and its loop. A server is active, `Server::start`, or passive, `Server::start_passive`, which returns a `Passive` that runs on its callers' scheduling contexts, beside a `Guardian` in a second thread (C21). A passive server doesn't start on an endpoint that isn't marked calls-only, with a one-way method, or with a method whose message may be longer than one IPC message, and its port calls no other server, so it refuses a reply that would share another server's session. C83 added, for a server that has work of its own at certain times, `turn_until`, which serves until a time, sends that never wait, and a ring through which another thread releases its badges, with a bound on how many of one client's may wait. For a process that borrows, it added the helper that asks the memory server for more and waits as it is told, and a pager's session of `aspis.memory.pager/1` | `aspis-call`, `aspis-rt`, `aspis-interfaces`, `idl-rt` |
| `crates/manager` (`aspis-manager`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | What object managers share (C23; [0079](../decisions/0079-base-discovery-and-enumeration.md), rule 7), in two parts that don't know each other: `registry` answers `aspis.base/1` from what a manager says of an object, and `feed` answers `aspis.collection/1`: pages, the changes feed with its positions and floor, and the readiness eventcounts of the collections that are watched. It keeps no rows: a manager gives it all of a collection's, or from an index only those that one answer can hold. It makes no kernel call | `aspis-call`, `aspis-interfaces`, `aspis-object-id`, `idl-rt` |
| `crates/names` (`aspis-names`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | The name service's logic (C23; [0078](../decisions/0078-the-realm-namespace-and-path-resolution.md)): the forms of names, paths and variant links; the client's path resolver, and a process's namespace over `aspis-session`; a node's directories, in tables of a fixed size, volatile or in a store; and a server of `aspis.directory/1` and `aspis.collection/1` on each directory, and of `aspis.base/1` on the service itself and on each stored directory. A stored directory is one object of pages, in the form of `aspis.directory.record/1`, and a change is one commit. The store is behind a trait, `Backing`: the tests have one over `aspis-store`, and C23b's is a client of `aspis.store/1`. Its features `client` and `server` keep each side out of the other's program, `testing` has the tests' and the fuzz targets' second resolver and store, and the forms and the resolver need none. `programs/name-service` runs the server, over a tree that isn't stored. In a production image nothing uses the client yet | `aspis-manager`, `aspis-session`, `aspis-call`, `aspis-rt`, `aspis-startup-block`, `aspis-interfaces`, `aspis-object-id`, `idl-rt`; `aspis-store` in tests alone |
| `crates/authzen` (`aspis-authzen`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `testing`, which counts the reader's steps for its own tests | ASPIS's AuthZEN profile for an object's manager (C31; [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rules 6 to 8, proposed): four writers of requests into the caller's buffer, and the strict, bounded readers of the answers, whose every refusal means no. It makes no call, and doesn't know `aspis.pdp/1`. Its grammar is `grammars/authzen.abnf` | `idl-rt`, without `rpc`; `aspis-object-id`, without `authority` |
| `crates/object-id` (`aspis-object-id`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `authority` (default) | The object ID type, its 72-character text form and parser, the class registry, the reserved authority and the well-known table, sequence blocks, and, with `authority`, the derivation of node and other authorities ([0070](../decisions/0070-the-object-id-format.md)). It is the only implementation of 0070's rules (rule 11). The IDL runtime and compiler use it without `authority`. | with `authority`, `aspis-crypto`, with only its `sha3` feature, for SHA3-256 ([0069](../decisions/0069-cryptography-libraries.md), rule 2) |
| `crates/entropy` (`aspis-entropy`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `hook`, off by default: the test seed hook of [0076](../decisions/0076-the-entropy-service.md), rule 13; feature `testing`, `std` only: a reference model that keeps every octet it was given, and the fuzz target's script | The entropy service's logic (C21), which `programs/entropy-service` runs: the pool with its two credits, the health tests, the gate, timed reseeds, physical entropy, restores, the persisted seed and `status`; and `Feeder`, the loop of a source. The time, a source's kind and the restore eventcount's count are arguments, so it makes no kernel call. No type that holds a secret has `Debug` | `aspis-crypto` (`sha2`) |
| `crates/random` (`aspis-random`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | The entropy service's client (C21; [0076](../decisions/0076-the-entropy-service.md), rules 5, 8 and 11). `Service` is the interface with limits: it binds, asks again after an answer that was lost, tells "not yet" from "gone", and waits only when told to. `Watch` looks at the generation and the count of restores without a call. `Random` is a process's own generator, whose state is in a memory object that `fork` leaves out. It gives nothing that is older than a restore, nor does it for a long-lived key. `PersistedSeed` hands in the last run's seed | `aspis-crypto` (`sha2`), `aspis-session`, `aspis-rt`, `aspis-interfaces`, `idl-rt` |
| `crates/store` (`aspis-store`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `testing`, `std` only: a fixed key and numbers that repeat, a record of every number given and a scan that finds them on the disk, a simulated disk, reference models, an audit of a volume, hostile volumes, round trips and sample blocks, for the tests and the fuzz targets alone: `cargo xtask lint` fails if a program turns it on | The object store (C22; [its note](object-store.md)): the format's codecs, the encryption of every block and the numbers that name each, the tree, the space map, commits, checkpoints, mount and recovery, what the root records say without the key, and the witness that a restart checks, over a block device given as a trait | `aspis-object-id`, `aspis-crypto` (`aead`, `sha3`), `zeroize` |
| `crates/storage` (`aspis-storage`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; feature `testing`, `std` only: models of the block driver, of the entropy service and of the kernel's memory objects, and a reference model of every object's octets; feature `test-start`, without `std`: random numbers that follow from a value, the volume's key among them, for a test image alone, which `cargo xtask lint` keeps out of every program's manifest | The storage server's logic (C22; [its duties](object-store.md#5-the-storage-servers-duties)): the disk over a session with the driver, the limits of its calls, the start on the page that it is handed, with the volume's key and the next lock, the source of new prefixes for the blocks' numbers, the table of open objects, the pager and its write-back, the handlers of `aspis.store/1`, `aspis.sequence/1` and `aspis.page_error/1`, and what its loop does next. `programs/storage-server` runs it, in test builds so far | `aspis-store`, `aspis-seal` without its default feature, `aspis-gpt`, `aspis-pager`, `aspis-session`, `aspis-call`, `aspis-rt`, `aspis-interfaces`, `aspis-object-id`, `idl-rt`, `zeroize`; `aspis-crypto` (`sha3`) with `test-start` alone |
| `crates/gpt` (`aspis-gpt`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | The GUID Partition Table (C22; [the disk](object-store.md#2-the-disk)): the reader that the storage server finds its partition with, and the writer of `cargo xtask image` | none |
| `crates/seal` (`aspis-seal`) | `#![no_std]`, `#![forbid(unsafe_code)]`; `alloc` only with the default feature `passphrase`, which has all but the lock and the pages; feature `testing`: a cost for each guess that stops nobody, for tests only, which `cargo xtask lint` keeps out of every product manifest; feature `crash` (C85), which turns on `passphrase`: the administrator's key pair for the copies of crashed servers | How a node's keys are sealed under a passphrase (C25), and the lock of its disk ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md); [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 10): the bounds of a stored cost, the keys' derivation, the envelope's two layers and its mark, the volume's lock, the page that the boot stub hands to the storage server and the one that it will hand to the key service, and the prompt's logic over a trait. It knows no encoding of the whole record. Its documentation holds the formats. The boot stub, through `aspis-unlock`, and `aspis-storage` use the lock and its page. **Nothing on a node uses the envelope,** which has no decision record of its own yet | `aspis-crypto` (`argon2`, `sha3`, `aead`, and `sealed` with `crash`) |
| `crates/unlock` (`aspis-unlock`) | `#![no_std]`, `alloc`, `#![forbid(unsafe_code)]` | What the boot stub does about the disk's passphrase ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rules 1 to 4), over traits for the firmware's disks, console and random numbers: which disk has the store, whether anybody is asked and for what, and what goes into the page for the storage server. None of its traits can write to a disk. Tested on the host over model disks | `aspis-gpt`, `aspis-store`, `aspis-seal`, `aspis-crypto` (`argon2`), `initfs` |
| `crates/tree` (`aspis-tree`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`; features `record` and `root`, both default | The authorization tree (C27; [0084](../decisions/0084-the-authorization-trees-format.md), Proposed): paths, keys and hashes; stored nodes and the traits of a store; batches, reads, sweeps and proofs; with `record`, the check of a stored record; with `root`, signed roots and their order. It is the only implementation of the format (rule 13) | `aspis-crypto` (`sha3`, and `composite` with `root`), `aspis-object-id`; with `record`, `aspis-interfaces` and `idl-rt` |
| `crates/authz` (`aspis-authz`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | The authorization service (C30a), without its program: sets of changes and their checks; epochs; its state on the disk, over a trait of the store, the key service, the clock and randomness; the audit log; founding a realm, a new key and CRL; and upkeep | `aspis-tree`, `aspis-crypto` (`sha3`), `aspis-interfaces`, `aspis-x509`, `aspis-object-id`, `idl-rt` |
| `crates/tree-replica` (`aspis-tree-replica`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | A program's own view of the tree (C30a), over a trait of the service it reads from and a clock: `Roots`, whom it trusts, how old the newest root is, and what a node keeps of both for its next start; `Replica`, a copy of the whole tree; and `Certificates`, which answers `aspis-x509`'s question about a peer's certificates with proofs (C29) | `aspis-tree`, `aspis-crypto` (`sha3`), `aspis-interfaces`, `aspis-x509`, `aspis-object-id`, `idl-rt` |
| `crates/time` (`aspis-time`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | The node's clock (C34a; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), Proposed), which `programs/time-service` and `programs/pl031` run: the check of a date; the clock's states, its window and its floor; a time that a person or public servers vouch for; the stored record, and how a thread of its own reads and writes it, over traits of the store and of the node's identity; the store over `aspis.store/1`, and what is between the two threads; the service behind its server, with what it reports; the time hook of test builds, a feature that only they turn on; the PL031's registers, and one reading of them; and the client of `aspis.time/1` | `aspis-interfaces`, `idl-rt`, `aspis-object-id`, `aspis-call`, `aspis-session`, `aspis-rt` |
| `crates/public-cert` (`aspis-public-cert`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]`; feature `test-chains`, for tests and the fuzz target: a description of a chain that is written with a cheap signature | The certificates of public time servers, and the list of those servers with their roots (C34c; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11, Proposed). It checks a chain in full but for its dates, which it gives back. Only `crates/nts`, `crates/network-time` and `cargo xtask time-servers` call it | `aspis-crypto` (with `outside`), `aspis-x509` |
| `crates/nts` (`aspis-nts`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | The time from public servers (C34c; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11, Proposed), without TLS, a network or a program, which come as traits: a TCP client for one connection, name queries, the records of Network Time Security, NTP with its tags, the choice of what three servers agree on, and the rounds. `crates/network-time` gives it all of these. **No program uses it yet** | `aspis-public-cert`, `aspis-crypto` (with `outside`), `aspis-time`, `aspis-interfaces` |
| `crates/network-time` (`aspis-network-time`) | `#![no_std]` with `alloc`, `#![forbid(unsafe_code)]` | All of the program `network-time` but its entry point (C34c; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 11, Proposed): TLS 1.3 to a public time server over rustls, with bounds on what it sends; the loop; the sessions with the IP server, the time service and the entropy service, bound again when one ends; and the log's lines. **It is tested on the host only, and no program holds it yet** | `aspis-tls`, `rustls`, `aspis-nts`, `aspis-public-cert`, `aspis-crypto` (with `outside`), `aspis-time`, `aspis-random`, `aspis-session`, `aspis-interfaces`, `aspis-rt` |
| `crates/crash-copy` (`aspis-crash-copy`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | Encrypted copies of crashed servers' memory (C85; [0098](../decisions/0098-encrypted-copies-of-crashed-servers.md), Proposed): the format, which its documentation holds; the sink that `aspis-core-dump` writes a core file into; the opener; and the 16 places of a disk, with what a start does after a cut. **Nothing on a node uses it** | `aspis-core-dump`, `aspis-crypto` (`sealed`, `sha3`, `aead`), `aspis-interfaces` |
| `tools/crash-copies` | a `std` command-line tool, `#![forbid(unsafe_code)]` | `cargo xtask crash-copies list`, `open` and `erase` (C85), on an image of a disk or on one copy by itself. `open` takes the passphrase, or with `--root-key` the root key's file and its recovery key. A program of its own, since `xtask` builds no cryptography but SHA-3 ([0069](../decisions/0069-cryptography-libraries.md), rule 2) | `aspis-crash-copy`, `aspis-seal` (`crash`), `aspis-gpt`, `aspis-keys` |
| `crates/net` (`aspis-net`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; features `testing`, which uses `alloc`: the seeded model of a link, its oracle and the fuzz targets' script, for tests and targets only; `test-flows`: two more rows of the flow table, for the IP server's test build only; and `time-flows`: two rows for the time from public servers, one of which carries TCP segments (C34c), which no image has yet | A node's IPv6 and UDP (C75; [0089](../decisions/0089-node-networking.md), Proposed): the codec, neighbors, addresses, routes, a DHCPv6 client, the flow table, the settings' parser and the locator. Time and randomness are arguments, and it makes no kernel call. `aspis-ip-server` runs its stack | `aspis-crypto` (`sha3`), `aspis-object-id` |
| `crates/ip-server` (`aspis-ip-server`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]`; features `testing`, for tests only: a look at the stack, and a check of whose each slot is; and `test-flows` and `time-flows`, `aspis-net`'s | The logic of the server that owns the network card (C75; [0089](../decisions/0089-node-networking.md), Proposed, rules 1, 4, 15 and 18), which `programs/ip-server` holds: the client of `aspis.net.link/1`, which checks what the driver says; the server of `aspis.net.udp/1`; and the worker's loop, which draws random octets again after a restore. Memory, bindings, the kept record, random octets and the log are behind a trait, `Machine`, and a turn of the server is an argument | `aspis-net`, `aspis-session`, `aspis-call`, `aspis-interfaces`, `aspis-rt`, `aspis-crypto` (`sha3`), `idl-rt` (`rpc`) |
| `crates/log` (`aspis-log`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | A server's log (C74a; [0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md), Proposed, rules 1 to 3 and 10): the ring, over a trait of 64-bit words that may be shared; the front end, with a macro for each level, `Quoted` and `fixed!`; the page of 16 counters; the reader of both; and the root server's events, as lines that read back. **No program uses it yet** | `aspis-interfaces`, `idl-rt` |
| `crates/log-service` (`aspis-log-service`) | `#![no_std]`, no `alloc`, `#![forbid(unsafe_code)]` | What the log service keeps and hands out (C74a; [0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md), Proposed), over traits of the node and of the storage: the object's form, each writer's place in two halves, when a commit comes, boots and their dates, erasing after 30 days, crash and boot records, who read, `stop`, and `aspis.log/1`'s methods; and the reader of the object's pages, for a tool too. Its state is one value of about 220 KiB. **No program uses it yet** | `aspis-log`, `aspis-interfaces`, `aspis-object-id`, `idl-rt` |

- **Why a hand-written parser.** It builds `no_std`, gives the best diagnostics, adds no dependency churn, and fuzzes well; rustc, fidlc and wit-parser do the same. Parser generators (pest, lalrpop, chumsky, winnow) would put the grammar in two places, and vary in `no_std` support. The normative grammar is `grammars/idl.abnf`. The parser is checked against its vectors, and fuzzed against it ([Differential tests](#differential-tests)).
- **Generated Rust** is produced at build time by `build.rs`, through `crates/idl`, deterministically ([0038](../decisions/0038-reproducible-builds-and-provenance.md)). Generated grammars and locks are committed. `cargo xtask idl` regenerates and checks them.
- **Tests** are golden files and round trips: every Rust encoding matches the ABNF and its constraints, and corrupted encodings are rejected. Each test file is declared in `Cargo.toml` (`autotests = false`). In C07: every generated decoder reads every committed wire vector of every minor, re-encodes the ok ones to the same octets, refuses the rest, and writes the same JSON as `idl::value`; the stubs and dispatchers run over an in-memory loopback; `idlc rust`'s output for the two examples is checked against golden files; the conformance runner runs over every interface and fixture at every minor, with every module that reads it; and the fuzz entry points are replayed over every vector line and mutations ([Fuzz entry points](#fuzz-entry-points)).
- **Toolchain.** Pinned stable Rust 1.100.0, no nightly feature here; MPL-2.0 throughout.

### The IDL grammar

The IDL is a machine-read text format, so its grammar is ABNF ([0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 2; [0031](../decisions/0031-abnf-is-not-a-command-language.md), rule 1). C07 wrote it as `grammars/idl.abnf`, with vectors in `grammars/idl.vectors`, and a `; uses: core, names, object-id` line that preloads the core grammar (for the UTF-8 rules), the names grammar and the object ID text form, `object-id-text` ([0070](../decisions/0070-the-object-id-format.md), rule 2; [Checkers](#checkers)). The file is normative. `crates/idl`'s parser accepts exactly what it accepts with its constraints, and `crates/idl/tests/grammar.rs` checks that on every vector, every IDL file in the repository, every canonical form, and deterministic mutations of them. The block below is the file's rules. Plain `//` comments are whitespace. `///` and `//!` start doc comments, which the grammar keeps apart.

```abnf
; ---- Files ------------------------------------------------------------
idl-file     = s edition [ file-docs ] s *( use-decl s ) interface s
edition      = %s"edition" w "2026" s ";"
use-decl     = %s"use" w interface-ref ".{" s decl-name *( s "," s decl-name ) s "}" s ";"
interface    = [ docs s ] attrs s %s"interface" w label s "{" *( s member ) s "}"

; ---- Members ------------------------------------------------------------
member       = [ docs s ] [ attrs s ] ( const-decl / alias-decl / struct-decl
               / union-decl / enum-decl / error-decl / object-decl / method
               / reserved-method )
const-decl   = %s"const" w member-name s ":" s int-type s "=" s int-lit s ";"
alias-decl   = %s"alias" w decl-name s "=" s type s ";"
struct-decl  = %s"struct" w decl-name s field-block
object-decl  = %s"object" w decl-name s field-block
field-block  = "{" s [ field *( s "," s field ) [ s "," ] ] s "}"
union-decl   = %s"union" w decl-name s "{" s [ arm *( s "," s arm ) [ s "," ] ] s "}"
enum-decl    = ( %s"enum" / %s"flags" ) w decl-name s ":" s uint-type s "{" s
               [ value *( s "," s value ) [ s "," ] ] s "}"
error-decl   = %s"error" w member-name s "=" s int-lit [ s field-block ] s ";"
method       = "@" ordinal w member-name s "(" s [ field *( s "," s field ) [ s "," ] ] s ")"
               [ s "->" s results ] [ w %s"error" s "(" s member-name *( s "," s member-name ) s ")" ] s ";"
               ; "w" before "error": with "s", a result type such as u64 could
               ; run into it, as "u64error(e)"
results      = type [ w stream-type ]
             / "(" s field *( s "," s field ) [ s "," ] s ")" [ s stream-type ]
             / stream-type
stream-type  = %s"stream" "<" s type-ref s ">"
reserved-method = %s"reserved" w "@" ordinal s ";"         ; interface level: methods only

; A field may write its position, "@n", which must equal its position
; (the canonical form writes every one).
field        = [ docs s ] [ attrs s ] [ "@" ordinal w ] member-name s ":" s type
arm          = [ docs s ] [ attrs s ] "@" ordinal w member-name s ":" s type
             / %s"reserved" w "@" ordinal                   ; a retired arm
value        = [ docs s ] [ attrs s ] member-name s "=" s int-lit
             / %s"reserved" w int-lit                       ; a retired value

; ---- Types ----------------------------------------------------------------
type         = base-type [ "?" ]
base-type    = %s"bool" / int-type / %s"f32" / %s"f64" / %s"id" / %s"uuid"
             / ( %s"string" / %s"bytes" ) "<" s bound s ">"
             / ( %s"seq" / %s"array" ) "<" s type s "," s bound s ">"
             / ( %s"cap" / %s"slot" ) "<" s interface-ref *( s "," s cap-qual ) s ">"
             / %s"cap" "<" s %s"session" s ">"              ; a session of an interface named at run time
             / type-ref
int-type     = uint-type / %s"i8" / %s"i16" / %s"i32" / %s"i64"
uint-type    = %s"u8" / %s"u16" / %s"u32" / %s"u64"
cap-qual     = %s"read" / %s"write" / %s"grant" / %s"grant_reply" / %s"immutable"
bound        = int-lit / member-name                        ; a const
type-ref     = decl-name / interface-ref "." decl-name      ; local or imported
decl-name    = member-name                                  ; a declared type's name
               ; constraint: not word bool u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 id uuid string bytes seq array cap slot stream

; ---- Attributes and literals ------------------------------------------
attrs        = "[" s attr *( s "," s attr ) s "]"
attr         = member-name [ "(" s attr-arg *( s "," s attr-arg ) s ")" ]
attr-arg     = version-lit / int-lit / interface-ref / interface-name / member-name / id-lit
version-lit  = number "." number
id-lit       = %s"reserved(" s int-lit s ")" / object-id-text  ; ADR 0070, rules 2 and 5
int-lit      = [ "-" ] ( "0" / %x31-39 *DIGIT ) / %s"0x" 1*( DIGIT / %x61-66 )
ordinal      = "0" / %x31-39 *4DIGIT
               ; constraint: in 1..65535

; ---- Whitespace, comments and doc comments ---------------------------
s            = *( WSP / CR / LF / comment )                 ; optional
w            = 1*( WSP / CR / LF / comment )                ; required
comment      = "//" [ comment-start *doc-char ] LF
               ; a third character "/" or "!" would make a doc comment
comment-start = %x01-09 / %x0B-20 / %x22-2E / %x30-7F / utf8-2 / utf8-3 / utf8-4
docs         = 1*( s "///" *doc-char LF )                   ; the item that follows
file-docs    = 1*( s "//!" *doc-char LF )                   ; the file
doc-char     = %x01-09 / %x0B-7F / utf8-2 / utf8-3 / utf8-4 ; anything but LF and NUL
```

- **Docs are never whitespace.** `comment` can't start with `///` or `//!`, so `s` and `w` never swallow a doc comment. Every place a doc comment may stand is written `[ docs s ]`, which allows the newline and indentation between a doc comment and the attributes or item it documents, as in the eventcount example's `/// ...` then `[refused]`.
- **Built-in type names are reserved.** `decl-name` excludes them, so `u64` as a type is only ever the built-in, and no user type can be named `u64`. `type-ref` uses `decl-name`, which removes the ambiguity between `base-type`'s alternatives.
- **`reserved`** retires a method at interface level (`reserved @n;`), an arm inside a union (`reserved @n`), and a value inside an enum or flags type (`reserved n`).
- **C07 changed the sketch in three places.** A field may write its position, `@n`, which must equal it, so the canonical form is itself a valid file. A method's `error(...)` follows `w`, not `s`: with `s`, a result type such as `u64` could run into it, as `u64error(e)`. And `s`, not `w`, may stand between a results list's `)` and `stream<...>`.
- **The checker adds what the grammar doesn't say** (`idl::check`, C07):
  - method ordinals of 1 to 65,279 ([Method numbers](#method-numbers)), and every number unique, retired ones included: methods, arms, values and error codes. Enum and flag values fit the width, a flag's value is one bit, an enum is `u8` to `u32`, error codes are 1 to 65,535, and constants fit their type;
  - the source limit, for the file and for its canonical form at its version, the longest of its minors' ([Types](#types), Limits);
  - the header: `id(...)`, `object_id(...)` and `version(...)` are required, `version(M.m)`'s m is at most 1,023, the label after `interface` equals the last label of `id(...)`, and the same for `object` and `type(...)`;
  - every name unique in its scope (types and imported names; constants; errors; methods; each struct's fields, union's arms and enum's values), and no two names whose generated Rust names collide, such as `foo_1` and `foo1`, which both give `Foo1`;
  - the attribute table: each attribute only where it may stand, once, with its arguments' shape, and `[nonzero]` only on an integer type;
  - `since` and `deprecated` within the file's major and version, a `since` never before its container's, fields in `since` order, a newer field optional and holding no capability, nothing newer inside a closed type, `deprecated` not before `since`, nothing used before it exists, and a stream method's `after: u64?` and item type as old as the method;
  - references that resolve to types, bounds of 1 to 2^32 - 1 (arrays 1 to 65,535), no type that contains itself, no optional alias target, no object type as a field's type, a value in every closed enum and an arm in every closed union, and every `use` line's names declared by the interface at its minor;
  - the rules of [Open and closed types](#open-and-closed-types), [Capability types](#capability-types), [Server streams in the IDL](#server-streams-in-the-idl) and the limits under [Types](#types), against each method's worst case, and an error's detail within [the error envelope](#the-error-envelope)'s bound;
  - every declared action group with a method, and `error(...)` lists that name the interface's own errors, each once.

## The fuzzing gate

[0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md) settles the fuzzing and differential-testing gate. C71 builds it, and each parser's chunk brings its own targets.

### What the gate covers

- **A parser at a trust boundary isn't done until it passes the gate** ([The gate for each target](#the-gate-for-each-target)). Its input comes from another principal, the network, removable media, the boot command line, or a publisher through the catalog. Its chunk brings its own targets ([build plan](build-plan.md), C71).
- **Fuzzing runs on the pinned stable toolchain only**: Rust 1.100.0 ([0035](../decisions/0035-toolchain-image-linkage-and-esp-layout.md), rule 1). There are no sanitizers, so **every ASPIS crate that parses input from across a trust boundary is `#![forbid(unsafe_code)]`**, as `crates/initfs` already is. That includes every IDL-generated interface crate. A third-party parser is fuzzed through ASPIS's wrapper, and its `unsafe` code is read ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 2). The `unsafe` glue that reaches the kernel interface library's entry table lives in `aspis-rt`, and parses nothing ([Back ends](#back-ends)). The oracle is panics, Rust's overflow checks and debug assertions.
- **Differential tests** check decoders against their grammars, the two ABNF checkers against each other, and ASPIS's PDP against Cedar's own engine.
- **Model checking** is TLA+ with TLC, for the kernel's concurrent protocols (C12, C14 and C15), leases and catalog sequence numbers.
- **A nightly in-QEMU fuzzer of the kernel's call surface**, generated from the kernel interfaces' IDL, runs once that IDL and the kernel interface library exist (C07 and C17a). C71 built it, as the nightly job `kernel-calls` and the command `cargo xtask fuzz kernel` ([The kernel-call fuzzer](#the-kernel-call-fuzzer)). It doesn't block per-change CI.
- **Partition fault injection** between QEMU instances comes from C40, through an unprivileged host-side switch.
- **Disclosure.** Fuzzing runs in public CI until ASPIS's first release. After it, nightly crash artifacts have short retention and go into a private advisory, and long campaigns run on a private fork or runner ([Triage and disclosure](#triage-and-disclosure)).

### Engine and tools

| Tool | Version | License | Use |
|---|---|---|---|
| cargo-fuzz | 0.13.2, installed by `cargo xtask fuzz install` with `cargo install --locked` | MIT OR Apache-2.0 | The driver, always with `--sanitizer none` (`-s none`), which adds only stable `-C` flags and `--cfg fuzzing`. Used for `build` only ([Layout](#layout)). |
| libfuzzer-sys | 0.4.13, in `fuzz/Cargo.lock` | (MIT OR Apache-2.0) AND NCSA (the bundled LLVM libFuzzer) | The engine. NCSA is a BSD-style permissive license. |
| cargo-deny | 0.20.2, the newest release at least two weeks old, installed as cargo-fuzz is | MIT OR Apache-2.0 | Checks the licenses and sources of `fuzz/Cargo.lock`, with `fuzz/deny.toml` |
| arbitrary | 1.5.x | MIT OR Apache-2.0 | Structure-aware inputs, inside `fuzz/` only. Nothing uses it: the PDP differential (C32) has a seeded generator of its own, and the IDL's generator needs no wrapper: `idl-generated` feeds it libFuzzer's bytes directly ([The harness](#the-harness)). |
| afl.rs | 0.18.x | Apache-2.0 | Not used: libFuzzer passed C71's check ([L35](#l35-fuzzing-on-stable-rust)). It stays the fallback if a later toolchain breaks libFuzzer. |
| libcrux (`libcrux-sha2`, `libcrux-sha3`, `libcrux-hmac`, `libcrux-hkdf`, `libcrux-chacha20poly1305`, `libcrux-aes`, `libcrux-curve25519`, `libcrux-ed25519`, `libcrux-ml-kem`, `libcrux-ml-dsa`, `libcrux-rsa`) | The set of 2026-11-19, pinned exactly in `fuzz/gate/Cargo.toml`: `libcrux-sha2` =0.0.10, `-sha3` =0.0.12, `-hmac` =0.0.10, `-hkdf` =0.0.10, `-chacha20poly1305` =0.0.11, `-aes` =0.0.11 with `acvp`, `-curve25519` =0.0.10, `-ed25519` =0.0.11, `-rsa` =0.0.10, and `-ml-kem` =0.0.12 and `-ml-dsa` =0.0.12 without default features (only `mlkem768` and `mldsa65`) | Apache-2.0 | The differential oracle for `aspis-crypto`, `crypto-differential`'s, inside `fuzz/` only ([0069](../decisions/0069-cryptography-libraries.md), rule 8; [Differential tests](#differential-tests)). The family's internal crates come with it (`libcrux-hacl-rs`, `-macros`, `-traits`, `-secrets`, `-intrinsics`, `-platform`, `-poly1305`), and `fuzz build` refuses a product lock that names any of the 18, as it refuses the engine. libcrux's build scripts turn on its `simd128` backends on every aarch64 build and `simd256` on every x86_64 build, and its AES-GCM, ML-KEM, ML-DSA and SHA-3 then pick NEON, AES-NI or AVX2 at run time. The repository's `.cargo/config.toml` sets `LIBCRUX_DISABLE_SIMD128` and `LIBCRUX_DISABLE_SIMD256` for every cargo run started in the repository, as every fuzz build is, so the oracle is libcrux's portable code on every machine, and a finding replays the same on any host. `fuzz_gate::crypto_oracle` refuses to build without them. The `=` pins are needed because the family pins its own crates to each other, and `acvp` is unstable API. The set is younger than two weeks, which `fuzz/Cargo.toml`'s rule asks of the tools, not of dependencies: it is the only set whose `libcrux-aes` has `acvp`. The project owner accepted this exception on 2026-11-27. `libcrux-rsa` joined on 2026-12-19, for the composite's RSA half, at 0.0.10: that version's own pins match the set's, and 0.0.11's don't. |
| object | =0.41.0, pinned exactly in `fuzz/gate/Cargo.toml`, with only its `read_core`, `elf`, `std` and `unaligned` features | Apache-2.0 OR MIT | `elf-load-plan`'s second oracle (C17b), inside `fuzz/` only: its low-level ELF types and readers, never `ElfFile::parse` or the section headers, which `aspis-elf` ignores ([Trust-boundary parsers](#trust-boundary-parsers)) |
| rust-argon2 | =3.0.0, pinned exactly in `fuzz/gate/Cargo.toml`, without default features | MIT OR Apache-2.0 | A second Argon2id beside `aspis-crypto`'s ([0069](../decisions/0069-cryptography-libraries.md), rule 8), a dev-dependency of `fuzz/gate`'s tests alone: libcrux has none. It brings `blake2b_simd` (MIT) and `constant_time_eq` (CC0-1.0 OR MIT-0 OR Apache-2.0), so `fuzz/deny.toml` needs no new license, and `fuzz build` refuses a product lock that names any of the three (`fuzz_gate::harness::ARGON2_ORACLE_CRATES`) |
| certval | =0.2.0-rc.6, pinned exactly in `fuzz/x509-oracle/Cargo.toml`, without default features, with `pqc` and `rsa` | Apache-2.0 OR MIT | The differential oracle for `aspis-x509`'s path validator (C28), inside `fuzz/` only: a second RFC 5280 validator that knows the composite ([0083](../decisions/0083-the-certificate-profile-and-its-library.md), rule 12, Proposed; [Differential tests](#differential-tests)). It is a dev-dependency of a package of its own, `x509-oracle`, which `cargo xtask test` runs in a command of its own, because it turns on features (`hazmat`, `ber`, `pkcs8`) of crates that `fuzz-gate`'s tests check as ASPIS ships them. It brings `p256`, `p384` and `p521`, which [0069](../decisions/0069-cryptography-libraries.md) keeps out of the product, and `fuzz build` refuses a product lock that names `certval`. It shares `x509-cert`, `der`, `ml-dsa` and `rsa` with ASPIS, so it checks the validator's rules, not those crates |
| cedar-policy | =4.16.0, pinned exactly in `std-programs/Cargo.toml` and `fuzz/cedar/Cargo.toml`, without default features | Apache-2.0 | **The policy engine, linked into the policy decision point** (C26a; [0090](../decisions/0090-a-small-std-for-the-policy-engine.md), proposed), in the workspace `std-programs/`. And, unmodified too, the oracle of the generated Cedar schemas (C31; [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 12, proposed), a dependency of `fuzz/cedar`'s tests alone. Two more exact pins there hold Cedar's own dependencies to the versions that ship, `serde_json` 1.0.157 and `unicode-normalization` 0.1.26, and a test compares the lock files. `fuzz build` refuses the product's first lock file, `Cargo.lock`, if it names any of Cedar's three crates. Never turn on its partial evaluation, permissive or partial validation, or entity manifests, which 4.16.0 deprecates. C32's differential uses the same pin ([The PDP against Cedar](#the-pdp-against-cedar)). |
| serde_json | =1.0.157, pinned exactly in `std-programs/Cargo.toml`, `fuzz/gate/Cargo.toml` and `fuzz/cedar/Cargo.toml` | MIT OR Apache-2.0 | Cedar's own, so linked into the policy decision point, always with its feature `std`: without it, its maps have a hash that whoever writes a request can make collide (C26a). And the oracle of `authzen-answer` (C31) and `authzen-request` (C32), inside `fuzz/`: an independent parser under a model of the profile's rules. Below 1.0.157 it has three published flaws |
| smoltcp, with managed | smoltcp =0.14.0, pinned exactly in `fuzz/gate/Cargo.toml`, without default features, with `medium-ethernet`, `medium-ip`, `proto-ipv6` and `socket-tcp`; managed is the one it needs | 0BSD | The differential oracle for `aspis-net`'s codec (C75), `net-frame`'s, inside `fuzz/` only: smoltcp's `wire` module, a codec by other people ([0089](../decisions/0089-node-networking.md), rule 2, Proposed; [Differential tests](#differential-tests)). And its TCP is the server at the other end of `aspis-nts`' client, in `tcp-client` and in `fuzz/gate/tests/tcp.rs` (C34c). It is the TCP of the time servers in `fuzz/nts-peer` too. The rest of smoltcp isn't used. `fuzz build` refuses a product lock that names either (`fuzz_gate::harness::NET_ORACLE_CRATES`) |
| TLA+ tools (TLC) | v1.7.4, the newest release that isn't a prerelease (v1.8.0 is still a prerelease, last built 2026-11-26) | MIT | Model checking ([Model checking](#model-checking)) |
| Apalache | 0.63.x | Apache-2.0 | Optional, for inductive invariants |
| Java 21 (LTS), a JRE | whatever patch release the runner has (C12) | GPL-2.0-only WITH Classpath-exception-2.0 | Runs TLC and Apalache. CI uses the Temurin 21 that the `ubuntu-24.04-arm` runner image preinstalls, found through its `JAVA_HOME_21_*` variable (mislabeled `JAVA_HOME_21_X64` on that image), else Ubuntu's own `openjdk-21-jre-headless` package. There is no setup action. TLC's results don't depend on the JVM's patch release; the jar itself is pinned by SHA-256. |

- **CI-only tools and ADR 0008, rule 4.** [0008](../decisions/0008-mpl-2.0-license.md), rule 4 governs ASPIS's dependencies: what is linked into ASPIS code, or ships in its images. A tool that only runs in CI, is never linked into ASPIS code and never ships is outside it. That reading covers libFuzzer's NCSA license and the JRE's GPL-2.0 with the Classpath exception alike. `fuzz/`'s cargo-deny configuration, and the model-checking jobs' configurations, name each one explicitly.
- **Not used:**
  - honggfuzz-rs, which links GPL libbfd on Linux;
  - a nightly toolchain for sanitizers. When ASan and LSan stabilize (rust-lang/rust#123617), they come on stable with no rule change;
  - OSS-Fuzz and ClusterFuzzLite, which need an unpinned nightly. Revisit after the first release ([L40](#l40-kernel-coverage-kani-and-oss-fuzz));
  - Cedar's Lean engine, since Cedar's own differential testing covers the engine;
  - Jepsen (JVM, Clojure, EPL).
- **libFuzzer works on the pinned toolchain** (C71, 2026-11-26; [L35](#l35-fuzzing-on-stable-rust)). What ran where, on Rust 1.100.0:
  - on aarch64 macOS (Apple clang 21): every target, built, replayed and fuzzed for its campaign, in-process and in fork mode, with coverage feedback growing the corpus and an overflow panicking as a crash with its input saved;
  - on aarch64 Ubuntu 24.04 (g++ 13.3, the CI runner's image family), in a container: a probe workspace built and fuzzed a kernel-argument target with coverage feedback for 15 s, and the real workspace's `cargo xtask fuzz build` (with the oracle probe) and `replay` passed on its first 6 targets. Fork mode wasn't run on Linux. CI's first run of the `fuzz` job on `ubuntu-24.04-arm` completes the Linux proof.
- **cargo-fuzz's flags.** With `-s none`, cargo-fuzz passes only stable flags: `-Cpasses=sancov-module`, the `-sanitizer-coverage-*` LLVM options (inline 8-bit counters, the PC table, compare tracing, and the stack depth on Linux), `--cfg fuzzing` and `-Ccodegen-units=1`, in a `--release` build for the host. It adds `-Cdebug-assertions` only without `-O`; `fuzz/Cargo.toml`'s release profile sets debug assertions and overflow checks anyway, and `cargo xtask fuzz build` never passes `-O`. libfuzzer-sys builds libFuzzer's C++17 with the system C++ compiler, so fuzzing needs one. `cargo xtask fuzz build` sets `RUSTFLAGS` itself, never inheriting the caller's, to the cfgs that make RustCrypto's and dalek's crates use the backends `aarch64-unknown-none` builds (`fuzz_gate::harness::CRYPTO_SHIPPED_BACKENDS`). That target can't detect CPU features at run time, so `no_std` user space, built for it, runs SHA-2, SHA-3, AES, POLYVAL and Poly1305 in software and curve25519-dalek's `serial` backend; a host build would run the CPU's SHA, AES, PMULL or AVX2 code instead. (The kernel runs no cryptography: [0069](../decisions/0069-cryptography-libraries.md), rule 2.) ChaCha20 picks NEON at compile time on any aarch64 target, `aarch64-unknown-none` included, so it is left to choose. These are xtask's `CRYPTO_SOFT_BACKENDS`, which `aspis-crypto`'s known answers also run under, less ChaCha20's (`fuzz/gate/tests/targets.rs` checks it). So on an aarch64 host, as CI's `ubuntu-24.04-arm` runners and the project's Macs are, the `crypto-` targets fuzz the code that ships. On an x86_64 host, ChaCha20 detects the CPU at run time and runs its AVX2 or SSE2 backend, which ASPIS never ships, so only an aarch64 host fuzzes the shipped ChaCha20. Every per-change and nightly fuzz job runs on aarch64. cargo-fuzz puts its own flags before these, and the coverage build adds them too. The harness's own host build, which `fuzz kinds` and the fuzz workspace's tests run in, keeps the host's backends: it classifies outcomes, and the fuzz binary is what `replay`, `smoke`, `run` and the nightly run.
- **libcrux-aes's `acvp` feature, in `fuzz/` only** (C71's C08 follow-up; accepted by the project owner on 2026-11-27). The AES header-protection masks (differential primitives 22 and 23) are compared with libcrux's AES block function, which only `acvp` makes public. It is accepted because:
  - it only makes one module public: `#[cfg(feature = "acvp")] pub mod acvp;` is its only use in the crate's source, it has no dependencies (`acvp = []`), no code path branches on it, and its functions run the same key expansion and block cipher as libcrux's AES-GCM;
  - it adds no `unsafe`: the crate is `#![deny(unsafe_code)]`, and `acvp`'s module has none. The crate's only `unsafe`, the x86 trampolines behind `simd256`, isn't built, since the fuzz workspace turns `simd256` off (the libcrux row, above);
  - feature unification stays inside `fuzz/`: the fuzz lock never reaches the product lock, the images or the SBOM ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 3), and nothing else in the fuzz graph uses `libcrux-aes`;
  - there is no other public AES block function in libcrux: the GCM keystream gives AES of N ‖ 2 only for 12-octet nonces, never an arbitrary 16-octet sample, and the CTR module is private;
  - with it, [0069](../decisions/0069-cryptography-libraries.md), rule 8 holds as written: the fuzz workspace compares AES-128-GCM and the AES masks.

  The cost: the module is marked "Internal API exposed for ACVP testing only", so it may change in any 0.0.x release. Hence the exact pins. The masks call the portable block function by name, and with the SIMD backends off, AES-GCM is libcrux's portable AES too. If a later set drops `acvp`, the oracle no longer builds, and `aes128_ecb` and `aes256_ecb` would move to `fuzz_gate::crypto_oracle::NOT_COMPARED`. `fuzz/gate/tests/crypto.rs` asserts that `NOT_COMPARED` is empty, so it fails until that list, that assertion and these docs are changed together.
- **cargo-deny on the oracle's graph.** `fuzz/deny.toml` lists the targets the fuzz workspace builds for (aarch64 Linux and macOS, and x86_64 Linux): libcrux names crates under custom cfgs that cargo never builds (`hax-lib`, `crabgrind` and others), and without a target list cargo-deny would count them. Libcrux's graph brings Unicode-3.0 through `unicode-ident`: Unicode's data tables in the proc-macro stacks that `libcrux-macros` brings and, on x86_64, `curve25519-dalek-derive` (aspis-crypto's ed25519 and x25519 families, through `curve25519-dalek`'s SIMD backend). A proc macro runs only at build time and never ships. The license is on [0008](../decisions/0008-mpl-2.0-license.md), rule 4's list since 2026-12-22, by the project owner's decision, so it needs no exception. Since C28 the file also sets `include-dev = true`: cargo-deny leaves out what only a dev-dependency brings, which is all of certval. It reads 33 of the 34 crates that came with certval, and the last, `crunchy` (MIT), is built on none of the listed platforms. The product's lock file has the same `unicode-ident` 1.0.27, and `deny.toml` in the repository's root, which checks it (C29), has the same list.
- **cargo-deny on Cedar's graph** (C31). `fuzz/deny.toml` has `include-dev = true`, because cargo-deny otherwise leaves out what only tests use, and Cedar is that. One exception comes with Cedar, for one version of one crate that runs only while Cedar's own build does: `ar_archive_writer` 0.5.5, under Apache-2.0 with the LLVM exception, which `psm` brings. It isn't linked into a test and doesn't ship. It is Claude's default, and the project owner hasn't been asked about it. `foldhash` 0.1.5, which `lalrpop` brings, is under Zlib alone, which is on the list ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 12, proposed).
- **cargo-deny on smoltcp's graph** (C75). `smoltcp` and `managed`, which only the fuzz workspace has, are under 0BSD, which is on the list too ([0089](../decisions/0089-node-networking.md), Proposed).
- **Fuzz-only hooks** in a crate sit behind `cfg(fuzzing)`, never a Cargo feature ([0036](../decisions/0036-qemu-configuration-and-test-builds.md), rule 6). The fuzz workspace's `check-cfg` declares `fuzzing`. No product crate has such a hook yet, so the product workspace's `check-cfg` adds `fuzzing` beside `aspis_test_build` only when one does. An entry function that changes no behavior, such as C07's ([Fuzz entry points](#fuzz-entry-points)), isn't a hook: it is a plain public function, which tests call too.

### Layout

- **`fuzz/` is a separate Cargo workspace**, with its own `Cargo.lock`. The root workspace has `exclude = ["fuzz"]`. Fuzz dependencies never enter the product lock file, the images or the CycloneDX SBOM ([0038](../decisions/0038-reproducible-builds-and-provenance.md)).
- **Files:**
  - `fuzz/fuzz_targets/<target>.rs`, one `[[bin]]` each in `fuzz/Cargo.toml`;
  - `fuzz/gate/` (crate `fuzz-gate`): the entry functions and oracles, the target table, the seed generators, the dictionaries, the grammar generator, and the harness that `cargo xtask fuzz` runs ([The harness](#the-harness));
  - `fuzz/alloc/` (crate `fuzz-alloc`): the memory bound ([The harness](#the-harness));
  - `fuzz/cedar/` (crate `fuzz-cedar`): the tests that hold the generated Cedar schemas to Cedar itself (C31; [Differential tests](#differential-tests)). It is a crate of its own so that Cedar isn't built into every target;
  - `fuzz/seeds/<target>/`: small, hand-made, committed;
  - `fuzz/regressions/<target>/<name>`: minimized findings, committed: crash inputs, and inputs a checker wrongly accepted;
  - `fuzz/differential/`: minimized disagreements between the two ABNF checkers, with RFC-correct tags. It exists once a finding needs it.
  - Names are lowercase letters, digits, hyphens and dots, with no spaces, and tools list them with `git ls-files`.
- **Seeds from vectors.** Seeds are also generated from every line of the target's vector files, so vectors and seeds can't drift: its `grammars/*.vectors`, or for `idl-decode` the generated wire vectors under `interfaces/` and the compiler's fixtures ([The harness](#the-harness), Seeds). `fuzz-gate` embeds the vector files, makes the seeds in code, and `cargo xtask fuzz build` writes them to `build/fuzz/seeds/<target>/`.
- **The growing corpus is never committed, and never in iCloud.** Locally it is `build/fuzz/corpus/<target>` (`build` is a `.nosync` symlink); in CI it is an Actions cache. Everything else that grows is under `build/fuzz/` too: the fuzz and coverage builds, the seeds and regressions libFuzzer reads, findings, dictionaries, logs, run records, coverage reports and the differential's cases. cargo-fuzz is used for `build` only: `cargo fuzz run`, `tmin` and `coverage` write under `fuzz/`, with no flag to move them, so `cargo xtask fuzz` runs the libFuzzer binaries itself.
- **Target metadata** is Rust, the table `fuzz_gate::TARGETS`: the chunk, the ADR, the paths that select the target per change, the paths that also select it without counting in its coverage, `max_len`, the timeout, the memory bound, the RSS limit, the grammar and rule it must agree with, the entry function, the error kinds, the seed generator and the dictionary. The harness and the replay test both need it, and the compiler checks it. It adds no text format that would need ABNF, and the product workspace needs no TOML parser to read it.
- **Commands:** `cargo xtask fuzz list | install | build | replay | measure | kinds | run <target> [--time s] [--jobs n] [--seed s] | smoke | tmin | differential | report | coverage | nightly`. Each forwards to the harness binary in `fuzz/gate` ([fuzz/README.md](../../fuzz/README.md)), but `cargo xtask fuzz kernel`, which xtask runs itself, since it boots QEMU ([The kernel-call fuzzer](#the-kernel-call-fuzzer)).
- **Dictionaries.** `cargo xtask fuzz-dict` writes a libFuzzer dictionary per grammar, `build/fuzz/dict/<grammar>.dict`, from its literals (`abnf::dict`), with big-endian "interesting" integers: 0, 1, and each width's largest value and signed boundaries. Little-endian formats (initfs, the boot information) keep little-endian values. It covers `grammars/` and every generated grammar, named by its path (`aspis.catalog.v1.1.dict`). Literals over libFuzzer's 64 octets are left out. Nothing is committed (C07; C06 deferred it). C71's targets also get dictionaries of their own, from `fuzz_gate`'s tables; switching their literal half to `abnf::dict` is left for a later follow-up.

### The harness

C71 built the harness (2026-11-26). This section records its mechanism where the sections around it leave one open. [fuzz/README.md](../../fuzz/README.md) is the runbook.

- **The packages in `fuzz/`.**
  - `aspis-fuzz` (`fuzz/Cargo.toml`) holds the target binaries, each a line or two. They are listed as `[[bin]]`s, not discovered, so an iCloud conflict copy is never built.
  - `fuzz-gate` (`fuzz/gate`) holds everything else: the entry functions, the oracles, `TARGETS`, the seed generators, the dictionaries, the grammar generator, and the harness binary that `cargo xtask fuzz` forwards to. It is `std`, host-only and `#![forbid(unsafe_code)]`, and depends on `crates/abnf`, `crates/kargs`, C07's `idl`, `idl-rt`, `aspis-interfaces` and `idl-fixtures`, C08's `aspis-crypto` with its `quic` feature, C09's `aspis-object-id` without its default `authority` feature, which `aspis-x509` and `aspis-tree` turn on, C18's `aspis-call` and C22's `aspis-store`, each with its `testing` feature, C22's `aspis-gpt`, C28's `aspis-x509` with its `testing` feature, C27's `aspis-tree`, C31's `aspis-authzen`, C75's `aspis-net` with its features `testing` and `time-flows`, C85's `aspis-crash-copy` with C70's `aspis-core-dump`, and C74a's `aspis-log` and `aspis-log-service`, by path, and on libcrux, `serde_json` and `smoltcp`, three oracles ([Engine and tools](#engine-and-tools)). It embeds the repository's grammars and vectors, `crates/abnf/tests/data/vocabulary.*` among them, the IDL files of both interface roots (`interfaces/` and `crates/idl/tests/data/interfaces/`) with each minor's wire grammar and vectors, and the JSON vector files of `crates/crypto/tests/data/` (read with aspis-crypto's own test reader, included by path), so nothing reads files at fuzz time; tests check the lists against `git ls-files`. Its tests also parse `aspis-core-dump`'s golden cores and generated ones with the `object` crate that `elf-load-plan`'s oracle uses, a second parser for the core writer. It doesn't depend on libfuzzer-sys, so `cargo xtask test` builds and runs its tests without libFuzzer's C++: that is [0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 7's replay.
  - `fuzz-alloc` (`fuzz/alloc`) is the memory bound (below).
  - `fuzz-cedar` (`fuzz/cedar`) has no target. Its library gives the sets of interfaces and their schema texts, and its tests, which `cargo xtask test --host` runs, load them with Cedar (C31).
  - `x509-oracle` (`fuzz/x509-oracle`, C28) is one test and no target: the differential of `aspis-x509` against certval ([Engine and tools](#engine-and-tools)). Never build it in one command with `fuzz-gate`, whose crates would get certval's features.
  - `quinn-oracle` (`fuzz/quinn-oracle`, C29) has no target: `aspis-quic` against the published quinn-proto.
  - `nts-peer` (`fuzz/nts-peer`, C34c) has no target: public time servers for tests, and the whole client for them over a modeled link. It turns on `aspis-crypto`'s `outside`, so it has a command of its own too.
  - The product workspace gains nothing: `xtask` forwards with `cargo run --manifest-path fuzz/Cargo.toml`, and the product `Cargo.lock` doesn't change. `cargo xtask lint` runs rustfmt and clippy on the fuzz workspace too.
- **The oracle doesn't depend on cargo-fuzz's defaults.** The fuzz workspace's release profile sets `debug-assertions` and `overflow-checks`, and `build` never passes `-O`. A probe binary, `oracle-probe`, isn't a target: every `build` runs it, and it must crash on an overflow, on a failed `debug_assert!` and on an allocation over its bound.
- **The memory bound.** libFuzzer's `-malloc_limit_mb` needs malloc hooks that only a sanitizer runtime installs, so under `-s none` it does nothing. `-rss_limit_mb` only polls peak RSS once a second, and blames whichever input is running. So each target declares `fuzz_alloc::Bounded` as its `#[global_allocator]`, with its limit. A single request over the limit, or live bytes over it, writes one line to stderr and aborts, and libFuzzer saves the input that allocated as a crash. `-rss_limit_mb` stays as a backstop. `fuzz-alloc` is harness code, not a parser, so its `unsafe impl GlobalAlloc`, which only forwards to the system allocator, keeps [0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 2. `cargo xtask fuzz measure` reads each input's peak from it.
- **Every run passes `-max_len`.** Without it, libFuzzer caps inputs at 1 MiB, and would replay a longer seed truncated. `build` fails on a seed or regression longer than its target's `max_len`.
- **libFuzzer reads only `build/fuzz/`.** `build` copies the committed seeds and regressions that `git ls-files` lists into `build/fuzz/seeds/<target>/` and `build/fuzz/regressions/<target>/`, beside the generated seeds. So libFuzzer never reads an iCloud conflict copy.

The targets:

| Target | Parser (chunk) | Input | Properties beyond no panic, determinism and every accessor | `max_len` | Timeout | Memory | Kinds |
|---|---|---|---|---|---|---|---|
| `abnf-grammar` | The ABNF text parser and loader (C06) | Grammar text, loaded as Auto twice, as Strict, and as Core when it is at most 64 KiB, with a resolver offering the repository's grammars and a synthetic `; uses:` chain | Strict loads imply Auto loads, with equal literals; where Auto loads, Strict fails only on prose, and where both fail, Strict fails as Auto does or on prose; the accessors of the first 16 rules agree between loads; matches of the first 4 rules against up to 4 of the grammar's own literals, then RFC 5234's, and the empty string, where a constrained match implies a context-free one | 1 MiB + 1 KiB | 2 s | 128 MiB, RSS 2048 MB | 26 |
| `abnf-match` | The matcher (C06) | `<grammar>/<rule>`, a caps octet, then the octets, against the repository's grammars, the vocabulary's and five budget fixtures | A constrained match implies a context-free one; over-long input is refused both ways; repeated calls agree, on inputs up to 1 KiB | 64 KiB + 1 KiB + 64 | 2 s | 64 MiB | 6 |
| `abnf-vectors` | The vector-file reader and checker (C06) | A vector file, checked twice against the first grammar that defines its `# rule:` | The report's counts add up, its results match its counts, and at most one `Exhausted` comes last | 1 MiB | 2 s | 64 MiB | 12 |
| `abnf-constraint` | The constraint vocabulary's reader (C06) | One line | Agreement with `constraint` and `constraint-comment` in `grammars/constraint.abnf`, on every line up to 65 KiB; the text form round-trips both ways | 1 MiB | 1 s | 64 MiB | 22 |
| `abnf-generated` | The loader and matcher, on valid grammars (C06) | Bytes that drive the grammar generator | The grammar loads; every derived input matches; no input is refused as too long; with no constraints, constrained and context-free matches agree where both answer; every literal is in `literals()` | 16 KiB | 1 s | 64 MiB | 2 |
| `kargs-parse` | `kargs::parse`, `unescape` and `lookup` (C04, C05) | A command line, and hand-built `Value`s from it | Agreement with `kernel-args` in `grammars/kernel-args.abnf`; arguments are the line's own subslices, in order; an error comes once and last; a canonical rendering re-parses to the same arguments and is a fixed point; `lookup` finds exactly the equal keys, for each key, its prefixes at a `.`, the key one character longer, and the keys the kernel and stub look up | 4096 + 1 KiB | 1 s | 64 MiB | 13 |
| `kargs-grub` | The stub's conversion of GRUB's line (C05) | GRUB's command line | With the stub's buffers and filter, no `TooLong`; GRUB 2.14's `grub_create_loader_cmdline` encoding, then the stub's conversion, gives back the same arguments | 1 MiB | 1 s | 64 MiB | 4 |
| `idl-names` | The parsers of `interface-ref`, `action-ref` and `error-ref`, and their predicates (C06, C07) | A reference | C07's entry: an accepted reference renders back. Agreement with `interface-ref`, `action-ref`, `error-ref`, `name`, `label`, `member-name` and `number` in `grammars/names.abnf` | 326 + 1 KiB | 1 s | 64 MiB | 8 |
| `idl-front-end` | The IDL front end, projection, canonical form and compatibility checker (C07) | An IDL file, with `use` lines served from the embedded interfaces | C07's entry: each visited minor's canonical form parses back, checks under the file's limits, gives itself and projects to itself, and the doc model, hash and step check run. The syntax pass and the whole checker are deterministic: the same diagnostics, or the same canonical form and lock hash. Agreement with `idl-file` in `grammars/idl.abnf`, on files up to 65 KiB that the parser gives a verdict on | 1 MiB + 1 KiB | 10 s | 192 MiB, RSS 2048 MB | 17 |
| `idl-decode` | The generic decoding runtime, through every generated module with rules (`idl_repo::MODULES`): aspis.rpc (the bootstrap protocol), aspis.catalog at both minors, the `[kernel]` interfaces (C17a, C20a and C72; the 14 with word codec arms also have their own `idl-kernel-` row, and `aspis.kernel.its_device` has no rules), the `[local]` interfaces the kernel sends, read tolerantly (aspis.kernel.fault and aspis.kernel.pager, C15; aspis.kernel.memory_request, C16), aspis.bind, aspis.bind.grants and aspis.manager (C18), aspis.boot.manifest (C19), aspis.lifecycle and aspis.root (C72), aspis.tree.record (C27), aspis.pdp (C31), aspis.time, aspis.time.control and aspis.time.date (C34a), aspis.keys, aspis.keys.manage, aspis.keys.record and aspis.store.genesis (C25), aspis.net.udp (C75), aspis.ceremony.record and aspis.keys.root (C35), aspis.crash.record (C85), aspis.log (C74a), aspis.rpc.node and aspis.rpc.peers (C29), aspis.ca and aspis.identity (C36), and the compiler's fixtures (C07). A fixture shadowed by a real interface of the same name and major, now the `aspis.kernel.pager` fixture, is left to the compiler's own tests (`idl_repo::SHADOWED`) | A module's interface reference with its own minor, and LF; then C07's input: rule, reading minor and capability count octets, and a body, spilled or not, up to 16 KiB | C07's entry: an accepted message re-encodes to itself, and its JSON renders. For a rule the reading minor has, the differential against the minor's wire grammar (none for a `[kernel]` interface) and the dynamic codec, deterministic, with a verdict from the grammar on every input but a boot manifest over 1 KiB and a message of `aspis.log` over 4 KiB; and the value check: the binding's JSON equals the dynamic codec's. For a rule the reading minor lacks, only no panic and the re-encoding, since no grammar rule exists at that minor | 268 + 3 + 16 KiB | 8 s | 64 MiB | 7 |
| `idl-generated` | The generated decoders and the dynamic codec, on valid messages (C07) | The same frame; then a reading minor, a big-endian top-level body index, and the generator's choices | The generator is deterministic. `decode(encode(x)) == x` on the generated value, capability indexes aside, and it re-encodes to the same octets. The binding, the wire grammar and the dynamic codec all accept it. The value check, and C07's entry on the module | 268 + 3 + 16 KiB | 1 s | 64 MiB | 8 |
| `crypto-decode` | Public keys, the ML-KEM-768 ciphertext, `X25519MLKEM768` key shares, signatures, decoding with verification, algorithm identifiers (C08), X-Wing's public keys and ciphertexts (C85), and what servers outside a realm send: RSA keys and signatures, and AES-SIV (C34c) | Octet 0 modulo 8 picks `public_key`, `ciphertext`, `key_share`, `signature`, `verify`, `algorithm`, `xwing` or `outside`; the rest is that entry's own input, unchanged | C08's entries: an accepted input re-encodes to itself, every refusal is one its decoder documents, exchanges and verification are deterministic and never give an all-zero secret, a long context gives `ContextTooLong`, and a prefixed message never verifies alone. The target calls the entry twice, which must give the same result | 1 + 7,370 (`verify`'s) | 1 s | 64 MiB | 72 |
| `crypto-aead` | AEAD opening: TLS records and QUIC packets (C08) | `aead_open`'s input: the AEAD, a nonce, the aad, then ciphertext and tag | C08's entry: `Length` exactly for input shorter than a tag, otherwise `Verification` with the output zeroed, and the same verdict in place; an input that opens seals back to itself. The same result twice | 1 + 12 + 1 + 255 + 16,640 + 1 KiB | 1 s | 64 MiB | 10 |
| `crypto-differential` | `aspis-crypto`'s 30 primitives against libcrux (C08; X-Wing with C85) | `differential`'s input: octet 0 picks the primitive | Every output equals libcrux's, `aspis-crypto`'s verifiers are never laxer, and the composite is checked through its halves ([Differential tests](#differential-tests)) | 1 + 1,952 + 3,309 + 2 + 300 + 1 KiB | 1 s | 64 MiB | 34 |
| `object-id-text` | The object ID text form: `ObjectId::parse_text` and `Uuid::parse_text`, and the class registry's and well-known table's lookups (C09) | Any octets, read as an ID's text, as an authority's UUID string, and as one or two binary IDs | Agreement with `object-id-text` and `id-authority-text` in `grammars/object-id.abnf`; a refusal names the first fault, found apart from the parser (the length, then each octet from the left), at an offset no further than the input's end; an accepted text writes back the same through `to_text`, `Display` and `FromStr`, and its fields read back from the octets; the first 32 octets, zero-padded, as an ID, write a text the grammar takes and that reads back the same; with 64 octets, two IDs' texts sort as the IDs do; the registry's and table's lookups agree with the ID and each other | 72 + 1 KiB | 1 s | 64 MiB | 10 |
| `elf-load-plan` | The ELF load policy, `aspis_elf::plan` and `place` (C17b) | An ELF file | Every invariant of the load policy, checked again apart from the plan: header fields, program header types, dynamic tags and flags, segments sorted, disjoint by page and inside the span, alignment at most 4 MiB, relocation targets in writable segments, RELRO in one, a 4-aligned entry in an executable segment's file data; every accepted plan of at most 8 MiB placed and compared with a copy of its own; the `object` crate's low-level reader agrees on the loads, the entry and whether the program headers are read-only | 1 MiB | 1 s | 64 MiB | 51 |
| `startup-block` | The startup block's canonical decoder (C17b) | A block | An accepted block re-encodes to the same octets, and its values written again through a fresh writer decode to the same block; every bound holds; the writer's two refusals the decoder can't reach, a record out of order and a block past a page | 4 KiB + 1 KiB | 1 s | 64 MiB | 44 |
| `initfs-parse` | The initial image's reader, `initfs::Image::parse` and `entry` (C17b) | An image | Agreement with `grammars/initfs.abnf`, one way; the table and entries inside the image, aligned and in order, the names unique, `entry(name)` agreeing with a scan; a round trip by value through the builder | 1 MiB | 2 s | 64 MiB | 28 |
| `idl-kernel-<object>`, 14 targets: one for each `[kernel]` interface with word codec arms: `endpoint`, `reply`, `thread`, `cnode`, `untyped`, `address_space`, `memory`, `pager_object`, `job`, `log_ring`, `boot_framebuffer`, `device_memory`, `job_memory` and, from C20a, `device` | One `[kernel]` interface's word codec, `idl_rt::kernel` (C17a): its arms are each declared struct's and enum's `Words` decoder, flags types included, and each buffer-borne result's generated decoder. An interface has a row exactly when its generated `fuzz::WORD_ARMS` isn't empty (`idl_targets::KERNEL_WORD_ARMS`), and `tests/targets.rs` checks the rows against that set, so a row comes back when its interface gains its first arm. Having arms isn't carrying a value in the IPC buffer: 6 rows' arms include a buffer decoder aspis-rt runs on what the kernel wrote (`address_space`, `boot_framebuffer`, from C24, for what `claim` returns, `job`, `job_memory` and `thread` through `take_buffer`, and `log_ring`'s stream items); `boot_framebuffer`'s `state` and `pixel_format` reach aspis-rt only as register results, through `from_word`; and `untyped`, `memory`, `device_memory`, `pager_object` and `device` pass only words in registers. The other 9 have no arms: `wait_set`, `eventcount`, `sched_context`, `sched_control`, `interrupt_control`, `interrupt_handler`, `clock` and, from C72, `power` declare no struct, enum or flags type and have no buffer-borne result, and `its_device` declares nothing. `idl-decode` still runs the IDL's generic codec over the 8 with methods | One octet that picks an arm, then a buffer, a counted decoder's count its first word, little-endian | The interface's generated `fuzz::words`: the decoders are strict, so a value an arm accepts re-encodes to exactly the octets it was decoded from (a counted decoder's elements to the elements' octets, a counted string's or bytes' to its octets), and decodes to itself; and a stream's item prefix ends within its input. A `[kernel]` interface has no wire grammar | 1 + 4 KiB | 1 s | 64 MiB | 3 |
| `call-header` | A whole message on kernel IPC: word 0, the request header, its extensions and the spill descriptor, `aspis_call::header::Message::decode` (C18) | One message | Agreement with `ipc-message` in `grammars/call-header.abnf`, and each of the three refusals beyond it (an unknown critical extension, a spilled body that isn't a descriptor, a spilled message over 2^24 octets) given exactly when the octets call for it, found apart from the decoder; an accepted message re-encodes to itself, and so does its head, with the descriptor when it spilled; every field is at its place in the octets; `peek` reads the type and method of any input, and the error reply to any input is one the grammar takes, echoing octets 4 and 5, or 0 when they are missing; the capability counts from 0 to 4, on every type | 960 + 1 KiB | 1 s | 64 MiB | 25 |
| `call-protocol` | The bodies of the protocol methods and of their replies, `aspis_call::protocol` (C18) | Octet 0 picks one of ten bodies, a method's request or reply (`call_targets::BODIES`); octet 1, modulo 5, the capability count; the rest is the body | Agreement with the nine rules of the bodies the codec reads, at that count; a wrong count or index alone is `capabilities`; an accepted body re-encodes to itself, and a later minor's tail fields are kept in order; a request made from any octets encodes, and reads back, exactly when its rule allows its fields; `stream_next` has no reply | 2 + 952 + 1 KiB | 1 s | 64 MiB | 17 |
| `call-stream` | Stream messages' bodies: an opening reply's prefix, a batch of entries and a stream end, `aspis_call::stream` (C18) | Octet 0, modulo 3, picks the prefix, a batch or an end; the rest is the body | Agreement with `stream-open`, `stream-batch` and `stream-end`, and with a walk of an error's causes apart from the decoder, at most 3 deep; an accepted body re-encodes to itself, and so does an end's error through the error encoder; a batch's entries written one by one are the same octets, and in a buffer too small for them, the longest run that fits | 1 + 952 + 1 KiB | 1 s | 64 MiB | 14 |
| `call-server` | A server's runtime, `aspis_call::server::Core`, with its sessions, grants, bootstrap authorizer, reply cache, streams and the bind interfaces' dispatchers (C18), serving a test interface, `aspis_call::testing::fixtures` | Octet 0, modulo 3, picks the server's limits, and divided by 3, modulo 3, what the grants allow. Then at most 256 records, `op u8, length u16, payload`: a message made from a few octets or given raw, on a grant's, a session's, a stale or the minter's badge, with capabilities; the minter's methods, each refusal of `aspis.bind.grants/1` among them but `too_many_interfaces`, which two served interfaces can't reach and host tests cover; time that passes; the kernel's word that an answer arrived, or that nobody got it; the end of a grant's sessions; an item for a stream; a message the kernel sends; a slow method or a full capability space | A reference model of what each message may get, written apart from the runtime (`aspis_call::testing::model`), as long as the script stays within its words: no request runs twice, a replay is the first answer, no answer is forgotten early, a session bound to some action groups runs no method outside them, a full cache says exactly when room comes, and each refusal has its reason. Always: every message a client sends gets one answer, with the request's method, which `ipc-message` takes (checked on one record in 16); a refused request ran nothing; no client gets the right to receive; what the runtime charges and what the capability space holds agree after every record; a stream that ends wakes its reader; the badges and the grants of an answer that nobody got end when no retry can ask for them, and not before; and at the end every slot comes back | 64 KiB + 1 KiB | 1 s | 64 MiB | 69 |
| `call-client` | A client's runtime, `aspis_call::client::ClientChannel`, and the stubs that call through it (C18) | Octet 0 picks one of thirteen calls: a bind, six methods of the test interface, one of them with a request too long for a message, or a protocol method, and how long the request of two of them is, from nothing to more than the runtime has room for, with memory for it or without; octet 1 its deadline and how often it tries again by hand; then at most 16 results, `kind u8, capabilities u8, length u16, octets`, each what the next message gets: any octets, a well-formed answer with any body, or how the kernel stopped it | The outcome is what the sends allow, worked out from what each got: "refused" and "unreachable" only when no send of the ID may have run, and a retry offered exactly when no answer came or the answer says nothing ran; each resend, one by hand included, has the same octets and capabilities, a long request's object with its body among them, the kernel's deadline, nothing at all is sent when the request is too long or there is no memory for it, and one of the three reasons to send again by itself, at most three times and not before `retry_after`; what the stub returns, and what it asks for, is what a reader written apart from the runtime finds in the octets: the value, its capabilities in order, a spilled body, and the error's name; a close has its own deadline and at most two tries; a cancel follows a call stopped after delivery, and nothing else; every capability comes back, with none used after its delete | 16 KiB | 1 s | 64 MiB | 34 |
| `call-envelope` | An error reply as a stub reads it: `idl_rt::envelope::decode`, and the typed errors of `aspis.rpc` and of every generated module with messages (C18) | Octet 0 picks the interface that was called (`call_core_targets::TABLES`), octets 1 and 2 the session's minor; the rest is the envelope | Agreement with `error` in `grammars/call-header.abnf`, and with a walk of its causes apart from the decoder; an unreadable envelope is an indeterminate `malformed`; the outcome and disposition are octets 0 and 1; whose error it is follows from its key, and its name and its detail's JSON are the dynamic codec's; an envelope without a later minor's fields re-encodes to itself; forwarded as a cause, it stays within 768 octets, and its key and detail survive or it is dropped whole | 3 + 768 + 1 KiB | 1 s | 64 MiB | 15 |
| `call-text` | The canonical text of a call and of its reply ([The canonical call text](#the-canonical-call-text)), from their octets, through the generated `call_text` and `reply_text` and `idl_rt::text::reply_error` (C18) | Octet 0 picks a method (`call_core_targets::METHODS`), octet 1 a request, a reply or an error reply, the target, whether the values are asked for, and the capability count, octets 2 and 3 the minor; the rest is the body | The text is the head, written apart from the binding, then the dynamic codec's JSON of the same octets; it matches `call-text` or `reply-text` in `grammars/names.abnf`; no `[sensitive]` value is in it; it is the same twice, and is refused, never cut, in less room than it needs | 4 + 952 + 1 KiB | 1 s | 64 MiB | 12 |
| `idl-bind` | A bind's request: its generated decoder, then the runtime's decision ([Binding](#binding), C18) | Octet 0 picks the server's objects and the one the grant names, octet 1 what the grant allows, octet 2 the sessions it has already; the rest is `aspis.bind/1`'s request | The decoder agrees with the generated grammar and the dynamic codec; the decision is that of a reference written apart from the runtime, the first refusal that applies; the session has the minor and exactly the methods the reference gives, one badge, and no right to receive | 3 + 704 + 1 KiB | 1 s | 64 MiB | 11 |
| `store-format` | The codecs of the object store's blocks, `aspis_store::format`: tree nodes, root records and log blocks ([the object store](object-store.md#3-the-format), C22) | Octet 0 picks a node, a root record in either slot, a log after its first position, a node after its place, a root record as somebody without the key sees it, or the two places for a lock. It also says whether to pad the block with zeros, and whether the block is open, so that the target seals it with the tests' key, or is as on the disk. The rest is the block, or up to four log blocks | An accepted block encodes again, from what was decoded, to the same octets, and opens to them once it is sealed; a node accepted in its place has only keys within its bounds and pointers within the volume. The formats have no grammar | 57 + 16 KiB | 1 s | 64 MiB | 29 |
| `store-mount` | A whole volume: `aspis_store`'s probe, mount, recovery and calls (C22) | Four octets that pick one of four volumes the store wrote, and flags: change what is on the disk or what is inside the blocks, which are then sealed again with the tests' key; make a changed root record's hash right; keep the witness of the volume, as after a restart; lose a root record; give too few frames. Then at most 96 records of 12 octets: change a block, make the device fail, end the numbers, call the store, mount it again, show it the disk from before the last mount, or crash it | A volume refused for its key, its age, its version or its contents isn't written to; mount reads each block at most a few times; no number is given twice; with a witness, a disk from before is refused, and a disk that was changed without the key holds what it held, but for pages that don't open; a mounted volume is whole by the audit of the crate's own tests, before the calls and after; every object can then be read, changed and committed, and a page that can't be read is one that doesn't open; each later mount, after a crash too, takes the volume and its newest root record; and the last one gives what was committed before it. It has no reference model, since a changed volume has none: the crate's own tests have one | 1,156 | 1 s | 64 MiB | 31 |
| `gpt-read` | The partition table's reader, `aspis_gpt::find` (C22) | Octet 0 says whether the rest is a disk's octets, or records of 11 octets that change a disk with a sound table, and whether to make the table's checksums right again | Agreement with a second reader, written apart from the crate's from the UEFI specification, on the partition, the backup's use, and none or several, though not on the reason of a refusal; at most 67 sectors read; what an earlier read left in the scratch changes nothing | 34,817 | 1 s | 64 MiB | 21 |
| `boot-manifest` | The boot manifest's decoder and the checks the root server relies on, `aspis_boot::{decode, check}` (C19) | Octet 0: the cores online, or any number of them; the flavor; whether each spawn's sizes are known; and whether the entries repeat past the most there may be. Then the record | A record that decodes encodes to the same octets. A manifest that passes keeps what the root server relies on, counted again apart from the crate: names, waits that can all be met, priorities, shares, pages and slots, and the order and the times of a shutdown (C72): nobody stops before one that uses it, and each phase's questions fit in its time. An entry's namespace fits the startup block, with clean prefixes that each lead to a grant of its (C23). The one entry with the pool, if any, is of class reboot and serves at no less than the priority of every other entry's calls, and the low watermark and the headroom are at least the pages that it promises (C83). At most one entry besides the entropy service gets the restore eventcount, and none without that service, and a passive server has a guardian with room for its spare context (C21). What a critical entry needs is critical, and the restart bounds, the liveness limits and the watchdog's timeout are ones that can work (C73). It has a plan, and each entry an environment. No entry with a cache job comes before the memory server (C22). What passes for any number of cores passes for each, and takes the same | 16,385 | 1 s | 64 MiB | 84 |
| `names-resolve` | The client's path resolver and the forms of names, `aspis_names::resolve` and `aspis_names::name` (C23) | A script: a small tree of directories, links and objects, a table of at most 8 prefixes, a start, and a path | The four forms agree with `grammars/namespace.abnf`'s `entry-name`, `walk-path`, `variant-target` and `node-name`; the resolver ends where a slow one, written apart from it, ends, or fails for the same reason; it asks nothing that isn't a `walk-path`, and at most 128 times; and it follows at most 40 links | 4,096 | 1 s | 64 MiB | 19 |
| `names-stored` | What the name service reads from a store, `aspis_names::stored`, and the changes that it makes there (C23) | A script: the pages of 1 to 4 stored objects, given in pieces, then changes to the tree, of which the store fails some, with restarts and damage at rest between them | The start reads each page once, or again to compare two entries that may be the same, and makes no change; what it accepts it writes back the same, but for tombstones at or below the floor; a directory that it refuses is `damaged`, and no other is; it is so exactly if a tree with room for all finds it so, and else the store is too large; after each change the store has what the tree has, and after a refused one both have what they had; a store that fits still does after any changes and damage, unless what was damaged can be read again. The entries' octets are the generated codec's, which `idl-decode` holds to its grammar | 8,192 | 1 s | 64 MiB | 21 |
| `pci-config` | The PCIe driver's scan of a bus, the places of its BARs, and its `open` and stop, `aspis_pci` ([0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 5; C20b) | What 16 functions answer in configuration space, what each BAR keeps of a write, the window's size and what else goes wrong, then up to 128 changes of 8 octets that come while the driver reads | The scan makes a bounded number of accesses, and leaves every function that answered turned off; placed BARs lie in the window, apart and aligned; a BAR with an MSI-X table is never given out; a device ends only with bus mastering and MSI-X off; after an `open` only its own session has the function | 5,219 + 1 KiB | 1 s | 64 MiB | 18 |
| `virtio-device` | The virtio transport and split queue as a driver runs them, `aspis_virtio` ([0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rules 6 and 8; C20b) | How the device differs from an honest one, in 17 octets and up to 7 changed words, then a script: each step is 4 octets, what the driver does, and 8 octets for each change by the device | Every access is in its place, and nothing is read twice; a request is completed at most once, with no more octets than it can take; a queue breaks exactly when the device broke a rule, and gives nothing from then on; a bad request never reaches the device; after a reset an honest device answers everything | 8 KiB + 1 KiB | 1 s | 64 MiB | 31 |
| `entropy-core` | The entropy service's logic, `aspis_entropy::Entropy`, against the crate's reference model (C21) | An octet of flags: a firmware seed, a generation ID. Then at most 256 steps of 4 octets, each done 1 to 16 times: a source submits (fresh octets, a constant, the last ones again, its stream from the start, or mostly one value), the clock moves on, a client asks for output, physical entropy or a child's seed, a resume, or another machine | Each answer, each octet of output, each signal and the status are the model's; the gate opens once, after 384 credited octets past a start-up test; no output between a restore and 256 more; a source that was sent away is told when it is wanted again; and at the end, a source that isn't stopped gets the service to answer within four submissions | 2,049 | 1 s | 64 MiB | 16 |
| `call-reader` | What a client does next with a stream, `aspis_call::streams::Reader` ([Local pull with credit](#local-pull-with-credit), C18) | The start (u64) and the credit (u32), then at most 64 events, `kind u8, length u16, octets`: a batch or an end, through their decoders; the eventcount; its count, or none; a wait that ended; a close. An event that the reader didn't ask for is skipped | A model that keeps all that happened and reads the positions itself says what comes next: a pull after the last position accepted, for the credit, or for 1 when that was 0; the eventcount once, after the first empty batch; a wait past the count that was read before the empty pull, for at most half the idle rundown. A batch is refused exactly when its first position isn't past the last, or else when it has more entries than the credit, and then the stream is closed; the last position never falls; and nothing is asked after the end | 4 KiB | 1 s | 64 MiB | 17 |
| `x509-certificate` | The certificate decoder, `aspis_x509::Certificate::decode`, and the parsers of an identity URI and a realm's domain (C28) | A certificate's DER, read as an identity's text too | An accepted certificate's values, written again by ASPIS's own DER writer, which shares nothing with the decoder, are the input's octets; a CA's name writes back the same; the bounds hold. The input, up to 1 KiB, and every URI and DNS name of an accepted certificate agree with `identity-uri` or `realm-domain` in `grammars/identity-uri.abnf` | 16 KiB + 1 KiB | 1 s | 64 MiB | 33 |
| `x509-request` | The certificate signing request's decoder, then the check of a CA's request, `Request::as_ca_request` (C28) | A request's DER | The round trip, as above; an accepted CA's request is the one the writer makes for the test realm, with its extensions in any order; its signature is really checked | 16 KiB + 1 KiB | 1 s | 64 MiB | 36 |
| `x509-crl` | The revocation list's decoder, then the check of who issued it (C28) | A CRL's DER | The round trip; the serial numbers ascend; a verified list finds each of its revocations; the signature is really checked | 64 KiB + 1 KiB | 1 s | 64 MiB | 27 |
| `x509-bundle` | The certs-only CMS bundle's decoder (C28) | A bundle's DER | The bundle made again from its certificates, given in reverse, is the input; 1 to 16 of them, in DER's order; each goes to the certificate decoder too | 256 KiB + 1 KiB | 1 s | 64 MiB | 12 |
| `x509-path` | The path validator, the tree signer's check and the genesis check (C28) | 8 octets, which pick the question, the root, the peer's realm, the tree's answer about each certificate, which signatures are good and the time; then the leaf and the candidates, each after a `u16` length | The input answers the signature checks, so the fuzzer gets past them. What the validator accepts holds to a second statement of [0083](../decisions/0083-the-certificate-profile-and-its-library.md)'s rules, which reads decoded values where the validator compares octets; with no good signature there is no path; the candidates' order doesn't matter; at most 9 signatures are checked; and only "listed", of the leaf and of the CA's certificate, gives the peer | 9 × (16 KiB + 2) + 8 + 1 KiB | 1 s | 64 MiB | 55 |
| `tree-proof` | A proof of what the authorization tree says about a path, `aspis_tree::Proof`, and a stored node, `aspis_tree::Node` (C27; [0084](../decisions/0084-the-authorization-trees-format.md), Proposed, rules 3 to 5 and 8) | Octet 0 even: octet 1 picks one of seven fixed trees, one of them with a branch at every bit a path has; a path of 33 octets; then a proof. Odd: a stored node, 128 octets | Agreement with `tree-proof` and the paths' rules in `grammars/authorization-tree.abnf`, except that only the decoder refuses a bit set after a prefix's end; what is read writes back the same. A proof that is taken is the one that the reference model makes for that tree and path, to the octet, with the model's answer. A node's fields, its hash and whether its marker may be set are the model's | 1 + 1 + 33 + 8,876 + 1 KiB | 1 s | 64 MiB | 27 |
| `tree-root` | A signed root, a root's body and the order of roots, `aspis_tree::root` (C27; [0084](../decisions/0084-the-authorization-trees-format.md), Proposed, rules 11 and 12) | Octet 0, modulo 3, picks what follows: a signer and a signed root; a body; or at most 64 octets, each one of 14 known roots shown to a follower, which may first restart | Agreement with `signed-root` and `root-body`, except that only the decoder refuses a signature whose own form is wrong; what is read writes back the same, and a body's hash is the model's. A root is verified exactly when it is a known one to the octet, so a verifier that skips either half of the composite signature is caught. A follower takes, refuses and calls a fork what the model does | 2 + 3,898 + 1 KiB | 1 s | 64 MiB | 23 |
| `tree-record` | A stored record, `aspis_tree::record` (C27; [0084](../decisions/0084-the-authorization-trees-format.md), Proposed, rules 9 and 10) | Octet 0 even: the record is checked at the path given; odd: at its own path, so that a changed record gets past its place. Then the path, 33 octets, and the record | Agreement with `t-entry` in the generated grammar of `aspis.tree.record/1`; what is read writes back the same, with the fields and arms this version doesn't know. A record is taken exactly when the model finds no fault in it at that path, and a refusal is one of the faults the model finds | 1 + 33 + 65 KiB | 2 s | 64 MiB | 32 |
| `authzen-answer` | The reader of a PDP's answers, `aspis_authzen::{decision, decisions, subjects, actions}` (C31) | Octet 0 picks the function, and a batch's semantic (its remainder by six), and a decision's `min_epoch` or a batch's number of questions (its quotient); the rest is the answer | A model of the profile's rules over `serde_json`'s tree, which shares no code with the reader, agrees on what is refused and why, and on every value of what is accepted; what the reader refuses as not I-JSON has a reason. One way, up to 4 KiB: an answer that `grammars/authzen.abnf` takes is refused only for what the request asked. A text with a number `serde_json` can't hold, such as `1e999`, gets only the grammar's check | 1 + 64 KiB + 1 KiB | 1 s | 64 MiB | 18 |
| `key-record` | The key service's genesis slot, a row of its key table, and the file of a saved root key, `aspis_keys` (C25, C35; [0086](../decisions/0086-key-records-and-the-key-service.md), Proposed, rules 2 to 4 and 11) | Octet 0, modulo 6, picks what follows: a slot; a row whose wrapping key is there, or isn't; a whole page; a row that is encrypted again after its change, so that a change gets past the tag; or a root key's file. Octet 1, modulo 8, picks the wrapping key or the recovery key that is tried, and its next bit whether a file is encrypted again. Then the record | Agreement with `r-genesis-record`, `r-row` and `r-root-file` in the generated grammar of `aspis.keys.record/1`, and with a reference model written from the interface's text; what is read writes back the same. A private key opens only if it is the public key's. A row opens exactly when it was sealed as it is, under this row's wrapping key, and a file under its recovery key | 2 + 8,192 + 64 | 1 s | 64 MiB | 18 |
| `net-frame` | One frame from the network, `aspis_net::receive` (C75; [0089](../decisions/0089-node-networking.md), Proposed, rule 2) | The frame's octets, read twice: as they are, and with the checksum made right, which a fuzzer can't find | What is taken, `smoltcp`'s `wire` module takes too, with the same fields, but for ten differences that a list names with reasons and a seed shows: UDP port 0, an MLD query's code, version 1 queries, an option of the wrong length, a link address of the wrong length, and a prefix length over 128; and of a TCP segment (C34c), whose header ASPIS leaves to its client, port 0, a header length that can't be, two of the flags SYN, FIN and RST together, and an option of the wrong length. A message of a kind that ASPIS sends reads back the same once written again. A dropped frame isn't compared | 1,514 + 1 KiB | 1 s | 64 MiB | 72 |
| `net-stack` | The stack behind the codec, `aspis_net::Stack` (C75; [0089](../decisions/0089-node-networking.md), Proposed, rules 3 and 12 to 14) | A script of at most 200 steps: frames from the wire, announcements that name a DHCPv6 server, that server's messages, sends, opened and closed flows, the two flows for the time's servers if a bit asks for them (C34c), a link that goes and comes, and jumps of the clock. In a frame, test addresses stand for the stack's own, which are random, and a server's message has the number of the open question filled in | What the seeded tests check, `aspis_net::testing::watch`: the limits on what the stack sends hold; claims are answered; so is each multicast query for our groups, in time; no announcement ends an address early; no table holds more than it may; no datagram that waited is lost without a word; every question to a DHCPv6 server belongs to one exchange, with one name for the node, and at most 20 go out in 20 s; with another name only after a router failed; no leased address is used before its check, kept after its end, or kept beside a fixed one; every change of what a client can read raises `generation`; every frame sent is well formed, with a right checksum; and a flow for strangers reaches no neighbor but a name server, and hears only what is for its port | 64 KiB | 1 s | 64 MiB | 47 |
| `net-dhcp` | One message of a DHCPv6 server, `aspis_net::dhcp::message::read` (C75; [0089](../decisions/0089-node-networking.md), Proposed, rules 2 and 11) | An octet that picks which of our six questions is open, or none, then the message. It is read twice: as it is, and with its first four octets made right, since a fuzzer can't guess the question's number | A second reader in `aspis_net::testing::dhcp`, which shares no code with the first, says the same of each message: the same values, or the same reason to ignore it. What is taken is in its range, and reads back the same once written again. The second reader is ours too, so this isn't independent; real servers are to be compared later ([build plan](build-plan.md), C75) | 1,453 + 1 KiB | 1 s | 64 MiB | 26 |
| `net-settings` | What an operator sets for a node's network, `aspis_net::settings` (C75; [0089](../decisions/0089-node-networking.md), Proposed, rules 11 and 16) | One variable of a server's environment: a name, `=` and a value | `grammars/net-settings.abnf` says whether the variable is written well. A second reader, which shares no code with the first or with `core::net`, says the same of each: the same address, prefix, port, authority and name servers, or the same reason to refuse it. What is taken reads back the same once written again. The second reader is ours too | 147 + 1 KiB | 1 s | 64 MiB | 10 |
| `quic-datagram` | What a peer sends to the vendored quinn-proto (C29) | A setting, more transport parameters for the peer, then steps: a raw datagram, frames in a packet of one of three kinds, time, an answer, or something the application does | The keys are known, so changed packets are read and not dropped; TLS isn't in it. No datagram is empty or longer than the path allows; an answer to a stranger is at most three times what it sent; a step ends within 4,096 turns; a silent peer's connection is over and forgotten within 1,000 timers; what a connection keeps of its peer's data and remembers of its own packets stays under the bounds | 16 KiB | 1 s | 64 MiB | 25 |
| `rpc-frame` | What another node puts on a stream: a frame, a capability descriptor, the bodies of the methods between network servers and `export_read`'s reply, `aspis_rpc` (C29) | Octet 0 picks the decoder. For a frame, octet 1 picks the longest body admitted, one of four, and the pieces in which its head comes; for a body, the number of capabilities | Agreement with `call-header.abnf`'s seven rules for them, except that only the decoder refuses what [QUIC framing](#quic-framing) lists, each time for a reason that the harness reads from the octets itself. The head gives the same verdict in pieces, and before the rest is there. What is read writes back the same | 2 + 336 + 952 + 1 KiB | 1 s | 64 MiB | 40 |
| `rpc-translate` | The network server's translation, `aspis_rpc::translate`, and its deadlines (C29) | 26 octets: the direction and the capabilities, their kinds, the session, the time left and the round trip; then a message on kernel IPC, or a frame | IPC to RPC to IPC gives the same octets, but for the deadline and the spilled bit; a frame to IPC and back is the same frame; a message is refused only for a reason that the harness reads from its octets. The time sent is what is left without the round trip, or the call isn't sent. An answer that can't go on is never reported as refused or unreachable | 26 + 336 + 952 + 1 KiB | 1 s | 64 MiB | 18 |
| `rpc-peer` | A whole node and its peer, which has a good certificate and does what the input says: `aspis_rpc::calls` over `aspis_rpc::peers` and quinn-proto, with a stand-in for TLS (C29) | A setting, then up to 64 steps: a request, an answer, a release or another message, whole, in pieces, changed or cut; a reset or a stop; a call or a bind of the node's client; what one of two managers does; time; or, since C36, what a stranger does who makes a first call at a node that is the CA's | What the node sends decodes. No session is called that wasn't given to the caller, no more is given back than came, and no limit is passed. The node never answers with the outcome `indeterminate`, which it says with a reset. When the connection ends and the clients too, the node holds nothing. The CA's manager gets nothing of a stranger's but the body of a whole `enroll` request | 4 KiB | 1 s | 64 MiB | 27 |
| `log-ring` | A server's log ring and its page of counters, `aspis_log::{ring, Reader, counters}` (C74a; [0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md), Proposed, rules 1 and 10) | Octet 0, modulo 3, picks what follows: a ring by a script of lines, words put anywhere, new runs and reads; a page of counters; or a ring that changes while it is read | A second reader, written from the crate's text without code of ASPIS's, says what each round, line and new run comes to, and the generated grammar of `aspis.log/1` what a record is. Of a ring that changes: numbers go up, the looks have a bound, and each record is one | 2 KiB | 1 s | 64 MiB | 15 |
| `log-kept` | The pages of the log service's object, and a reader's cursor, `aspis_log_service::{form, view, boots, names, crash, who}` (C74a; [0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md), Proposed, rules 4, 6, 7 and 12) | Octet 0, modulo 2, picks what follows: a writer's place by a script of pages, lines, repetitions, any frames, damage, cursors and reads; or one of the other pages, whose checks are made right if the input says so | A second reader, written from the tables in the crate's text without code of ASPIS's, reads all pages at once and gets the same lines as all calls together, whatever the calls' limits. Each call keeps to its pages. The other pages read the same, and what was read is written and read again | 4 KiB | 1 s | 64 MiB | 33 |
| `quic-handshake` | `aspis-quic`'s TLS handshake, both ends of it, with somebody between them (C29) | A setting, two bits of which are the protocol of a first call at either end (C36), then steps: a flight arrives, whole or in part, changed, or never; a message of the input's own; or an answer that is right, wrong, late, given twice or for no question. In the end the rest arrives, and every question gets its right answer | An end that is complete has read what the other wrote, the other has read its first message, and the key that it was told is the one that the peer signs with. Two complete ends have the same secret, protocol and transport parameters. After a fault an end asks and takes nothing | 8 KiB | 1 s | 64 MiB | 23 |
| `authz-state` | What the authorization service stores beside the tree, `aspis_authz::{state, log}` (C30a; its record isn't written yet) | Octet 0, modulo 6, picks what follows: the state's header, or the same with its hash made right first; a link after the 32-octet hash of the one before it, or the same with its hash made right; an entry; or a segment's row. So a change gets past a hash | Agreement with a second reader, written from the tables at the start of the two modules, which hashes with libcrux; and with the generated grammar of `aspis.audit/1` and the tree's grammar for a root's body. What is read writes back the same | 1 + 8 KiB | 1 s | 64 MiB | 19 |
| `crash-copy` | An encrypted copy of a crashed server's memory, `aspis_crash_copy::{page, open, places}` (C85; [0098](../decisions/0098-encrypted-copies-of-crashed-servers.md), Proposed, rules 3 to 8) | Octet 0, modulo 4, picks what follows: a head's page as it is; a head, which the target puts into a page with a right hash; the heads of a disk's 16 places, a server that crashes next and a time; or changes to one of three copies made with fixed keys | Agreement with a second reader, a second opener and a second choice of a place, written from the format's text, with libcrux and no code of ASPIS's; and with `t-crash-head` in the generated grammar of `aspis.crash.record/1`. What is read writes back the same. The opener accepts only the copy that was made, and gives its core file octet for octet. A stored copy gets the next number in the disk's order, also where the numbers go around. A copy is erased exactly when it is 30 days old or its head is damaged | 1 + 4,096 | 1 s | 64 MiB | 20 |
| `public-cert` | A public time server's chain of certificates, `aspis_public_cert::verify` (C34c; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), Proposed, rule 11) | Octet 0, modulo 2: a chain's octets, with real RSA signatures, or a description from which the target writes a chain with a cheap signature | An accepted chain is made of the seeds' certificates, octet for octet. For a description, the target says itself what the verdict must be, and the span of its dates | 13,580 | 1 s | 64 MiB | 38 |
| `nts-wire` | What a name server and a time server answer, `aspis_nts::{dns, ke, ntp}` (C34c; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), Proposed, rule 11) | Octet 0, modulo 3, picks an answer with addresses, one with keys, or one with the time. For keys, octet 1 says how much comes at once. For the time, octet 1 picks the cipher, and whether the target puts a good tag at the end, which a fuzzer can't find | What is given stands in what came. Keys read in pieces as they do whole, and an answer made anew from what was read gives the same. A time that is taken has a tag that the target makes again itself, and a second reading of the header gives the same verdict | 16 KiB + 2 KiB | 1 s | 64 MiB | 26 |
| `tcp-client` | The TCP client, `aspis_nts::tcp` (C34c; [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), Proposed, rule 11) | Octet 0, modulo 2: a script of segments, of time and of what the client does; or how a link loses, repeats and delays what goes between the client and smoltcp's TCP | What is given on is the start of the server's stream, each octet once, and what is sent is the client's own. It acknowledges only what it gave on, stops talking at each moment, and is never due without having something to do. With smoltcp, both streams arrive whole, or the client gives up in time | 4 KiB | 1 s | 64 MiB | 13 |
| `policy-text` | What the policy decision point hands to Cedar, `aspis_policy_load`: a policy's text and a request's context (C26a; [0090](../decisions/0090-a-small-std-for-the-policy-engine.md), Proposed, rule 9) | Octet 0, modulo 5, picks what the rest is: a policy, a template, a policy or a template that takes an old one's place, or a context. It runs on a thread with the program's stack of 1 MiB | The same text gets the same answer twice. What is accepted is within every limit, the depth too, by a second count written apart from the crate's, over the text and over Cedar's JSON form of the policy. The two counts of what an expression has are the same. What is refused leaves nothing behind, and an old policy as it was. A decision over what was accepted ends | 1 + 64 KiB + 1 KiB | 2 s | 16 MiB | 18 |
| `ca-request` | What a node asks its realm's CA for, `aspis_registry::request`, and what a CA answers, `aspis_node_identity::answer` (C36; [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), Proposed, rules 2 and 7) | Octet 0, modulo 5, picks what follows: a request's octets, a statement's, an answer's, or a description of a request or of an answer, from which the target writes one with good signatures | A request or an answer is taken exactly when each of its parts is one that the target's own keys or its own realm made, by a reader of its own, written from the text of `aspis.ca/1`; what is taken says what the octets say; a refusal is one that this input may have; a statement writes back the same | 64 KiB | 1 s | 64 MiB | 20 |
| `authzen-request` | The strict reader of what a manager asks a PDP, `aspis_policy::request::{evaluate, evaluations, search_subject, search_action}` (C32; [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), Proposed, rules 6 and 7) | Octet 0, modulo eight, picks one of the four readers, and whether the rest is a request's text or up to 1 KiB that say what `aspis-authzen` is to write | A model of the profile's rules over `serde_json`'s tree agrees on what is taken and on every value of it, and gives everything that is wrong with what is refused, the reader's reason among it. It shares only the parsers of names and IDs with the reader. What is taken is within every limit. The reader takes everything that the writer writes, and finds in it what was written, and `grammars/authzen.abnf` takes that text too, up to 4 KiB. One way: a text that the grammar takes is refused only for what the grammar doesn't say. A text with a number `serde_json` can't hold gets only the limits' and the grammar's checks | 1 + 64 KiB + 1 KiB | 1 s | 64 MiB | 17 |
| `schema-text` | The text of a Cedar schema fragment, and the forms of policies that the policy service refuses, `aspis_policy_load`'s `schema`, `forms`, `growth` and `templates::unlike` (C32, C33; [0092](../decisions/0092-the-node-pdp-and-the-policy-service.md), Proposed, rules 6, 8 and 11) | Octet 0, modulo 5, picks what the rest is: a fragment beside a small realm's three, one in the place of that realm's `aspis.pdp/1`, two texts of one fragment with a zero octet between them, a policy, or a template. It runs on a thread with the programs' stack of 1 MiB | The same text gets the same answer twice. What is accepted is within every limit, by a second count. A joined schema has the types, methods and groups that Cedar's own functions give. What a new fragment widens or takes away is what a comparison of Cedar's JSON forms says. A policy's form keeps its promise in Cedar's own answers to a few requests: a sound one gives the same answer whatever nobody loaded or named, one that can't stop administrators lets one through, and a `permit` that isn't for the whole realm permits a stranger nothing | 1 + 2 × 48 KiB + 1 octet + 1 KiB | 2 s | 16 MiB | 44 |

- **`idl-decode`'s length.** The generated decoders decode bodies, which spill past one IPC message's 960 octets, and the embedded interfaces declare bodies past 2 KiB (aspis.catalog's `proof: string<8192>`, and its list reply's 256 entries). So `max_len` stops at C07's own 16 KiB cap on what its entry reads (`idl_rt::fuzz::MAX_MESSAGE`), after the frame of at most 268 octets and the three octets. After a frame shorter than 268 octets, such as `aspis.rpc/1.0` and its LF (14), a message may run up to 254 octets past the cap. C07's entry ignores such a message, and the harness's own checks judge it: the differential, which checks that an accepted message re-encodes to itself, and the JSON check. Over-bound rejection is exercised by each large field's bound seeds, at its bound and one over. Every embedded rule's worst case fits the cap with 1 KiB to spare, but for those that a test names (`every_body_fits_the_decode_limit`), whose upper range is out of the target's reach: the boot manifest's two largest, `t-entry` and `t-manifest`, which no message carries (C19); eight of `aspis.tree.record` (C27), the records with a policy's text of up to 48 KiB, and the union of the records, none of which is a message's body, and which `tree-record` reads at their full size; `aspis.pdp`'s eight requests and answers, each one string of at most 65,536 octets (C31); and the answer of `aspis.log`'s `read`, 64 records of the longest text, which the log service ends at 8 KiB (C74a). Past 16 KiB only that string's length differs, and `the_longest_texts_of_the_pdp_are_judged` in `fuzz/gate/tests/targets.rs` checks both sides of its bound with the generated decoder and the dynamic codec, and with the wire grammar on one method. Of the rest, the largest is the catalog's list reply, 8,282 octets. Any other rule that doesn't fit is out of reach until C18's and C29's frame targets.
- **C28's five targets** (2026-12-22):
  - **Bounds.** They keep the defaults. In the fuzz build, on a laptop, the slowest seed takes about 10 ms: `x509-path`'s `most-candidates-last`, a leaf with 8 candidates. `x509-crl`'s list of 1,024 revocations takes 5 ms, and the others 2 ms at most. The highest peak is 1.2 MiB, on a bundle of the greatest length. A scan bounds the length, the nesting and the number of elements before `x509-cert` allocates anything.
  - **Seeds.** All are generated, 349 in all, by the code that makes `aspis-x509`'s own tests (`crates/x509/tests/common`, included by path): the committed certificates, one input for each refusal that a structure can have, and the paths with one change each. Every line of `grammars/identity-uri.vectors` is one too.
  - **Kinds.** `aspis_x509::fuzz` names each refusal beside its error enum, with no wildcard. `x509-path` counts a leaf's profile errors and a CA's apart.
  - **Identity text has no target of its own.** `x509-certificate` reads its input both ways. Over 1 KiB, three times the longest identity (331 octets), a text must be refused and isn't given to the reference matcher, whose work grows with long labels.
  - **Still owed: the CPU-hour campaign and the coverage review** of each of the five ([The gate for each target](#the-gate-for-each-target), item 5). They have had only runs of a few seconds, with no finding, so C28's parsers haven't passed the gate.
- **C29's `quic-handshake`** (2026-12-22) keeps the default bounds, but a run is slow: about 20 ms in the fuzz build on a laptop, which is a key exchange and two signatures at both ends. Runs of one process take turns, because `aspis-quic` has a handshake's seed in a static. So the nightly gives it about 25,000 runs, where a parser gets millions. The harness remembers the last few signatures.
- **C29's `rpc-peer`** (2026-12-23) keeps the default bounds. Its slowest seed takes 4 ms in the test build. Time is the harness's own, so a wait costs nothing. The two managers are the desk's of `aspis-rpc`'s own tests, which the harness includes by path. It found one fault before it had a campaign: messages about sessions were kept for ever for a node that was gone. Its CPU-hour campaign and its coverage review are still owed.
- **C36's `ca-request`** (2026-12-24) keeps the default bounds. Its 83 seeds, all generated, and 3 regressions take 9 ms each on average in the harness's `measure`, and the slowest 56 ms, since a good answer has many signatures. The harness remembers the answers and requests that it made. C36 also gave `quic-handshake` and `rpc-peer` a node's first call, which put seeds beside the old ones and changed none. A smoke run of 10 seconds found one mistake in `rpc-peer`'s own harness, whose stand-in for the CA gave as long an answer as it was asked for, and that input is a regression. Smoke runs of `ca-request` found three answers with two or three faults at once, for which its oracle allowed too few of the refusals. The refusals were right, and all three are regressions. **Still owed: `ca-request`'s CPU-hour campaign and coverage review, and new campaigns of `key-record`, `tree-record`, `quic-handshake`, `rpc-frame`, `rpc-peer`, `idl-decode` and `idl-generated`,** whose code changed. Each is run once, on the merged code.
- **C75's three targets** (2026-12-22) keep the default bounds. Their slowest seeds take 1 ms in the harness's `measure`, and allocate almost nothing. `net-frame` has 149 generated seeds, `net-stack` 78 and `net-dhcp` 74, since C34c gave the first two TCP segments and the time's flows (2026-12-23). Five findings are committed as regressions: prefix lengths of 129, 192 and 255, on which `smoltcp`'s own SLAAC code panics, for `net-frame`, and two of the stack's for `net-stack`. **Still owed: the CPU-hour campaign and the coverage review of each.** They have had only short runs, so C75's parsers haven't passed the gate. `idl-decode` and `idl-generated` owe an hour too, since `aspis.net.udp` adds rules to both. Each is run once, on the merged code.
- **C32's `authzen-request`** (2026-12-24) keeps the default bounds. It has 109 seeds, all generated. The slowest, 60 names of a thousand octets, takes 21 to 23 ms in the test build on the development Mac, and one input allocates at most 1.1 MiB. It ran for 80 seconds without a finding. **Still owed: the CPU-hour campaign and the coverage review.**
- **C34c's three targets** (2026-12-22) keep the default bounds. `public-cert` has 184 seeds, `nts-wire` 53 and `tcp-client` 26, all generated. `nts-wire` and `tcp-client` were each run for 90 seconds without a finding. An earlier run of `tcp-client` found a mistake in the target itself, which took the server's first number for a fixed one, and its input is a regression. **Still owed: the CPU-hour campaign and the coverage review of each.** `crypto-decode` and `crypto-differential` owe new ones too: octet 0 of the first now counts modulo 8, so its older corpus means something else, and the second has three more primitives. So do `idl-decode`, `idl-generated` and `idl-bind`, since `aspis.time.control` has two more methods. Each is run once, on the merged code.
- **C08's entries are three targets, ten entries since C85 and C34c** (C71's C08 follow-up; [The gate for each target](#the-gate-for-each-target)). What follows is as it was decided, for eight entries. C85's `xwing` and C34c's `outside` have the shape of the six decoding ones, so they joined them:
  - **Item 5, and the nightly budget.** Every target costs a CPU-hour campaign, a coverage review and a nightly slot. Eight targets would make 19 rows, 10 and 9 a nightly shard, under the 8-minute share (466 s), and force a third shard. Three make 14 rows, 7 a shard, each at the full 600 s.
  - **The decoding entries share a shape.** X-Wing's (C85) is the seventh, and `outside` (C34c) the eighth. Each takes a selector and the octets of one object (a key, a ciphertext, a share, a signature, a key and signature with a message, an identifier), checks its length and its encoding, and checks properties with `assert!`. Their logic is a few length, range and canonical-encoding checks on top of the libraries' decoders, with a fixed DER template for the composite's RSA key. Their limits are all within 7,370 octets, and each input costs at most about 2.4 ms in the fuzz build, on a laptop. libFuzzer's coverage feedback spreads the shared hour over the entries' code. Item 4's kinds are named by entry and scheme, for exactly the outcomes each scheme's decoder documents, so the gate can't be met by Ed25519 alone while the ML-DSA-65, ML-KEM or composite paths go unreached. With that, merging the entries loses no gate item.
  - **`aead_open` stays apart.** Its input runs to 17,933 octets, almost all ciphertext. In a shared target, `max_len` and libFuzzer's length control would push every other entry's inputs toward 18 KiB, which they all refuse as `Length` at once. Its cost grows with the length; the decoders' doesn't.
  - **`differential` stays apart.** Its oracle is libcrux, not the entry's own asserts; its kinds are primitives compared, not refusals; and its slowest inputs, ML-DSA-65 signing on both sides, are a different cost class.
  - **Item 1 holds per entry.** Each entry's `max_len` figure from `aspis_crypto::fuzz`'s module doc is reached by a seed, and longer inputs are refused.
- **Overrides of the gate's defaults**, each measured in C71:
  - the 2 s timeouts: the slowest seeds of `abnf-grammar`, `abnf-match` and `abnf-vectors` took 307, 464 and 279 ms with the first budgets. Every slowest seed is under a quarter of its timeout.
  - `abnf-match`'s speed. In the first campaigns it ran at about 32 executions a second and added 18 inputs in 40 minutes: a seed of 64 KiB + 1 octet, to reach the input limit, held libFuzzer's length control at its maximum from the start, and every input was matched four times at up to 250,000 steps each. Its fixtures now have small budgets of their own, so no seed is longer than the longest vector line (about 6.4 KiB, a whole interface file in C07's `grammars/idl.vectors`), and it re-matches only inputs up to 1 KiB to show determinism.
  - `abnf-grammar`'s memory: Auto and Strict loads are held at once to compare them, 51 MiB at the loader's node limit. Its RSS backstop: libFuzzer keeps its corpus of inputs up to 1 MiB in memory, and peak RSS passed 512 MB within a minute. The counted 128 MiB is the bound that matters.
  - `abnf-grammar`'s checks are bounded, so a timeout is the parser's: 16 rules, 40 matches at most, and 100,000 steps a match and 500,000 for all of them.
  - `idl-front-end`'s 10 s timeout, 192 MiB and RSS 2048 MB, measured in C71's C07 follow-up. C07's entry checks a file, then each visited minor's canonical form again, and the target checks it twice more for determinism. The checker refuses a file whose canonical form is over the source limit ([Types](#types), Limits), so no form is over 1 MiB. The slowest seed, `dense-minors`, is a valid file of 864 KiB: structs of 200 optional fields added at 18 minors, which C07's entry checks at 19 minors, the most it visits. Its canonical form fits the limit with about 13 KiB to spare, so it is near the largest file of its kind that checks. It took 1.7 to 1.9 s in the fuzz build, under a fifth of 10 s, and 0.84 s in the test build: the fuzz build, with debug assertions, overflow checks and coverage instrumentation, is about twice as slow. `tests/bounds.rs` doubles the test build's figure and holds the slowest seed, on the laptop, to a third of the timeout ([Costs in the tests](#the-harness), below), so a CI runner up to three times as slow still ends within it, and `fuzz replay` runs the seed in the fuzz binary under the timeout. The seeds peaked at 82 MiB, under half the bound. The RSS backstop is `abnf-grammar`'s reason: a corpus of inputs up to 1 MiB.
  - `idl-decode`'s 8 s timeout, 4 s until C30a. Its wire grammars judge every input ([Match budgets](#the-harness), below), and a 16 KiB message can take one 3.1 M steps a match. The costliest input found, a request of `aspis.authz` padded to the longest input, took 1.42 to 1.47 s in the fuzz build on a busy laptop, and before C30a a fixture's reply took about 840 ms. A message over 1 KiB is judged a second time without the grammar, which still shows the decoders are deterministic, as `abnf-match` re-matches only short inputs. The slowest seeds, requests of `aspis.authz` with a certificate of 10 KiB, took 660 to 710 ms there. At 4 s, a runner three times as slow would have had no room.
  - `initfs-parse`'s 2 s timeout, measured in C17b's coverage review. The reader refuses a repeated name by comparing each entry with every earlier one, unless the names ascend, as the builder writes them, so an image whose names don't ascend costs time quadratic in its entry count, which only `max_len` bounds. The slowest seed, `max-entries`, holds the 8,191 entries 1 MiB holds, with two names swapped. It took 163 to 168 ms in the fuzz build, about half of it in two parses (the target's own and its determinism check), and 64 to 66 ms in the test build. That is under a quarter of 1 s, but on a runner three times as slow it is half of 1 s. At 2 s the fuzz build takes under a tenth of the timeout on a laptop.
  - `crypto-decode`'s and `crypto-differential`'s long ML-DSA-65 vectors. The 25 ACVP ML-DSA-65 sigGen and sigVer vectors have messages of up to 8,192 octets. 12 of them are longer than `crypto-decode`'s `max_len` allows, and 16 are longer than `crypto-differential`'s. `crypto-decode`'s is the larger, since its `verify` also takes the composite's longer key and signature. The module doc's `max_len` is C08's choice and is kept, so seeds made from those vectors are cut to `max_len` and named with a `-cut` suffix. A cut vector's message changed, so it fails verification; a failing sigVer vector, cut or not, fails as its reason says (a changed hint or z may already fail at decoding). The sigGen and passing sigVer vectors that fit, 7 and 2 in `crypto-decode` and 5 and 1 in `crypto-differential`, reach the accept path, as RFC 8032's and RFC 10073's do. The whole vectors still run in `crates/crypto/tests/fuzz.rs`. In `crypto-differential`, only the passing vectors that fit reach libcrux's ML-DSA-65 verification, since the oracle is asked only when `aspis-crypto` accepts.
  - `crypto-differential`'s AEAD sealing. Primitives 10, 11 and 21 take a plaintext up to 16,384 octets, but the target's `max_len`, 6,588 (the module doc's ML-DSA figure, kept), leaves about 6,540 octets of plaintext. So the differential compares sealing with libcrux only up to about 6.5 K. `crypto-aead` opens records up to TLS 1.3's limit, and C08's `tests/fuzz.rs` seals at 7,000 octets and at the record limit.
  - `tree-record`'s 2 s timeout, measured in C27. The generated grammar judges every record of at most 65,536 octets. The slowest seed, the longest template, took 204 to 232 ms in the fuzz build on a laptop, about 3.2 times the test build's 66 ms, and the costliest record built by hand 265 ms: under a seventh of 2 s, for a CI runner three times as slow. `tree-proof` and `tree-root` keep the defaults: their slowest inputs took 5 and 2 ms.
  - The `crypto-` targets keep the defaults. Their slowest seeds took about 2.4 ms (composite verification in `crypto-decode`), 0.3 ms (16 KiB records in `crypto-aead`) and about 78 ms (composite signing on both sides, with its own verification and the one-bit-flip check, in `crypto-differential`'s `composite-ctx-255-flip-rsa`) in the fuzz build, against 0.9, 0.2 and 27 ms in the test build, all on a laptop. The test build runs the host's hardware backends for `aspis-crypto`'s primitives, where the fuzz build runs the shipped software ones, so `crypto-decode`'s verification is about 2.6 times as slow there. `crypto-differential`'s slowest seed is about 2.9 times as slow, most of it RSA's work, which has one backend in both builds. Both builds run libcrux's portable code. Every slowest seed is under 8% of the 1 s timeout. `crypto-aead` doesn't allocate. The other two do: for RSA's big integers, in `aspis-crypto` and in the oracle; for ML-KEM's and ML-DSA's larger state in `aspis-crypto`, whose `composite` feature turns `alloc` on; and libcrux's HKDF expand takes two buffers a call, at most about 12 KiB. Their peaks are about 0.1 MiB each, against the 64 MiB limit.
  - C19's `boot-manifest` keeps the defaults. Its slowest seed, `most-entries`, took 2 ms in the fuzz build.
  - C20b's two targets keep the defaults. Neither allocates, and every seed of both took under 1 ms in the test build.
  - C85's `crash-copy` keeps the defaults. Its slowest seed, `copy-piece-doubled`, took 17 ms in the harness's `measure`, since a copy of three pieces is opened twice, and its peak was 1.0 MiB. **Still owed: its CPU-hour campaign and coverage review.** `crypto-decode`, `crypto-differential`, `idl-decode`, `idl-generated` and `idl-bind` owe an hour each too, for X-Wing and `aspis.crash.record`.
    - C22's three targets keep the defaults. `store-mount`'s slowest seeds, `calls-full` and `max-len`, took about 17 ms and 12 ms in the fuzz build and 10 ms and 7 ms in the test build, since every block is encrypted, and its peak was 0.7 MiB. `tests/bounds.rs` keeps the factor of 5 between the two builds that was measured before that. In smoke runs of 12 seconds the fuzz build ran about 240 scripts a second, and 11,600 inputs of `store-format`. Every seed of `store-format` took under 1 ms in the test build, and `gpt-read`'s slowest 1 ms.
  - C23's two targets keep the defaults. `names-resolve`'s slowest seed took 2 ms in the test build, once the grammar was loaded, with 0.7 MiB, and `names-stored`'s under 1 ms in the fuzz build, with 0.1 MiB, since its tree is a small one.
  - C21's `entropy-core` keeps the defaults. Its slowest seed, `max-len`, took 7 ms in the fuzz build and 3 ms in the test build, with a peak of 0.1 MiB. The slowest script found by hand, 2,048 submissions of 512 octets of jitter with as many requests between, took 76 ms.
  - No other `idl-` target needs one. Every wire vector, every seed and 5,296 generated messages were judged within the wire grammars' budget (below), and a 65 KiB IDL file was judged in about 150 ms, so the IDL agreement needs no lower cap.
- **Match budgets.** The targets match with `fuzz_gate::FUZZ_LIMITS`: the default load limits, with 1 M steps a match, 8 M a vector file and 16 MiB of match memory. The generated wire grammars of `idl-decode` and `idl-generated` are loaded with them too, strict, as the catalog loads a publisher's, but with 8 M steps a match (`fuzz_gate::WIRE_LIMITS`): a wire grammar's repetitions stop at the declared bounds, so its work is linear, but the fixtures' structs with an open tail, padded to `idl-decode`'s longest input of 16 KiB, took 3.1 M steps, about 190 an octet. So the wire grammar judges every input, and an input it can't judge is a finding in both targets, as for the agreement oracles below. The exceptions are in `idl_targets::GRAMMAR_MAX`, and past their lengths the two decoders judge alone. One is a boot manifest over 1 KiB (C19): a valid one of 16 KiB took up to 50 M steps. The other is a message of `aspis.log` over 4 KiB (C74a): the answers of `read` and `crashes` took 740 and 530 steps an octet, whatever bounds their lists have. So 16 KiB of them would take 12 M and 9 M, and 4 KiB took 3.0 M. A second test holds what is within those lengths to half the budget. A test pads each rule's longest seed to the longest input and checks that it is judged within half the timeout on the laptop, and within the whole timeout on Linux ([Costs in the tests](#the-harness), below). The longest repository vectors, whole interface files in C07's `grammars/idl.vectors`, take about 450,000 steps a match and 3 M for the file. A test checks that every repository vector is still judged, and agrees, within them. The repository's grammars are linear, so only an input that needs the steps takes them. But their steps' costs differ: `kernel-args`' are the costliest measured, about 250 ns each in the fuzz build (`abnf-match`'s two matches of a 64 KiB line take 2 M steps in about 0.5 s). No figure bounds every grammar, since a step compares a literal with the input, so a long literal makes a step costlier. A vector file of long `kernel-args` lines spent the 8 M a file in 1.4 to 1.75 s, so `abnf-vectors`, which checks each file twice, ran over its 2 s timeout. It checks with 1 M a file (`fuzz_gate::VECTORS_LIMITS`), which still judges every seed: the costliest, a single line of `grammars/idl.vectors`, takes about 760,000 steps. A file that spends both checks' 1 M at `kernel-args`' cost takes 0.4 to 0.5 s, as `abnf-match`'s two matches of a 64 KiB `kernel-args` line do: a quarter of the 2 s timeout. `abnf-grammar`'s matches of a loaded grammar take 100,000 steps each and 500,000 in all. Their inputs are the empty string and the grammar's first 4 distinct literals of at most 256 octets, its own before RFC 5234's (before, they were always RFC 5234's `0`, `1`, `A` and `B`), so a step compares at most 256 octets: grammars of 256 alternatives of up to 256 octets, matched against their own longest literals, spent the 500,000 in 10 to 20 ms in the test build. Grammars that aren't the repository's keep 250,000 steps a match and 1 M a file (`fuzz_gate::SYNTHETIC_LIMITS`): `abnf-match`'s budget fixtures, whose steps are costly, about 117 ns each in the instrumented build, and the generated grammars of `abnf-generated` and the differential, where a match can be exponential. `abnf-generated` makes up to 38 matches a case (6 shortest derivations, and 16 inputs matched context-free and with constraints), so every match of a case takes its steps from one allowance of 1 M, the `file_steps` that bounds a vector file, and a case takes at most 1 M steps however many of its matches run out. Before, the nightly found a case of 7.6 M steps, over the 1 s timeout on CI's runner (`regressions/abnf-generated/every-input-runs-out`). The matches spend the allowance strongest check first: the shortest derivations, then each input's context-free match, then the constrained match, which runs only where the context-free one answered. Over 1,163 inputs, the seeds, the regressions and a local corpus, the allowance cost 14 of 6,867 context-free verdicts, in 3 cases, and 77 of 6,856 comparisons of a constrained verdict with a context-free one, in 13 cases. Those comparisons are the target's only check of the constrained matcher, and in a costly case they go first. An allowance of 1.5 M would cost 14 comparisons (4 cases), and 2 M would cost 6 (3 cases). The costliest case measured spent 1 M in about 74 ms in the fuzz build on a laptop; at the fixtures' cost a step it would take 117 ms, and at `kernel-args`', 250 ms, at most a quarter of the timeout. A generated grammar's literals are at most 3 octets, so its steps compare little. `tests/bounds.rs` checks that `every-input-runs-out` spends the whole allowance, and holds every seed and regression to a third of the timeout on the laptop, and to 0.55 of it on Linux, with the fuzz build taken as 3.5 times as slow as the test build, as measured on that regression. `abnf-match` makes at most four matches an input, and the differential one, so the per-match budget bounds them. The defaults' own budgets stay covered by `crates/abnf/tests/budgets.rs`.
- **Costs in the tests.** `tests/bounds.rs` and `tests/linear.rs` hold inputs to a share of their target's timeout, and must say the same on a slow or busy machine. They judge on two scales: the laptop's on macOS, and the machine's own on Linux. On one laptop the same input has taken from 156 ms to over 1 s of processor time as the cores' clock changed, and longer on the clock on the wall. So on macOS they measure a cost (`fuzz/gate/tests/common/cost.rs`): the process's processor time, every thread's, divided by that of fixed reference work timed right before and after it, as the median of five rounds. The reference allocates nothing, so a slower allocator raises the cost as a slower parser does. The figure is given in the time of the laptop the timeouts were set on, at its full clock, where the reference takes 6.5 ms. Another kind of core runs the parsers and the reference at another ratio. On CI's `ubuntu-24.04-arm` runner the reference took 8.0 to 8.1 ms, but the seeds came to 1.5 to 2.2 times their cost on the laptop, those that hardly allocate too, and `dense-minors` failed at 1.70 to 1.71 s of 1.67 (2026-12-23). So on Linux the cost is the processor time itself, held to a larger share of the timeout: 0.55 for a seed and two thirds for any single run, at the same factor for the fuzz build. The limits are at least 1.29 times what the runner took: 2.13 of 2.75 s for `dense-minors`, and 0.26 of 0.39 s for the longest `kernel-args` lines. Those figures are from the slower of the runner's two speeds, which CI's logs put 1.3 to 1.4 times apart, so the faster one has more to spare. The laptop's limits are the ones that find a slowdown early, and the rest of this item gives them. On the laptop `tests/bounds.rs` holds each seed, at its target's factor for the fuzz build, to a third of the timeout. `tests/linear.rs` holds the longest inputs to half, and on Linux to the whole timeout, since no runner had measured them when that was set. Work done only on an input's first run, or only on some runs, escapes a median, so no single run may cost more than 1.5 times those limits, which is half the timeout for a seed. On Linux that is 1.2 times, and never more than the timeout, which is all that a single run of a longest input has there. An input over a limit is measured again, by the whole test in three fresh processes, and fails if two of them find it over too. `tests/linear.rs` also holds a parser's processor time on 16 times the input to at most 64 times, timing the two in turn. A run that has used 5 minutes of processor time counts as a hang and ends the test. Processor time leaves out a run that sleeps or waits. The parsers can't, being `no_std`, and for the harness's own code around them, `fuzz replay` runs every seed under the timeout itself. Steps would be steadier still, but only the matcher counts them.
- **The agreement oracles' budgets.** The reference matcher judges agreement with `fuzz_gate::ORACLE_LIMITS`: inputs up to `AGREEMENT_MAX`, 65 KiB (the matcher's default input limit, which every vector is held to, plus 1 KiB), and a step budget linear in the input with no cap (100,000 steps and 1,000 an octet). The grammars it judges are linear, so running out of a budget there is a finding, never a skipped input, with one exception below. `abnf-constraint` and `idl-front-end` take longer inputs (1 MiB); judging a 1 MiB constraint line takes the reference matcher about 2 s and 320 MiB, over the target's bounds, so `tests/linear.rs` judges 1 MiB lines and IDL files, accepted and rejected, outside the fuzzer, and checks that 65 KiB ones stay within half the targets' memory bound, and within half their timeout on the laptop or the whole of it on Linux ([Costs in the tests](#the-harness), above).
- **Limits of the oracles:**
  - with constraints on, the matcher runs its states in groups and takes more steps, so it can run out of budget where the context-free match answers. `abnf-generated` and `abnf-match` compare the two only where both answer;
  - a valid generated grammar can make a match exponential (`R0 = "" / 2*2( HTAB R0 )` takes more than 256 M steps on 36 octets), and repetitions of mutually recursive rules can nest past the depth limit, so `abnf-generated` allows running out of steps, memory or depth, but never a refusal as too long. The differential bounds the rate: it fails when 1 % of its inputs run out (34 of 458,548 inputs and shortest derivations did, over 40,000 cases of seeds 0 and 71);
  - the stub reads `'` as itself, so the GRUB round trip can't see a missing `'` escape. Its test hands the check a missing `\` escape and an unquoted space instead;
  - with its constraints on, C06's matcher takes steps quadratic in the length of a run of name octets (`a-z`, `0-9` and `_`) where `grammars/names.abnf` expects a `label` or `member-name`: about n² / 2 for a run of n, where the context-free match takes about 10n. The rules are an unbounded repetition that the constraint `length at most 63` cuts, so every end of the run is a candidate. A run of a few hundred octets can pass the linear budget (about 720 for `action-ref`, which tries a name three times, and about 2,100 for the other rules). So `idl-names` and `idl-front-end` leave unjudged an input on which the matcher runs out of steps when its runs of name octets explain it: n² / 2 steps for each run of n, taken 8 times (2.5 times the worst rule measured), reach the input's step budget (`oracle::names_grammar_accepts`). The longest run in an object ID's text form, 16 hex digits between hyphens ([0070](../decisions/0070-the-object-id-format.md), rule 2), never does. Running out on any other input is still a finding. Writing the rules as `*62lchar` would make the match linear, and is C06's and C07's to choose;
  - `idl-decode` and `idl-generated` compare the decoded value through its JSON, since the bindings expose no value the harness can compare. The generator makes every capability index 0 and the encoder numbers them in its own order (an open struct's required fields first), so `decode(encode(x)) == x` compares values with capability indexes set aside; the re-encoding and the decoder's rule that each capability is named once cover the indexes.
- **Error kinds.** `kinds_of` names the kinds an input reaches, matching each parser's error enums without a wildcard. A `kinds!` macro makes each naming function and its target's kinds table from one list, so a new variant doesn't compile until it has a name, the name is then in the table, and the kinds test asks for a seed that reaches it. `kargs-parse` builds `Value::Bare` and `Value::Quoted` by hand, so `unescape`'s `BadEscape` and `BadChar` are reached too. `abnf-generated`'s kinds are its two verdicts. `idl-front-end`'s are `ok` and each diagnostic code; `idl-decode`'s are the frame's outcomes (no module, too short, a rule the reading minor lacks), decided first, then each verdict a generated decoder gives; and `idl-generated`'s are each kind of top-level body and the frame's two outcomes. `aspis_crypto::Error` is `#[non_exhaustive]`, so a `match` outside the crate needs a wildcard and the macro's guarantee can't hold. The `crypto-` targets' tables are plain constants, as `idl-decode`'s is, and their naming function has an arm for each of today's thirteen variants and `undocumented` for any other. `OutputLength`, `SigningFailed`, `KeyGeneration`, `KeyMismatch` and `ReseedRequired`, which no entry returns, get names no table holds, so a seed that reached one, or a new variant, fails the kinds test, and C08's entries panic on any refusal they don't document. `crypto-decode`'s kinds are `empty` and `<entry>-<scheme>-<outcome>` for each outcome each scheme's decoder documents; `crypto-aead`'s are `empty` and each AEAD's `-ok`, `-length` and `-verification` (AES-128-GCM's `-length` and `-verification` need the `quic` feature, and the seeds seal under its key, which exists only with it); and `crypto-differential`'s are `empty`, each primitive's name, when every oracle method that primitive uses answered (`fuzz_gate::crypto_oracle::COMPARED`), `composite-context-too-long` and `composite-zero-randomness`, the composite with a context over 255 octets, or with the hedge, the salt or the blinding seed all zeros and a shorter context, which the entry refuses to sign after comparing only the public keys, and `not-compared` for any other input where a method wasn't asked. The composite's row includes both halves' verification, for the laxness check, so the composite counts as compared only when that check ran. `authzen-answer`'s are what an accepted answer holds (a permit, a denial, step-up hints, a stale tree, a batch, one that ended early, subjects, actions, another page), an input that isn't UTF-8, and each of the reader's seven refusals (C31).
- **Not targets, and why:**
  - the ABNF text parser has no ASPIS grammar to agree with: RFC 5234's own grammar demands CRLF and differs on purpose, so the two-checker differential is its agreement check;
  - the vector-file format has no grammar either ([Vector files](#vector-files));
  - `kernel/src/settings.rs` reads values inside the kernel crate; it becomes a target if that code moves into `kargs`;
  - the text grammars and vectors, the call text and the JSON decoder are C18's and C52's, so `fuzz-gate` doesn't embed them;
  - aspis.rpc gets no target of its own: `idl-decode` and `idl-generated` reach it through the same runtime.
- **Seeds.** Every vector line is a seed, framed for its target, and so are inputs exactly at and one past each loader limit: 16,384 and 16,385 rules, the node limit, nesting 64 and 65, `; uses:` depth 8 and 9, and 1 MiB and 1 MiB + 1 octet. Committed seeds cover the error kinds those miss. `abnf-match`'s budget fixtures reach their budgets on inputs of at most 257 octets: the input limit 256, the depth limit 64, 10,000 steps and 4 KiB of match state. `abnf-vectors` takes every vector line on its own, with the file's directives in force at the line, and whole files only up to 10,000 octets, since libFuzzer spends its time mutating a long one. `idl-names` adds the names' limits, each at and one past it: a label of 63 octets, a name of 255, a major and a minor of 65535, an action reference of 326 octets, error codes 0, 1, 65535 and 65536, and each reserved word as a label and a member name. `idl-front-end` takes every line of `grammars/idl.vectors`, every embedded IDL file, its canonical form at each minor, and the front end's limits at and one past each: nesting 32, 16 `use` lines, 64 attributes, 4096 members, a label of 63 octets, a file of 1 MiB, 4096 names on a `use` line, 4096 errors in a method's list, 4096 items in a list and 64 qualifiers in a `cap<...>`; a small file cut after each token with an unterminated `//` appended, which reaches each of the parser's error returns after trivia; two files of structs of 1 MiB: one whose canonical form is 2 MiB, which the checker refuses (C07's entry once panicked on such a form), and one whose form fits; and `dense-minors`, the target's costliest seed ("Overrides"). It also takes every file of the `[kernel]` conformance corpus, `crates/idl/tests/data/kernel/{ok,bad}/`, which sits under no interface root, so the embedded interfaces don't hold it: `fuzz/gate/build.rs` embeds whatever files the corpus holds. Committed seeds reach three codes the rest miss, and each checker rule, import path, compatibility step and doc-comment form that the first campaign's coverage review found unreached and a seed can reach (the rest are [L46](#l46-what-the-idl-targets-cant-reach-yet)): one small file each, valid or refused, under `fuzz/seeds/idl-front-end/`. `idl-decode` takes every line of every embedded wire vector file, framed for each module that reads its minor; each ok vector of a minor after 0, read at the minor before, which reaches the too-new verdicts and rules the minor lacks; the samples of a `[kernel]` interface, which has no vectors; and bound seeds, each string, byte string or sequence whose bound is over 64 (the samples stop at 64) at its bound and one over; and hand-made seeds on `org.example.kinds`, built with the dynamic codec: a strict request with 8 and with 9 tail fields too new, a request with two values too new, and the `[format(json)]` `note` arm holding each JSON form the embedded validator tells apart (objects, duplicate keys, escapes, surrogates, noncharacters, nesting at its limit and one past). `idl-generated` takes, for each module and top-level body, empty choices and 32 mixed octets. The `crypto-` targets' seeds are all generated, from `crates/crypto/tests/data`'s RFC and ACVP vectors, and none is committed. `crypto-decode` takes every key, share, ciphertext, signature and identifier there, framed for its entry and scheme; the Ed25519 identity and its non-canonical encoding y = 1 + p; an s of ℓ; composite keys whose RSA half isn't RFC 10073's DER for a 3,072-bit odd modulus and the exponent 65537 (`der-length`, `negative-n`, `short-n`, `even-n` and `e-of-3`, for `public_key` and for `verify`); X25519's u = 0 and u = 1; lengths one short and one long for each type; contexts of 255, 256 and 300 octets; RFC 8032's and RFC 10073's signatures over a changed message; signatures over a message with the composite's prefix; and each entry's octet alone. `crypto-aead` takes messages of 0, 8, 300, 16,384 and 16,624 octets sealed under the entry's fixed key with each AEAD; the longest with one octet more, which the entry's cut drops, and one octet longer sealed, which the cut leaves without its tag's last octet; short inputs; and RFC 9001's packets and Retry tag. `fuzz/gate/tests/crypto.rs` holds each seed to the outcome its name gives (opened, refused for its length, or failed verification), so a regression in opening long records or in the cut can't pass as another seed's kind. `crypto-differential` takes filler of 0, 40, 300, 2,000 and 6,000 octets for each primitive, every vector laid out as the entry reads it, the composite with each pinned RSA key under two lots of randomness, one that flips a bit of the ML-DSA-65 half for the laxness check (`flip-ml-dsa`) and one that flips a bit of the RSA half (`flip-rsa`), and with randomness that is all zeros or has one all-zero part (`zero-randomness`, `zero-hedge`, `zero-salt` and `zero-blinding`), then with contexts of 255, 256 and 300 octets, RSA signing with each pinned key, RSA verification of RFC 10073's and Wycheproof's signatures and of malformed moduli, and SHAKE256's and HKDF's output lengths at both ends of their ranges. The `call-` targets' seeds are all generated too: each line of `grammars/call-header.vectors` goes to the target that decodes its rule, framed for it, but for the lines of traffic between network servers, which go to `rpc-frame` and `rpc-translate` (C29), and the error key alone; and the limits of each, at and one past: the longest inline message and input, the most extensions a header holds, the most fields of a protocol reply's tail, the most entries of a batch, an envelope of 768 and 769 octets, and causes nested 3 and 4 deep (C18). `authzen-answer`'s are generated from every answer in `grammars/authzen.vectors`, a batch under each semantic, with one input for each refusal, answers reversed, spaced and escaped, and the longest ones (C31). `rpc-translate` also takes every message on kernel IPC in `call-header.vectors`, bodies at the length that spills and at the 256 KiB limit, and the longest headers (C29).
- **Dictionaries.** `build` writes `build/fuzz/dict/targets/<target>.dict`, beside C07's per-grammar files in `build/fuzz/dict/`, so the names can't collide. Entries are the literals of the target's grammars, from `Grammar::literals()`, and the target's own words: ABNF tokens, directives and core rule names for `abnf-grammar`; frame headers and big-endian interesting integers for `abnf-match`; directives and tags for `abnf-vectors`; `BOOT_IMAGE=` and the escapes for `kargs-grub`; the separators, limits, reserved words, pieces of the object ID text form and embedded interfaces' references for `idl-names`; the built-in types, attributes, IDL fragments, pieces of the object ID text form, doc comments' Markdown tokens and the lexer's rarer UTF-8 forms for `idl-front-end`, where a piece is at most 64 octets and a whole text is 72 (C09); each module's frame, the big-endian interesting integers, every wire grammar's literals and JSON's tokens for `idl-decode`; the frames alone for `idl-generated`, whose other octets are choices; each algorithm's OID, TLS codepoint and JOSE name, the composite's prefix and label, the fixed octets around its RSA modulus (`3082018a0282018100` and `0203010001`), the Ed25519 identity, y = 1 + p and ℓ, the context lengths and big-endian integers for `crypto-decode`; the prefix, the label and the length fields' limits for `crypto-differential`; none for `crypto-aead`, since a tag that verifies can't come from a dictionary; and, for `object-id-text`, the pieces of the text form, the Nil UUID, each registered class's field between its hyphens, and the octets the parser judges apart from a lowercase digit (C09); and, for the three `call-` targets, one dictionary: the call-header grammar's literals, word 0 of each message type and of an error reply with method 0, the protocol methods' numbers, a trace context's first word, the spill length's limits, an envelope's `cause` and `retry_after` tags, and big-endian integers (C18). libFuzzer's limit of 64 octets an entry holds. C07 has since put `abnf::dict` on main; switching the literal half to it is left for a later follow-up.
- **The grammar generator** (`fuzz_gate::generate`) is deterministic, seeded by a 64-bit seed or driven by libFuzzer's bytes. It writes 1 to 6 rules with every ABNF construct: alternation, concatenation, groups, options, every repeat form, every kind of char-val and num-val, and the core rules. No grammar is left-recursive, by construction: a reference back to an earlier rule comes only after an element that must consume at least one octet. Every rule derives a string, and the sampler falls back to each rule's shortest derivation at its depth bound. Each case has up to 16 inputs of at most 64 octets: derivations, which must match, single-octet mutations of them, and random strings. Nesting stays at most 4 deep.
- **The ABNF differential** (`cargo xtask fuzz differential`). Case `i` of seed `S` is generated, loaded by `crates/abnf`, and its inputs judged context-free. The case is written as `case-<i>.abnf` and `case-<i>.vectors` with Rust's verdicts as tags. Then `tools/ci/check-grammars.py`, unchanged, judges batches of 50 cases with a timeout each. A FAIL line is a disagreement. A traceback, a timeout or another exit status is a Python-limit event: the batch is bisected to its case, with 30 s for each case alone, and the case is recorded apart. Inputs where Rust's budget ran out are dropped and counted, and a derivation Rust doesn't match fails the run, since both checkers could share that bug. `--budget s` stops starting batches after s seconds, so a nightly reports what it has before its job's limit. `--self-test`, run per change, writes a case with one tag flipped, which must give a disagreement, and judges it with no time, which must give a Python-limit event.
  - Python's `abnf` 2.9.1 is a complete recognizer for what the generator writes. Nested repetitions that can match nothing cost it polynomial time, and at 192 nested references a matching input fails to match (its recursion limit, swallowed). Inputs of at most 64 octets and nesting of at most 4 stay well clear of both. `check-grammars.py` keeps one match for each end position (C30a), as the library does for repetitions only. Without that, a vector of 673 octets with many length-prefixed fields took over 4 GiB.
  - The first runs (C71): 8,000 cases with 64,161 inputs, with no disagreement and no Python-limit event; then 20,000 more cases with 159,668 inputs (seed 71). There was no disagreement. There was one Python-limit event, case 5461 of seed 71, on which Python gave no answer within 300 s, while Rust answered within its budget: a right-recursive rule whose body repeats overlapping alternatives (`2*( %s" aZ" / %s"z" / CHAR )`), where Python's backtracking tries every split. A Python-limit event isn't a disagreement ([Triage and disclosure](#triage-and-disclosure)): one case in 20,000 is under the 1 % the harness allows, so the generator isn't steered around it yet.
- **Time boxes count fuzzing, not the corpus load.** libFuzzer's `-max_total_time` counts from the process's start, and libFuzzer first runs every seed, regression and corpus input, which grows every night. So `run` gives libFuzzer a generous `-max_total_time` as a backstop (twice the time asked, and 10 minutes more), and stops it with SIGINT `--time` seconds after its `INITED` line (in fork mode, its "starting to fuzz" line). `/usr/bin/time` ignores SIGINT and still reports, and libFuzzer's exit status 72 on SIGINT counts as clean, with one worker only if the log reports no finding (below): a SIGINT that lands while libFuzzer reports a crash or a timeout ends it with 72 too, perhaps before it has saved the input. Two watchdogs keep a hung libFuzzer from eating a CI step's time. The first kills a libFuzzer that says it is exiting on the SIGINT and doesn't. A fork-mode parent, which says that a job ended on the SIGINT, has 2 minutes, since it waits for its jobs. That happened three times on CI in December 2026. The logs of the jobs it was still waiting for are kept beside the run's, and the run counts as clean only if none of them reports a finding and it left no artifact but a late alarm's (below). A run with one worker has 10 seconds after its `run interrupted; exiting` line, since it has nothing to wait for. That happened once, on 2026-12-23, in the smoke step: libFuzzer's signal handler allocates before it exits, so it hangs when the SIGINT lands inside the C library's allocator. Such a run counts as clean only if its log reports no finding and it left no artifact but a late alarm's. A crash's report, a panic's message or the memory bound's is a finding wherever it stands in the log. A timeout's, from its `ALARM: working on the last Unit` line on, is one only before the exit line: after that line the alarm goes off for the input that the stop interrupted, in a process that no longer runs it. That holds in a fork-mode job's log too. Such a late alarm may leave an artifact, as in the nightly of 2026-12-23: its handler prints the input, opens `timeout-<SHA-1>`, and hangs in the allocator before it has written an octet. `run` takes such a file for a late alarm's only on evidence (`gate/src/late_alarm.rs`): the process's log, after its exit line, prints an input with the SHA-1 in the file's name, or names the file, which holds an input with that SHA-1. An input over 256 octets isn't printed. Then the file must be empty and no older than the last line of that log, with no more such files than logs whose alarm was cut short there. With one worker, whose log `/usr/bin/time` ends, it must be newer than the exit line. When it has the input, `run` replays it once, by itself, since the stop may have interrupted a slow one. If it ends without a finding in less than the target's timeout, the file moves to `build/fuzz/logs/<target>-<seed>-late-<name>` and the run is clean. Otherwise it stays, with the input in it, as a finding. Any other new artifact counts. A run still going 10 minutes past its backstop is killed and counts as a finding. The kill spares `/usr/bin/time`, so the run's CPU time is still reported. A run that got less fuzzing than asked prints a warning; `smoke` fails when a target got under half its time box.
- **Run records.** Each `run` is timed by `/usr/bin/time -p`, whose user and sys seconds include the fork-mode children libFuzzer waits for. That measured CPU time, corpus load included, not workers times wall time, is what the gate's CPU-hour counts. `build/fuzz/runs/<target>.tsv` gets a line a run: the time; the build, the first 16 hex digits of the target binary's SHA-256, so the record names what ran, uncommitted changes and all; the commit and whether the tree was dirty; rustc and cargo-fuzz; the seed, workers, wall seconds, seconds of fuzzing after the load, and CPU seconds; executions, in all and after the load; coverage, features, corpus size, the counts of crashes, timeouts, OOMs and new artifacts; and whether libFuzzer ended cleanly, by exiting 0 or stopping, by itself or killed in its exit (above), when `run` interrupted it at the end of its time, and in fork mode with no job's log printed but a stopped job's after that stop (below). In fork mode, the figures are the parent's last status line's (`#N: cov: C ft: F corp: K exec/s: E oom/timeout/crash: O/T/C time: Ts job: J dft_time: D`), over every job it has merged, and every execution counts as after the load, since the parent doesn't count the merge that loads its corpus. The jobs still running at the end, up to one a worker and each at most 300 s, aren't merged. So their executions and coverage are missing from the record, though `/usr/bin/time` counts their CPU time, since libFuzzer waits for them before it exits. The parent prints a job's status line before it counts that job's crash, timeout or OOM, and it counts a timeout or an OOM only when it ignores them. So under the `-ignore_*=0` flags `run` passes (below), a fork-mode record's crash, timeout and OOM counts stay 0, even on a finding. When a job ends with a status the parent doesn't ignore, the parent prints that job's whole log after its last status line, from `INFO: log from the inner process:` on, and exits with the job's exit code. It does so on a finding, and on macOS at nearly every stop, since libFuzzer there reads a job's raw wait status and takes the stopped job for a crash. `run` sends its SIGINT to libFuzzer's whole process group, so every job and any merge subprocess gets it, but the parent ignores SIGINT while any job or merge subprocess runs. If the SIGINT lands while none runs, the parent stops itself, exits 72 and prints no inner log. If it lands while only a merge subprocess runs, it stops just that merge, which the parent retries, and nothing stops the parent: it goes on fuzzing until the `-max_total_time` backstop, and the run is recorded clean but far past its time box. Resending the SIGINT until libFuzzer exits would close that gap, and is left to a follow-up. `run` takes none of its figures from the inner log, only when it begins. Before C71's fork-mode fix, `run` took the inner job's figures instead. So a fork-mode record made before that fix (one whose commit is earlier than the fix's, or whose dirty tree lacked it) undercounts executions, coverage, features and corpus size if its run printed an inner log: on macOS, nearly every fork-mode run that `run` stopped. Those records' CPU-hours stand, since `/usr/bin/time` gives them, and so do the findings they record. A clean one made on macOS, though, doesn't rule out a finding that reused an artifact's name, which only the fix's inner-log check (below) catches. On Linux, by libFuzzer's source, a stopped job reads as interrupted and no inner log is printed, so only a run that ended on a finding was affected there, and the nightlies, which run on Linux, keep their figures unless they ended on a finding. An unclean end is a finding even with no new artifact, since libFuzzer reuses an artifact's name for the same input, and an in-process run prints no crash count. On macOS, though, a fork-mode run exits 0 on a finding just as on a stop: the parent exits with the job's raw wait status, and the low byte of that status is 0 whenever the job exited with one of libFuzzer's exit codes (`FuzzerFork.cpp` and `FuzzerUtilDarwin.cpp`, libfuzzer-sys 0.4.13). So in fork mode `run` takes an inner log as an unclean end, whatever the exit status, unless it is the macOS stop: it began after the stop, and it is a stopped job's. `run` sets its flag to stop the run before it sends the SIGINT, and notes whether the flag was set when it reads the inner log's first line, so an inner log its SIGINT caused always reads as after the stop. An inner log before the stop is a finding. One after it may be a finding's too: a job that ended on a finding shortly before the SIGINT has its log printed only once the parent has merged that job's new inputs and any earlier job's, and `run` may read the line some time after the parent wrote it. So an inner log after the stop is clean only if it is a stopped job's: it has the job's `libFuzzer: run interrupted; exiting` line, and no `ERROR: libFuzzer` or `SUMMARY: libFuzzer` line, which a crash, timeout or OOM prints. Two cases still rest on a new artifact, on any system. In one, a job ended on a finding just before the stop, and the parent hadn't printed its log when the SIGINT stopped the parent itself, with exit 72 and no inner log. In the other, a job was still in its crash handler at the stop, printing its report or writing its artifact, and a job the SIGINT stopped exited before it. The parent prints the log of only the first failing job to exit, so it prints the stopped job's, which reads as the stop on macOS, and on Linux it exits 72 with no inner log. The SIGINT can also cut that crash handler short before it writes its artifact, and then nothing records the finding. On Linux a finding exits nonzero, so the exit status otherwise records it. In fork mode, `run` passes `-ignore_timeouts=0 -ignore_ooms=0 -ignore_crashes=0`, and any new artifact but a late alarm's (above) fails it. `report` sums, per target, only the records of the binary built now, with the measured CPU-hours since the last finding as the gate's number, and counts the other builds' runs apart. A change to a target's code or the toolchain makes a new build, whose evidence starts from zero.
- **Coverage** (`cargo xtask fuzz coverage`). It builds every target with `RUSTFLAGS=-Cinstrument-coverage` into `build/fuzz/target-coverage/`, replays each target's seeds, regressions and corpus once, merges the profiles with the pinned `llvm-tools`, and reports lines, regions and functions on the `src/` of the target's crates, then on each crate over all the targets that cover it. It reports the code generated into `OUT_DIR` as well (`fuzz/gate/src/cli/generated.rs`), which the `src/` reports miss: for an `idl-kernel-` row, its interface's own module of `aspis-interfaces`' `interfaces.rs`, by its `plain`, `buffer` and `fuzz` submodules; for each other row whose paths or extra paths list `crates/interfaces` or `crates/idl-fixtures`, as `idl-decode`'s and `idl-generated`'s extra paths do, `interfaces.rs`, `fixtures.rs` and `conformance.rs` whole, each on its own row. A module's lines are `llvm-cov show`'s, each counted once, since `llvm-cov report` counts a line once for each function around it and ignores `-name-regex`. A generated part that can't be measured fails the target's coverage, and so the nightly shard. It writes `build/fuzz/coverage/summary.md`, each target's `report.txt`, `summary.json`, HTML and a `generated-<part>.txt` for each generated part, with the lines and regions it never ran. Branch coverage needs an unstable `-Z` option, so it isn't counted.
- **Seams for later:**
  - **`--budget s`** on `nightly` caps all the targets' fuzzing together: each gets `--time` or its share of the budget, whichever is less, so a new target shortens the others' runs instead of pushing the job past its limit.
  - **`--shard i/n`** on `list` and `nightly` deals the targets out in turn. The nightly `fuzz` job is a matrix over `--shard 1/10` to `--shard 10/10`, ten shards since C29's `rpc-peer`, each with its own corpus cache; the count is one constant, `fuzz_gate::NIGHTLY_SHARDS`. With 80 targets (C17a's 13 `idl-kernel-` rows, C17b's three loader rows, C18's eight `call-` and `idl-bind` rows, C20a's `idl-kernel-device`, C22's three, C20b's `pci-config` and `virtio-device`, C19's `boot-manifest`, C23's `names-resolve` and `names-stored`, C21's `entropy-core`, C18's `call-reader`, C28's five `x509-` rows, C27's three `tree-` rows, C31's `authzen-answer`, C25's `key-record`, C75's three `net-` rows, C29's `quic-datagram`, `quic-handshake`, `rpc-frame` and `rpc-translate`, C30a's `authz-state`, C85's `crash-copy`, C34c's `public-cert`, `nts-wire` and `tcp-client`, C29's `rpc-peer`, C75's `net-settings`, C26a's `policy-text`, C74a's `log-ring` and `log-kept`, C36's `ca-request`, C32's `authzen-request`, and C33's `schema-text` among them), each shard holds 8, each target at 525 s (4,200 / 8). An eleventh shard comes when a shard would hold 9 (466 s), at 81 targets, when the `nightly_shards` test fails. History: the job became a matrix of two in C71's C07 follow-up, when one job's share per target fell to 381 s at 11 targets, grew to five with C17a, to six with C22, to seven with C21, whose rows would have put 9 in a shard, to eight with C27, to nine with C29, to ten with C29's `rpc-peer`, for the same reason. A shard's targets depend on their rows' order and on the count of shards, so each nightly shard restores every shard's cache and keeps only its own targets' directories: a target that moves to another shard keeps its corpus, and no shard saves another's. A new shard adds its restore step to the nightly and to the per-change `fuzz` job, and a test, `workflows_have_every_nightly_shard`, checks that both workflows restore every shard's cache, each restore key once and after its own key, that the nightly's matrix has every shard, and that the nightly names no other count of shards. The 14 kernel rows are separate binaries, one per interface, as every row is: the build of 35 targets, when C17a had 20 kernel rows, took about 2 s longer than the build of 15, so a shared binary isn't worth a field in the table.
  - **`--redact`**, for the first release ([Triage and disclosure](#triage-and-disclosure)), isn't built yet.
  - **Per-kernel-interface targets.** Built with C17a: each `[kernel]` interface with word codec arms has a row of its own, `idl-kernel-<object>` ([Trust-boundary parsers](#trust-boundary-parsers)), whose entry is the interface's word codec, the generated `fuzz::words` (`kernel_fuzz` in `crates/idl/src/rust/kernel.rs`). The rule is mechanical: a row exists exactly when the interface's `fuzz::WORD_ARMS` isn't empty, and `kernel_rows_are_the_interfaces_with_word_arms` in `fuzz/gate/tests/targets.rs` fails until the table matches. An interface with no arms declares no struct, enum or flags type and has no buffer-borne result, so there is nothing for a row to decode: its calls pass only plain words in registers, whose glue `crates/rt`'s tests cover, and `idl-decode` runs the generic codec over its module. Arms aren't the same as a value in the IPC buffer: a declared type's `Words` decoder may read only a register result, or decode a type aspis-rt only encodes, and 5 of the 13 rows' interfaces pass only words in registers. A row holds the generated codec to its contract all the same. A row's seeds are, for each arm, the value all-zero words decode to, re-encoded, that less its last octet, the arm's octet alone and with a `u64::MAX` count; its dictionary is little-endian words, the bounds and one past them.
  - **The kernel-call fuzzer** is a nightly job of its own, `kernel-calls`, run by `cargo xtask fuzz kernel` ([The kernel-call fuzzer](#the-kernel-call-fuzzer)).

### Trust-boundary parsers

Each parser at a trust boundary, and the chunk that owns it:

| Parser | Chunk | Notes |
|---|---|---|
| Kernel arguments (`crates/kargs`) | C04, C05 | Already a named target ([0041](../decisions/0041-boot-abi.md), rule 5). `max_len` 4096 + 1024. Targets: `kargs-parse`, `kargs-grub` (C71). |
| The initial image (`crates/initfs`) | C17b | [0037](../decisions/0037-initial-image-format-and-contents.md), rule 2. Little-endian. The stub reads it from C17b, to place the root server. Entry: `initfs::fuzz::parse`. Target: `initfs-parse` (C17b), with a round trip by value and a one-way check against `grammars/initfs.abnf` ([The gate for each target](#the-gate-for-each-target), items 2 and 3). |
| The ABNF parser, matcher, constraint checker and vector-file reader (`crates/abnf`) | C06 | Run by the catalog on publishers' grammars, so also bounded in time and memory. Targets: `abnf-grammar`, `abnf-match`, `abnf-vectors`, `abnf-constraint`, `abnf-generated` (C71). |
| The parsers of `interface-ref`, `action-ref` and `error-ref` (`crates/idl-rt`) | C06, C07 | Used by the PDP, the token library and the catalog. Entry: `idl_rt::fuzz::names`. Target: `idl-names` (C71). |
| The IDL front end, projection and compatibility checker (`crates/idl`) | C07 | Run by the catalog on publishers' IDL. Entry: `idl::fuzz::front_end`. Target: `idl-front-end` (C71). |
| Every IDL-generated decoder | C07, C17a | One target per kernel interface with word codec arms: `idl-kernel-<object>`, 14 targets (C17a's 13, and C20a's `idl-kernel-device`), over the word codec. The other 8 with methods (`wait_set`, `eventcount`, `sched_context`, `sched_control`, `interrupt_control`, `interrupt_handler`, `clock` and C72's `power`) declare no struct, enum or flags type and have no buffer-borne result, so they have no word decoder to fuzz and no row; `idl-decode` runs the generic codec over their modules. For other interfaces, one target for the generic decoding runtime, plus a sample of generated interfaces. Applications' generated decoders get the same targets from their compiler run (parity, [0027](../decisions/0027-applications-extend-the-system.md), rule 3). Entries: each module's `fuzz::decode`, `idl::conformance::differential` and `idl::fuzz::generate`. Targets: `idl-decode`, `idl-generated` (C71). |
| Public keys, ciphertexts, `X25519MLKEM768` key shares, signatures and algorithm identifiers (`crates/crypto`) | C08 | [0069](../decisions/0069-cryptography-libraries.md), rules 5 and 8. None of the primitives' crates is fuzzed upstream ([L39](#l39-third-party-parsers)), so these targets fuzz their decoders directly: the wrappers hand raw octets to them. Entries: `aspis_crypto::fuzz::{public_key, ciphertext, key_share, signature, verify, aead_open, algorithm, xwing}`, and `differential`. Targets: `crypto-decode`, `crypto-aead`, `crypto-differential` (C71). |
| The call protocol's framing (`crates/call`): the IPC header, its extensions and spill descriptor, the protocol-method bodies and their replies, and stream messages' bodies | C18 | Every manager and client parses these, and both network servers parse the IPC header, its extensions and its spill descriptor ([0064](../decisions/0064-the-call-header-and-wire-encoding.md), rule 13). Targets: `call-header`, `call-protocol` and `call-stream` (C18's first pull request), whose oracle is `grammars/call-header.abnf` |
| The bind request (`aspis.bind/1`, [Binding](#binding)) with the bootstrap authorizer; the error envelope and the typed errors; the server's and the client's runtime; the canonical-text and JSON encoders | C18 | Every manager and both network servers parse these. Targets: `idl-bind`, `call-envelope`, `call-server`, `call-client` and `call-text` (C18's third pull request), and `call-reader` for a client's end of a stream (C18's fifth). The text has no parser to round-trip through: it is held to `names.abnf`'s `call-text` and `reply-text`, which hold the JSON's grammar, and its values to the dynamic codec's. Struct tails need no target of their own: `idl-decode` runs every generated decoder, tails included |
| QUIC's packets and frames (`third_party/quinn-proto`, vendored and patched) | C29 | Input from anyone who can send a datagram. Entry: `fuzz_gate::quic_targets`. Target: `quic-datagram`. Its CPU-hour campaign and coverage review are still owed. |
| The secure transport's handshake messages (`crates/quic` over rustls) | C29 | Input from anyone who can send a datagram, and answers from other servers. Entry: `fuzz_gate::quic_handshake_target`. Target: `quic-handshake`. Its CPU-hour campaign and coverage review are still owed. |
| The frames between nodes and their capability descriptors, the bodies of the methods between network servers, and the network server's translation (`crates/rpc`) | C29 | [0064](../decisions/0064-the-call-header-and-wire-encoding.md), rules 8, 12 and 13; [0066](../decisions/0066-capability-parameters-and-server-streams.md), rule 4. Input from another node. Targets: `rpc-frame`, `rpc-translate`. Their CPU-hour campaigns and coverage reviews are still owed. |
| The network server's calls between nodes: requests, answers, releases and resets of a peer, in any order (`crates/rpc`'s `calls`) | C29 | [0066](../decisions/0066-capability-parameters-and-server-streams.md), rules 4 and 5; [0093](../decisions/0093-the-secure-rpc-transport.md) (Proposed), rules 11, 13 and 14. Input from another node. Entry: `fuzz_gate::rpc_peer_target`. Target: `rpc-peer`. Its CPU-hour campaign and coverage review are still owed. |
| Stream push between nodes | C29b | Input from another node. Not built yet |
| The object-ID text form (`crates/object-id`) | C09 | [0070](../decisions/0070-the-object-id-format.md), rule 2. Entry: `fuzz_gate::object_id_targets::text`. Target: `object-id-text` (C09). Its CPU-hour campaign and coverage review ([The gate for each target](#the-gate-for-each-target), item 5) are recorded in C09's pull request. |
| The ELF parser (`aspis-elf`), used by every spawner and by the stub for the root server | C17b | [0060](../decisions/0060-processes-native-spawn-and-elf.md), Consequences. Entry: `aspis_elf::fuzz::load_plan`. Target: `elf-load-plan`, which also places every accepted plan of at most 8 MiB and compares it with a copy of its own, with the `object` crate's low-level reader as a second oracle ([Engine and tools](#engine-and-tools)). |
| The startup block's decoder (`aspis-startup-block`), in every process's runtime | C17b | [0060](../decisions/0060-processes-native-spawn-and-elf.md), rule 4. Little-endian, with no grammar. Entry: `aspis_startup_block::fuzz::decode`. Target: `startup-block`. C23's NAMESPACE record owes it another campaign. |
| The object store's blocks (`aspis-store`), which the storage server reads from a disk that may be removable: tree nodes, root records, log blocks, and what a mount makes of a whole volume | C22 | [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rules 2, 5 and 10. No grammar: the tables of [the object store](object-store.md#3-the-format) are normative, with golden images. Entries: `fuzz_gate::store_targets::{store_format, store_mount}`. Targets: `store-format`, `store-mount`. Every block is encrypted, so the targets seal what the fuzzer changes with the tests' key. Their CPU-hour campaigns and coverage reviews are owed, one CPU-hour each, once, on the encrypted store's final code. |
| Paths, the forms of names, and links' targets (`aspis-names`), which a client resolves: what each manager on the way answers is another program's | C23 | [0078](../decisions/0078-the-realm-namespace-and-path-resolution.md), rules 4, 8, 9 and 10. Grammar: `grammars/namespace.abnf`. Entry: `fuzz_gate::names_target::names_resolve`. Target: `names-resolve`, whose campaign and coverage review are owed. |
| Stored directories (`aspis-names`), which the name service reads from a volume that somebody else may have written | C23 | [0078](../decisions/0078-the-realm-namespace-and-path-resolution.md), rule 11. The entries are `aspis.directory.record/1`'s, whose generated decoder `idl-decode` runs too. The pages have no grammar: the interface's file says how one is laid out. Entry: `fuzz_gate::stored_target::names_stored`. Target: `names-stored`, whose campaign and coverage review are owed. |
| What a source hands the entropy service (`aspis-entropy`), and in what order everything else happens to it | C21 | [0076](../decisions/0076-the-entropy-service.md), rules 2 to 11. No grammar: samples may be any octets. Entry: `fuzz_gate::entropy_targets::entropy_core`. Target: `entropy-core`, whose campaign and coverage review are owed. |
| The GUID Partition Table's reader (`aspis-gpt`) | C22 | [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 9; UEFI Specification 2.11, chapter 5. Little-endian, with no grammar. Entry: `fuzz_gate::gpt_targets::gpt_read`. Target: `gpt-read`, whose campaign and coverage review are owed too. |
| The boot manifest (`aspis-boot`), which the root server decodes and checks before it starts anything | C19 | [0073](../decisions/0073-the-root-server-and-the-boot-manifest.md), rules 1 and 8. The image's digest covers it, so no other principal writes it, and the gate doesn't ask for it. Its grammar is `aspis.boot.manifest/1`'s generated one, which `idl-decode` holds it to. Entry: `fuzz_gate::boot_targets::boot_manifest`. Target: `boot-manifest`, whose campaign and coverage review are owed. |
| What a PCIe function answers in configuration space, as the PCIe driver reads it (`crates/pci`) | C20b | [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 5. A device can answer each read as it likes, so an input also holds changes between reads. No grammar. Entry: `aspis_pci::fuzz::run`. Target: `pci-config`, whose campaign and coverage review are owed. |
| What a virtio device writes, in its registers and in shared memory, as its driver reads it (`crates/virtio`) | C20b | [0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rules 6 and 8. No grammar. Entry: `aspis_virtio::fuzz::run`. Target: `virtio-device`, whose campaign and coverage review are owed too. Every run ends with an honest device, which must work after the reset. |
| What the storage server gets (`aspis-storage`): its clients' requests, the kernel's page requests, the memory server's requests to evict, and the answers of the block driver and the entropy service | C22 | [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rules 1, 7 and 8. It has no parser of its own, and no target: generated decoders read every message, which `idl-decode` and `idl-generated` run, and what is on the disk is `aspis-store`'s and `aspis-gpt`'s above. The page with its key and the disk's lock have fixed layouts in `aspis-seal`, with golden octets, and each field is changed in tests. What the values may be is held by its own tests. It boots in test builds. |
| What the boot stub reads of the disks before the kernel runs (`aspis-unlock`): the partition table, the open part of the root records, and the disk's lock | C22 | [0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), rule 2. It has no parser of its own. The first two are `gpt-read`'s and `store-mount`'s above. The lock has no target: its layout is fixed, each field is changed in `aspis-seal`'s tests, and its cost is checked before any memory is reserved. |
| Authorization-tree proofs, signed roots, stored nodes and records (`crates/tree`) | C27 | [0084](../decisions/0084-the-authorization-trees-format.md) (Proposed), rules 8 to 12. A node takes proofs and roots from whoever has them, and a service reads back what a store may have damaged. Targets: `tree-proof`, `tree-root` and `tree-record`, each held to a reference model written from the record. Their CPU-hour campaigns and coverage review ([The gate for each target](#the-gate-for-each-target), item 5) are still to be run |
| A frame from the network, and what the stack does with it (`crates/net`) | C75 | [0089](../decisions/0089-node-networking.md) (Proposed), rules 2 and 12 to 14. Anyone on the link can send one. Targets: `net-frame` and `net-stack`. Their CPU-hour campaigns and coverage reviews are still owed ([The harness](#the-harness)). |
| A DHCPv6 server's messages (`crates/net`) | C75 | [0089](../decisions/0089-node-networking.md) (Proposed), rules 2 to 4. Anyone on the link can send one. Targets: `net-dhcp` for a message, and `net-stack` for what the client does with it. The campaign and the coverage review of `net-dhcp` are owed too ([The harness](#the-harness)). |
| The IP server's settings, and the peers' locations (`grammars/net-settings.abnf`; `aspis_net::settings`) | C75 | [0089](../decisions/0089-node-networking.md) (Proposed), rule 16. A kernel argument can give one. `crates/net/tests/settings.rs` holds the parser to the grammar, on its 124 vectors and on near misses. `programs/ip-server` reads `address`, `gateway` and `dns`. Target: `net-settings`. Its CPU-hour campaign and coverage review are still owed ([The harness](#the-harness)). |
| DER, X.509 certificates and paths, PKCS #10 requests, CRLs, certs-only CMS bundles, and the identity URI (`crates/x509`) | C28 | [0083](../decisions/0083-the-certificate-profile-and-its-library.md) (Proposed), rules 2, 10 and 12. Every node reads its peers' certificates in the handshake, and the root reads other realms' requests. Decoding goes through the `der` and `x509-cert` crates, which these targets reach through ASPIS's wrapper ([L39](#l39-third-party-parsers)). Entries: `aspis_x509::fuzz::{certificate, identity, request, crl, bundle, path}`. Targets: `x509-certificate`, `x509-request`, `x509-crl`, `x509-bundle` and `x509-path`. The path validator also has a differential test ([Differential tests](#differential-tests)). Their CPU-hours and coverage reviews are still owed. |
| The certificates of public time servers (`crates/public-cert`) | C34c | [0088](../decisions/0088-time-on-a-node-and-between-nodes.md) (Proposed), rule 11. Whoever is on the path can send them. DER goes through `aspis-x509`'s scan and `x509-cert`. Entry: `aspis_public_cert::verify`. Target: `public-cert`. Its CPU-hour campaign and coverage review are still owed. |
| What public time servers and name servers answer, and TCP's segments (`crates/nts`) | C34c | [0088](../decisions/0088-time-on-a-node-and-between-nodes.md) (Proposed), rule 11. Whoever is on the path decides what comes. No other crate reads it: the formats are fixed or type and length. Targets: `nts-wire` and `tcp-client`. Their CPU-hour campaigns and coverage reviews are still owed. |
| A public time server's TLS (`crates/network-time` over rustls) | C34c | [0088](../decisions/0088-time-on-a-node-and-between-nodes.md) (Proposed), rule 11. Whoever is on the path can send it. rustls parses it, after a look of our own at each message's length. **No target:** the tests of `fuzz/nts-peer` have servers that send bad certificates and signatures, changed greetings, and lists that are far too long. rustls's reading of messages is fuzzed upstream. |
| What the authorization service stores beside the tree (`crates/authz`): its state's header, and the links, entries and segments of the audit log | C30a | [0084](../decisions/0084-the-authorization-trees-format.md) (Proposed), rules 3 and 11, and C30a's record, not written yet. They come from a disk that anybody may have written to, and a mistake could sign a tree that was changed. Target: `authz-state`, held to a second reader that takes no code from any ASPIS crate. What a replica reads from the service, `aspis.tree`'s answers, is `idl-decode`'s, and proofs, roots and records are C27's targets'. Its CPU-hour campaign and coverage review ([The gate for each target](#the-gate-for-each-target), item 5) are still owed |
| What a node asks its realm's CA for (`crates/registry`), and what a CA answers (`crates/node-identity`) | C36 | [0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md) (Proposed), rules 2 and 7. A request comes from anybody on the network, and an answer from whoever poses as the CA. DER goes through `aspis-x509`'s scan, and proofs and roots are C27's targets' too. Target: `ca-request`. Its CPU-hour campaign and coverage review are still owed |
| The key service's records (`crates/keys`): the genesis slot, the rows of the key table, and the file of a saved root key | C25, C35 | [0086](../decisions/0086-key-records-and-the-key-service.md) (Proposed), rules 2 to 4, 11 and 18. They come from a disk that anybody may have written to, and a mistake could end the node's identity or open a row that was changed. Target: `key-record`, held to a reference model that takes no code from `aspis-keys` or `aspis-crypto`. Its CPU-hour campaign and coverage review ([The gate for each target](#the-gate-for-each-target), item 5) are still to be run |
| The copies of crashed servers' memory (`crates/crash-copy`): the head's page, the encrypted body, and the heads of a disk | C85 | [0098](../decisions/0098-encrypted-copies-of-crashed-servers.md) (Proposed), rules 3 to 8. They lie on a disk that anybody may have written to, outside the encrypted store. Target: `crash-copy`. Its CPU-hour campaign and coverage review are still to be run |
| A server's log ring and counters (`crates/log`), and the log service's object with a reader's cursor (`crates/log-service`) | C74a | [0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md) (Proposed), rules 1, 4 and 12. Each server writes into its own ring and may have been taken over. The object lies in the encrypted store, and a tool is to read it on another computer. Targets: `log-ring`, `log-kept`. Their CPU-hour campaigns and coverage reviews are still to be run |
| JOSE, JWT and JSON, the shared verification library | C37 | [0015](../decisions/0015-jwt-tokens-and-oidc-identity.md), Consequences |
| AuthZEN messages | C31, C32, C61 | [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md) (proposed), rules 6 to 8. The answers, which every manager reads (`crates/authzen`): entry `fuzz_gate::authzen_targets::answer`, target `authzen-answer` (C31). Its CPU-hour campaign and coverage review ([The gate for each target](#the-gate-for-each-target), item 5) are still owed. The requests, which a PDP reads: `aspis_policy::request` (`crates/policy`), a strict reader of all four methods, built for C32 and tested on the host, which the PDP's server uses. Entry `fuzz_gate::request_target::request`, target `authzen-request` (C32), whose campaign and review are owed too. The HTTPS binding is C61's. |
| The text of a policy and a request's context, on their way to Cedar (`std-programs/policy-load`) | C26a | [0090](../decisions/0090-a-small-std-for-the-policy-engine.md) (Proposed), rule 9. Whoever may write policies decides the text, and whoever asks the context. Cedar's own parser reads it, and its limits are in ASPIS's crate, which looks first. Target: `policy-text`. After an error Cedar's parser takes longer than in proportion to the text, so a limit on the words bounds it. The target's CPU-hour campaign and coverage review ([The gate for each target](#the-gate-for-each-target), item 5) are still owed. The same crate takes the text of a Cedar schema fragment (C32, C33; the same rule), with limits of its own before Cedar's parser, and says which forms of policies the policy service refuses. Target: `schema-text`, whose CPU-hour campaign and coverage review are still owed too |
| Catalog queries, as IDL values, and their text forms | C51 | Their decoders are generated ([0013](../decisions/0013-abnf-for-protocols-and-calls.md), rule 7) |
| The JSON mapping's decoder (HTTPS input) | C52 | |
| TOML manifests | C54 | |
| SVG, XML, font and image decoders | C44 | Isolated, but still targets ([0010](../decisions/0010-svg-core-primitive.md), rule 11) |
| Every later parser that meets the definition | its chunk | |

- **Trusted inputs.** Boot-information records and the device tree are trusted on the boot path. They are optional targets. So is the panic symbol table the stub carries (C70; [kernel specification](kernel-specification.md#the-panic-symbol-table)): the build writes it, and the kernel checks it fully before it uses it. `crates/ksyms`' host tests cover its reader with seeded corrupt and truncated tables instead. The device tree stays trusted for the device manager too. `crates/devices`' host tests give its reader QEMU's own trees and 20,000 seeded changed ones.
- **C07's parsers** are targets: `idl-names`, `idl-front-end`, `idl-decode` and `idl-generated`, which wrap C07's entry functions ([Fuzz entry points](#fuzz-entry-points); [The harness](#the-harness)). The gate passes of `idl-names`, `idl-decode` and `idl-generated`, with the CPU-hours and coverage review ([The gate for each target](#the-gate-for-each-target), item 5), are recorded by the campaign in that C71 follow-up's pull request, from `cargo xtask fuzz report` and `coverage`. `idl-front-end`'s comes from a campaign on the fixed checker, recorded in the pull request that fixed it. The first campaign's coverage review found three bugs in C07's checker, each now fixed, with its input under `fuzz/regressions/idl-front-end/`: a stream method whose `after` or item type was newer than the method, so the file checked and its projection didn't, and C07's entry panicked; a second `use` line for an interface minor whose names went unchecked; and a closed enum with no value, whose generated grammar had no alternative. The seeds and dictionary entries that review asked for are added ([The harness](#the-harness), Seeds and Dictionaries), and the paths no input can reach with today's resolver and modules are follow-ups: [L46](#l46-what-the-idl-targets-cant-reach-yet).
- **C08's parsers** are targets: `crypto-decode`, which wraps the decoding entries, eight with X-Wing's (C85) and `outside` (C34c), `crypto-aead`, which wraps `aead_open`, and `crypto-differential`, which wraps `differential` with libcrux as its `Oracle` (`fuzz_gate::crypto_oracle::Libcrux`; [0069](../decisions/0069-cryptography-libraries.md), rule 8). Why its entries are three targets is in [The harness](#the-harness). Their gate passes are recorded by the campaign in that C71 follow-up's pull request, as C07's are. The first campaign (1.21 CPU-hours each, no finding, every kind reached) passed, and its coverage review (2026-11-27) found no seed, dictionary or campaign gap, but five weak properties and two paths the entries couldn't reach in `aspis_crypto::fuzz`, now checked, so a new campaign runs on the fixed entries:
  - ML-DSA-65 signing (the differential's 18) skipped every comparison on any error. Signing must now succeed.
  - The composite (20) took `SigningFailed` for any hedge. It must now come from an all-zero hedge only or, since D167's change (below), from any all-zero part of the randomness.
  - The composite never verified its own signature, and nothing showed that its verifier needs both halves. Its signature must now verify, and one with a bit flipped must verify exactly when the oracle accepts both halves over M′.
  - X25519 (12) never compared the public key, which x25519-dalek computes on its fixed-base path, apart from the ladder. It is now compared with the oracle's X25519(k, 9).
  - `aead_open` took `Length` or `Verification` whatever the input's length. `Length` must now come exactly from input shorter than a tag.
  - The composite's `ContextTooLong` was unreachable, since its context took a one-octet length. It now takes `verify`'s `u16` length modulo 301, and a context over 255 octets must give `ContextTooLong`. `sign`'s own check is backed by `representative`'s, which refuses such a context too, so this coverage shows the path runs, not that `sign`'s check is needed. This changes the meaning of selector 20's octets in the old corpus.
  - `open_in_place`'s failure path, which zeroes the buffer, was never run: the differential opens only what it sealed. `aead_open` now opens in place too. The in-place zero check binds only when the ciphertext isn't all zeros, since the buffer starts as the ciphertext and `aes-gcm` and `chacha20poly1305` check the tag before they decrypt.

  The review also found that most composite inputs in the corpus are all-zero hedges, which compare only the public keys: rnd is zero-padded when the input runs out before it (612 of 761). The hedged path was still reached 149 times.

  D167's change of 2026-12-19 put RSA-3072 in the composite in place of Ed25519, so `crypto-decode` and `crypto-differential` had new campaigns the same day ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 5): 1.27 and 1.28 measured CPU-hours, no finding, and every kind reached. That change's pull request records them. The coverage review found one gap, by design: no target generates an RSA key or loads a stored one. Neither takes outside input, and one key search can take longer than the targets' 1 s timeout. `aspis-crypto`'s tests cover both. `crypto-aead`'s code didn't change.
- **Third-party parsers.** For a parser taken from a third-party crate, the chunk fuzzes ASPIS's wrapper at the boundary, and records whether the crate is fuzzed upstream (by OSS-Fuzz or its own CI). If it isn't, ASPIS fuzzes the crate directly ([L39](#l39-third-party-parsers)). C08's crates, RustCrypto's, dalek's and `crypto-primes`, are recorded there: none is fuzzed upstream. So are C28's `der` and `x509-cert`: upstream fuzzes only the decoding of requests, for 30 seconds a run.

### Fuzz entry points

C07 and C08 bring the entry functions of their parsers, and C71's harness wraps them in libFuzzer targets. C07's are wrapped: `idl-names` wraps `idl_rt::fuzz::names`, `idl-front-end` wraps `front_end_with`, `idl-decode` wraps each module's `fuzz::decode` and `differential`, and `idl-generated` wraps `generate`. C08's are wrapped too: `crypto-decode` wraps `public_key`, `ciphertext`, `key_share`, `signature`, `verify`, `algorithm` and `xwing`, `crypto-aead` wraps `aead_open`, and `crypto-differential` wraps `differential` ([Trust-boundary parsers](#trust-boundary-parsers)). C09's and C18's entries are in the harness, not in their crates, since their oracles are the grammars: `fuzz_gate::object_id_targets::text`, and `fuzz_gate::call_targets::{header, protocol, stream}`. C22's are there too, with their second reader and their volumes: `fuzz_gate::store_targets::{store_format, store_mount}` and `fuzz_gate::gpt_targets::gpt_read`. C21's `entropy-core` wraps `aspis_entropy::fuzz::run`. So is C31's, `fuzz_gate::authzen_targets::answer`, since its oracle needs `serde_json`. C28's are in its crate, `aspis_x509::fuzz`, and the harness adds the comparison with the identity URI's grammar. C75's are `fuzz_gate::net_targets::frame`, whose oracle is `smoltcp`, and `aspis_net::testing::script::run`, behind the crate's `testing` feature. Each is a plain public function that takes raw input and panics only when a property breaks, so the replay tests run it under `cargo test` with no fuzz engine. None sits behind `cfg(fuzzing)`, and no product crate depends on `arbitrary`, even as a target dependency, since that would enter the product lock file ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 3).

| Entry | Input | Properties |
|---|---|---|
| `idl_rt::fuzz::names` | a reference | No panic. An `interface-ref`, `action-ref` or `error-ref` that parses renders back to the same octets. |
| `idl::fuzz::front_end` (and `front_end_with`, with a resolver for imports) | an IDL file | No panic. For a file that checks, each visited minor's canonical form parses back, checks under the file's own limits (the checker refuses a file whose canonical form is over the source limit; [Types](#types), Limits), gives itself again, and projects to itself. The doc model, the hash and the step check run too. A projection changes only at a minor that a `since` or `deprecated` names, so it visits minor 0, the file's version and the minor before it, and at most 8 such minors (the 4 lowest and the 4 highest), each with the minor before it (`idl::fuzz::minors`). Its work is then a fixed multiple of the file's, even at `version(1.1023)`, the highest minor a file may declare, which `grammars/idl.vectors` holds as a seed (C07). |
| each generated module's `fuzz::decode` (`idl_rt::fuzz::decode`) | octet 1 picks the rule, octet 2 the minor, octet 3 the capability count (0 to 3); the rest is the message, up to 16 KiB | No panic. An accepted message re-encodes to the same octets, and its JSON renders. |
| each `[kernel]` module's `fuzz::words` (C17a; generated by `kernel_fuzz`) | octet 1 picks an arm of `WORD_ARMS`, modulo their number: each struct's and enum's words, and each generated `buffer` decoder; the rest is the buffer, a counted or length-taking decoder's count its first word, little-endian | No panic. A value an arm accepts re-encodes, and decodes to itself; a counted decode keeps its count; a stream's item prefix ends within its input. `words_seed` writes each arm's seed. |
| `idl::conformance::differential` | a message, for a subject, a schema, a rule and a count | The decoder, the generated grammar with its constraints, and the dynamic codec agree, and an accepted message re-encodes to itself. |
| `idl::fuzz::generate` | any octets | A structured value of a rule at a minor, if it has one within the limit below, which always encodes to a message the rule accepts. A budget of 256 values keeps it small: past it, every choice is the smallest. Fixed-size arrays and required fields still take their full count, so it stops once it has made 65,536 values, each struct slot counted (`idl::fuzz::MAX_VALUES`). A rule whose smallest value holds more, such as an array of 4000 arrays of 4000 octets, gets none. `idl-generated` drives it. |
| `aspis_crypto::fuzz::public_key` | octet 0 picks X25519, Ed25519, ML-KEM-768, ML-DSA-65 or the composite; the rest is the key, of any length | No panic. An accepted key re-encodes to the same octets, and every refusal is `Length`, `Encoding`, `WeakKey` or `Modulus`. A composite key whose RSA half isn't RFC 10073's DER for a 3,072-bit odd modulus and the exponent 65537 gives `Encoding`. An X25519 key is also used in an exchange with a fixed key, which gives a secret or `NonContributory`, never an all-zero secret. |
| `aspis_crypto::fuzz::ciphertext` | an ML-KEM-768 ciphertext, of any length | No panic. The only refusal is `Length`. An accepted ciphertext re-encodes to itself, and decapsulates under a fixed key to the same secret twice. |
| `aspis_crypto::fuzz::key_share` | octet 0 picks an `X25519MLKEM768` client share or server share (RFC 10024, sections 4.1 and 4.2); the rest is the share, of any length | No panic. An accepted share re-encodes to itself. A client share's refusals are `Length` and `Modulus`, and one that is accepted is encapsulated to twice with fixed randomness, giving the same server share and secret, or `NonContributory`, both times. A server share's only refusal at decoding is `Length`, and one that is accepted is decapsulated twice under a fixed client key, giving the same secret, or `NonContributory`, both times. Neither half of a secret is all zeros. |
| `aspis_crypto::fuzz::signature` | octet 0 picks Ed25519, ML-DSA-65 or the composite; the rest is the signature, of any length | No panic. An accepted signature re-encodes to itself. Whether the composite's RSA half is below the modulus is checked by `verify`, which has the key. |
| `aspis_crypto::fuzz::verify` | octet 0 picks Ed25519, ML-DSA-65 or the composite; then the key and signature at their sizes; for ML-DSA-65 and the composite, a big-endian `u16` context length (modulo 301) and the context; the rest is the message | No panic. A bad key or signature is refused at decoding, except an RSA half at or above the modulus, which fails verification. A context over 255 octets gives `ContextTooLong`, and a message that starts with RFC 10073's prefix never verifies under a standalone scheme. Verification is deterministic. |
| `aspis_crypto::fuzz::aead_open` | octet 0 picks ChaCha20-Poly1305, AES-256-GCM or AES-128-GCM (QUIC's Initial packets and Retry tags, with the `quic` feature; without it, that selector returns `Ok` and opens nothing), under a fixed key; the nonce, the aad's length and the aad; the rest is ciphertext and tag, cut to 2^14 + 256 octets, TLS 1.3's record limit | No panic. Input shorter than a tag gives `Length`, and only such input does: any other that doesn't open gives `Verification`, which leaves the output zeroed. An input that opens seals back to itself. Input of at least a tag's length is also opened in place, with its last 16 octets as the tag: `open_in_place` gives the same verdict as `open`, the same plaintext when it opens, and a zeroed buffer when it doesn't. |
| `aspis_crypto::fuzz::algorithm` | octet 0 picks an OID's DER content octets, a TLS codepoint (a registry octet and a big-endian `u16`) or a JOSE name (a registry octet, `alg` or `enc`, and the name) | No panic. An accepted identifier maps back to the same one, and an unknown one gives `UnknownAlgorithm`. |
| `aspis_crypto::fuzz::outside` (C34c; feature `outside`) | octet 0, modulo 3, picks an RSA key in DER; such a key with a signature, by PKCS #1 v1.5 or PSS, and its message; or an AES-SIV-CMAC-256 or -512 ciphertext under a fixed key, with its nonce and aad | No panic. An accepted key is the one DER form of its modulus, of 2,048 to 4,096 bits. Verifying again gives the same, and no signature verifies under both schemes. What opens seals back to itself, and a refusal leaves zeros. |
| `aspis_elf::fuzz::load_plan` (C17b) | an ELF file, up to 1 MiB | No panic. An accepted plan meets every invariant of the load policy: its segments sorted, disjoint by page and inside the span, its alignment at most 4 MiB, its relocations' targets in writable segments, RELRO in one, the entry 4-aligned and in an executable segment's file data. `elf-load-plan` adds the placement and the `object` oracle, which need `std`. |
| `aspis_startup_block::fuzz::decode` (C17b) | a block, up to a page and 1 KiB | No panic. An accepted block re-encodes to the same octets, its values written again through a fresh writer decode to the same block, and every bound holds. `startup-block` adds the writer's two refusals the decoder can't reach: a record out of order and a block past a page. |
| `initfs::fuzz::parse` (C17b; `std` feature) | an image, up to 1 MiB | No panic. An accepted image's table and entries lie inside it, aligned and in order, its names are unique, and `entry(name)` agrees with a scan, for every entry of a table of up to 64 and for 64 spread over a longer one, so the check stays linear in the entry count. Rebuilt with the builder, it decodes to the same values: the major version, the alignment, the manifest's contents, and every other entry's name, kind and contents. The builder writes its own minor version, which a reader accepts whatever it is, and its own layout and manifest name, so those aren't compared ([The gate for each target](#the-gate-for-each-target), item 2). A rebuild past 8 MiB, or of names the builder refuses, is skipped, as its own kind. `initfs-parse` adds the grammar check. |
| `aspis_crypto::fuzz::differential` | octet 0 picks one of 30 primitives: the hashes, MACs and HKDF, the three AEADs, X25519, Ed25519, ML-KEM-768, ML-DSA-65, the composite, QUIC's AES-128 and AES-256 header-protection masks, and RSA-3072's PSS signing and verification (24 and 25, which the composite's feature builds), X-Wing (26, C85), whose combiner the oracle writes apart over libcrux's ML-KEM-768 and X25519, and PSS verification with a key from outside the realm, of 2,048, 3,072 or 4,096 bits (27 to 29). AES-128-GCM and the masks need the `quic` feature, and 27 to 29 `outside`; without them their selectors are skipped, and the numbering stays the same. Fixed-size seeds and inputs follow, zero-padded when short, and the rest is the message | Every output equals the `Oracle`'s: digests, MACs, HKDF, AEAD ciphertexts and tags, keys, signatures, ciphertexts and secrets. A header-protection mask is the first five octets of the oracle's AES block. libcrux gives that block only behind libcrux-aes's `acvp` feature, which the fuzz workspace turns on ([Engine and tools](#engine-and-tools)), and has no public raw ChaCha20, so the ChaCha20 mask is checked against RFC 8439's block function in `crates/crypto/tests/quic.rs`. X25519 gives `NonContributory` exactly when the oracle's raw output is all zeros, and an X25519 public key, from x25519-dalek's fixed-base path, is the oracle's X25519(k, 9). An ML-KEM key fails the modulus check exactly when the oracle refuses it. ML-DSA-65 signing never fails, since its context is at most 255 octets and FIPS 204 bounds rejection sampling away. RSA-PSS takes its salt as input on both sides, so its signatures are equal octet for octet, and its verifier agrees with the oracle's under any modulus. A composite's ML-DSA-65 key and the two halves of its signature are the oracle's, over an M′ built apart from the composite's code. Its RSA key is one of two pinned test keys, because the oracle can't generate one and searching for one on each input would be far too slow. Its context is a `u16` length modulo 301, as `verify`'s is: one over 255 octets gives `ContextTooLong` whatever the hedge, and otherwise only randomness with an all-zero part is refused: the hedge, the salt or the blinding seed. Its signature verifies under its own verifier, and the same signature with one bit flipped, in the half and at the place the hedge's first four octets pick, verifies exactly when the oracle's ML-DSA-65 and RSA-PSS both accept their halves over M′. `aspis-crypto`'s verifiers are never laxer, and its own signatures verify. C71 implements the oracle with libcrux ([0069](../decisions/0069-cryptography-libraries.md), rule 8). |
| `aspis_x509::fuzz::certificate` (C28) | a certificate, up to 16 KiB and 1 KiB | No panic. An accepted certificate's values, written again, are its octets, its lists are within their bounds, and its key identifier is its key's. It looks at no signature. |
| `aspis_x509::fuzz::identity` (C28) | an identity's text | No panic. An accepted text writes back the same, its parts make it again, and it is a node's, a workload's or neither. `x509-certificate` adds the agreement with the grammar. |
| `aspis_x509::fuzz::request` (C28) | a request, for a realm and its policies | No panic. The round trip. A CA's request that is accepted has the realm's name, the policy of its role, and the octets the writer makes, with the extensions in any order. |
| `aspis_x509::fuzz::crl` (C28) | a CRL, for a root | No panic. The round trip, and ascending serial numbers. A verified list finds every revocation in it. |
| `aspis_x509::fuzz::bundle` (C28) | a bundle, up to 256 KiB and 1 KiB | No panic. Made again from its certificates, it is the same octets. Each certificate goes to `certificate`. |
| `aspis_x509::fuzz::path` (C28; `testing` feature) | a question, answers to the signature checks and to the tree's, a time, a leaf and its candidates | No panic. No path without a good signature on the CA's certificate and one on the leaf, by the right keys; the same verdict in either order of the candidates; what is accepted holds to a second statement of the profile; and the peer comes only from "listed", said of the leaf and of the CA's certificate. |

The replay tests feed them every line of `grammars/idl.vectors`, `grammars/names.vectors` and every generated wire vector file, every IDL file and canonical form, the generator's values, and mutations of each. `aspis-crypto`'s replay tests (`crates/crypto/tests/fuzz.rs`) feed its entries every public key, ciphertext, signature, QUIC packet and identifier in `crates/crypto/tests/data/`, key shares built from those keys and ciphertexts, with mutations, and show that the corpus reaches every refusal an entry can return. They run the differential target against no oracle and against one built on the libraries' raw APIs. Its decoders take input of any length, and each entry's `max_len` is its format's limit plus 1 KiB, as for every target ([The gate for each target](#the-gate-for-each-target), item 1). `aspis_crypto::fuzz` gives each entry's figure; `crypto-decode` takes the largest, `verify`'s, after its own selector octet ([The harness](#the-harness)).

### The gate for each target

1. **No panic or abort.** Each input finishes within the timeout (default `-timeout=1`), and memory stays bounded (default 64 MiB, with `-rss_limit_mb=512` as a backstop). Without a sanitizer, libFuzzer's `-malloc_limit_mb` does nothing, so a counting allocator enforces the bound ([The harness](#the-harness)). `-max_len` is the format's limit plus 1 KiB, so rejection of over-limit input is exercised: 4096 + 1024 for kernel arguments, 960 + 1024 for one IPC message, for an RPC frame what one IPC message can hold behind the longest front, plus 1024, since a longer frame is judged by its head (`rpc-frame`, C29), and 1 MiB for formats without a limit. A generated decoder takes a whole body, up to 16 KiB after its frame and three octets (`idl-decode`'s length, in [The harness](#the-harness)). Every accessor of a successful parse is exercised, as `crates/initfs/tests/robustness.rs`'s `exercise` does.
2. **Round trips**, where an encoder exists: `decode(encode(x)) == x`, and `encode(decode(b)) == b` for every accepted `b`. The second holds because ASPIS encodings are canonical ([Strict requests, tolerant reads](#strict-requests-tolerant-reads)). Where a format's grammar leaves padding to the reader, as the initial image's does ([0037](../decisions/0037-initial-image-format-and-contents.md), rule 2), the round trip is by value: decode, rebuild with the builder, decode again, and compare the values; on the builder's own output, `encode(decode(b)) == b` still holds (C17b).
3. **Agreement with the grammar**, where one exists: the decoder accepts `b` exactly when C06's matcher, with its constraints, accepts `b`. This generalizes `crates/kargs/tests/reference.rs`. Where a grammar's constraints are prose, as a little-endian grammar's are, the check is one way: every input the decoder accepts matches the grammar's context-free shape, within a step budget, and the prose constraints are the decoder's own tests' to enforce. `initfs-parse` checks this for images of up to 32 KiB, the most its time bound allows (C17b).
4. **Seeds include every vector line**, and a test shows that each of the parser's error kinds is reached by some corpus input.
5. **At least 1 CPU-hour of cumulative fuzzing**, measured, from nightlies or `cargo xtask fuzz run`, with no open finding. It is recorded in the chunk's pull request from `cargo xtask fuzz report`, with a coverage report from `cargo xtask fuzz coverage` (llvm-tools, already pinned) reviewed there. There is no numeric coverage threshold yet; thresholds come after the first campaigns ([L36](#l36-coverage-thresholds)).
6. **Determinism and linear work.** Every parse is deterministic, and takes work linear in its input, with an explicit depth limit on any recursion: the IDL's 32, the error envelope's 3.

### Differential tests

| Pair | What must agree | When |
|---|---|---|
| A generated decoder, and C06's matcher with constraints | accept or reject, on every input | per target (`idl-decode`, `idl-generated`; [The gate for each target](#the-gate-for-each-target), item 3) |
| C06's Rust checker, and the Python `abnf` 2.9.1 package (MIT) | the context-free match, on generated grammars and inputs ([The harness](#the-harness)) | per change (300 cases), and nightly (20,000) |
| The IDL parser, and `grammars/idl.abnf` | accept or reject | per target (`idl-front-end`) |
| Generated type names and action strings, and Cedar's parser and RFC 6749's `scope-token` | every valid name parses as a Cedar `Path`; every `action-ref` is a `scope-token` | per change: `crates/idl-rt/tests/names.rs` against recognizers written by hand (C07), and `fuzz/cedar/tests/names.rs` against Cedar itself (C31) |
| The generated Cedar schemas, and `cedar-policy` (in `fuzz/` only) | Every committed fragment loads without a warning, and each interface root's join. The joined schema has exactly the actions, groups, types and parents that the IDL declares. Each attribute takes a value of its own Cedar type and no other. The token ceiling is valid, and denies without a token. An object that `aspis-authzen` writes becomes the entity built by hand | per change: `fuzz/cedar/tests/` (C31) |
| The reader of AuthZEN answers, and a model over `serde_json` (in `fuzz/` only) | what is refused and why, and every value of what is accepted | per target (`authzen-answer`, C31) |
| The PDP's reader of AuthZEN requests, a model over `serde_json` (in `fuzz/` only), and `aspis-authzen`'s writer | what is refused, and every value of what is accepted | per target (`authzen-request`, C32) |
| IPC to RPC to IPC translation through both network servers' code (a host build), in both directions | The method, request ID, extensions and body survive unchanged. So do the flags, except the spilled bit, which tracks whether each IPC side spilled. The header-words octet is restored ([What network servers translate](#what-network-servers-translate)). | per target (`rpc-translate`), and 20,000 seeded messages per change (`crates/rpc/tests/translate.rs`; C29) |
| Old and new minor versions of a generated interface | an old decoder accepts a new minor's replies and preserves the unknown parts; a new decoder accepts an old minor's messages | per change, from C07 |
| The JSON encoder, and a reference JSON parser (in `fuzz/` only) | the call text's `call-args` is valid I-JSON, and matches its generated rule | per target |
| `aspis-crypto`, and libcrux (in `fuzz/` only) | outputs on the same seeds and inputs, for all 30 of the entry's primitives: libcrux answers every method of the `Oracle` trait. AES-SIV and PKCS #1 v1.5 aren't among them, since libcrux has neither. `aspis-crypto`'s verifiers are never laxer. The composite is checked through its two halves, over an M′ the entry builds, and its verifier must accept a signature with one bit flipped exactly when the oracle accepts both halves. QUIC's ChaCha20 header-protection mask has no oracle, since libcrux keeps raw ChaCha20 private; `crates/crypto/tests/quic.rs` checks it against RFC 8439's block function. `fuzz/gate/tests/crypto.rs` shows, seed by seed, which primitives are compared, so a method that returned `None` couldn't hide a primitive, and that every answer is checked in every primitive that asks for it: an oracle that corrupts one output fails some input of each such primitive | per target (`crypto-differential`) |
| `aspis-crypto`'s Argon2id, and `rust-argon2` (in `fuzz/` only) | the key, for 48 seeded inputs at 8 to 263 KiB and 1 to 4 passes. The cost of a real passphrase is held to OpenSSL's tag instead, in `crates/crypto/tests/argon2.rs` | per change: `fuzz/gate/tests/argon2.rs` |
| `aspis-x509`'s path validator, and `certval` (in `fuzz/x509-oracle` only) | Whatever ASPIS accepts, certval accepts, with real signatures: the four valid paths (a node, a workload, an HTTPS server and a partner's node), each with one change from one table, the committed certificates, and the tree-signing key's certificate. ASPIS refuses more, because its profile fixes every extension: 46 changes are refused by ASPIS alone, each on a list with its reason. An unlisted disagreement fails, and so does a listed one that has gone. certval isn't asked about the founding node's first certificate, which has no path | per change, in `cargo xtask test` (C28) |
| `aspis-net`'s codec, and `smoltcp`'s `wire` module (in `fuzz/` only) | Whatever ASPIS takes from the network, smoltcp takes, with the same fields, but for the ten differences that `net-frame`'s row names. ASPIS drops more, such as every ICMPv6 error, and that isn't compared | per target (`net-frame`, C75) |
| `aspis-nts`' TCP client, and `smoltcp`'s TCP as its server (in `fuzz/` only) | Over a link that loses, repeats, delays and reorders segments, both streams arrive whole and in order, or the client gives up in time. 1,000 seeded runs (`fuzz/gate/tests/tcp.rs`) | per change, and per target (`tcp-client`, C34c) |
| ASPIS's PDP, and `cedar_policy::Authorizer` | decisions, and their reasons ([The PDP against Cedar](#the-pdp-against-cedar)) | per change (1,000 realms with 10 questions, in `cargo xtask test`), and nightly (40,000; C32) |

### Per change

`ci.yml` has a `fuzz` job on `ubuntu-24.04-arm`, with a 60-minute limit. It runs twice at the same time, since M4's targets make one run too long: `replay` and `change`. Both install and build, `change` does the fuzzing, and `replay` the rest. The job "Fuzz targets", which the main branch requires, passes only if both did. Together they do this:

- installs the pinned cargo-fuzz and cargo-deny, cached by their pins (`cargo xtask fuzz install`);
- builds every target with `cargo fuzz build -s none`, after checking the tools, that the product lock holds no fuzz engine, and `cargo deny` on the fuzz lock; then runs the oracle probe, and writes the seeds (`cargo xtask fuzz build`);
- replays seeds, regressions and the nightly's newest cached corpus, from every nightly shard's cache, once each (`-runs=0`; `cargo xtask fuzz replay`). It never saves the corpus;
- fuzzes, for 60 s each after its corpus load, each target whose paths changed since the merge base, with at most 10 minutes of fuzzing in total (the loads come on top), and the run number as libFuzzer's seed (`cargo xtask fuzz smoke`). A target is selected by its own paths, by `crates/abnf` if it has a grammar (the reference matcher), by its extra paths (the reference matcher, the crates generated into `OUT_DIR`, the grammars its oracle's grammar uses, `tools/idlc`, and `crates/crypto` for `idl-front-end`, whose SHA3-256 hashes each canonical form), and by the fuzz workspace, `rust-toolchain.toml` or `xtask/src/fuzz.rs`, which select every target. `crates/crypto`, its code, vectors and manifest, selects the three `crypto-` targets, `idl-front-end`, C34c's `public-cert` and `nts-wire`, C36's `ca-request`, C28's five `x509-` targets, which read its keys and signatures, `net-stack`, whose identifiers and random numbers it hashes, and `store-format` and `store-mount`, whose blocks it encrypts. So does the product's root `Cargo.toml`, whose `[workspace.dependencies]` pins the versions and features of the primitives, and of `der` and `x509-cert`: a change to features alone changes neither lock. The repository's `.cargo/config.toml`, whose `[env]` keeps libcrux portable, selects every target. A bump in the product lock alone selects none: the fuzz workspace resolves `aspis-crypto`'s dependencies in its own lock. But the version-set test (`fuzz/gate/tests/targets.rs`, `shared_registry_crates_keep_one_version_set`), which CI's tests job runs, fails until `fuzz/Cargo.lock` has the product's versions, and that change selects every target. A target that got under half its time box fails the job;
- runs the ABNF differential's self-test, then 300 of its cases, with seed 0;
- on failure, uploads the findings, logs and differential cases for 7 days;
- from C40, runs a two-node smoke test with one scripted partition, asserting that new binds fail closed.

`ci.yml` also has a `tlc` job (C12), on `ubuntu-24.04-arm`. When a change touches a TLA+ spec, the code whose traces it validates (`crates/ksched/`, `crates/kipc/`, `crates/kvm/`, `crates/kjob/` and `crates/call/`, and the kernel crates they build on, `crates/kcap/` and `crates/kmem/`), or what defines the job (`xtask/`, the workflows, the shared setup action, the toolchain, the workspace manifest and the lock file), it runs TLC with CI-sized constants, and trace validation, in a matrix of three shards (C16): `cargo xtask tlc --shard i/3`, each on its own runner for at most 10 minutes. `xtask/src/tlc.rs`'s `CI_MODELS` and `TRACED` tables assign the models and traces to shards ([specs/README.md](../../specs/README.md#running-them)), and `cargo xtask tlc` without `--shard` runs all three in turn.

`cargo xtask test` also runs an engine-neutral replay test, which feeds `fuzz/seeds` and `fuzz/regressions` to the same entry functions under plain `cargo test`. So a regression fails locally without libFuzzer.

### Nightly

`nightly.yml` runs these, sharded beside the QEMU matrix, each job within its own timeout, 150 minutes at most:

- every target for 10 minutes of fuzzing after its corpus load, or its share of the shard's 4,200 s budget when the shard holds more than 7 (525 s each at 8 targets; every shard holds 8 today), in the `fuzz` job's ten shards (`fuzz_gate::NIGHTLY_SHARDS`, C29's `rpc-peer`), each `--time 600 --budget 4200` over its own targets, at most 70 minutes of fuzzing a shard, each with its own corpus cache, through `cargo xtask fuzz nightly --shard i/10`. Each shard restores every shard's cache and keeps only its own targets' directories; each target's corpus is merged after its run (`-merge=1`), and the shard saves its targets' corpora under a new key of its own. The coverage summary and the run records are uploaded for 14 days, and findings for 7. The run number is libFuzzer's seed. The fuzzing step took about 75 to 90 minutes in December 2026, with two shards of seven and eight targets. It has a 135-minute timeout of its own, which leaves a third free, inside the job's 150 minutes: a step timeout fails the step rather than canceling the job, so the corpus, the coverage and the findings are still saved;
- the ABNF differential on 20,000 cases, with the run number as its seed, in the `abnf-differential` job ([Differential tests](#differential-tests)), with a 40-minute budget for starting batches and a 50-minute step timeout, so its cases are uploaded even when it runs long;
- the PDP differential on 40,000 realms with 10 questions each, 40 times a change's, with the run number as its seed, in the `policy-differential` job ([The PDP against Cedar](#the-pdp-against-cedar); C32). That is estimated at 16 to 32 minutes there, and hasn't run on CI. Its step ends after 75;
- TLC with nightly constants, in `nightly.yml`'s `tlc` job (C12), in a matrix of three shards, `cargo xtask tlc --nightly --shard i/3`, each on its own runner for at most 60 minutes. `xtask/src/tlc.rs`'s `NIGHTLY_MODELS` table assigns the models to shards ([specs/README.md](../../specs/README.md#running-them)). Nightly shard i first runs per-change shard i, its trace validation with longer traces (C16);
- the seeded host tests with more runs than a change has, in `nightly.yml`'s `seeded` job, in three shards of its own, since M4's took too long beside TLC. Shard 1 runs `crates/ksched`'s, `crates/kipc`'s, `crates/kvm`'s, `crates/kjob`'s, `crates/kinterface`'s, `crates/klog`'s, `crates/spawn`'s, `crates/ksyms`'s, `crates/core-dump`'s, `crates/call`'s, `crates/session`'s and `crates/boot`'s seeded host tests at 20 times their per-change runs (`KSCHED_RUNS_SCALE`, which every crate named here but `crates/keys`, `crates/ceremony` and `crates/node-identity` reads; `kinterface`'s are the capability-table copy's and `klog`'s the log ring's model, C17a, and the console's layout, C24, `aspis-spawn`'s its seeded skeleton and spawn runs, C17b, `aspis-ksyms`'s and `aspis-core-dump`'s their corrupt and truncated tables and their generated snapshots, C70, `aspis-call`'s its server and client against a reference model and `aspis-session`'s its clients and server over a fake kernel, C18, and `aspis-boot`'s its simulated boots, C19, and its seeded shutdowns, C72). A step of its own then runs `crates/keys`' lives of the key service at 3 times their per-change runs (`KEYS_RUNS_SCALE`, C25), since each life is long, and another `crates/ceremony`'s lives of a node that founds a realm while much goes wrong, at 15 times theirs (`CEREMONY_RUNS_SCALE`, C35). Shard 2 runs `crates/memory-server`'s simulated memory server, allocator and lending rule and `crates/pager`'s sweeps (C83), and `crates/entropy`'s sequences against its model (C21), at 20 times theirs, and `crates/storage`'s clients of the storage server, with crashes and faults, at 5 times theirs (C22), and then after `crates/tree`'s, `crates/time`'s, `crates/net`'s and `crates/ip-server`'s at 20 times theirs: the authorization tree's histories, damaged stores and spliced proofs, C27, the clock and its record in a model of the world, C34a, and a node on a link with an attacker and the IP server's lying drivers and whole lives, C75. So do `crates/nts`'s rounds among servers that lie, and its TCP over a bad link, at 20 times theirs, in a step of their own (C34c), and the whole client's runs over a link (`fuzz/nts-peer`), in another. A step more runs `crates/rpc`'s first calls and changes of certificates, and nodes that join and renew through two engines, at 10 times theirs (C36). The root key's sessions in `crates/keys` are short, and run there too, 20 times over (C35), and so do `crates/log-service`'s crashes of the disk under the log service (C74a). Shard 3 runs `crates/devices`'s, `crates/pci`'s and `crates/virtio`'s changed device trees, hostile buses, hostile devices, and `crates/driver`'s disk and network that fail (C20b), `crates/manager`'s readers of a changing collection and `crates/names`'s directory trees against a plain model (C23), and `crates/display`'s clients of a display driver (C24), all at 20 times theirs, and `crates/store`'s crashes, damage and errors at 5 times theirs (C22), since 20 times takes too long for the step. Two steps of their own then run `crates/rpc`'s runs of two network servers that dial each other at once, at 20 times theirs (C29), and the lives of the authorization service and of a replica, `crates/authz`'s and `crates/tree-replica`'s, at 10 times theirs (C30a). A third runs `crates/node-identity`'s lives of a node that joins, renews and comes back while much goes wrong, at 6 times theirs (`NODE_RUNS_SCALE`, C36). Shard 1 ends its seeded steps with the 16 places of the crash copies, `crates/crash-copy`'s, at 3 times theirs, in a step of their own (C85). Another of its steps runs the model of the locks in ASPIS's `std`, `std-programs/futex-model`, at 20 times its per-change runs (C26a), and another `crates/log`'s writers that stop and die in a log ring, at 20 times theirs (C74a). Each step has a limit of its own, and each shard's limits come to 40 to 47 of the job's 55 minutes. The first steps of the three shards have the longest, 20, 14 and 15 minutes. In shards 2 and 3 that is because `crates/storage`'s and `crates/store`'s runs take that long at the runners' speed, on a store that encrypts;
- the in-QEMU kernel-call fuzzer, in a job of its own, `kernel-calls`: its self-test, then 4 seeds of 10 minutes each, with the run number as the seed, which must reach every method and fault kind together; the run records are uploaded for 14 days, and findings for 7 ([The kernel-call fuzzer](#the-kernel-call-fuzzer));
- from C40, a partition campaign: 3 nodes, and 20 seeded fault schedules of 5 minutes each ([Partition injection](#partition-injection)).

### The PDP against Cedar

C32 built this test: `std-programs/pdp-check/tests/differential.rs`. It is there and not in `fuzz/cedar`, since nothing but the two policy programs may depend on `policy-load` with its tree. It runs among the host tests, 1,000 realms with 10 questions on each change, in 12 to 16 s on the development Mac.

- **The generator**, a seeded one of its own rather than `arbitrary`, makes a small realm: principals with group memberships; resources with parents, and attributes from their managers; grants as template-linked policies, passed on too; realm-wide policies and `forbid`s; the committed schemas; and AuthZEN single and batch requests, and searches. It writes the realm into a real authorization tree (C27) with a signed root, which a replica reads and checks.
- **The system under test** is ASPIS's PDP library, `std-programs/pdp`, built for the host with `std`.
- **The oracle** builds `PolicySet`, `Entities` and `Request` straight from the generated model, without the tree encoding, and calls `cedar_policy::Authorizer::is_authorized` from the pinned `cedar-policy` (4.16.0, Cedar language 4.7, today) once, with everything.
- **They must agree on:** the decision; what the answer names, all that it rests on and its end; that an error in a realm-wide policy denies, and one in a grant leaves out that grant ([0092](../decisions/0092-the-node-pdp-and-the-policy-service.md), Proposed, rule 5); and that a batch equals each request evaluated alone. Each question is also asked with a clock that ends somewhere: then there is the same answer or none. The test fails if too few of its cases were of one kind.
- **A root that is too old** is `std-programs/pdp-check/tests/serve.rs`'s: no answer once it is older than the bound ([0016](../decisions/0016-authorization-sparse-merkle-tree.md), rule 7).
- **Schemas validate.** Every IDL-generated schema fragment loads in Cedar, which C31's tests check already ([Differential tests](#differential-tests)), and validated policies raise no type errors.
- **Upgrades.** Upgrading `cedar-policy` is a commit of its own, and runs a 4-hour differential.
- **Why this target.** The test aims at ASPIS's integration around the engine, which is where ASPIS adds risk. Cedar's own differential testing against its Lean model covers the engine.

### Model checking

- **TLA+, checked with TLC v1.7.4**; Apalache is optional. Specs live in `specs/<name>.tla`, with MPL-2.0 SPDX tags in TLA+ comments, and come with the chunk whose protocol they model. The kernel's specs, for scheduling-context donation (C12), IPC and eventcounts (C14) and the pager protocol (C15), have their properties in the [kernel specification](kernel-specification.md#model-checking). The JVM is a CI dependency of these jobs only.
- **Leases (C40, C50):**
  - a lookup never returns an instance more than the lease length plus the clock-uncertainty bound after its last successful renewal;
  - an exclusive lease has at most one holder acting, enforced by a monotonic fencing epoch;
  - a crashed holder's entry lapses within the lease length plus that bound;
  - a renewal after a lapse never revives an entry without a new sequence number.
- **Catalog sequence numbers (C51):**
  - they strictly increase, and are never reused across restart or failover;
  - a list at n, then a watch from n, delivers every change after n exactly once, and in order;
  - watching from a compacted n ends with an explicit `expired`, never a silent skip;
  - an answer marked with epoch e reflects exactly the changes up to e.

  This is also where stream resumption ([Remote push within QUIC's credit](#remote-push-within-quics-credit)) is checked.
- **Recommended, not required by the gate:** C11's preemptible delete and revoke ([kernel specification](kernel-specification.md#model-checking)); the call protocol's at-most-once reply cache, with early release (C18: `specs/ReplyCache.tla`), and its cancel ([0004](../decisions/0004-network-transparency-and-failure.md), rule 3; [0054](../decisions/0054-ipc-endpoints.md)), and export reference counting with release and `export_ended` (C29).
- **Sans-IO cores.** The protocol cores are written as sans-IO, `no_std`, host-buildable state machines. Their host tests emit traces that TLC validates (trace validation: Cirstea and others, arXiv 2404.16075). C12's donation, in `crates/ksched`, is the first ([specs/README.md](../../specs/README.md)).

### The kernel-call fuzzer

This runs nightly, as the job `kernel-calls` beside `fuzz` in `nightly.yml`, run by `cargo xtask fuzz kernel`. It generates its calls from the kernel interfaces' IDL and makes them through the kernel interface library (C07 and C17a). C71 built it as a follow-up. M2's "the kernel-call fuzzer runs nightly" stays open until the first scheduled nightly on `main` in which `kernel-calls` passes ([build plan](build-plan.md#m2-kernel-objects)). The runbook is [fuzz/README.md](../../fuzz/README.md#the-kernel-call-fuzzer).

- **Where.** In a test build (`cfg(aspis_test_build)`, [0036](../decisions/0036-qemu-configuration-and-test-builds.md)) in fuzz mode, `test.fuzz` on the kernel's command line, on QEMU `max` with GICv3 and 4 cores. The nightly runs the self-test, then 4 seeds × 10 minutes, one after another; the run number is the seed, and each seed is printed, so a run replays.
- **Two programs.** `fuzz-root` is the root server and the *supervisor*, on core 0 at priority 255, beside only the two processes' first threads. For each program it builds a world from the same pieces: three jobs (the executors', the victims' and the arena's, with a child job of the arena's), two processes of `fuzz-worker`, the threads, and the *pool*, the capability space the random calls work in. The executors start once every victim is under way, in at most 100 ms: one that waits on an eventcount waits, and one that is to be a passive server waits in its receive. Then it watches, and takes the world down, so every program starts from the same state. `fuzz-worker` runs up to three *executors*, one on each of cores 1 to 3, which make the program's calls, and up to three *victims*, which compute, touch memory, wait, serve calls, make bad system calls or make random calls themselves, so the calls have threads and spaces to act on.
- **Devices** (C20a). Each program gets one device, of a requester ID with no hardware behind it (segment 0, bus 0, device 31), which the supervisor makes from device control narrowed to that one requester. The pool's MSI handler comes from it. Device control itself is never in the pool, and programs make its calls only on other capabilities, which the kernel must refuse.
- **A program** is octets: a 16-octet header (the executors, the victims and their modes, the flags and the victims' seed) and up to 64 records of 96 octets, each a call by one actor: a method, its operands, each a raw value or a reference (a seed, a slot a record made, a window's page, a deadline), and how to fill the IPC buffer. Format version 1 (`crates/kfuzz`). Any octets decode, so the generator, the shrinker and a byte mutator can all write programs; a committed program is read exactly, and a stale one is refused.
- **What.** The generator chooses each method by its weight, and each operand of the right type and role usually, of a wrong one sometimes. The seeded objects cover every kind of kernel object the pool holds: endpoints, a passive server's, the supervisor's for memory requests and faults, reply objects, eventcounts and wait sets, threads, contexts and scheduling controls, CNodes, untyped memory, address spaces, memory objects, a pager object that the supervisor serves, jobs two levels deep and their job memory, one SPI's and one MSI's handlers, the log ring, the boot framebuffer with the read right alone (C24), and the clock. A program of the `globals` flag, one in eight, has the supervisor make the legal device calls too.
- **The oracle,** on every call: the kernel never panics; every call returns a result or one of its declared typed errors; three postconditions hold (a copy is what was asked for, the target allowed the call with the rights its interface declares, and an advance adds one; [kernel specification](kernel-specification.md#invariants-the-prototype-checks)); and faults are the typed faults of [0056](../decisions/0056-faults-and-page-fetch-deadlines.md). The supervisor adds that no executor faults, that no call takes 5 seconds past its deadline while the supervisor itself runs, that no capability fault arrives, which nothing in the kernel raises, and that the root job's accounts are the same after every program, a leak check. A job's end panics if the job still holds a page charged to it, so a leak charged to a job the teardown ends shows there. The root job's records may take up to 4 pages more than after the warm-up program, since a page goes back only with its last record; past that, the finding names the program since which they took more, as a slow leak that the last program alone may not show.
- **The audit,** on a sample: the test kernel's checkers of [0047](../decisions/0047-the-kernel-follows-sel4.md), rule 6's invariants on its own live records ([kernel specification](kernel-specification.md#invariants-the-prototype-checks)), C70's hardware debug invariants among them (`KDE` 0, `TDCC` set, `SS` set only while the thread steps, the OS lock unlocked, every enabled slot safe and below the count, and the loaded slots matching the thread; [kernel specification](kernel-specification.md#debugger-access-to-threads-and-memory)). It runs under the one kernel lock, so after every call it would leave little room for races. Three of the night's four seeds audit after every 8th call and around each cleanup between programs; the fourth audits after every random call ([0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 11).
- **The global calls.** Fifteen methods change the whole machine, or can't be undone before the next boot: giving the root job memory, by its job or its job memory, the ITS's setup, getting an interrupt handler, allocating MSIs, giving a job device memory, making and mapping device memory, device control's three calls (C20a): setting the SMMUv3 up, making a device, and narrowing device control; claiming and retiring the boot framebuffer (C24); and power control's two (C72). The supervisor makes the few legal calls itself. It claims the boot framebuffer twice and retires it twice in its setup, so every program of a boot, and every replay, finds it retired. A program's record of one becomes the supervisor's, with every operand the supervisor's own legal value but one, broken in a way the kernel refuses whatever the machine's state; that call must be refused. Power control's two are only ever made on an object of another kind, since a call on the right one that the kernel didn't refuse would end the run; the kernel's own test gives the right one a reason it refuses. The supervisor also makes a program's lends and take-backs, from the root job, which alone can lend.
- **The victim rule** (C70, widened). No random call can reach what the fuzzer stands on:
  - **The capability layout.** Each executor's root CNode holds two entries, the pool CNode and a handles CNode, and no capability names either, so no CNode call can delete, move or overwrite them. The threads' areas, the executors' CNodes and the job records are the root job's, and no pool capability names them.
  - **Priorities and shares.** The supervisor runs at 255 on core 0, with 6 ms in every 10; each process's first thread has 2 ms there, from its job, and the pool holds no scheduling control for core 0. Executors run at 100, with 9 ms in every 10 of their core; every pool thread's maximum controlled priority is 50, so no call puts one level with an executor; the victims run at 40, and the victims' and the arena's jobs share the last millisecond.
  - **Victims only.** Calls that suspend a thread, change its debug state, registers, IPC buffer, context, priority, space or endpoints, or write its memory name only a victim thread or the victims' space, never the fuzzer's own threads. A victim's faults reach the supervisor, which answers up to 64 a program and then leaves the victim stopped.
  - **Bounded steps.** A single-step interval is below 1,024 instructions whoever wrote it, and the supervisor answers at most 64 debug faults a program, then unsets the victims' breakpoints and stops their stepping. Every wait an executor makes has a deadline, and a wait with none is canceled. An executor whose receive on a calls-only endpoint gave up its scheduling context ([0051](../decisions/0051-scheduling-timers-and-deadlines.md), rule 3) gets it back from the supervisor, or it would never run again. The supervisor does so only in a program that may have marked an endpoint: in any other, an executor without a context stays a finding.
- **Coverage.** The supervisor counts each method's calls, made and ok, and each fault kind, its own calls among them. `--coverage` fails the night, though no seed found anything, if the seeds together never made a method, never had one return ok, or never met a fault kind, but for `aspis_kfuzz::coverage`'s short list of exceptions, each with its reason: `interrupt_control/msi_alloc`, which must be made but can't return ok, since every requester on QEMU is behind the SMMUv3 (C20a); power control's two calls, which must be made but can't return ok, since one that isn't refused ends the run (C72); and the capability fault, which nothing raises. The night also reports the share of calls that found their capability gone or their job ending.
- **A finding** is the kernel's panic, whose report names the seed and the program, or a UART silent for 60 seconds, after which the host stops QEMU and names each core's program counter. It goes under `build/fuzz-kernel/findings/` with the program, the UART log and the symbolized report. A finding doesn't end a seed: QEMU starts again at the next program, up to three findings of different titles. One whose title the seed has met is kept as a repeat, and isn't shrunk. A finding in the supervisor's self-checks or its warm-up program names no program, and ends the seed.
- **Replay and its limits.** `replay` runs the program alone, up to 10 times, auditing after every call; if it never fails, it runs it again after the 32 programs before it. A race may still not come back. **A shrink** removes executors, then halves and single records, then flags, then operands, and keeps a candidate only if it fails with the same title, many candidates to a boot.
- **The self-test** arms each of nine planted kernel bugs in turn (`kernel/src/testing/plant.rs`), each of a kind one part of the oracle must catch, and fails unless the fuzzer finds each within 180 seconds of fuzzing with the right title, the program fails again at its first replay (in 3 of 5 for `wake`, whose bug needs a thread already waiting), the seed is clean without a plant, and the plant the seed chooses shrinks to at most twice its smallest program. `wake` fires only for a victim that waits with no deadline: the supervisor starts the executors once each waiting victim waits, and a victim's first wait has no deadline, so a replay meets it again whatever the timing. A lost wakeup between two threads that wait by chance would show in a run, but seldom in a replay. The others, too, fire on calls that most programs make early, and that hang on the program rather than on a race. `overflow` looks at one register alone. The rest, and `wake`, fire only on a capability that the program started with, never on one that its records made, and whatever a page, a wait set's entry or a count comes to by then. A program's executors run at once, so a mint from a slot that another executor fills is made in one run and refused in the next. So is a copy of untyped memory that another executor retypes, since untyped memory with a child can't be copied, and so no plant fires on one. What can still differ is a program in which another executor deletes or moves the capability itself, ends its job, or fills the slot the copy goes to. The plants sit at the test build's two hooks around a call, so a production image holds no trace of them.
- **Regressions.** A kernel finding's fix commits its shrunk program under `fuzz/regressions/kernel/`, and `cargo xtask test` replays every one on `max-v3`, with three golden programs, on every change. A finding of the harness's own is kept there too. The three committed so far are C18's: an executor that a calls-only endpoint left without its context. `crates/kfuzz/tests/regressions.rs` builds them and says what each does.
- **Not a gate.** It doesn't block per-change CI. Coverage guidance inside the kernel (sancov callbacks in test builds) comes later ([L40](#l40-kernel-coverage-kani-and-oss-fuzz)).

### Partition injection

C40 builds this.

- **A realm switch.** `cargo xtask` runs a host-side Rust process. Each node's `virtio-net-pci` uses `-netdev dgram,id=n0,local.type=unix,local.path=<sockdir>/<node>.sock,remote.type=unix,remote.path=<sockdir>/switch.sock` (QEMU 11.1.3, [0036](../decisions/0036-qemu-configuration-and-test-builds.md)). `<sockdir>` is under `$TMPDIR`: Unix socket paths are limited to about 104 octets on macOS, and sockets don't belong in iCloud. No root, and no tap devices.
- **Faults.** The switch forwards Ethernet frames by MAC address, and applies a fault schedule generated from a logged 64-bit seed: full, one-way and partial partitions, loss, delay and jitter, duplication, and reordering. Through QMP, xtask adds `set_link` (carrier loss), `stop` and `cont` (pauses), and kill-and-restart (crashes).
- **Checks.** Clients in test builds log each operation's request ID, its invocation and its outcome (one of the four) on the UART. Host checkers in Rust verify that:
  - no request ID executed twice;
  - every success executed, and every unreachable didn't;
  - new binds fail closed once the root is stale;
  - revocation ends sessions, connections and every proxy derived from them, within the bound ([Sessions, badges and proxies](#sessions-badges-and-proxies));
  - local decisions continue within the staleness bound.
- **Clock skew.** [0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 10, proposes how a clock is made wrong: QEMU's `-rtc base=`, and a hook that only test builds have ([L38](#l38-clock-skew-injection)). The boot tests of C34a use both, on one node.

### Triage and disclosure

- **A failing job** uploads the input and the log with the backtrace, kept for 7 days. The job's own log, which also holds the panic message and backtrace, stays for the repository's log retention, 90 days. The triager minimizes it with `cargo xtask fuzz tmin`. The fix commit adds the input to `fuzz/regressions/<target>/`, and, where it helps, a named unit test in the crate. Regressions replay on every change from then on. The runbook is [fuzz/README.md](../../fuzz/README.md).
- **Flaky findings are bugs.** A parser's finding that doesn't reproduce in 10 reruns (`cargo xtask fuzz replay <target> <file> --repeat 10`) is itself a bug, since parsers must be deterministic. A kernel finding counts from its first occurrence, though a 4-core kernel's races may not come back: `cargo xtask fuzz kernel replay` tries 10 times, alone and after the programs before it. A race's fix commits the program under `fuzz/regressions/kernel/` and a named test of its cause.
- **A wrong oracle** is fixed in `fuzz/gate`, with a case in its `tests/oracles.rs` that hands the check a broken subject. The parser is never weakened to pass, and the oracle is never weakened unless it is wrong.
- **A disagreement in the ABNF differential** is a Rust bug, fixed in `crates/abnf` with the minimized case under `fuzz/differential/`, or a divergence of the Python library from RFC 5234, recorded in [The harness](#the-harness) with its case, after which the generator steers around the construct. Neither is waved through. A Python-limit event (no answer in time, or a traceback) isn't a disagreement, since the checkers weren't compared: below 1 % of a run's cases they are logged with their cases, and above it the run fails and the generator is steered around the construct.
- **Until ASPIS's first release,** fuzzing runs in public CI, and findings are fixed in the open.
- **From the first release,** nightly crash artifacts have short retention, a finding goes into a private GitHub security advisory under [SECURITY.md](../../SECURITY.md), and long campaigns (beyond the nightly 10 minutes per target) run on a private fork or a private runner. On a public repository, any signed-in GitHub user can download a workflow's artifacts while they are retained, and job logs stay public. So, from then on:
  - the public nightly's log names only the target and the number of crashes: no backtrace, no input, no panic message. `--redact` covers the job log itself, not just the uploads, since job logs stay public for 90 days;
  - the minimized input and the backtrace are encrypted to the triagers' public keys with `age` (BSD-3-Clause, CI-only) before upload, and uploaded with a retention of 1 day;
  - the triager decrypts them, opens the private advisory, and fixes the bug there;
  - the harness gains a `--redact` flag on `run`, `smoke` and `nightly` for this, built before the first release;
  - per-change replay of committed regressions stays public, since a committed regression is already fixed.

  What stays public is that a crash exists, and which target crashed, for the hours before a fix.

## Open questions

Each question names who settles it, and what this note assumes until then.

### L01. The object-ID text form

The question was: what is the text form of an object ID? Call targets, the JSON mapping, Cedar entity IDs and the IDL's `object_id(...)` all need it.

- **Settled with C09:** [0070](../decisions/0070-the-object-id-format.md), rule 2. The text is 72 characters, 64 lowercase hex digits and 8 hyphens: the authority as an RFC 9562 UUID string, then `-` before each of the sequence, the version, the class and the random field. Its rule is `object-id-text`, in `grammars/object-id.abnf`. Bytewise text order is binary order. The IDL writes an ID as `reserved(n)` or in this form, and `hex(...)` is gone.
- **From:** [The canonical call text](#the-canonical-call-text); [Files and the interface header](#files-and-the-interface-header); [The JSON mapping](#the-json-mapping).

### L02. Reserved numbers

The question was: what is the reserved authority's value, and what are the well-known sequence numbers of `aspis.rpc`, `aspis.catalog`, `aspis.memory` ([0058](../decisions/0058-jobs-and-budgets.md), rule 6) and every `aspis.kernel.*` interface? C17a needed the kernel ones in M2, ahead of D35's milestone. D29 also confirms the list of kernel interfaces.

- **Settled in part with C09:** the authority and the numbers. The reserved authority is RFC 9562's Max UUID ([0070](../decisions/0070-the-object-id-format.md), rule 4). The well-known table (rule 5) keeps every number already used: `0x0001` for `aspis.rpc`, `0x0103` for `aspis.kernel.eventcount`, `0x0120` and `0x0121` for `aspis.kernel.fault` and `aspis.kernel.pager`, and `0x0201` for `aspis.catalog`. It gives `0x0122` to `aspis.kernel.memory_request`, `0x0202` to `aspis.memory`, and each kind of kernel object a number from `0x0100` to `0x0112`. `reserved(n)` is the Max UUID, n, version 1, class `interface` and random 0 ([Files and the interface header](#files-and-the-interface-header)).
- **Settled with C17a:** the list of kernel interfaces, 21 of them at `0x0100` to `0x0114`, with `aspis.kernel.cnode` at `0x0107` for the capability space, `aspis.kernel.job_memory` at `0x0113`, and `aspis.kernel.clock`, which names no object, at `0x0114` ([Kernel interface names](#kernel-interface-names)). [0070](../decisions/0070-the-object-id-format.md)'s table binds each held number to its name, and C17a kept `0x0115` to `0x011f` spare; M3 took `0x0115` and `0x0116` (below). Frames have no interface: DMA uses memory objects ([0075](../decisions/0075-the-device-manager-the-smmuv3-and-dma.md), rule 4), and whether the Frame kind is kept is C63's.
- **Held for M3 (2026-12-14):** [0070](../decisions/0070-the-object-id-format.md), rule 5's table holds the numbers the M3 records use, and each chunk binds its row when it builds it: `0x0004` for the RPC session-0 interface ([Binding](#binding)); `0x0115` for `aspis.kernel.device`, which C20a bound, and `0x0116` for `aspis.kernel.power`, which C72 bound; `0x0207` to `0x0213` for the interfaces of M3's servers, from `aspis.entropy.source` to `aspis.sequence`; and node service `0x8004` for the name service. A role gets a node-service number only if some client must name it by ID.
- **Bound with C31,** by an edit that goes with proposed [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md): `0x021e`, which was spare, to `aspis.pdp`, unpublished until C32 serves it.
- **Bound with C27, proposed with [0084](../decisions/0084-the-authorization-trees-format.md):** `0x0224`, which was spare, to `aspis.tree.record`, the authorization tree's records.
- **Bound with C30a, whose record isn't written yet:** `0x021b` to `aspis.tree`, `0x021c` to `aspis.authz` and `0x021d` to `aspis.audit`, which were spare. The node object `0xf003`, spare too, holds the authorization service's state.
- **Bound with C34a, proposed with [0088](../decisions/0088-time-on-a-node-and-between-nodes.md):** `0x0218` to `aspis.time`, `0x0228` to `aspis.time.control` and `0x0229` to `aspis.time.date`, which were spare. The node object `0xf002`, spare too, holds the time service's stored record.
- **Bound with C25, proposed with [0086](../decisions/0086-key-records-and-the-key-service.md):** `0x0204`, which was held, to `aspis.keys`, and `0x0216`, `0x0217` and `0x022a`, which were spare, to `aspis.keys.manage`, `aspis.store.genesis` and `aspis.keys.record`.
- **Bound with C35, proposed:** `0x022d` and `0x022e`, which were spare, to `aspis.keys.root` ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 11) and `aspis.ceremony.record`, what the realm ceremony reads and writes on its disk.
- **Bound with C85, proposed:** `0x022f`, which was spare, to `aspis.crash.record`, the head of an encrypted copy of a crashed server's memory ([0098](../decisions/0098-encrypted-copies-of-crashed-servers.md), rule 5).
- **Bound with C74a, proposed with [0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md):** `0x0222`, which was spare, to `aspis.log`, what a server writes into its log and what the log service hands out. The node object `0xf004`, spare too, holds the kept log.
- **Bound with C75, proposed with [0089](../decisions/0089-node-networking.md):** `0x021a`, which was spare, to `aspis.net.udp`, a node's UDP.
- **Bound with C18:** `0x0003` to `aspis.bind` and `0x0206` to `aspis.manager`, which were held, and `0x0214`, which was spare, to `aspis.bind.grants`.
- **Bound with C20b:** `0x0207` to `aspis.entropy.source`, `0x0208` to `aspis.device_authority`, `0x020d` to `aspis.pci` and `0x020e` to `aspis.display`, which were held, and `0x0219` to `aspis.net.link`, `0x0225` to `aspis.block`, `0x0226` to `aspis.devices` and `0x0227` to `aspis.watchdog`, which were spare. C73 published `aspis.watchdog` 1.0, and none of the others is published yet.
- **Bound with C72:** `0x0116` to `aspis.kernel.power`, `0x0205` to `aspis.root` and `0x0211` to `aspis.lifecycle`, all held until then. None is published yet.
- **Bound with C23:** `0x0002` to `aspis.base`, `0x020f` to `aspis.collection` and `0x0210` to `aspis.directory`, which were held, and `0x022b`, which was spare, to `aspis.directory.record`. The built-in type `aspis.directory` is `0x1001`.
- **From:** [Kernel interface names](#kernel-interface-names); [The system errors](#the-system-errors); [Example: the eventcount interface](#example-the-eventcount-interface).

### L03. Minting application IDs, and prefix ownership

Who mints application interface and type IDs? Who owns a name prefix, how are names kept unique in a realm, and where is the `aspis.` reservation enforced?

- **Owner:** D110.
- **From:** [Interface and type names](#interface-and-type-names); [Files and the interface header](#files-and-the-interface-header).

### L04. Request IDs, the reply cache and default deadlines

How are request IDs made unique, before the entropy gate and after `fork`? Who keeps the reply cache, and for how long? What is network server A's default deadline, is there an allowance for round-trip time, and how do deadlines pass through nested calls?

- **Owner:** D38 (C18), with D95.
- **Meanwhile:** request IDs are opaque 16 octets, compared only for equality.
- **Settled:** [0071](../decisions/0071-the-call-runtime.md), accepted 2026-12-19. A request ID is a per-process 8-octet prefix and an 8-octet counter, and `fork` gives the child a new prefix (rule 1; [Request IDs](#request-ids)). Each manager's server runtime keeps the reply cache, until the request's deadline plus an allowance, or 60 seconds for a call with no deadline (rules 2 to 4; [The reply cache](#the-reply-cache)). A retry reuses the request ID and the deadline (rule 5). Deadlines pass through nested calls (rule 6; [Deadlines in nested calls](#deadlines-in-nested-calls)). Network server A's node default starts at 30 seconds, and A subtracts the smoothed round-trip time (rule 7; [What network servers translate](#what-network-servers-translate)). C18 set the cache's bounds and allowance ([L24](#l24-per-session-defaults)). Left to the chunks: A's values (C29), and building `fork`'s new prefix (C41).
- **From:** [The IPC request](#the-ipc-request); [What network servers translate](#what-network-servers-translate); [Outcomes](#outcomes).

### L05. The bind message

What does the bind message carry? How is the bind interface numbered, what is the session-0 forwarding interface, and how does a forwarded bind tell the manager that the session is remote?

- **Owner:** D39 (C18, C39), with D66.
- **Meanwhile:** a bind that carries credentials spills locally, and is inline on QUIC.
- **Settled in part:** [0072](../decisions/0072-the-bind-interface-and-bootstrap-binding.md), accepted 2026-12-19. A bind is a call of `aspis.bind/1` (`0x0003`) on a badged bind capability, with the fields of rule 1, and it lists action groups or "all" (rule 3). Below the bootstrap line it carries no credentials, and the manager authorizes it by the grant's badge (rule 4). Remoteness comes from the capability a bind arrives on, never from a field (rule 6). `0x0004` is held for the session-0 interface ([Binding](#binding)). C18 wrote the interface, with its bounds. On 2026-12-21 the project owner decided that every capability no bind made speaks its server's highest minor (rule 1). C29 built session 0's interface, `aspis.rpc.node/1`, whose `bind` has the same fields, and how a grant is marked: a network server has one for each peer at each manager that peers may reach, minted with `remote` ([0093](../decisions/0093-the-secure-rpc-transport.md), rule 13, Proposed). The boot manifest's part isn't built. Still open: the token-carrying form of the bind and its size, and how a client learns that a manager is too old for it when the credentials spill ([Binding](#binding)) (both C39).
- **From:** [Spilling](#spilling); [Refusing what is too new](#refusing-what-is-too-new); [Local methods and interfaces](#local-methods-and-interfaces).

### L06. The ALPN identifier and reset codes

What is RPC's ALPN identifier, and what are the numeric values of the `ASPIS_*` stream error codes?

- **Owner:** D65 (C29).
- **Meanwhile:** the values in [QUIC resets](#quic-resets), which `aspis_rpc::codes` has, with four codes that close a connection (C29). The ALPN identifier is `aspis-rpc/1`, `aspis_rpc::peers::tls::ALPN`, and a node's first call has its own, `aspis-enroll/1` (C36). All are Claude's defaults, in [0093](../decisions/0093-the-secure-rpc-transport.md), rules 6 and 7 (Proposed). It isn't in ABNF yet.
- **From:** [Word 0](#word-0); [QUIC resets](#quic-resets).

### L07. Sessions across reconnection

How do sessions survive a QUIC reconnection? How long do proxy endpoints live beyond what [Sessions, badges and proxies](#sessions-badges-and-proxies) says? How does an exporting network server learn promptly that a manager ended a session it exported, without waiting for the next call? How does a manager learn that a session is exported, so that it keeps the session's answers for the full time? And may a client ever send a request ID again after an `indeterminate` answer from a network server?

- **Owner:** D66 (C29).
- **Proposed in part:** [0093](../decisions/0093-the-secure-rpc-transport.md), rule 5. Sessions belong to the peer, so they go on over another connection to it, and end with the last one. C29 built that, and tests it over connections that are lost. A manager learns that a session is exported by `session_exported`, before it leaves.
- **Still open:** prompt notice that a manager ended an exported session, and whether a session may outlive a break in the connection (C29b).
- **Meanwhile:** the exporter learns on the next use. A manager keeps every answer on a remote badge for its full time, and frees none early because the network server has it, so an exported session's method doesn't run twice ([0071](../decisions/0071-the-call-runtime.md), rule 4; C29). An `indeterminate` answer spends its ID ([Request IDs](#request-ids)). The project owner kept that rule on 2026-12-21, and left it to C29 whether its network server may let a client send the same ID again. It doesn't (Claude's default, C29).
- **From:** [Sessions, badges and proxies](#sessions-badges-and-proxies).

### L08. QUIC transport settings

0-RTT, MAX_STREAMS, idle timeouts, and RFC 10069 multipath.

- **Owner:** D67 (C29).
- **Proposed:** [0093](../decisions/0093-the-secure-rpc-transport.md), rules 2 and 9. No 0-RTT and no resumption. A peer may have 32 streams open in both directions and 8 in one. The idle timeout is 30 s, and a connection on which something is held is kept alive every 10 s. Migration is on, and multipath isn't there. The code has these values. All are constants, so measurements on the target may change them.
- **From:** [QUIC resets](#quic-resets); [Stream limits and rundown](#stream-limits-and-rundown).

### L09. Tracing

When is trace context set and sampled? What are the layout and size of tracestate (extension kind `%x02`)? How is baggage carried, is trace context stripped at the realm edge, and what log record surrounds the call text?

- **Owner:** D84 (C74).
- **Meanwhile:** trace context is an optional extension. The log record has places for a trace's ID, a span's ID and the flags, which nobody writes before C74b ([0096](../decisions/0096-logs-crash-records-and-health-on-one-node.md), Proposed, rule 2).
- **From:** [Header extensions](#header-extensions); [The canonical call text](#the-canonical-call-text).

### L10. Scope semantics

What do scopes mean on top of `scope-token = action-ref`? Does the ceiling rule expand `@group` and `*`?

- **Owner:** D85 (C37).
- **Meanwhile:** the PDP works out the names that would cover an action, the method and each of its groups, so a scope that names a group covers its methods ([0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 9, proposed). What `*` covers stays open.
- **From:** [One string everywhere](#one-string-everywhere).

### L11. Groups that grow in a minor

A minor may add a method to an existing action group. Should that widen existing grants silently?

- **Owner:** the project owner. It was question Q16 of milestone M4's list. D85 needs the answer too, for scopes that name a group.
- **Decided, 2026-12-22:** yes, but not silently. A grant that names the group covers the new method, as [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md), rule 5, proposed, has it. Each widening is recorded and printed for review: `idlc check` and `idlc lock` print it, and the realm's audit log records it once C30a and C33 build that.
- **To be looked at again before M7.** If the answer changes then, a grant has to record the minor it was made at, and rules 1 and 5 of that record change.
- **From:** [Action groups](#action-groups).

### L12. Cedar schema details

The question was: can policy name an action group across majors? Does C31 emit Cedar schema for `[kernel]` interfaces? How do Cedar fragments share the `aspis` namespace? What happens when a type path is also another type's namespace prefix, as `aspis::file` and `aspis::file::version`? How is a `u64` above 2^63 - 1 handled beyond failing closed?

- **Settled by proposed [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md)** (C31), so it stays open if the project owner refuses that record:
  - a group covers one major, and a policy that covers two names both (rule 4);
  - a `[kernel]` interface has no actions, and neither has one of messages the kernel sends (rule 4);
  - fragments that open the namespace `aspis` join, as long as each text opens it once (rule 1);
  - `aspis::file` beside `aspis::file::version` is accepted, without a warning. The fixture `org.example.shelf` holds such a pair, and `fuzz/cedar` loads it;
  - the writer refuses a `u64` over 2^63 - 1, and a PDP that meets one denies (rule 3).
- **From:** [Action groups](#action-groups); [The JSON mapping](#the-json-mapping).

### L13. Token-rejected reasons

What are the reasons a `token_rejected` error can give?

- **Owner:** D85.
- **Meanwhile:** the list in [The system errors](#the-system-errors).
- **From:** [The system errors](#the-system-errors).

### L14. errno mapping

How do outcomes and codes map to errno, and which call returns the original typed error?

- **Owner:** D96 (C41).
- **From:** [Errors in bindings and text](#errors-in-bindings-and-text).

### L15. The HTTPS binding

The JSON decoder; problem details (RFC 9457) and their `type` URI; HTTP methods; resources for the App API ([0026](../decisions/0026-realm-as-cloud-provider.md), rule 12); and the attributes `http(...)` and `resource(...)`.

- **Owner:** D116 (C52).
- **Meanwhile:** [The JSON mapping](#the-json-mapping).
- **From:** [Errors in bindings and text](#errors-in-bindings-and-text); [The JSON mapping](#the-json-mapping).

### L16. Streams over HTTPS

How do server streams appear at the HTTPS edge: OpenAPI 3.2's sequential media types, or server-sent events?

- **Owner:** D120 (C52, C53).
- **From:** [The JSON mapping](#the-json-mapping).

### L17. Registration, documentation revisions and support periods

How are interfaces registered? Where do documentation revisions live, beside the hashed canonical form? How are support periods recorded?

- **Owner:** D111, D114 and D115.
- **Meanwhile:** none of these is in the IDL.
- **From:** [Doc comments](#doc-comments); [The lock and the canonical form](#the-lock-and-the-canonical-form).

### L18. Stream history and replicas

How much history does a server retain, which decides when a lossless stream ends `expired`? Can a stream resume on another replica?

- **Owner:** D112 and D54.
- **Settled in part, for enumeration:** [0079](../decisions/0079-base-discovery-and-enumeration.md), rule 4, accepted 2026-12-19. A collection's watch is a changes feed: rows are indexed by the position of their last change, and deleted rows leave tombstones. History is how long tombstones are kept. Each collection declares a floor, which it may raise: by default every tombstone is kept for at least 5 minutes, and the 1,024 most recent are always kept. A stream that is behind the newest purged tombstone ends `expired`, and the client lists again. The catalog's history stays D112's, and resuming on another replica stays open.
- **Added by C23's defaults** (2026-12-22): the default values stay as they are. The name service's directories live in tables of a fixed size and promise no floor: when a row is needed and none is free, the oldest tombstone goes. A watch opened below the floor, or past the collection's current position, is refused with `stream_expired`. A stream that falls behind later ends `expired`. A stream from 0 reads rows older than the floor, so it goes on until something more is purged. A stored directory keeps its tombstones and its floor, so a reader that kept up goes on after a restart of the service.
- **From:** [Local pull with credit](#local-pull-with-credit); [Remote push within QUIC's credit](#remote-push-within-quics-credit).

### L19. Base discovery and enumeration interfaces

What are the base discovery interface (`aspis.base`) and the enumeration interface?

- **Owner:** D53 and D54 (C23).
- **Settled:** [0079](../decisions/0079-base-discovery-and-enumeration.md), accepted 2026-12-19. `aspis.base/1` (`0x0002`) has `describe()` and `supports(interface_req)`, and calling it needs an ordinary bind, with a realm default for describing (rules 1 and 2). The enumeration interface is `aspis.collection/1` (`0x020f`): `list` in key order, and `watch` as a server stream, which the directory interface builds on (rule 3).
- **Written by C23** (2026-12-22): `interfaces/aspis/base/v1.idl`, `interfaces/aspis/collection/v1.idl` and `interfaces/aspis/directory/v1.idl`, all unpublished ([Files and the interface header](#files-and-the-interface-header)). None of their methods can spill, so a server of them needs no buffer for a long message. `crates/manager` answers the first two for any manager. A stored directory serves `aspis.base/1`, with the type `aspis.directory` and the number of its entries as its attributes. `aspis.directory/1` has three errors for what is stored: `not_storable`, `damaged` and `storage_failed`, the last without `[refused]`, since the change may have been made.
- **From:** [Files and the interface header](#files-and-the-interface-header).

### L20. The tree-staleness bound

What is the tree-staleness bound behind `tree_too_stale`, and its `retry_after`?

- **Owner:** the authorization tree's open questions (C30a).
- **Settled in part:** the project owner decided the bound on 2026-12-22 (Q12): 10 minutes, a setting of the realm's record from 2 minutes to 24 hours (`staleness_s`). C30a's part 1 has it. The rest is a working default of Claude's, built there and not decided. The bound counts from when the request went out whose answer last confirmed the newest epoch, and at the bound itself the tree is stale already. `retry_after` is the time to the replica's next try, from 1 to 30 s, which doubles after each failure, with some of it random (`crates/tree-replica`; [design backlog](design-backlog.md), D68).
- **From:** [The system errors](#the-system-errors).

### L21. Older majors of the interfaces the kernel calls

How is a fault handler, pager or memory server served when it speaks an older major of `aspis.kernel.fault`, `aspis.kernel.pager` or `aspis.kernel.memory_request`?

- **Owner:** the [kernel specification](kernel-specification.md).
- **Settled in part with C17a, the shape:** the receiver opts into a major when it registers, and any list of the majors the kernel sends goes in a section of its own in the entry table's header, never in its entries. Nothing is built until a second major exists ([K76](kernel-specification.md#k76-older-majors-of-the-interfaces-the-kernel-calls)).
- **Meanwhile:** major 1 only, read tolerantly. Settled so in part with C15, which wrote `aspis.kernel.fault/1` and `aspis.kernel.pager/1` as `[local]` interfaces in `interfaces/` ([K76](kernel-specification.md#k76-older-majors-of-the-interfaces-the-kernel-calls)).
- **From:** [Messages the kernel sends](#messages-the-kernel-sends).

### L22. The constraint vocabulary's grammar and the Rust checker

The question was: what is the exact ABNF of the constraint vocabulary, how is C06's Rust checker designed, and is the spaced-hex vector form added?

- **Settled with C06:**
  - **The vocabulary's ABNF** is `grammars/constraint.abnf`, with vectors in `grammars/constraint.vectors`. Keywords are case-sensitive, words are separated by exactly one space, and integers have no leading zeros and no `-0`. Integers lie in -2^63 to 2^64 - 1. The grammar can't say that, so the checker does. `ascending tags` is always the tags form, so a rule named `tags` can't be the R of `ascending R`.
  - **Binding.** [How constraints bind](#how-constraints-bind) gives the rules: attachment by the rule's text, strictness, the target, which match R is, and how a value reads (signed, decimal, or unsigned of 1 to 16 octets).
  - **The Rust checker**, `crates/abnf`, has a hand-written parser for RFC 5234 and RFC 7405, a loader, the vocabulary's parser, a matcher and a vector reader. It does no I/O: it takes grammar text, and a resolver for the names on `; uses:` lines. Only the caller marks a grammar as `core.abnf`; a grammar merely named "core" isn't core. The loader's analyses are linear in the grammar, and none recurses along rule references.
  - **The matcher** works on sets of states, depth-first over the grammar and breadth-first over the input, so its recursion follows the grammar's nesting, never the input's length. With constraints on, a state also carries its rule's bindings, the capability indexes seen, and the open `ascending` frames. A rule that carries a constraint, or is named as R, is matched one start at a time, so its value is known. Each target runs once, with all its forms applied together.
  - **Budgets.** Loading bounds the grammar text (1 MiB, used grammars included), the rules (16,384), the elements (262,144), the nesting of groups and options (64) and the depth of `; uses:` (8). Each match bounds the input (64 KiB: a vector is one line of text, and whole messages are the generated decoders' to check), the steps (1 M, plus 10,000 an octet, at most 100 M), the memory its live states hold (64 MiB), and the depth of nested calls (768). Each group, repetition and rule call nests one level. 768 levels need about 560 KiB of stack in an optimized build, and about 1.5 MiB without optimization. A linear grammar takes about 20 steps an octet, so a valid 64 KiB input takes about 1.3 M steps. 100 M steps take a few seconds. Constraint work is charged as steps too: each check, each octet of a match read for its value or compared with a `not word` list, each bound, and each caller's frame searched for R. Loading sorts and deduplicates each rule's constraints, and the matcher searches `not one of` and `not word` lists by halves. A vector file has one budget for all its matches (500 M steps), and its check stops at the first vector over any budget. So a publisher's file costs the catalog a bounded time, however many vectors it holds. A state is charged 72 octets, and 48 more for each binding or open frame, so even a state with one binding for every octet of a 64 KiB input stays under 8 MiB. A run over a budget is reported as exhausted, never as a verdict.
  - **Linear work.** A general ABNF matcher can't be linear in its input. The step budget is how this one meets [0068](../decisions/0068-the-fuzzing-and-differential-testing-gate.md), rule 5: work above a linear bound is refused as exhausted.
  - **Capabilities.** A whole body names its indexes in ascending order, each once, and every index below the count. A core rule's vector is a fragment, checked for range and repeats only.
  - **No spaced-hex vector form.** `\xHH` stays the only escape, so the two vector readers stay the same. C07's generated vectors didn't need the form, so it stays out.
- **From:** [The constraint vocabulary](#the-constraint-vocabulary); [Checkers](#checkers).

### L23. Error size limits and free text

Are 768 octets and a cause depth of 3 right? Should errors ever gain a bounded free-text note?

- **Owner:** C18 and C29, through a minor of `aspis.rpc`.
- **Settled in part, for M3:** [0071](../decisions/0071-the-call-runtime.md), rule 8, accepted 2026-12-19. M3 keeps 768 octets and a cause depth of 3, and adds no free-text note, since an error carries no free text ([0065](../decisions/0065-typed-errors-and-minor-versions-on-the-wire.md), rule 4). Nothing in M3 argues for a change: the largest standard detail is 64 octets. C29's calls between nodes needed no change: an envelope crosses as it is. Nothing was measured on the target yet.
- **From:** [The error envelope](#the-error-envelope).

### L24. Per-session defaults

The exact defaults: 256 imports, 64 badges and 16 streams per session, 60 s of a stream's idle rundown, the 64 KiB floor of the QUIC window, and the reply cache's bounds.

- **Owner:** C18 and C29.
- **Meanwhile:** the values in [Stream limits and rundown](#stream-limits-and-rundown).
- **Settled in part, for M3:** [0071](../decisions/0071-the-call-runtime.md), rule 8, accepted 2026-12-19. M3 keeps these values, and the table gains the reply cache's bounds and its retention ([The reply cache](#the-reply-cache)). C18 set them on 2026-12-20: 960-octet cells, 16 a badge and 32 a grant, a 1-second allowance and the 60-second window, with early release for local callers, and limits for each grant ([Stream limits and rundown](#stream-limits-and-rundown)). On 2026-12-21 the project owner accepted the cells' size, the 16 and the 32, the 32 marks of one-way requests a grant, and that a waiting client pulls its stream every 30 seconds. C29 replaced the 256 imports by 128 for a network server and 32 for a client's grant, and keeps 64 KiB as the QUIC window of each stream (Claude's defaults). No stream crosses nodes before C29b.
- **From:** [Sessions, badges and proxies](#sessions-badges-and-proxies); [Stream limits and rundown](#stream-limits-and-rundown).

### L25. The message size limit

Should the 16 MiB message limit be raised? Raising it needs a new protocol version.

- **Owner:** decided after C29's measurements.
- **Meanwhile:** between nodes a body has at most 256 KiB, which is C29's limit and not the protocol's ([Size limits](#size-limits)). So 16 MiB is reached on one node only.
- **From:** [Size limits](#size-limits).

### L26. Three-party handoff

Should a capability passed on from a third node get a direct path, instead of a proxy chain? That is likely an object ID, an RFC 8693 delegated token and a bind.

- **Owner:** a later record, with C39.
- **Meanwhile:** proxy chains, which C29 built.
- **From:** [Translation between nodes](#translation-between-nodes).

### L27. Writable memory across nodes

How can a writable memory object cross nodes?

- **Owner:** the lease and coherence record (C22, C29, C40; [0005](../decisions/0005-single-level-store.md), rule 4; [0057](../decisions/0057-memory-objects-and-the-pager-protocol.md), rule 9).
- **Meanwhile:** refused, with `capability_not_remotable`.
- **From:** [Translation between nodes](#translation-between-nodes).

### L28. Content-hash descriptors

Should immutable memory objects cross nodes with a content-hash descriptor, so nodes can cache build images?

- **Owner:** the app platform (M5 or later). C29 leaves it out.
- **Meanwhile:** no memory object crosses nodes before C29b.
- **From:** [Translation between nodes](#translation-between-nodes).

### L29. Client and bidirectional streams

Should the IDL gain client and bidirectional streams?

- **Owner:** a later record, or an edit of 0066 and 0067.
- **Meanwhile:** server streams only.
- **From:** [Server streams in the IDL](#server-streams-in-the-idl).

### L30. The C binding

When does the C binding come, and what shape does it take?

- **Owner:** the first C consumer; likely M6 (C47).
- **Meanwhile:** deferred.
- **From:** [Back ends](#back-ends).

### L31. Async Rust bindings

What do async Rust bindings look like, for the network server and the `std` port?

- **Owner:** C26b. The small `std` of C26a has no async.
- **From C29:** the network server needs none. Its engine is a state machine that never waits, and its workers make ordinary calls.
- **From:** [Back ends](#back-ends).

### L32. Rendering doc comments

How does dm render doc comments, and how does the catalog browser show definitions?

- **Owner:** the dm design ([0011](../decisions/0011-dm-window-system.md), rule 6).
- **Meanwhile:** the compiler emits a doc model: `idl::doc`, an API with no file format yet (C07; [Doc comments](#doc-comments)).
- **From:** [Doc comments](#doc-comments).

### L33. Dynamic invocation

How do tools call an interface from its IDL, fetched at run time?

- **Owner:** the command-interpreter design ([0031](../decisions/0031-abnf-is-not-a-command-language.md), Consequences).
- **Meanwhile:** `crates/idl` is `no_std`, so it can be used that way. `idl::value` is the dynamic codec: it encodes, decodes and writes the JSON of any interface's messages from its checked IDL, and the vector generator and the conformance runner are built on it (C07). Its schema builds each union's arms and each enum's values into tables once, and finds the strict forms in one pass over the types, so its work is linear in the message, however many members a type declares.
- **From:** [Crates](#crates).

### L34. Wall-clock times in messages

What are the time unit and sign of wall-clock times in messages?

- **Proposed in [0088](../decisions/0088-time-on-a-node-and-between-nodes.md),** rule 1, and built on by C34a as Claude's default: a date is `date` of `aspis.time.date/1`, an `i64` of seconds since 1970 in UTC and a `u32` of nanoseconds below 10^9. A date that isn't known is an absent field, never zero. Every interface that sends or stores a date is to import the type, as `aspis.tree.record` does. `aspis.keys.record` (C25) still has one of its own with the same octets, and is to import the shared one before it is published. Durations stay u64 nanoseconds. The type is hard to change once an interface that uses it is published.
- **From:** [The RPC request](#the-rpc-request); [The error envelope](#the-error-envelope).

### L35. Fuzzing on stable Rust

Do `cargo fuzz build -s none` and `cargo fuzz run` work on Rust 1.100.0, on aarch64 Linux and macOS?

- **Settled with C71:** yes. With cargo-fuzz 0.13.2 and libfuzzer-sys 0.4.13, every target was built, replayed and fuzzed on aarch64 macOS, in-process and in fork mode, with coverage feedback and the overflow oracle. On aarch64 Ubuntu 24.04, a probe target was built and fuzzed with coverage feedback for 15 s, and the real workspace's targets were built, checked by the oracle probe and replayed; fork mode wasn't run there. CI's first `fuzz` job on `ubuntu-24.04-arm` completes the Linux proof. afl.rs isn't used. See [Engine and tools](#engine-and-tools).
- **From:** [Engine and tools](#engine-and-tools).

### L36. Coverage thresholds

What coverage threshold should each fuzz target meet?

- **Owner:** C71 (a follow-up), after a month of nightlies.
- **Meanwhile:** none.
- **The first campaigns** (C71, 2026-11-26) give the starting numbers, and only that. They ran on an earlier build of the targets, before C71's review changed the oracles, the seeds and the harness, and their run records name no build. So they aren't the gate's evidence for any target ([The gate for each target](#the-gate-for-each-target), item 5): that comes from one campaign on C71's final tree, recorded in its pull request from `cargo xtask fuzz report` and `cargo xtask fuzz coverage`, and C71's gate passes are open until then. Each target ran for at least 1.3 measured CPU-hours on an 18-core aarch64 Mac, with no finding, through `cargo xtask fuzz run`: the fast targets with 2 fork-mode workers, and the slow ones as two in-process runs on a shared corpus. Coverage is from `cargo xtask fuzz coverage` over the seeds, regressions and merged corpus. The fork-mode targets' Executions may undercount: if their runs were stopped with SIGINT, as `run` stops them now, each record counted one job's executions ([The harness](#the-harness), Run records). The CPU-hours and the coverage stand.

  | Target | Measured CPU-h | Executions | Kinds | Lines | Regions | Functions |
  |---|---|---|---|---|---|---|
  | `abnf-grammar` | 1.40 | 0.96 M | 26/26 | 83.8 % | 79.9 % | 79.1 % |
  | `abnf-match` | 1.44 | 0.18 M | 6/6 | 77.3 % | 72.9 % | 74.9 % |
  | `abnf-vectors` | 1.44 | 1.09 M | 12/12 | 85.2 % | 81.0 % | 82.6 % |
  | `abnf-constraint` | 1.41 | 28.8 M | 22/22 | 63.5 % | 58.3 % | 55.7 % |
  | `abnf-generated` | 1.42 | 0.75 M | 2/2 | 52.9 % | 48.1 % | 42.6 % |
  | `kargs-parse` | 1.44 | 3.4 M | 13/13 | 73.5 % | 65.9 % | 67.6 % |
  | `kargs-grub` | 1.40 | 166 M | 4/4 | 86.5 % | 83.8 % | 85.3 % |

  A target's percentages count its whole crate, so a target aimed at one part reads low. Over all their targets, `crates/abnf` reached 96.8 % of lines, 95.1 % of regions and 94.0 % of functions, and `crates/kargs` 98.9 %, 96.6 % and 97.1 %. What no input reached is code that the targets' resolver can't trigger (a `; uses:` cycle, a missing core grammar, a resolved grammar that fails to load), `Display` and `Default` impls, and defensive branches behind the grammar's own checks. Two findings came before the campaigns, both fixed: a constraint parser bug and a wrong oracle ([fuzz/regressions](../../fuzz/regressions)). A threshold per crate over all its targets, rather than per target, looks like the better measure; a month of nightlies should show how stable these numbers are.
- **From:** [The gate for each target](#the-gate-for-each-target).

### L37. The TLA+ specs

The TLA+ specs themselves.

- **Owner:** C12 (scheduling-context donation), C14 (IPC and eventcounts) and C15 (the pager protocol), whose properties are in the [kernel specification](kernel-specification.md#model-checking); C18 (the reply cache); C40 and C50 (leases); C51 (sequence numbers).
- **Settled in part with C12:** scheduling-context donation is `specs/SchedDonation.tla` ([specs/README.md](../../specs/README.md)).
- **Settled in part with C14:** IPC endpoints are `specs/IpcEndpoint.tla` and eventcounts `specs/Eventcount.tla`, and C14 extends `specs/SchedDonation.tla` with queued sends and faults ([specs/README.md](../../specs/README.md)). The pager protocol's, the leases' and the sequence numbers' are still to be written.
- **Settled in part with C18:** the reply cache is `specs/ReplyCache.tla`, with traces of `crates/call`'s cache that TLC validates ([specs/README.md](../../specs/README.md#the-reply-cache-c18)).
- **Meanwhile:** the properties in [Model checking](#model-checking).
- **From:** [Model checking](#model-checking).

### L38. Clock-skew injection

How is clock skew injected, and what is the lease's clock-uncertainty bound?

- **Proposed in [0088](../decisions/0088-time-on-a-node-and-between-nodes.md),** rules 9 and 10. Tests make a clock wrong in four ways: seeded host tests of the clock's logic, which C34a has; QEMU's `-rtc base=` and a hook in the time service that only test builds have, which its boot tests use; and servers that lie about the time (C34b). A lease uses durations and never a date, so only the drift between two counts matters: 2 ms in 10 s, at 100 parts per million each. The design research proposes a margin of 10 ms on a lease of 10 s. The lease protocol itself stays with C40 and C50 (D87).
- **Not built yet:** C34b's servers.
- **From:** [Partition injection](#partition-injection); [Model checking](#model-checking).

### L39. Third-party parsers

Which crates supply DER, JOSE, JSON, TLS, QUIC and TOML, and is each fuzzed upstream?

- **Owner:** the chunks that use them. [0069](../decisions/0069-cryptography-libraries.md) settles the primitives' crates, and with them D33; whether those crates are fuzzed upstream is recorded below, by C71's C08 follow-up and, for RSA's, by D167's change. DER and X.509 are recorded below too, by C28, and TLS and QUIC by C29. `aspis-authzen` needs no JSON crate: it reads answers with idl-rt's own I-JSON check (C31). The other families stay with their chunks: JOSE and JSON with C37 and C52, and TOML with C54.
- **Settled in part with C71's C08 follow-up** (2026-11-27): none of the primitives' crates is fuzzed upstream, by OSS-Fuzz or in its own repository's CI, at the versions ASPIS pins. One helper crate wasn't checked: `hybrid-array`, which does `ml-dsa`'s length checks (Not checked, below). So the `crypto-` targets fuzz their decoders directly: C08's wrappers hand raw octets to them ([Trust-boundary parsers](#trust-boundary-parsers)). What was checked differs by family:
  - dalek's repository and RustCrypto's KEMs and signatures repositories (`ml-kem`, `module-lattice` and `ml-dsa`): each repository's tree and workflows at the pinned tags and on its default branch;
  - RustCrypto's AEADs, block-ciphers, stream-ciphers and universal-hashes repositories: every branch's history, for paths and commit messages about fuzzing, and the pinned tags of `chacha20poly1305`, `aes-gcm`, `aes`, `chacha20` and `poly1305`;
  - RustCrypto's block-modes (`ctr`), hashes, XOFs, MACs, KDFs, sponges, traits and utils repositories: the default branch's tree and workflows only, with a commit search for "fuzz" in the hashes and block-modes repositories. Their pinned tags weren't checked (below);
  - and for every family, OSS-Fuzz's `projects/` at d8fa4e0a84 (1,413 projects), and OSS-Fuzz's public build status.
- **RSA's crates, with D167's change** (2026-12-19): none of `rsa`, `crypto-bigint` and `crypto-primes` is fuzzed upstream either, at the versions ASPIS pins. What was checked: each repository's tree and workflows, at the pinned tag and on its default branch, and the names of OSS-Fuzz's projects at 072ab5ee65 (1,419 projects).

  | Family | Crates (pinned) | Fuzzed upstream? | How ASPIS's targets reach the decoders | Still missing |
  |---|---|---|---|---|
  | Hashes, MAC and KDF | `sha2` 0.11.3 (checked at 0.11.2, which it replaces), `sha3` 0.12.0, `shake` 0.1.0, `hmac` 0.13.0, `hkdf` 0.13.0 (with `digest` 0.11.3, `keccak` 0.2.2) | No. No fuzz directory, target or CI job in RustCrypto's hashes, XOFs, MACs, KDFs, sponges, traits or utils repositories. OSS-Fuzz's `rustcrypto` project (Cryptofuzz's RustCrypto module, with Botan as the oracle; google/oss-fuzz#6908, 2021-11-30) covered sha2, sha3, hmac and hkdf of the `digest` 0.10 generation. Its last good build was 2022-08-27, and it was removed on 2024-11-26 as broken and unmaintained (google/oss-fuzz#12745). It never had SHAKE, and never called HMAC verification. OSS-Fuzz's `scrypt` project would reach SHA-256 and HMAC-SHA-256 through PBKDF2, but it has failed to build since 2025-02-22, before hmac 0.13.0 and sha2 0.11.x. | They have no decoders: their inputs are octet strings. `crypto-differential`'s primitives 0 to 9 compare each with libcrux on any message up to the target's `max_len`, keys, salts, input keying material and info up to 255 octets (longer than every hash's block), SHAKE256 output up to 1,024 octets (`MAX_XOF`), and HKDF output up to its limit, 255 × HashLen. | HMAC's tag verification, HKDF extract without a salt, HKDF expand's refusal past 255 × HashLen, streaming input (several `update`s), SHAKE's split reads, and SHAKE256 output over 1 KiB. SHA-2's incremental types (`Sha256`, `Sha384` and `Sha512`) have no call from any entry today: `sha256`, `sha384` and `sha512` call `sha2`'s `Digest::digest` directly, so only SHA3-256's and SHAKE256's streaming types run (the C08 campaign's coverage review). Reaching them needs a change to `aspis_crypto::fuzz`, C08's. |
  | AEADs and ciphers | `chacha20poly1305` 0.11.0, `aes-gcm` 0.11.1, `aes` 0.9.4, `chacha20` 0.10.2 (with `poly1305` 0.9.1, `ghash` 0.6.0, `polyval` 0.7.3, `ctr` 0.10.1) | No. RustCrypto's AEADs, block-ciphers and stream-ciphers repositories have never had a fuzz target, in any branch's history, and block-modes (`ctr`) has none on its default branch. OSS-Fuzz's removed `rustcrypto` project reached only `aes` 0.7.5, through OFB, CFB, CFB8 and CMAC. `poly1305` has a 2020 AFL harness comparing its AVX2 and software backends; nothing builds it, and its nine saved inputs run as unit tests on x86 AVX2 CI only. | `crypto-aead` drives each AEAD's decryption (`decrypt_inout_detached`) with any nonce, aad, ciphertext and tag, up to TLS 1.3's record limit. `crypto-differential` compares sealing (10, 11 and 21) and the AES block function (22 and 23) with libcrux. | The ChaCha20 header-protection mask has no oracle; `crates/crypto/tests/quic.rs` checks it against RFC 8439's block function. `crypto-aead` opens under fixed keys only, so other keys come only from the differential's sealing. |
  | dalek | `curve25519-dalek` 5.0.0, `ed25519-dalek` 3.0.0, `x25519-dalek` 3.0.0 (with RustCrypto's `ed25519` 3.0.0, which only holds the 64 octets) | None found. The monorepo had cargo-fuzz targets from 2017-05-19 to 2017-12-04, removed as broken (dalek-cryptography/curve25519-dalek#91 and #93), and none since, on `main` or at the pinned tags. OSS-Fuzz has no dalek project. Its `zebra` project (added 2026-09-18) pins curve25519-dalek 5.0.0 and reaches it through `ed25519-zebra` 5.0.0, not ed25519-dalek, so a Zebra harness that verified an Ed25519 signature would reach `CompressedEdwardsY::decompress`. Of its 16 harnesses, the 9 read decode no Ed25519 point; the other 7 weren't checked, and Zebra's ClusterFuzz coverage isn't public. Lean proofs of `decompress` and `from_canonical_bytes` reached `main` on 2026-11-24 (#927), after 5.0.0; they are proofs, not fuzzing. | `crypto-decode`'s `public_key` (Ed25519 and the composite), `signature` and `verify` reach `CompressedEdwardsY::decompress`, `is_small_order`, `Scalar::from_canonical_bytes`, `VerifyingKey::from_bytes` and `verify_strict`. X25519 has no decoder (every 32 octets are a u-coordinate); its ladder is reached by `public_key`, `key_share` and the differential's 12. The differential's 13 and 14 compare signing and verification with libcrux's Ed25519. | Nothing beyond every family's gaps below. |
  | Lattice | `ml-kem` 0.3.4 (with `module-lattice` 0.2.4), `ml-dsa` 0.1.2 (lengths through `hybrid-array` 0.4.15) | No. No fuzz directory, target or CI job in RustCrypto's KEMs or signatures repositories, and no OSS-Fuzz project (OSS-Fuzz's `liboqs` fuzzes a C implementation). Upstream has ACVP and Wycheproof vectors, one proptest that round-trips valid ML-DSA signatures, `cargo-checkct`, and weekly `cargo-mutants`. Two decoder bugs were found from outside: encapsulation keys weren't modulus-checked until RustCrypto/KEMs#179 (first in `v0.3.0-pre.3`; 0.3.4 has the check), and the expanded signing-key decoder panics on some input (RustCrypto/signatures#1133, closed as won't fix). ASPIS never decodes an expanded key from input (only `src/kat.rs`'s tests do, on fixed vectors), and sigDecode's z can't reach that `assert!`. | `public_key` and `key_share` reach `EncapsulationKey::new` (ByteDecode₁₂ and the modulus check). `ciphertext`, `key_share` and the differential's 17 reach the ciphertext's decoding inside decapsulation. `public_key`, `signature` and `verify` reach pkDecode, sigDecode (BitUnpack, the hint's decoding and the z bound) and `verify_with_context`. The differential's 15 to 20 compare key generation, encapsulation, decapsulation, signing and verification with libcrux. | Nothing beyond every family's gaps below. |
  | RSA | `rsa` 0.10.0, `crypto-bigint` 0.7.12, and `entropyxyz`'s `crypto-primes` 0.7.2 | No. No fuzz directory, target or CI job in any of the three repositories, and no OSS-Fuzz project named for one. A request for fuzz tests in `rsa` is open (RustCrypto/RSA#3). `rsa` and `crypto-bigint` have proptests and a workflow that checks constant time, and `rsa` runs Wycheproof's PSS vectors. | ASPIS reads the public key with its own fixed template, not with a DER crate. `public_key` and `verify` reach `rsa`'s key constructor, and `verify` its PSS decoding. The differential's 20, 24 and 25 compare signing and verification with libcrux. | Key generation: the search and `crypto-primes`' primality test aren't in any target. No outside input reaches them, and libcrux generates no RSA keys. Loading a key from its primes runs only on the differential's two pinned keys, never on primes an input chooses. `aspis-crypto`'s tests pin the keys the search gives for two seeds, and a separate implementation gave the same two on 2026-12-19 ([0069](../decisions/0069-cryptography-libraries.md), rule 8). |

- **AES-SIV's crates, with C34c** (2026-12-22): `aes-siv` 0.8.0, `cmac` 0.8.0 and `dbl` 0.5.0, all RustCrypto's. They are ciphers, and parse nothing: `crates/nts` finds the tag's field itself. `crypto-decode` reaches them through `aspis_crypto::fuzz::outside`, and `nts-wire` through `aspis-nts`. libcrux has no AES-SIV, so nothing is compared with them but vectors, and packets from a second implementation. **Not checked:** whether anybody fuzzes them upstream, and their `unsafe` code.

- **DER's and X.509's crates, with C28** (2026-12-22): `x509-cert` 0.3.2, `der` 0.8.3, `spki` 0.8.1, `const-oid` 0.10.3 and `flagset` 0.4.7, with `der_derive` 0.8.0 at build time only.
  - **Fuzzed upstream: hardly.** RustCrypto's formats repository has two fuzz targets for `x509-cert`, `certreq` and `certreqinfo`, which decode a request and its content. Its workflow runs each for 30 seconds. Certificates, CRLs and extensions have none, and neither do `der`, `spki` and `const-oid` for themselves. Nor does `flagset`'s repository. No OSS-Fuzz project is named for any of them. So ASPIS fuzzes the crates itself, through `aspis-x509`.
  - **`unsafe`, all of it read.** `x509-cert`, `spki` and `der_derive` forbid it. `der` denies it, with four exceptions, and `const-oid` with one: each casts a reference to a string or a slice, or to a wrapper of one, to a `repr(transparent)` wrapper of it (`StringRef`, `BytesRef`, `OctetStringRef`, `SequenceRef` and `ObjectIdentifierRef`). `flagset` has no lint against it, and one `unsafe` constructor, `new_unchecked`, which its macro calls on the flags' own constants, never on input. None depends on what the input holds.
  - **What they accept that isn't DER.** `x509-cert` reads some input that DER or RFC 5280 forbids. `aspis-x509` encodes each value again and compares the octets, and checks the rest itself. One such thing comes back with the same octets: `const-oid` takes an object identifier with zeros in front of a number, so the scan refuses it ([0083](../decisions/0083-the-certificate-profile-and-its-library.md), rule 2, Proposed).
  - **What was checked:** the repository's tree at each crate's pinned tag and on `master`, which is the tag `x509-cert/v0.3.2`; the workflows of `x509-cert`, `der`, `const-oid` and `spki`; `flagset`'s default branch; and the names of OSS-Fuzz's projects at c411cdb526 (1,419 projects). Not checked: whether an OSS-Fuzz project reaches these crates through a dependency, and `flagset`'s release tag.
  - **Still missing:** the CPU-hour campaigns and coverage reviews of the five `x509-` targets.

- **TLS's and QUIC's crates, with C29** (2026-12-22): rustls 0.24.0-dev.4, a development release, unmodified; quinn-proto 0.11.19, vendored in `third_party/quinn-proto` with ASPIS's patches; and what they need: bytes 1.12.2, slab 0.4.12, tinyvec 1.13.3 and rustls-pki-types 1.16.0. D65 is still open.

  | Family | Crate (pinned) | Fuzzed upstream? | How ASPIS's targets reach it | Still missing |
  |---|---|---|---|---|
  | TLS | rustls 0.24.0-dev.4 | Yes. `fuzz/fuzzers/` has `client`, `server`, `message`, `deframer`, `fragment`, `persist` and `server_name`, and OSS-Fuzz's `rustls` project builds them all. None names QUIC, so the way ASPIS feeds it isn't fuzzed there. | `quic-handshake`, with whole handshakes. The client for public time servers (C34c) uses it over TCP, which no target reaches. | A target for TLS over TCP |
  | QUIC | quinn-proto 0.11.19 | Yes. `fuzz/fuzz_targets/` has `packet`, `params`, `streamid` and `streams`, and OSS-Fuzz's `quinn` project builds them. Its own CI only builds and tests them. None drives a whole connection. | `quic-datagram`, with whole connections. | 0-RTT and datagram frames, which are off |

  - **`unsafe`, read once, by Claude.** rustls and tinyvec forbid it. quinn-proto has one function and four uses (`third_party/quinn-proto/PATCHES.md`). `bytes` has about 140 lines with it, nearly all in `bytes.rs` and `bytes_mut.rs`, and quinn calls only its safe functions. `slab` has six places, none of which quinn calls. rustls-pki-types has two, in `server_name.rs`, which reads a name that a dialing peer may send. No fault was found.
  - **Not read:** the few `unsafe` places of rand 0.10.5, tracing 0.1.45, tracing-core 0.1.37 and pin-project-lite 0.2.19. None of them parses what a peer sends.
  - **What was checked:** the repositories' trees, and OSS-Fuzz's `projects/`. Not checked: whether `bytes`, `slab`, `tinyvec` and rustls-pki-types are fuzzed upstream.
  - **Still missing:** the CPU-hour campaigns and coverage reviews of `quic-datagram`, `quic-handshake`, `rpc-frame` and `rpc-translate`.

- **Every family, still missing:**
  - `cargo xtask fuzz coverage` reports only `crates/crypto/src`, so no coverage of the upstream decoders is reviewed.
  - The fuzz build runs the backends `aarch64-unknown-none` ships ([Engine and tools](#engine-and-tools), cargo-fuzz's flags). So the hardware backends a host build picks are never fuzzed: `sha2`'s SHA-NI and ARMv8, `keccak`'s ARMv8 SHA-3, `aes`'s ARMv8 and AES-NI, `polyval`'s PMULL and CLMUL, `poly1305`'s AVX2, `chacha20`'s AVX2 and SSE2 (except in a fuzz build on an x86_64 host, which runs them in place of the NEON code that ships; see cargo-fuzz's flags), and `curve25519-dalek`'s AVX2 and IFMA. Only host tools, such as `idlc`'s SHA3-256, run them, and `aspis-crypto`'s known answers and the fuzz workspace's tests reach them.
  - Without sanitizers, a memory error in an upstream crate's `unsafe` code shows only if it changes a result. In the pinned sources: `sha3`, `shake`, `digest`, `ctr`, `aead`, `universal-hash`, `cipher` and `ed25519` forbid `unsafe` in `lib.rs`; `hmac`, `hkdf` and `ml-dsa` forbid it, and `ml-kem`, `module-lattice` and `crypto-primes` deny it, in their manifests' lints; `ed25519-dalek` forbids it unless its `batch` feature is on (it is off). `chacha20poly1305` and `aes-gcm` only warn on it and use none, and `ghash`, `x25519-dalek` and `rsa` have no lint against it and use none. `unsafe` is used by `sha2` (its SHA-NI, ARMv8 and other backends, and its software unrolled loops), `keccak` (its ARMv8 SHA-3 backend), `aes` (its ARMv8 and AES-NI backends), `chacha20` (NEON, AVX2 and SSE2), `poly1305` (AVX2, x86 only), `polyval` (ARMv8 PMULL and x86 CLMUL), `curve25519-dalek` (its AVX2 and IFMA backends, and a cast of the basepoint table), `hybrid-array` (array casts) and `crypto-bigint` (pointer casts, 14 exceptions to the lint that denies it).
- **Not checked:** RustCrypto's `hybrid-array` repository, which holds `hybrid-array` 0.4.15, the crate that does `ml-dsa`'s length checks (`Array::try_from`) and has `unsafe` array casts: whether it is fuzzed upstream is still open; the release tags of the hash, MAC and KDF crates (`sha2-v0.11.2` and `sha2-v0.11.3`, `sha3-v0.12.0`, `shake-v0.1.0`, `hmac-v0.13.0`, `hkdf-v0.13.0`) and of `ctr`, whose repositories were checked on the default branch only. A target added and removed before those tags is unlikely, since no commit in the hashes or block-modes repositories mentions fuzzing, but it wasn't ruled out; private fuzzing and audits outside OSS-Fuzz and the crates' repositories; OSS-Fuzz's issue tracker and dashboard, which need a sign-in; 7 of Zebra's 16 harnesses; and whether an OSS-Fuzz project reaches RSA's crates through a dependency, or a branch or an older tag of their repositories held a fuzz target.
- **Sources:**
  - RustCrypto: <https://github.com/RustCrypto/hashes>, <https://github.com/RustCrypto/XOFs>, <https://github.com/RustCrypto/MACs>, <https://github.com/RustCrypto/KDFs>, <https://github.com/RustCrypto/AEADs>, <https://github.com/RustCrypto/block-ciphers>, <https://github.com/RustCrypto/stream-ciphers>, <https://github.com/RustCrypto/block-modes>, <https://github.com/RustCrypto/universal-hashes> (poly1305's AFL harness, PR #49), <https://github.com/RustCrypto/KEMs> (issue #172, PR #179), <https://github.com/RustCrypto/signatures> (issue #1133, PRs #1136 and #1145).
  - DER and X.509: <https://github.com/RustCrypto/formats> (`x509-cert/fuzz` and `.github/workflows/x509-cert.yml`) and <https://github.com/enarx/flagset>.
  - RSA: <https://github.com/RustCrypto/RSA> (issue #3), <https://github.com/RustCrypto/crypto-bigint> and <https://github.com/entropyxyz/crypto-primes>.
  - dalek: <https://github.com/dalek-cryptography/curve25519-dalek>, at `main` and the tags `curve25519-5.0.0`, `ed25519-3.0.0` and `x25519-3.0.0`; its fuzzing history, PRs #55, #93 and #350 and issue #91; the Lean proofs, PR #927.
  - OSS-Fuzz: <https://github.com/google/oss-fuzz/tree/master/projects> at d8fa4e0a84; the `rustcrypto` project's addition and removal, <https://github.com/google/oss-fuzz/pull/6908> and <https://github.com/google/oss-fuzz/pull/12745>; `projects/cryptofuzz/build.sh`, `projects/scrypt`, `projects/zebra` and `projects/liboqs`; the build status, <https://oss-fuzz-build-logs.storage.googleapis.com/status.json>.
  - Cryptofuzz's RustCrypto module: <https://github.com/MozillaSecurity/cryptofuzz/tree/master/modules/rustcrypto>.
  - Zebra's harnesses and lock: <https://github.com/ZcashFoundation/zebra/tree/main/zebra-fuzz/fuzz/fuzz_targets> and <https://github.com/ZcashFoundation/zebra/blob/main/Cargo.lock>.
- **From:** [Trust-boundary parsers](#trust-boundary-parsers).

### L40. Kernel coverage, Kani and OSS-Fuzz

Coverage guidance inside the kernel (sancov in test builds); Kani proofs for small parsers; and applying to OSS-Fuzz.

- **Owner:** C71, later. Still open.
- **Meanwhile:** optional. The kernel-call fuzzer's programs are byte strings that any octets decode into ([The kernel-call fuzzer](#the-kernel-call-fuzzer)), so a mutator can take them over once the kernel reports coverage. Until then the generator makes every program from its seed, and the night checks only that every method and fault kind is reached.
- **From:** [Engine and tools](#engine-and-tools); [The kernel-call fuzzer](#the-kernel-call-fuzzer).

### L41. The identify operation

Is the identify operation, which reads a capability's kind and rights, a published kernel interface method, or internal to the runtime crate?

- **Owner:** the [kernel specification](kernel-specification.md).
- **Settled with C17a:** published, as `aspis.kernel.cnode`'s `identify`, which reports the public `kind`, an [0070](../decisions/0070-the-object-id-format.md) interface number, and the rights ([K75](kernel-specification.md#k75-the-identify-operation)).
- **From:** [Capability types](#capability-types); [Translation between nodes](#translation-between-nodes).

### L42. The AEGIS status layout

What is the bit layout of AEGIS's `status_$t`? Until it is checked, records cite only "subsystem, module and code fields".

- **Owner:** the research note ([aegis-domain-os.md](../research/aegis-domain-os.md)), from *Programming With General System Calls* (008858-00).
- **Meanwhile:** cite only the structure.
- **From:** [The error envelope](#the-error-envelope).

### L43. Keeping a Fail's error key

Where does the kernel keep a Fail's error key (36 octets) until every waiting thread's page-unavailable fault is delivered? One option is the pending-page record, charged to the object's job. And by which call does a handler fetch the full error from the pager?

- **Owner:** the [kernel specification](kernel-specification.md) (an open question beside [K43](kernel-specification.md#k43-how-a-pager-fills-a-frame)), with C22.
- **Meanwhile:** the key travels; the detail stays with the pager. Settled in part with C15: the kernel keeps the key in the pending-page record until each waiting thread's fault has it, copied into each thread's own fault record ([K74](kernel-specification.md#k74-keeping-a-fails-error-key)). Settled in part with C17a, the shape of the call that fetches the full error: a common pager-error interface, answered from the pager's current state, through a session bound to the faulting object; a handler with no session reports the key alone. C22 wrote its IDL ([K74](kernel-specification.md#k74-keeping-a-fails-error-key)).
- **Settled:** [0077](../decisions/0077-the-object-store-and-the-storage-servers.md), rule 8, accepted 2026-12-19. The common pager-error interface is `aspis.page_error/1` (`0x020c`), which every pager-backed object's session serves. It answers "would be supplied now", or the typed error envelope with the range it covers and its disposition. C22 wrote its IDL, `interfaces/aspis/page_error/v1.idl`, with a sixth common code, `past_end`. It is unpublished until a storage server serves it.
- **From:** [The error envelope](#the-error-envelope).

### L44. Object types in Cedar

The question was: what is the Cedar mapping of each attribute type? How are entity tags used, and how does a manager present attributes in AuthZEN requests?

- **Settled by proposed [0085](../decisions/0085-cedar-schemas-and-the-authzen-profile.md)** (C31), so it stays open if the project owner refuses that record: the table in [Object types](#object-types) (rule 3); entity tags aren't used; and a manager writes attributes as the resource's `properties`, with its direct parents as `@parents`, through `aspis-authzen` (rule 6).
- **From:** [Object types](#object-types).

### L45. The memory server's answers

Settled by [0058](../decisions/0058-jobs-and-budgets.md), rule 6: the memory server's answers to a memory request (lend, free, refuse) are operations on its job-memory capability to the job, never a reply, and `memory_request` is `[oneway]`. C16 built them: an answer names the request's sequence number, so a late one never resolves a later request, and the job-memory capability allows lending, taking back, reading accounts, listing pieces and answering, and, on the root job, giving whole free RAM originals to the store (`give_root`, C19a), and nothing else ([0058](../decisions/0058-jobs-and-budgets.md), rule 9; [kernel specification K53](kernel-specification.md#k53-rights-on-a-jobs-capability)). A runtime whose explicit call failed with "no memory" asks on the two-way `[local]` interface `aspis.memory/1` and gets a reply. The number is kept so that links to it still resolve.

- **Settled:** [0074](../decisions/0074-the-memory-server.md), rule 4, accepted 2026-12-19, gives `aspis.memory/1` (`0x0202`) its methods: `pages`; `piece`, which returns the piece as a capability, under a number that the caller chooses; `release`, which names the piece by that number; `info`; `pressure`, which returns the node's memory-pressure eventcount; and `registration`, which returns the job's pager registration capability. A lost answer needs no kept reply: the caller asks for the same number again. C83 wrote its IDL, `interfaces/aspis/memory/v1.idl`, and those of `aspis.memory.manage/1`, `aspis.memory.pager/1` and `aspis.memory.reclaim/1` (`0x0209` to `0x020b`; rules 6 and 7). All four are unpublished until each has its first user apart from the root server and tests. `programs/memory-server` serves the first three, and pagers serve the last: so far only the boot test's.

- **From:** [Messages the kernel sends](#messages-the-kernel-sends).

### L46. What the IDL targets can't reach yet

The coverage review of the first `idl-` campaign (C71's C07 follow-up, 2026-11-27) found code that no input can reach with today's resolver and modules. Seeds can't fix these. Each needs a change to a target or a fixture, owned as listed:

- **An input-driven resolver for `idl-front-end`** (C71): serve the files an input carries beside the root, as the catalog serves publishers' files, so imports can be cyclic, too deep, too many, broken, failing to check or mislabeled. `idl_repo::resolve` serves six fixed files, so `crates/idl/src/model.rs`'s errors for an import cycle, nesting too deep, too many interfaces, a file with errors and a mislabeled file are unreached. Source: the review of check.rs and model.rs.
- **A `slot<...>` value in a module** (C17a's `[kernel]` interfaces carry them, and `idl-decode` decodes their modules with the generic codec; the 14 `idl-kernel-` rows, one for each with word codec arms, run the word codec instead; whether that reaches these paths is for C17a's coverage review): a `[kernel]` fixture interface with a `slot<...>` field or parameter, so `idl-decode` and `idl-generated` reach the slot paths of `crates/idl/src/value.rs` and `fuzz.rs`. `aspis.kernel.pager` is `[local]`, so it can't take one. Source: the review of value.rs and fuzz.rs.
- **Sequences of `bytes`, sequences and arrays** (C07's fixtures): fields with `seq<bytes<...>>`, `seq<seq<...>>` and `seq<array<...>>` elements in `org.example.kinds`, with vectors, so the targets reach `crates/idl-rt/src/view.rs`'s `Elem` impls for them. Source: the review of idl-rt's codec.
- **The catalog's evolution check** (C51): a target that runs the compatibility check the catalog runs on registration (`abnf_gen`, `vectors`, `generate` on a publisher's IDL), which is untrusted-input code that `idl-front-end` stops short of. Source: the review of value.rs and the back ends.
- **`envelope::decode`** (C18): the error envelope's decoder, with `aspis.rpc`'s `Error::decode` after it, through `channel::error_of`; and `channel::accept`'s strict request decoding and `call`'s reply decoding. Source: the review of idl-rt's RPC files. Reached by C18's `call-envelope`, `call-server` and `call-client` targets ([Trust-boundary parsers](#trust-boundary-parsers)), except for what follows, which stays open:
  - Done with C29: `channel::accept`'s `local_only`, which needs a remote session. `call-server` reaches it on a network server's session and on a badge that was exported. Its campaign, since then, is owed.
  - `accept`'s `value_too_new`, `encode_refusal`, and a stub's own refusal to send a value or call a method newer than its session: a fixture interface whose second minor adds an enum value and a method, served at both minors. C18's campaign on these targets (2026-12-21) reached none of it, so C71 owns it all. Host tests cover it.
  - `accept`'s own `no_such_method`: the server's runtime has already refused a method newer than the session, so only a server that calls `accept` without the runtime reaches it. Host tests cover it.
- **`aspis_call::streams::Reader`** (settled by C18's fifth pull request, whose `call-reader` target runs it): what a client does next with a stream, and its two checks of a server's batch, that positions go on from the last one and that there are no more entries than the credit. `call-client` pulls streams without it, though it decodes their batches. Host tests cover both checks too, and `aspis-session`'s `Pull` drives it, on the host and in QEMU. Source: the coverage review of C18's campaign, 2026-12-21.
- **A duplicate of a request that is still running**, in `aspis_call::server::Core` (the first server that runs methods on several threads): `Core` finishes one message before it takes the next, so no message finds one running. The reply cache's own tests, and the traces that TLC checks against `specs/ReplyCache.tla`, cover the cache's answer. `aspis-session`'s server has one worker, so it can't meet one either. A server that runs methods on several threads has to test the refusal itself. Source: the same review.

- **Owner:** as listed.
- **Meanwhile:** unreached, and counted as such in the coverage review.
- **From:** [Trust-boundary parsers](#trust-boundary-parsers); [The harness](#the-harness).
