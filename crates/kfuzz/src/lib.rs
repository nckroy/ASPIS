// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The kernel-call fuzzer's programs (C71; ADR 0068, rule 11;
//! docs/design/call-language.md, "The kernel-call fuzzer").
//!
//! A **program** is up to 64 records, each one call that one thread makes.
//! The guest makes the calls; a host tool prints, replays and shrinks them.
//! Both use this crate, so both see one program for one seed and index, and
//! for one string of octets.
//!
//! | Module | What it holds |
//! |---|---|
//! | [`table`] | Every method of the `[kernel]` interfaces, with the type of each word, generated from the IDL |
//! | [`rows`] | What the IDL can't say about each method, by hand: its class, how often to call it, and what each plain number means |
//! | [`hostile`] | The ways to break a global method's call, so the kernel must refuse it |
//! | [`pool`] | The capability space the random calls work in, and the objects in it at the start |
//! | [`sandbox`] | The priorities and CPU shares that keep the fuzzer running |
//! | [`program`] | A program, its octets, and its calls' words |
//! | [`fill`] | What a record puts in the IPC buffer |
//! | [`generate`] | A program from a seed and an index |
//! | [`shrink`] | Smaller programs that may fail the same way |
//! | [`dump`] | A program as text |
//! | [`exec`] | Making a program's calls, and judging their results |
//! | [`area`] | What the supervisor and a worker share: addresses and words |
//! | [`victim`] | A victim's own capability space |
//! | [`plan`] | What a run does: the initial image's `fuzz-plan` entry |
//! | [`reports`] | What the programs tell the kernel's fuzz mode |
//! | [`coverage`] | What a night's fuzzing must reach: every method, and every kind of fault |
//!
//! **Who makes a call.** A record names its actor. An *executor* is one of
//! up to three threads that make random calls on the pool. The *supervisor*
//! is the fuzzer's first thread, which can do what an executor must not: a
//! global method, which it calls with exactly one thing wrong
//! ([`hostile`]); lending and taking back memory; and raising an interrupt.
//! [`program::Program::decode`] decides the actor, whatever the octets say.
//!
//! **Any octets are a program.** Decoding never fails. It gives each record
//! its normal form: a method the table has, an actor that may call it, and
//! operands that can't stop the fuzzer. So generated, shrunk and mutated
//! programs all pass through one set of rules, and no other code has to
//! check them. [`program::Program::read_exact`] is for a program from a
//! file: it refuses octets whose meaning has changed since they were
//! written, rather than run some other program.
//!
//! **Nothing here is in a production image.** The kernel never parses a
//! program. The crate is for test programs and host tools, and `cargo xtask
//! lint` checks that no production crate depends on it. It is `no_std`,
//! takes no memory from a heap, and holds no unsafe code.

#![no_std]
#![forbid(unsafe_code)]

pub mod area;
pub mod coverage;
pub mod dump;
pub mod exec;
pub mod fill;
pub mod generate;
pub mod hostile;
pub mod layout;
pub mod plan;
pub mod pool;
pub mod program;
pub mod reports;
pub mod rng;
pub mod rows;
pub mod sandbox;
pub mod shrink;
pub mod table;
mod typed;
pub mod victim;
