//! An ELF64 loader's front half: parse, validate, and hand back the segments to map.
//!
//! Pure logic that builds for the host: it parses little-endian `ET_EXEC` binaries for this
//! build's own machine (on `aarch64`, `riscv64` and `x86_64`; on another architecture the caller
//! names the machine) and accepts a static position-independent executable (`ET_DYN`) at a base
//! address through [`Elf::parse_position_independent`](crate::Elf::parse_position_independent).
//! [`Elf::parse`](crate::Elf::parse) refuses a position-independent executable and a shared
//! object; every parse refuses a dynamically linked program (one with a `PT_INTERP` program
//! header, or an `ET_EXEC` with a `PT_DYNAMIC` one) and anything that is not an executable.
//!
//! The position-independent parses also refuse a `PT_DYNAMIC` header whose `DT_FLAGS_1` lacks
//! `DF_1_PIE` (`Error::MissingPositionIndependentFlag`).
//!
//! The README says what it refuses and why, and what it does not check.
//!
//! # Examples
//!
//! Every check has run when `parse` returns, so the loop below maps what it is given.
//!
#![cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    doc = "````ignore"
)]
//! ```no_run
//! use static_elf::{Elf, Error, PageBytes};
//!
//! # fn load(bytes: &[u8]) -> Result<u64, Error> {
//! let elf = Elf::parse(bytes)?; // every check has run
//! for segment in elf.segments() {
//!     let pages = segment.page_range(PageBytes::FOUR_KIBIBYTES);
//!     // Map `pages` with the segment's permissions, copy `segment.data()` to
//!     // `segment.virtual_address()` and zero the rest of `segment.memory_size_bytes()`.
//! #   let _ = pages;
//! }
//! // Start the program at `elf.entry()`.
//! # Ok(
//! elf.entry()
//! # )
//! # }
//! ```
#![cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    doc = "````"
)]
//!
//! Name: ratified 2026-11-14 (UTC).

#![no_std]
#![forbid(unsafe_code)]

mod note;
pub use note::{Note, NoteSearch, NoteSegment, NoteSegments, Notes};

/// Machine-checked proofs of the loader's front half.
///
/// They prove the per-segment bounds check and the program-header offset panic-free and in bounds,
/// `Segment::page_range` panic-free and ordered for every page size, and the base, table, segment
/// and relocation arithmetic the position-independent parse runs exact. Totality of `Elf::parse`
/// over every byte string is past bounded model checking at a useful input size: the overlap check
/// compares each loadable segment against every earlier one, and the header table sits at a symbolic
/// offset in a symbolic file. So the arithmetic a hostile header can weaponize is factored into
/// loopless functions the proofs reach, and the tests cover the specific hostile files by example.
#[cfg(kani)]
mod verification;

#[cfg(test)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
mod forge;
#[cfg(test)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
mod headers_tests;
#[cfg(test)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
mod position_independent_tests;
#[cfg(test)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
mod tests;

mod error;
mod machine;
mod parse;
mod relocation;
mod segment;

pub use error::Error;
#[cfg(any(
    target_arch = "riscv64",
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
use machine::EXPECTED_MACHINE;
#[cfg(any(
    target_arch = "riscv64",
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
pub use machine::NATIVE_MACHINE;
pub use machine::{MACHINE_AARCH64, MACHINE_RISCV64, MACHINE_X86_64};
use parse::*;
pub use parse::{
    Elf, Headers, LoadableHeaders, MAXIMUM_PROGRAM_HEADERS, ProgramHeader, ProgramHeaders, Segments,
};
use relocation::*;
pub use relocation::{IndirectRelativeRelocation, RelativeRelocation, Relocation, Relocations};
use segment::*;
pub use segment::{EXECUTABLE, PageBytes, READABLE, Segment, WRITABLE};

#[cfg(doctest)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
