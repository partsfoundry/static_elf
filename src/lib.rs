//! An ELF64 loader's front half: parse, validate, and hand back the segments to map.
//!
//! Pure logic that builds for the host: it parses little-endian `ET_EXEC` binaries for this
//! build's own machine (on `aarch64`, `riscv64` and `x86_64`; on another architecture the caller
//! names the machine) and refuses a position-independent executable, a shared object and anything
//! that is not an executable. It does not read `PT_INTERP` or `PT_DYNAMIC`, so a loader that must
//! refuse a dynamically linked program checks for those segments itself.
//!
//! The README says what it refuses and why, and what it does not check.

#![no_std]

mod note;
pub use note::{NoteSearch, NoteSegment, NoteSegments};

/// Machine-checked proofs of the loader's front half.
///
/// They prove the per-segment bounds check and the program-header offset panic-free and in bounds,
/// and `Segment::page_range` panic-free and ordered for every page size. Totality of `Elf::parse`
/// over every byte string is past bounded model checking at a useful input size: the overlap check
/// is a loop over the headers inside a loop over the same, and the header table sits at a symbolic
/// offset in a symbolic file. So the arithmetic a hostile header can weaponize is factored into
/// loopless functions the proofs reach, and the tests cover the specific hostile files by example.
#[cfg(kani)]
mod verification;

#[cfg(test)]
mod forge;
#[cfg(test)]
mod tests;

mod error;
mod machine;
mod parse;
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
pub use parse::Elf;
use parse::*;
use segment::*;
pub use segment::{EXECUTABLE, PageBytes, READABLE, Segment, WRITABLE};
