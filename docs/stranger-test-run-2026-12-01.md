# Stranger run, 2026-12-01

The first run of this repository's stranger test, on version 0.1.0 before any tag. This page
records what the stranger did and what it found. The same pull request makes the README and
rustdoc corrections it calls for, and changes no behavior.

## How it was run

- A fresh agent session, model Opus. Its instructions said that any project-instruction or memory
  text in its context concerned other projects and that it should ignore that text.
- Its working directory held one entry, a fresh clone of `main` from GitHub at `5eb09ec`. Its
  instructions confined it to that directory, and forbade reading anything outside it or looking
  through git history.
- The operator withheld the answer key by deleting `docs/stranger-test.md` and committing the
  deletion in the clone.
- Its guides were the README and the rustdoc (from `cargo doc`), and it had to report as a finding
  every other file it read.
- Task text, in short: get the crate building and its tests and proofs passing from the README,
  try one falsification patch and the minimum Rust version; then, in a separate crate with a path
  dependency on the clone, write a program that uses the crate as its documentation suggests and
  tries the refusals it describes; then write up what the crate is. The task asked it to say
  whenever it guessed and to write down every question it would have asked a person.
- Every cargo command ran under a 12 GiB memory cap, 16 GiB for Kani.

## Result

| Measure | Outcome |
|---|---|
| Build | passed, `cargo build`, no warnings |
| Bare-metal builds | passed, `cargo build --lib` for `aarch64-unknown-none-softfloat`, `riscv64imac-unknown-none-elf` and `x86_64-unknown-none`; the targets were already installed |
| Tests | passed: 55 unit tests, the 2 tests in `tests/fuzz_seed.rs` and 3 documentation tests |
| Documentation | `cargo doc --no-deps` passed, no warnings |
| Proofs | passed: `Complete - 9 successfully verified harnesses, 0 failures, 9 total.`, 181 seconds at `cargo kani -j 3 --output-format=terse`; `note::verification::note_segments_from_a_head_never_panic` took 162 of them |
| A falsification patch | `check_segment_bounds_never_panics` failed its harness on `attempt to add with overflow`, a check Kani adds, not the harness's own assertion; reverted |
| Minimum Rust version | 1.88 builds and passes the tests; 1.87 refuses with `requires rustc 1.88`. With `--ignore-rust-version`, 1.85, 1.86 and 1.87 build and pass every test |
| Its own program | compiled and ran `Elf::parse`, `parse_for_machine`, `parse_with` and the note lookup over 17 Executable and Linkable Format (ELF) files it built (static glibc, static position-independent executable (PIE), dynamic with and without PIE, `ld` and `lld` links for three machines, overlapping and 16 KiB-aligned layouts, a guard segment) and 13 it altered by hand (wrong version bytes, 64 and 65 headers, a short `e_phentsize`, a note segment past the end and others) |
| Files read beyond README and rustdoc | one falsification patch, read to find its harness's name |
| Installed by the stranger | nothing: Kani 0.68.0 with its model checker, the C Bounded Model Checker (CBMC) 6.11.0, and the bare-metal targets were already present, so the run did not test the Kani install path |

## Verdict

The test passes. The stranger reached a passing build, tests, documentation, all nine proofs and a
falsification without opening a source file, and its own program found every refusal it looked
for. It also found four statements in the README and rustdoc that the code contradicts, which this
pull request corrects to match the code.

## Findings, and what this pull request does with each

False statements, each corrected to say what the code does:

1. The README and the crate rustdoc said the parse refuses a file that names an interpreter. It
   does not read `PT_INTERP`: a `gcc -no-pie` dynamic `ET_EXEC` parses, and `Error` has no variant
   for it. Both now say so and that a loader which must refuse one looks for `PT_INTERP` itself.
2. `Error::BadVersion` said "`e_version` is not 1"; the check reads `EI_VERSION`, byte 6 of
   `e_ident`, and a file with `e_version` 0 or `0xdeadbeef` passes. The variant's doc now names
   `EI_VERSION`, and "What it does not check" lists `e_version`.
3. The README said "Five more refusals" cover well-formed ELF, listed six variants and left out
   `SegmentUnreachable`, which a `PT_LOAD` with no permission flags meets. The table now has a row
   for it and no count.
4. The README said each falsification record makes its harness "fail at its own assertion". The
   one tried fails at Kani's overflow check. The README now says either, and gives the commands.

Omissions, each filled:

5. The malformed-file paragraph did not name `MemorySmallerThanFile`, `VirtualAddressOverflow` or
   the short-`e_phentsize` case of `ProgramHeadersOutOfBounds`. It now names all three, and the
   variant's own doc lists its three causes.
6. The parse does not bounds-check `PT_NOTE` segments, so a parsed file can get
   `NoteError::SegmentOutOfBounds` from `Elf::note`. The README and `Elf::note` now say so.
7. `Error::TooManyProgramHeaders` named `MAXIMUM_PHNUM`, which is not public. It now says 64.
8. No proof time, no word that one harness takes nearly three minutes, and no word that
   Kani refuses `cargo kani -j N` without `--output-format=terse`. Added, with the passing line and
   the two warnings.
9. No `rustup target add` line and no minimum-version check command. Added.
10. `NATIVE_MACHINE` did not say what a build for an architecture other than the three accepts.
    It now says: `MACHINE_AARCH64`, the fallback arm in the code.
11. "The parse refuses two copies of the same note" in the README: the note lookup refuses them,
    not the parse. Corrected.

Left as they are:

- The crate rustdoc sends the reader to the README for the refusal lists rather than repeating
  them, and the README assumes ELF vocabulary (`p_align`, `PT_TLS`). The stranger managed with
  both; repeating the lists in two places would let them drift.

Open, for the maintainers, since each is a behavior or interface choice:

12. Whether the parse should refuse a dynamically linked `ET_EXEC` (one with `PT_INTERP`), as the
    README used to say, which would add a variant to `Error`, or accept it, as the code does and the
    documentation now says.
13. Whether `BadVersion` should also check the 32-bit `e_version` field.
14. Whether `SegmentUnreachable` is a policy refusal, as the table now places it, or a malformed
    file.
15. Whether the parse should bounds-check `PT_NOTE` segments, so that a parsed file never gets
    `SegmentOutOfBounds` from `Elf::note`.
16. Why the minimum Rust version is 1.88 when 1.85 builds and passes every test.
17. Whether a build for an architecture other than the three should accept `aarch64` files, as it
    does, or fail to compile. The comment above `EXPECTED_MACHINE` says a default arm naming one
    architecture would catch the next one added, and the `aarch64` arm is such a default.

## Questions, from its write-up

1. Is a dynamically linked ET_EXEC (one with PT_INTERP) supposed to be refused, as the README says,
   or accepted, as the code does?
2. Should BadVersion check the 32-bit e_version field, EI_VERSION in e_ident, or both?
3. Is SegmentUnreachable meant to be the sixth policy refusal, or is a segment with no permissions
   considered malformed?
4. What does NATIVE_MACHINE equal, and what does Elf::parse accept, when the crate is built for a
   target other than aarch64, riscv64 or x86_64?
5. Why is the minimum Rust version 1.88 when 1.85 builds and passes every test?
6. Should Elf::parse bounds-check PT_NOTE segments, so that a parsed file never gets
   SegmentOutOfBounds from Elf::note?

## What the stranger said the crate is

A `no_std` library with no dependencies and no allocator that is the checking half of a program
loader for static, little-endian, 64-bit `ET_EXEC` files on `aarch64`, `riscv64` and `x86_64`. It
reads the program headers only, refuses what a loader holding W^X and one permission set per page
must not map, and hands back the `PT_LOAD` segments with their page ranges and the entry point. It
also finds one note by owner and type across a whole image, or one segment at a time from the
first bytes of a file. It is for someone writing a kernel or boot loader who controls the linker
script of the programs it loads, and nine Kani proofs, each paired with a patch that breaks it,
back the arithmetic a hostile header could turn against it.
