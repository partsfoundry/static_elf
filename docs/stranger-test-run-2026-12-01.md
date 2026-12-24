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
   `EI_VERSION`, and "What it does not check" lists `e_version` (since #41 the parse refuses it as
   `BadVersion`; see item 13).
3. The README said "Five more refusals" cover well-formed ELF, listed six variants and left out
   `SegmentUnreachable`, which a `PT_LOAD` with no permission flags meets. The table now has a row
   for it and no count.
4. The README said each falsification record makes its harness "fail at its own assertion". The
   one tried fails at Kani's overflow check. The README now says either, and gives the commands.

Omissions, each filled:

5. The malformed-file paragraph did not name `MemorySmallerThanFile`, `VirtualAddressOverflow` or
   the short-`e_phentsize` case of `ProgramHeadersOutOfBounds`. It now names all three, and the
   variant's own doc lists its three causes (since #7 a short `e_phentsize` earns
   `ProgramHeaderEntryTooSmall`, and an offset or table end that does not fit the target earns
   `ProgramHeadersOffsetOverflow`).
6. The parse does not bounds-check `PT_NOTE` segments, so a parsed file can get
   `NoteError::SegmentOutOfBounds` from `Elf::note`. The README and `Elf::note` now say so (since
   #41 the parse refuses it; see item 15).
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

Answered by the maintainers, since each was a behavior or interface choice:

12. The parse refuses a dynamically linked `ET_EXEC` (one with `PT_INTERP`) as
    `Error::NeedsInterpreter`. Ruled 2026-12-02 (UTC), built in #9.
13. `BadVersion` checks both version fields, so a file whose `EI_VERSION` in `e_ident` or whose
    32-bit `e_version` is not 1 is refused. Ruled 2026-12-20 (UTC), built in #41.
14. `SegmentUnreachable` is a policy refusal, the README table row. Ruled 2026-12-20 (UTC); no
    crate change.
15. The parse bounds-checks `PT_NOTE` segments, so a parsed file never gets `SegmentOutOfBounds`
    from `Elf::note`. Ruled 2026-12-20 (UTC), built in #41.
16. The minimum Rust version is 1.85. Ruled 2026-12-20 (UTC), in #41.
17. A build for an architecture other than the three calls `Elf::parse_for_machine` rather than
    accepting `aarch64` files as `Elf::parse`. Ruled 2026-12-02 (UTC), built in #7.

## Questions, from its write-up

1. The parse refuses a dynamically linked `ET_EXEC` (one with `PT_INTERP`); item 12 has the answer
   and its citation.
2. `BadVersion` checks both version fields; item 13 has the answer and its citation.
3. `SegmentUnreachable` is a policy refusal; item 14 has the answer.
4. A build for another architecture calls `Elf::parse_for_machine`; item 17 has the answer and its
   citation.
5. The minimum Rust version is 1.85; item 16 has the answer and its citation.
6. The parse bounds-checks `PT_NOTE` segments; item 15 has the answer and its citation.

## What the stranger said the crate is

A `no_std` library with no dependencies and no allocator that is the checking half of a program
loader for static, little-endian, 64-bit `ET_EXEC` files on `aarch64`, `riscv64` and `x86_64`. It
reads the program headers only, refuses what a loader holding W^X and one permission set per page
must not map, and hands back the `PT_LOAD` segments with their page ranges and the entry point. It
also finds one note by owner and type across a whole image, or one segment at a time from the
first bytes of a file. It is for someone writing a kernel or boot loader who controls the linker
script of the programs it loads, and nine Kani proofs, each paired with a patch that breaks it,
back the arithmetic a hostile header could turn against it.
