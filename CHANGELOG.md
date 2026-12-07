# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.1.0-pre.1

- First version.
- `Segment::page_range` answers a `core::ops::Range<u64>` rather than a `(u64, u64)` pair, so
  the end is plainly exclusive and the range works with `contains` and the standard library's
  other range methods.
- The parse refuses a dynamically linked program, one with a `PT_INTERP` or `PT_DYNAMIC` program
  header (`NeedsInterpreter`, `NeedsDynamicLinking`), so a loader no longer looks for those headers
  itself. It also refuses a `PT_LOAD` whose `p_memsz` is 0 (`EmptySegment`), as OpenBSD's program
  loader does.
- `Debug` of an `Elf` and a `Segment` prints lengths, never the bytes of the file. `NoteSegments`
  and `NoteSearch` implement `Debug` and `Clone`.
- The functions and types that return an answer carry `#[must_use]`.
- `Elf::program_headers` yields every program header, among them `PT_TLS` and `PT_GNU_STACK`, as a
  `ProgramHeader` with the raw fields. The names `ProgramHeader`, `ProgramHeaders` and the
  constants `LOAD`, `NOTE`, `TLS` and `GNU_STACK` on it are provisional.
- `Elf::segments` returns a named `Segments`, which is `Clone` and borrows the file alone.
- The crate forbids `unsafe` code. The package lists its files, and the manifest names its
  documentation.
- The crate page and each of `parse_for_machine`, `parse_with`, `Elf::note`, `NoteSegments` and
  `NoteSearch` carry an example that uses `?`.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
