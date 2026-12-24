# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- `Elf::parse_position_independent`, `Elf::parse_position_independent_for_machine` and
  `Elf::parse_position_independent_with` accept a static position-independent executable (`ET_DYN`)
  at a base address, report the entry point and every segment with the base added, and return the
  file's relocations. `Elf::parse`, `parse_for_machine` and `parse_with` still refuse `ET_DYN` as
  `Error::NeedsRelocation`.
- `Elf::relocations` yields `Relocations`, borrowed from the file alone. Each entry is a
  `Relocation`, a sum type whose `Relative` arm gives `RelativeRelocation::value()` and whose
  `IndirectRelative` arm gives `IndirectRelativeRelocation::resolver_address()`, so no expression
  reads a resolver's address as a value to write. `RelocationKind` is the tag.
- The parse refuses a base that is not a multiple of the page size and of the largest loadable
  `p_align` above 1 (`MisalignedBaseAddress`), and a loadable `p_align` above 1 that is not a power
  of two (`BadSegmentAlignment`).
- New refusals for the position-independent parse: `NotPositionIndependent`, `NeedsLibrary`,
  `DuplicateDynamicSegment`, `BadDynamicSegmentSize`, `UnterminatedDynamicSegment`,
  `UnsupportedDynamicEntry`, `UnsupportedRelocationFormat`, `BadRelocationEntrySize`,
  `BadRelocationTableSize`, `RelocationTableOffsetOverflow`, `RelocationTableOutOfBounds`,
  `UnsupportedRelocation`, `RelocationWithSymbol`, `RelocationVirtualAddressOverflow`,
  `RelocationTargetOutOfBounds`, `RelocationResolverNotExecutable` and
  `EntryVirtualAddressOverflow`. The seven names this lane minted (`RelativeRelocation`,
  `IndirectRelativeRelocation`, `MisalignedBaseAddress`, `BadSegmentAlignment`,
  `BadRelocationTableSize`, `RelocationTargetOutOfBounds` and
  `RelocationResolverNotExecutable`) stay provisional until 0.2.0 ratifies its names.
- Seven Kani harnesses prove the base-alignment refusal, the rebased address, segment range, signed
  addend and table end, the table's file range, and the eight-byte relocation target test.
- `README.md` says which parse refuses a shared object and who relocates each toolchain's output.

## 0.1.0-pre.3

- `Elf::parse` and `Headers::parse` store each loadable segment's page range as they walk the
  program headers, so the overlap check no longer decodes every earlier header again.
- `Headers::parse` checks a file's Executable and Linkable Format (ELF) header and program headers
  from its first bytes and its length, for a reader that streams the file and never holds all of it.
  It runs every check `Elf::parse` runs that the headers can answer, and refuses a loadable segment
  whose file offset and address differ modulo the page size (`Error::SegmentNotCongruent`).
  `Headers::loadable_headers` yields the loadable headers as `LoadableHeaders`, and
  `ProgramHeaders` now comes from either parse. The names `Headers`, `loadable_headers`,
  `LoadableHeaders` and `SegmentNotCongruent` were settled on 2026-12-23 (UTC);
  `Headers::file_size_bytes` follows the crate's rule for a count of bytes.
- `Elf::parse` and `Headers::parse` refuse a file whose 32-bit `e_version` is not 1 as
  `Error::BadVersion`, beside `EI_VERSION`.
- The minimum Rust version is 1.85.
- `Elf::parse` and `Headers::parse` refuse a `PT_NOTE` whose file range runs past the end or does
  not fit as `Error::SegmentOutOfBounds` or `Error::SegmentOffsetOverflow`, so `Elf::note` no
  longer meets a segment-bounds refusal on a parsed file.
- `NoteSegment::notes` returns a `Notes` iterator over the notes of one segment in file order, and
  each `Note` gives its `owner`, `kind` and `descriptor`; the listing yields duplicate owner and
  type pairs that `Elf::note` and `NoteSearch` refuse.
- The package now includes `NOTICE`, the record of what was forked, which the source headers point
  to.

## 0.1.0-pre.2

The names round, ratified 2026-12-09 (UTC). Every item below is a rename; no behavior changes, and
`Segment::file_size_bytes` is the one addition.

- A count of bytes that a header field gives carries a quantity word before `_bytes`, so a reader
  cannot mistake it for the bytes themselves. `memory_bytes` is `memory_size_bytes` on `Segment` and
  `ProgramHeader`; `ProgramHeader::file_bytes` and `NoteSegment::bytes` are `file_size_bytes`;
  `Segment` gains `file_size_bytes` beside `data`, which stays. The field of
  `Error::ProgramHeaderEntryTooSmall` is `entry_size_bytes`. `PageBytes` and the `page_bytes`
  parameter keep their names.
- The note lookup's errors say what they refuse: `Truncated` is `NoteOutOfBounds`, `Duplicate` is
  `DuplicateNote` and `BadAlignment` is `BadNoteSegmentAlignment`.
- `Error::EmptySegment` is `Error::MemorySizeZero`.
- `ProgramHeader::TLS` is `ProgramHeader::THREAD_LOCAL_STORAGE`; `LOAD`, `NOTE` and `GNU_STACK`
  keep their names. The four carry `#[doc(alias)]` of their `PT_` spelling, and `ProgramHeader`
  carries `Elf64_Phdr`.
- `Error::SegmentsOverlap::other_index` is `earlier_index`.
- `Error::VirtualAddressOverflow` keeps its name.
- The bound on program headers is the public constant `MAXIMUM_PROGRAM_HEADERS` (64, alias
  `e_phnum`), where a private `MAXIMUM_PHNUM` stood. Its documentation cites OpenBSD's limit of 32
  and says why this crate allows 64.
- The parameter of `NoteSegment::range` is `file_size_bytes` and the one of `NoteSearch::segment`
  is `segment`. These two names are provisional.
- Ratified as built: `Segments`, `ProgramHeaders`, `ProgramHeader` and its accessors `kind`,
  `flags`, `offset`, `virtual_address`, `physical_address` and `alignment`, `Segment::offset` and
  `Segment::alignment`, `NeedsInterpreter`, `NeedsDynamicLinking`, `PageRoundedEndOverflow`,
  `SegmentOffsetOverflow`, `ProgramHeadersOffsetOverflow`, `ProgramHeaderEntryTooSmall`, and the
  fields `needed_bytes`, `count`, `machine`, `index` and `offset`.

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
