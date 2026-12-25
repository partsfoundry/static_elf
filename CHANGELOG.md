# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## 0.1.1-pre.1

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
- A position-independent file with a `PT_DYNAMIC` program header is refused unless its
  `DT_FLAGS_1` entry sets `DF_1_PIE`, as `MissingPositionIndependentFlag`; a file with no
  `PT_DYNAMIC` header stays accepted. The flag is the linker's mark, not proof that the file is a
  program and not a security check.
- New refusals for the position-independent parse: `NotPositionIndependent`, `NeedsLibrary`,
  `DuplicateDynamicSegment`, `MissingPositionIndependentFlag`, `BadDynamicSegmentSize`,
  `UnterminatedDynamicSegment`,
  `UnsupportedDynamicEntry`, `UnsupportedRelocationFormat`, `BadRelocationEntrySize`,
  `BadRelocationTableSize`, `RelocationTableOffsetOverflow`, `RelocationTableOutOfBounds`,
  `UnsupportedRelocation`, `RelocationWithSymbol`, `RelocationVirtualAddressOverflow`,
  `RelocationTargetOutOfBounds`, `RelocationResolverNotExecutable` and
  `EntryVirtualAddressOverflow`. Every new public name here except
  `MissingPositionIndependentFlag` is provisional: 0.1.1 can still rename or remove it.
- Seven Kani harnesses prove the base-alignment refusal, the rebased address, segment range, signed
  addend and table end, the table's file range, and the eight-byte relocation target test.
- `README.md` says which parse refuses a shared object or a position-independent file without
  `DF_1_PIE`, and who relocates each toolchain's output.

## 0.1.0

- First release. `static_elf` is a validating parser for a static, little-endian, 64-bit ELF
  (Executable and Linkable Format) executable (`ET_EXEC`) for one machine. `Elf::parse` checks the
  ELF header, the program header table and every loadable segment, and hands back the segments to
  map. `Headers::parse` checks the ELF header and program header table from a file's first bytes
  and its length, for a reader that streams a file, and runs every check of `Elf::parse` that the
  headers can answer. `Headers::loadable_headers` yields the loadable headers as `LoadableHeaders`,
  and `ProgramHeaders` comes from either parse. `Headers::parse` also refuses a loadable segment
  whose file offset and address differ modulo the page size (`Error::SegmentNotCongruent`).
- The parse refuses a position-independent executable, a shared object and a dynamically linked
  program: an `ET_EXEC` with a `PT_INTERP` or `PT_DYNAMIC` program header (`NeedsInterpreter`,
  `NeedsDynamicLinking`). It refuses a `PT_LOAD` whose memory size is 0
  (`Error::MemorySizeZero`), a segment that is writable and executable or neither readable nor
  executable, and a segment whose memory is smaller than its file bytes. It refuses overlapping
  segments, a segment whose page-rounded end overflows, and an entry point outside an executable
  segment (`Error::EntryNotExecutable`). It refuses a `PT_NOTE` whose file range runs past the end
  or does not fit (`Error::SegmentOutOfBounds`, `Error::SegmentOffsetOverflow`). It also refuses
  more than `MAXIMUM_PROGRAM_HEADERS` (64) program headers and a 32-bit `e_version` that is not 1
  (`Error::BadVersion`), beside `EI_VERSION`.
- The crate reads program headers only, never section headers. `Elf::program_headers` yields every
  program header, among them `PT_TLS` and `PT_GNU_STACK`, as a `ProgramHeader` with the raw fields;
  `Elf::segments` returns a named `Segments`, which is `Clone` and borrows the file alone.
  `Elf::note` finds one note in a `PT_NOTE` segment, `NoteSegment::notes` returns a `Notes`
  iterator over the notes of one segment in file order, and each `Note` gives its `owner`, `kind`
  and `descriptor`. The listing yields duplicate owner and type pairs, which `Elf::note` and
  `NoteSearch` refuse.
- `Segment::page_range` answers a `core::ops::Range<u64>`, and the parse stores each loadable
  segment's page range as it walks the program headers. `Debug` of an `Elf` and a `Segment` prints
  lengths, never the bytes of the file. The crate forbids `unsafe` code, and the package lists its
  files.
- The crate is `no_std`, needs no allocator and has no dependencies. The minimum Rust version is
  1.85. Twelve Kani harnesses prove the per-segment bounds check, the page rounding, the refusal of
  dynamic linking and the note reader; the README says what each covers and what stays tested only.
  Each harness carries a falsification patch that makes it fail.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
