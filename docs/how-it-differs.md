## How it differs from NuttX, object, goblin, elf, xmas-elf, elfloader and elfldr

This crate is a fork of the ELF (Executable and Linkable Format) loader in NuttX. It keeps the front half of that loader and writes
it in Rust: the header check, the program-header table and the segments a loader maps. It does not
track upstream, so a change in NuttX does not reach this crate. `NOTICE` records the revision this
fork came from, what changed and which files derive from it. NuttX `nuttx-13.1.1` requires a
section header table and loads an `ET_EXEC` from its sections. It accepts `ET_REL`, `ET_DYN` and
`ET_EXEC`, applies relocations, binds symbols to an export table, and runs its constructors. This
crate reads no section header, holds no symbol table, applies no relocation and runs no constructor.
It refuses `ET_REL`, and it accepts a static `ET_DYN` at a base address while handing its
relocations back without applying them. It validates one static executable for one machine and hands back the
segments to map. A caller who wants to read or load any well-formed ELF file, or to relocate one,
should use one of the crates below, or NuttX itself, instead.

That split is why this repository took the fork rather than writing the crate from nothing or
depending on NuttX. NuttX's loader is C and section-driven: it relocates, binds symbols to an export
table and runs constructors. This crate is `no_std`, forbids unsafe code, works from the segments
and stops before it maps a page. A dependency on NuttX would bring an operating system and its C
code into a crate that needs neither. So the two share a set of structural checks and not an
implementation, and the paragraph above is the whole of that shared surface.

`object` 0.41.1 reads object files for ELF, Mach-O, Windows Portable Executable (PE) and Common
Object File Format (COFF) files, Wasm and Unix archives, and it writes relocatable objects and some
executables. It parses sections, symbols and relocations. It does not load, map or relocate a
program; its README says it does not aim to match a platform loader. Its `read_core` feature builds
without `std`.

`goblin` 0.10.7 parses 32-bit and 64-bit ELF files in either byte order, with a zero-copy struct layer, and it
parses Mach-O, PE and Unix archives. It parses the dynamic tables and the relocation sections. It
does not load, map or apply a relocation. It builds without `std` when the default features are
off.

`elf` 0.8.0 is a zero-allocation parser for ELF files, 32-bit and 64-bit, in either byte order. It
exposes the header, the program headers, the section headers, the symbol tables and the string
tables, over a byte slice in `ElfBytes` or over a reader in `ElfStream`. It reads the raw data of a
relocation section but applies no relocation. It does not load or map a program.

`xmas-elf` 0.10.0 is a zero-allocation parser in the same shape, and it needs no `std`. It reads
the header, the program headers, the sections, the symbols, the dynamic entries, the hash tables
and the `SHT_REL` and `SHT_RELA` entries. It does not load, map or apply a relocation.

`elfloader` 0.16.0 is also close to this crate's job. It loads `PT_LOAD` regions and passes every
relocation entry to a caller-supplied `ElfLoader`, which allocates, loads and relocates. The actual
relocation is the caller's, in its `relocate` method. It needs no `std`.

`elfldr` 0.1.1, first released 2026-11-28, has this crate's purpose: it checks a static executable
and reports the segments for the caller to map. It reads 32-bit files, and big-endian ones when built
for a big-endian machine. It places a position-independent file at a base the caller names, without
relocating it. This crate now does that too and returns the relocations for the caller to apply; it
still reads 64-bit files of one byte order only. Tested on 2026-12-24 (UTC) with hand-made files,
`elfldr` accepts a segment that is writable and executable, overlapping segments, two segments that
share a page, an entry point outside the code, and a file that names an interpreter. This crate
refuses each.

Each claim above describes the version it names. The versions and the dates read are in
[`docs/compared-crates.toml`](https://github.com/partsfoundry/static_elf/blob/main/docs/compared-crates.toml).

This crate does less than each of them: one ELF class, one byte order, two executable types
(`ET_EXEC` and static `ET_DYN`) and one machine at a time, with no allocation, no `unsafe` and no
dependency. It adds a refusal policy for
the static case and nineteen Kani proofs, and it gives a caller the segments to map, the relocations
of a position-independent file, and nothing else.
