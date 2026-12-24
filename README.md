# static_elf

[![check](https://github.com/partsfoundry/static_elf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/static_elf/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/static_elf/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/static_elf/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/static_elf#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.85%2B-blue.svg)](https://github.com/partsfoundry/static_elf/blob/main/Cargo.toml)

The front half of a program loader. It parses a static, little-endian, 64-bit ELF (Executable and
Linkable Format) executable (`ET_EXEC`) for one machine. It checks everything a loader needs before
it maps a page, and it hands back the segments to map. It reads program headers only, never section headers. It also finds one note in
a `PT_NOTE` segment, over a whole image or one segment at a time. It is `no_std`, needs no
allocator and has no dependencies.

It does not relocate, link or run anything. The parse refuses a position-independent executable, a
shared object and a dynamically linked program: an `ET_EXEC` with a `PT_INTERP` or `PT_DYNAMIC`
program header, such as one from `gcc -no-pie` without `-static`. A reader that must accept every
well-formed ELF file wants a general reader such as `object` or `goblin`.

## EXAMPLES

`examples/parse_static_executable.rs` is the whole loop. `cargo run --example
parse_static_executable -- <file>` prints what a loader would map, or the reason for refusing.
The core of it:

```rust
use static_elf::{Elf, Error, PageBytes};

fn entry(bytes: &[u8]) -> Result<u64, Error> {
    let elf = Elf::parse(bytes)?; // every check has run
    for segment in elf.segments() {
        let pages = segment.page_range(PageBytes::FOUR_KIBIBYTES);
        // Map `pages` with the segment's permissions, copy `segment.data()` to
        // `segment.virtual_address()` and zero the rest of `segment.memory_size_bytes()`.
    }
    // Start the program at `elf.entry()`.
    Ok(elf.entry())
}
```

`Elf::program_headers` yields every program header, among them the `PT_TLS` template and the
`PT_GNU_STACK` permissions that a loader may need and `segments` leaves out. The parse checks a
`PT_LOAD` header in full and the file range of every `PT_NOTE` header, while the other headers hold
the raw fields the file wrote and may name bytes past the end of the file.

`Elf::parse` accepts this build's own machine (`NATIVE_MACHINE`). `Elf::parse_for_machine` names
another one, and `Elf::parse_with` also names the page size the overlap check rounds to.

### Building a file to parse

This builds a static `ET_EXEC` that `Elf::parse` accepts at the default 4 KiB page size:

```sh
printf 'int main(void) { return 0; }\n' > hello.c
gcc -static -no-pie -o hello hello.c
cargo run --example parse_static_executable -- hello
```

The parse refuses default `gcc`, `gcc -no-pie`, `gcc -static-pie` and default `rustc` output. For
16 or 64 KiB pages, add `-Wl,-z,max-page-size=65536` to the `gcc` link; such a file passes
`Elf::parse_with` and `Headers::parse_with` at 4, 16 and 64 KiB pages.

### Reading a file a page at a time

A reader that streams a file from a disk or a network, and never holds all of it, parses its
headers from the first bytes and the file's length. `Headers::parse` runs every check `Elf::parse`
runs that the headers can answer, and hands back each loadable segment's header. When the first
bytes stop short of the program header table it answers `ProgramHeadersOutOfBounds` with the length
it needs, so the reader reads that far and asks again.

```rust
use static_elf::{Error, Headers};

fn check_headers(first_bytes: &[u8], file_size_bytes: u64) -> Result<(), Error> {
    let headers = Headers::parse(first_bytes, file_size_bytes)?;
    for header in headers.loadable_headers() {
        // File bytes `header.offset()` onward, `header.file_size_bytes()` of them, belong at
        // `header.virtual_address()`; zero the rest of `header.memory_size_bytes()`.
    }
    Ok(())
}
```

It also requires each loadable segment's `p_offset` and `p_vaddr` equal modulo the page size, as
the System V application binary interface (ABI) does (`SegmentNotCongruent`). Then every page of the file lands on one page of
memory, and the reader can place each page as it arrives. `Headers::parse_with` names the page size.

### Finding a note

`Elf::note(owner, kind)` returns the descriptor of the one note with that owner and type, or
`None`. The lookup refuses two copies of the same note, since a reader that took the first and another
that took the last would disagree about the file. Here is a lookup:

```rust
use static_elf::{Elf, Error};

fn build_id(bytes: &[u8]) -> Result<Option<&[u8]>, Error> {
    let elf = Elf::parse(bytes)?;
    let build_id = elf.note(b"GNU", 3)?; // NT_GNU_BUILD_ID
    Ok(build_id)
}
```

The parse checks every `PT_NOTE` segment's `p_offset` and `p_filesz` against the file's length,
refusing one that runs past the end as `Error::SegmentOutOfBounds` or whose range does not fit as
`Error::SegmentOffsetOverflow`.

A reader that holds one segment at a time feeds each `PT_NOTE` segment, in table order, to
`NoteSearch::segment`. `NoteSegments::from_head` lists those segments from the first bytes of a
file.

`NoteSegment::notes` lists the notes of one segment, in file order, through a `Notes` iterator. The
listing refuses a bad `p_align` (`BadNoteSegmentAlignment`) and a malformed note (`NoteOutOfBounds`)
as the lookup does, and yields a duplicate owner and type instead of refusing it; the lookup
refuses a duplicate as `DuplicateNote`. `Note::owner` returns the name without its trailing null (NUL)
when the file carries one, and `Elf::note` and `NoteSearch` match only a name stored with its
terminating NUL, so a note listed without one is not found by the lookup. Here is a listing:

```rust
use static_elf::{Error, NoteSegments};

fn notes(head: &[u8], bytes: &[u8]) -> Result<(), Error> {
    for segment in NoteSegments::from_head(head)? {
        let range = segment.range(bytes.len())?;
        for note in segment.notes(&bytes[range])? {
            let owner = note.owner();
            let kind = note.kind();
            let descriptor = note.descriptor();
        }
    }
    Ok(())
}
```

Notes inside a segment are padded to 8 bytes when its `p_align` is 8, and to 4 bytes when it is 0,
1 or 4, the rule the reader in the toolchain behind Clang follows. Any other `p_align` refuses the lookup as `BadNoteSegmentAlignment`.

## What is proven

Twelve Kani harnesses. Eight in `src/verification.rs` prove the per-segment bounds check panic-free,
in bounds, free of address overflow and refusing a segment whose memory size is 0. They prove a
program-header offset a whole header inside the table, and a page-rounded end that passes exact.
They prove `Segment::page_range` panic-free and ordered for every power-of-two page size, and only
`PT_INTERP` and `PT_DYNAMIC` refused as dynamic linking. Four in `src/note.rs` prove panic-free
and in bounds the search for note segments and the decoder that the lookup and the listing share.
Totality of `Elf::parse` over every byte string is past bounded model checking. The tests cover
the specific hostile files by example.

The proofs need Kani, which `rustup` does not install. Run `cargo install --locked
kani-verifier --version 0.68.0`, then `cargo kani setup`, which downloads a model checker and its
own pinned nightly toolchain, so it needs network access and adds that toolchain beside the ones
`rustup` already holds. CI uses version 0.68.0, and another version may verify differently.
`cargo kani` runs them all. To run one, give its module path: the name needs the
`verification::` prefix, as in `cargo kani --harness
verification::check_segment_bounds_never_panics --exact`. The note harnesses carry the longer
prefix `note::verification::`.

Each harness has a falsification record at `falsifications/<module path>.<harness>.patch`.
Applying it from the crate root makes that harness fail, at its own assertion or at one of the
checks Kani adds, such as arithmetic overflow, which shows the proof checks something. For one
harness:

```sh
git apply falsifications/verification.check_segment_bounds_never_panics.patch
cargo kani --harness verification::check_segment_bounds_never_panics --exact
git checkout -- src
```

The run ends `Complete - 0 successfully verified harnesses, 1 failures, 1 total.` Outside a git
checkout, `patch -p1 < <file>` applies a record and `patch -R -p1 < <file>` takes it out again.

## What it refuses, and why

The parse refuses a malformed file: one that is too short (`TooSmall`), has the wrong magic
(`BadMagic`), class (`Not64Bit`), byte order (`NotLittleEndian`), version (`BadVersion`; either
`EI_VERSION` in `e_ident` or the 32-bit `e_version` at offset 20) or machine (`WrongMachine`). It
also refuses `e_phentsize` shorter than 56 bytes (`ProgramHeaderEntryTooSmall`), a program header
table whose offset or end does not fit the target (`ProgramHeadersOffsetOverflow`), or one that
runs past the end of the bytes given (`ProgramHeadersOutOfBounds`). It refuses a `PT_LOAD` or
`PT_NOTE` whose file bytes run past the end (`SegmentOutOfBounds`), or whose `p_offset` and
`p_filesz` do not fit the target (`SegmentOffsetOverflow`). It refuses a `PT_LOAD` whose `p_memsz`
is less than its `p_filesz` (`MemorySmallerThanFile`), one whose `p_vaddr + p_memsz` overflows
(`VirtualAddressOverflow`), and one whose page-rounded end overflows (`PageRoundedEndOverflow`).
The refusals in the table cover well-formed ELF. They are this loader's policy, with no setting to
turn one off.

| refusal | why |
|---|---|
| `WritableAndExecutable` | A page that is writable and executable is how a buffer overflow becomes code execution. |
| `SegmentsOverlap` | A loader that gives each segment its own permissions cannot give one page two. A linker script for this loader page-aligns every segment. |
| `EntryNotExecutable` | An entry outside the file bytes of every executable segment cannot start, or starts on zeros. |
| `SegmentUnreachable` | A `PT_LOAD` that is neither readable nor executable, such as one with no permission flags, is memory nothing can use. |
| `TooManyProgramHeaders` | More than `MAXIMUM_PROGRAM_HEADERS` (64) headers. The overlap check is quadratic in their number, and 64 bounds it. |
| `NeedsRelocation`, `NotExecutable` | Anything but a static `ET_EXEC` expects a dynamic linker or is no program. |
| `NeedsInterpreter`, `NeedsDynamicLinking` | A `PT_INTERP` or `PT_DYNAMIC` program header marks a dynamically linked program, which needs a dynamic linker to run. |
| `MemorySizeZero` | A `PT_LOAD` whose `p_memsz` is 0 maps nothing. OpenBSD refuses the same header. |
| `SegmentNotCongruent` | `Headers::parse` only: a `PT_LOAD` whose `p_offset` and `p_vaddr` differ modulo the page size cannot be placed a page at a time. The System V ABI requires them equal. |

`Error` prints as a sentence and implements `core::error::Error`.

## What it does not check

The parse reads none of these fields. For a loader that copies file bytes into fresh pages, none matters.

- `EI_OSABI` and `EI_ABIVERSION`: the operating system the file targets.
- `e_flags`, which on RISC-V carries the floating-point calling convention and whether the code
  uses compressed instructions. A loader for one calling convention checks it itself.
- `e_ehsize`. The parse reads the fixed ELF64 header size.
- `p_align` of a `PT_LOAD`. `Elf::parse` does not check that `p_offset` and `p_vaddr` are equal
  modulo the page size either; `Headers::parse` does. A loader that maps file pages directly,
  rather than copying them, checks that with `Headers::parse` or itself.
- The contents of every program header but `PT_LOAD`, such as `PT_TLS` and `PT_GNU_STACK`. Of
  `PT_INTERP` and `PT_DYNAMIC` it reads the type alone, to refuse the file. Of `PT_NOTE` the parse
  reads `p_offset` and `p_filesz` to check the range, and the note reader (`Elf::note`,
  `NoteSearch` and `NoteSegment::notes`) reads the segment's contents and `p_align`.
- Section headers, of any kind.

## Adding it to another crate

The crate is not on crates.io and has no docs.rs page yet. Until its first release, depend on a git
tag of this repository:

```toml
[dependencies]
static_elf = { git = "https://github.com/partsfoundry/static_elf", tag = "v0.1.0-pre.3" }
```

For the API documentation, run `cargo doc --no-deps --open` in this repository until a docs.rs page
exists. After a crates.io release, a version dependency replaces the git one and the API reference
is at `https://docs.rs/static_elf`.

## Building, testing and proving

Install Rust with [rustup](https://rustup.rs) if you have none. `cargo build` needs only a Rust
toolchain at the minimum version below. `cargo test` and `cargo run --example` also need a C linker
to link their binaries: on Ubuntu, `sudo apt install build-essential`. `cargo test` runs the unit
tests, which forge hostile files by hand, the documentation examples and a test that the seeds in
`tests/fixtures/` still parse. The crate is `no_std`, so it builds for the bare-metal targets:

```sh
rustup target add aarch64-unknown-none-softfloat riscv64imac-unknown-none-elf x86_64-unknown-none
cargo build --lib --target aarch64-unknown-none-softfloat
cargo build --lib --target riscv64imac-unknown-none-elf
cargo build --lib --target x86_64-unknown-none
```

`cargo kani` runs the twelve harnesses after the install described under "What is proven". Most
finish in seconds; in one run `note::verification::note_segments_from_a_head_never_panic` took
4 minutes 28 seconds, and in another it took 162 seconds.
`note::verification::a_note_segment_is_read_inside_itself` took 56 seconds and
`verification::a_page_rounded_end_that_passes_is_exact` took 33 seconds, so the whole run takes a
few minutes. Kani runs harnesses in parallel only with both flags, `cargo kani -j 3
--output-format=terse`, and refuses `-j` alone. A passing run ends:

```text
Complete - 12 successfully verified harnesses, 0 failures, 12 total.
```

Kani also warns `use of an unstable feature` and `Found the following unsupported constructs`
(`caller_location` and one foreign function). Neither is a failure: the run fails only when the
summary counts one.

To check the minimum Rust version, which `Cargo.toml` sets as `rust-version = "1.85"`, run
`rustup toolchain install 1.85`, then `cargo +1.85 build` and `cargo +1.85 test`.

## BUGS

- `Elf::parse` checks overlap over `p_vaddr`, not `p_paddr`. A boot loader that places segments
  by physical address must check that their physical ranges are disjoint itself.
- The machine list is three machines: `aarch64`, `riscv64` and `x86_64`.
- `Headers::parse` cannot know that the file really has the length it was told. A reader that
  finds the file ends early stops there.
- The overlap check rounds segments to the page size the caller names, 4 KiB by default. At
  4 KiB pages `Elf::parse` and `Headers::parse` accepted every non-position-independent static
  file tried (gcc, clang, lld, Rust and busybox). At 16 and 64 KiB pages both refused ordinary
  `x86_64` output linked for the default 4 KiB page. At 16 KiB the result depends on the file's
  layout: a few small files linked with `-z noseparate-code` passed `Elf::parse_with`, and some of
  those also passed `Headers::parse_with`, which refused the rest as `SegmentNotCongruent`. A file
  with one `PT_LOAD` can pass at all three sizes. Only `Headers` checks that offsets and addresses
  agree modulo the page size. Files linked with `-z max-page-size=65536` passed at all three sizes.
- The API may still change before the first release.

## How it differs from NuttX, object, goblin, elf, xmas-elf, elfloader and elfldr

This crate is a fork of the ELF loader in NuttX. It keeps the front half of that loader and writes
it in Rust: the header check, the program-header table and the segments a loader maps. It does not
track upstream, so a change in NuttX does not reach this crate. `NOTICE` records the revision this
fork came from, what changed and which files derive from it. NuttX `nuttx-13.1.1` requires a
section header table and loads an `ET_EXEC` from its sections. It accepts `ET_REL`, `ET_DYN` and
`ET_EXEC`, applies relocations, binds symbols to an export table, and runs its constructors. This
crate reads no section header, holds no symbol table, applies no relocation and runs no constructor,
and it refuses `ET_REL` and `ET_DYN`. It validates one static `ET_EXEC` for one machine and hands
back the segments to map. A caller who wants to read or load any well-formed ELF file, or to relocate one, should use
one of the crates below, or NuttX itself, instead.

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

`goblin` 0.10.7 parses ELF32 and ELF64 in either byte order, with a zero-copy struct layer, and it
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
relocating it. This crate does none of the three. Tested on 2026-12-24 (UTC) with hand-made files,
`elfldr` accepts a segment that is writable and executable, overlapping segments, two segments that
share a page, an entry point outside the code, and a file that names an interpreter. This crate
refuses each.

Each claim above describes the version it names. The versions and the dates read are in
[`docs/compared-crates.toml`](https://github.com/partsfoundry/static_elf/blob/main/docs/compared-crates.toml).

This crate does less than each of them: one ELF class, one byte order, one executable type and one
machine at a time, with no allocation, no `unsafe` and no dependency. It adds a refusal policy for
the static case and twelve Kani proofs, and it gives a caller the segments to map and nothing else.

## Minimum Rust version

Rust 1.85.

## License

You may use this crate under the MIT license (LICENSE-MIT) or the Apache License, version 2.0
(LICENSE-APACHE), at your option.
