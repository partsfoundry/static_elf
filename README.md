# static_elf

[![check](https://github.com/partsfoundry/static_elf/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/partsfoundry/static_elf/actions/workflows/ci.yml?query=branch%3Amain)
[![proofs](https://github.com/partsfoundry/static_elf/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/partsfoundry/static_elf/actions/workflows/proofs.yml?query=branch%3Amain)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/partsfoundry/static_elf#license)
[![minimum Rust version](https://img.shields.io/badge/rust-1.85%2B-blue.svg)](https://github.com/partsfoundry/static_elf/blob/main/Cargo.toml)

The front half of a program loader. It parses a static, little-endian, 64-bit ELF (Executable and
Linkable Format) executable for one machine: an `ET_EXEC` loaded where it says, or a static
position-independent executable (`ET_DYN`) placed at a base address the caller names. It checks
everything a loader needs before it maps a page, and hands back the segments and, for a
position-independent file, the relocations. It reads program headers, never section headers. It also finds one note in a `PT_NOTE` segment, over a whole image or one segment at a
time. It is `no_std`, needs no allocator and has no dependencies.

It does not relocate, link or run anything. `Elf::parse` refuses a position-independent executable
and a shared object; every parse refuses a dynamically linked program: a `PT_INTERP` header, or an
`ET_EXEC` with a `PT_DYNAMIC` one, such as `gcc -no-pie` without `-static`. The
position-independent entry points accept a static `ET_DYN`, a shared object included when its
`e_entry` lies in an executable segment, since `e_type` is the same; the caller must know the file
is a program. A reader that must accept every well-formed ELF file
wants a general reader such as `object` or `goblin`.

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

The same loop at a base address, plus relocations, which only the caller knows whether to apply:

```rust
use static_elf::{Elf, Error, PageBytes, Relocation};

fn map_position_independent(
    bytes: &[u8],
    base_address: u64,
    program_relocates_itself: bool,
) -> Result<u64, Error> {
    let elf = Elf::parse_position_independent_for_machine(
        bytes,
        static_elf::MACHINE_X86_64,
        base_address,
    )?;
    for segment in elf.segments() {
        let pages = segment.page_range(PageBytes::FOUR_KIBIBYTES);
        // Map `pages` with the segment's permissions and copy `segment.data()` to
        // `segment.virtual_address()`, zeroing the rest of `segment.memory_size_bytes()`.
        let _ = pages;
    }
    if !program_relocates_itself {
        for relocation in elf.relocations() {
            match relocation {
                Relocation::Relative(entry) => {
                    // Write `entry.value()` at `entry.virtual_address()`.
                    let _ = (entry.value(), entry.virtual_address());
                }
                Relocation::IndirectRelative(entry) => {
                    // Call `entry.resolver_address()` and write the result at
                    // `entry.virtual_address()`.
                    let _ = (entry.resolver_address(), entry.virtual_address());
                }
                _ => {}
            }
        }
    }
    Ok(elf.entry())
}
```

The entries mean one of two things: a `Relocation::Relative` says to write its `value()` at its
`virtual_address()`, and a `Relocation::IndirectRelative` says to call its `resolver_address()` and
write the result at its `virtual_address()`. The crate applies neither. The output of
`gcc -static-pie` and of Rust for `x86_64-unknown-linux-musl` (and `x86_64-unknown-linux-gnu` with
`crt-static`) carries its own startup relocation code. Linux loads those files without applying any
relocation, and a loader leaves their entries alone; in particular it does not call an `IRELATIVE`
resolver before the program's startup code has run. Rust's `x86_64-unknown-none` output
has no such code and does carry `RELATIVE` entries as soon as it holds a table of function
pointers, so its loader must apply them. The crate cannot tell which kind of file it was given.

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

`Elf::parse` refuses default `gcc`, `gcc -no-pie`, `gcc -static-pie` and default `rustc` output. A
static `gcc -static-pie` file is what `Elf::parse_position_independent_for_machine` accepts:

```sh
gcc -static-pie -o hello hello.c
```

For 16 or 64 KiB pages, add `-Wl,-z,max-page-size=65536` to the `gcc` link; such a file passes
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

Nineteen Kani harnesses. Fifteen in `src/verification.rs` prove the per-segment bounds check
panic-free and in bounds, the program-header offset a whole header inside the table, and a
page-rounded end exact. They prove `Segment::page_range` panic-free and ordered for every
power-of-two page size, and only `PT_INTERP` and `PT_DYNAMIC` refused as dynamic linking. Seven more prove the base-alignment
refusal exact, the rebased address, segment range, signed addend and table end checked sums, a
table's file range inside its segment, and the eight-byte target test exact. Four in `src/note.rs`
prove the note search and decoder panic-free and in bounds. Totality of `Elf::parse` over every
byte string is past bounded model checking, so the tests cover hostile files by example.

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
`Elf::parse` additionally refuses a `PT_DYNAMIC` program header (`NeedsDynamicLinking`).

The position-independent parses refuse `ET_EXEC` (`NotPositionIndependent`) and a base that does
not meet the page size or the largest `p_align` above 1 (`MisalignedBaseAddress`); a `p_align` above
1 that is not a power of two earns `BadSegmentAlignment`.

They read the dynamic section and refuse what they cannot apply safely. That covers a needed
library, a duplicate or malformed dynamic section, an unread relocation format or table, a
symbol-bearing or overflowing relocation, and a target or `IRELATIVE` resolver outside its
segment. The table names each refusal.
The refusals in the table cover well-formed ELF. They are this loader's policy, with no setting to
turn one off.

| refusal | why |
|---|---|
| `WritableAndExecutable` | A page that is writable and executable is how a buffer overflow becomes code execution. |
| `SegmentsOverlap` | A loader that gives each segment its own permissions cannot give one page two. A linker script for this loader page-aligns every segment. |
| `EntryNotExecutable` | An entry outside the file bytes of every executable segment cannot start, or starts on zeros. |
| `SegmentUnreachable` | A `PT_LOAD` that is neither readable nor executable, such as one with no permission flags, is memory nothing can use. |
| `TooManyProgramHeaders` | More than `MAXIMUM_PROGRAM_HEADERS` (64) headers. The overlap check is quadratic in their number, and 64 bounds it. |
| `NeedsRelocation`, `NotExecutable` | `Elf::parse` only for `NeedsRelocation`: an `ET_DYN` handed to the fixed-address parse expects a dynamic linker to place it. Anything that is no program is refused by every parse. |
| `NotPositionIndependent` | The position-independent parses place an `ET_DYN` at a base; an `ET_EXEC` already chose its addresses. |
| `MisalignedBaseAddress`, `BadSegmentAlignment` | A base that does not meet a page or a segment's `p_align`, or a `p_align` that is not a power of two, would place a segment off its alignment. |
| `NeedsInterpreter`, `NeedsDynamicLinking` | A `PT_INTERP` program header names a dynamic linker, which needs to run first. `NeedsDynamicLinking` is the `ET_EXEC` parses' refusal of one `PT_DYNAMIC` header; the position-independent parses accept one and read it. |
| `NeedsLibrary`, `DuplicateDynamicSegment`, `UnsupportedDynamicEntry` | A static program names no shared library. A second dynamic section or a relocation table in a format the crate does not read would hide relocations behind an empty list. |
| `NeedsLibrary`, `DuplicateDynamicSegment`, `BadDynamicSegmentSize`, `UnterminatedDynamicSegment`, `UnsupportedDynamicEntry`, `UnsupportedRelocationFormat`, `BadRelocationEntrySize`, `BadRelocationTableSize`, `RelocationTableOutOfBounds`, `RelocationTableOffsetOverflow`, `UnsupportedRelocation`, `RelocationWithSymbol`, `RelocationVirtualAddressOverflow`, `RelocationTargetOutOfBounds`, `RelocationResolverNotExecutable`, `EntryVirtualAddressOverflow` | A static program needs no library, one dynamic section and whole entries. A relocation table in a format the crate does not read would hide relocations behind an empty list; a symbol-bearing or overflowing entry, a target outside a writable segment or a resolver outside an executable one would write or call the wrong thing. |
| `MemorySizeZero` | A `PT_LOAD` whose `p_memsz` is 0 maps nothing. OpenBSD refuses the same header. |
| `SegmentNotCongruent` | `Headers::parse` only: a `PT_LOAD` whose `p_offset` and `p_vaddr` differ modulo the page size cannot be placed a page at a time. The System V ABI requires them equal. |

`Error` prints as a sentence and implements `core::error::Error`.

## What it does not check

The parse reads none of these fields. For a loader that copies file bytes into fresh pages, none matters.

- `EI_OSABI` and `EI_ABIVERSION`: the operating system the file targets.
- `e_flags`, which on RISC-V carries the floating-point calling convention and whether the code
  uses compressed instructions. A loader for one calling convention checks it itself.
- `e_ehsize`. The parse reads the fixed ELF64 header size.
- `p_align` of a `PT_LOAD` on the `ET_EXEC` parses. `Elf::parse` does not check that `p_offset` and
  `p_vaddr` are equal modulo the page size either; `Headers::parse` does. A loader that maps file
  pages directly, rather than copying them, checks that with `Headers::parse` or itself. The
  position-independent parses check that a loadable `p_align` above 1 is a power of two, and that
  the base is a multiple of the largest one.
- The contents of every program header but `PT_LOAD`, such as `PT_TLS` and `PT_GNU_STACK`. Of
  `PT_INTERP` it reads the type alone, to refuse the file. Of `PT_DYNAMIC` the `ET_EXEC` parses
  read the type alone to refuse it, and the position-independent parses read `p_offset`,
  `p_filesz`, the dynamic entries and the two relocation tables. Of `PT_NOTE` the parse reads
  `p_offset` and `p_filesz` to check the range, and the note reader (`Elf::note`, `NoteSearch` and
  `NoteSegment::notes`) reads the segment's contents and `p_align`.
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

`cargo kani` runs the nineteen harnesses after the install described under "What is proven". Most
finish in seconds; in one run `note::verification::note_segments_from_a_head_never_panic` took
4 minutes 28 seconds, and in another it took 162 seconds.
`note::verification::a_note_segment_is_read_inside_itself` took 56 seconds and
`verification::a_page_rounded_end_that_passes_is_exact` took 33 seconds, so the whole run takes a
few minutes. Kani runs harnesses in parallel only with both flags, `cargo kani -j 3
--output-format=terse`, and refuses `-j` alone. A passing run ends:

```text
Complete - 19 successfully verified harnesses, 0 failures, 19 total.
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
- A self-contained shared object whose `e_entry` lies in an executable segment is accepted by the
  position-independent parses, because `e_type` is `ET_DYN` for both a program and a shared object.
  The caller must know that the file is a program.
- A C++ program built with `g++ -static-pie` can hold an `R_X86_64_NONE` relocation entry, which
  asks for nothing; the parse refuses it as `UnsupportedRelocation` rather than passing it over.
- The API may still change before the first release.

## How it differs from other crates

It reads one ELF class, one byte order, two executable types and one machine at a time, with no
allocation, no `unsafe` and no dependency, and it adds a refusal policy for the static case and
nineteen Kani proofs. The full comparison, and the versions and dates it read, are in
[docs/how-it-differs.md](docs/how-it-differs.md).

## Minimum Rust version

Rust 1.85.

## License

You may use this crate under the MIT license (LICENSE-MIT) or the Apache License, version 2.0
(LICENSE-APACHE), at your option.
