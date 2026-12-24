//! **Why a file was refused**: the one error type of the crate, shared by the parse and the note
//! lookup.

/// Why [`Elf::parse`](crate::Elf::parse), [`Headers::parse`](crate::Headers::parse) or a note lookup refused a file.
///
/// One enum for the whole crate, since the parses and the note lookup refuse many of the same things.
/// A program header's refusal carries its `index` in the table and its `offset` in the file; a
/// note's carries its `offset` inside its segment. A header field's carries none.
///
/// # Examples
///
/// ```
/// use static_elf::*;
/// # fn image(flags: u32, entry: u64) -> Vec<u8> {
/// #     const EHDR: usize = 64; const PHDR: usize = 56;
/// #     let mut v = vec![0u8; EHDR + PHDR + 16]; // 16 bytes of segment body
/// #     v[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
/// #     v[4] = 2; v[5] = 1; v[6] = 1; v[20] = 1; // ELFCLASS64, ELFDATA2LSB, EV_CURRENT, e_version
/// #     v[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
/// #     v[18..20].copy_from_slice(&NATIVE_MACHINE.to_le_bytes());
/// #     v[24..32].copy_from_slice(&entry.to_le_bytes()); // e_entry
/// #     v[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes()); // e_phoff
/// #     v[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes()); v[56] = 1; // e_phentsize, e_phnum
/// #     let p = EHDR;
/// #     v[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
/// #     v[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
/// #     v[p + 8..p + 16].copy_from_slice(&((EHDR + PHDR) as u64).to_le_bytes()); // p_offset
/// #     v[p + 16..p + 32].copy_from_slice(&[0x40_0000u64.to_le_bytes(); 2].concat()); // p_vaddr, p_paddr
/// #     v[p + 32..p + 48].copy_from_slice(&[16u64.to_le_bytes(), 4096u64.to_le_bytes()].concat());
/// #     v
/// # }
/// // W^X: a writable and executable segment is how a buffer overflow becomes code execution.
/// let bad = image(READABLE | WRITABLE | EXECUTABLE, 0x40_0000);
/// assert!(matches!(Elf::parse(&bad), Err(Error::WritableAndExecutable { index: 0, .. })));
/// // A binary for another machine than this build's, which `parse_for_machine` accepts by name.
/// let other = if NATIVE_MACHINE == MACHINE_X86_64 { MACHINE_AARCH64 } else { MACHINE_X86_64 };
/// let mut foreign = image(READABLE | EXECUTABLE, 0x40_0000);
/// foreign[18..20].copy_from_slice(&other.to_le_bytes());
/// assert!(matches!(Elf::parse(&foreign), Err(Error::WrongMachine { machine, .. }) if machine == other));
/// assert!(Elf::parse_for_machine(&foreign, other).is_ok());
/// ```
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Smaller than the 64 bytes of an ELF header. A reader that streams a file reads at least 64
    /// bytes before it asks again.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    TooSmall,
    /// No `\x7fELF`.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    BadMagic,
    /// 32-bit. The crate reads ELF64 only.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    Not64Bit,
    /// Big-endian. `aarch64` can be, and the crate reads little-endian only.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    NotLittleEndian,
    /// `EI_VERSION`, byte 6 of `e_ident`, or the 32-bit `e_version` field at offset 20 is not 1.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    BadVersion,
    /// `e_machine` is not the machine asked for: a riscv binary handed to an `aarch64` loader, say,
    /// caught here rather than as an illegal-instruction fault when the program starts.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    WrongMachine {
        /// The `e_machine` the file names.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        machine: u16,
    },
    /// A position-independent executable (PIE) or shared object, which expects a dynamic linker to relocate it.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    NeedsRelocation,
    /// Not an executable at all (a relocatable object, a core dump).
    ///
    /// Name: ratified 2026-11-21 (UTC).
    NotExecutable,
    /// A `PT_INTERP` program header: the file names a program interpreter, the dynamic linker that
    /// must run before it, so it is a dynamically linked program. An `ET_EXEC` from a C compiler
    /// asked for a non-position-independent executable but not a static one is the usual case.
    /// OpenBSD's `sys/kern/exec_elf.c` finds `PT_INTERP` in its first pass over the program
    /// headers, before it maps anything, to run that interpreter; this crate refuses the file at
    /// the same point.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    NeedsInterpreter {
        /// The program header that names the interpreter, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A `PT_DYNAMIC` program header: the file carries dynamic linking information (needed
    /// libraries, symbols to bind, relocations to apply) that only a dynamic linker acts on.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    NeedsDynamicLinking {
        /// The program header that names the dynamic section, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// `e_phentsize` is less than the 56 bytes of an ELF64 program header, so the entries the
    /// table claims do not exist as described.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    ProgramHeaderEntryTooSmall {
        /// The `e_phentsize` the file names.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        entry_size_bytes: usize,
    },
    /// `e_phoff` does not fit a `usize`, or the end of the program header table does not.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    ProgramHeadersOffsetOverflow,
    /// The program header table runs past the end of the bytes given. A reader that streams a file
    /// reads `needed_bytes` before it asks again; for a whole file, the table lies outside it.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    ProgramHeadersOutOfBounds {
        /// Where the table ends: the length of a head that holds it.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        needed_bytes: usize,
    },
    /// More than [`MAXIMUM_PROGRAM_HEADERS`](crate::MAXIMUM_PROGRAM_HEADERS) (64) program headers, the
    /// bound on the O(n^2) overlap check.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    TooManyProgramHeaders {
        /// The `e_phnum` the file names.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        count: usize,
    },
    /// A segment's file contents run off the end of the file. `p_offset + p_filesz` is hostile,
    /// and a loader that trusted it would map whatever follows the buffer into a process.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    SegmentOutOfBounds {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A segment's `p_offset` or `p_filesz` does not fit a `usize`, or their sum does not.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    SegmentOffsetOverflow {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// `p_memsz < p_filesz`: the segment claims to occupy less memory than it has bytes.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    MemorySmallerThanFile {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A `PT_LOAD` whose `p_memsz` is 0: a segment of no memory, which maps nothing. OpenBSD's
    /// `sys/kern/exec_elf.c` refuses the same header, beside `p_filesz` larger than `p_memsz`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    MemorySizeZero {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A segment that is both writable and executable. A page that is both is how a buffer
    /// overflow becomes code execution, so a loader holding W^X refuses the file asking for one.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    WritableAndExecutable {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A segment that is neither readable nor executable. Nothing can ever touch it.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    SegmentUnreachable {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// Two segments want the same page, on pages of the size the parse was given (4 KiB unless
    /// [`Elf::parse_with`](crate::Elf::parse_with) named another). Legal ELF, and common when
    /// `.text` and `.rodata` share a page, but refused: a loader that gives each segment its own
    /// permissions cannot give one page two, so a linker script for this loader page-aligns every
    /// segment.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[non_exhaustive]
    SegmentsOverlap {
        /// The later of the two program headers, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
        /// The earlier one, whose page the later one wants.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        earlier_index: usize,
    },
    /// The entry point is not inside the file bytes of any executable segment. Outside every one,
    /// the program cannot start. Inside one but past its `p_filesz`, in the zero-filled tail, it
    /// starts by executing zeros, which faults on every architecture this crate reads.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    EntryNotExecutable,
    /// `p_vaddr + p_memsz` overflows, caught so the entry check and page math cannot wrap.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    VirtualAddressOverflow {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// The end of a segment, rounded up to the page size the parse was given, overflows: the
    /// segment ends in the last page of the address space, whose end no `u64` holds.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    PageRoundedEndOverflow {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A loadable segment whose file offset and virtual address differ modulo the page size the
    /// parse was given. The System V application binary interface (ABI) requires them equal ("congruent") for every loadable
    /// segment, so that each page of the file lands on one page of memory. Only
    /// [`Headers::parse`](crate::Headers::parse) refuses it; [`Elf::parse`](crate::Elf::parse)
    /// holds the whole file and copies a segment's bytes from wherever they lie.
    ///
    /// Name: ratified 2026-12-23 (UTC).
    #[non_exhaustive]
    SegmentNotCongruent {
        /// The program header that names the segment, counted from 0.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        index: usize,
        /// Where that program header starts in the file.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// A `PT_NOTE` whose `p_align` is not 0, 1, 4 or 8. The reader pads notes to 8 bytes under
    /// `p_align` 8 and to 4 bytes under the other three, as the reader in Low Level Virtual
    /// Machine (LLVM), the compiler toolkit behind Clang, does, which accepts 0 for Linux core
    /// dumps and still accepts 1.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    BadNoteSegmentAlignment {
        /// The `p_align` the note segment names.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        alignment: u64,
    },
    /// A note header, name or descriptor (with its padding) runs past the end of its segment.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    NoteOutOfBounds {
        /// Where the note that runs past the end starts, inside its segment.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
    /// The owner and type asked for appear more than once.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[non_exhaustive]
    DuplicateNote {
        /// Where the second copy starts, inside its segment.
        ///
        /// Name: ratified 2026-12-09 (UTC).
        offset: usize,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Error::TooSmall => f.write_str("smaller than an ELF header"),
            Error::BadMagic => f.write_str("not an ELF file"),
            Error::Not64Bit => f.write_str("not a 64-bit ELF file"),
            Error::NotLittleEndian => f.write_str("not a little-endian ELF file"),
            Error::BadVersion => f.write_str("an ELF version other than 1"),
            Error::WrongMachine { machine } => {
                write!(f, "built for another machine, e_machine {machine}")
            }
            Error::NeedsRelocation => {
                f.write_str("a position-independent or shared object, which needs relocation")
            }
            Error::NotExecutable => f.write_str("not an executable"),
            Error::NeedsInterpreter { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the file names a program interpreter, so it is dynamically linked"
            ),
            Error::NeedsDynamicLinking { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the file carries dynamic linking information"
            ),
            Error::ProgramHeaderEntryTooSmall { entry_size_bytes } => write!(
                f,
                "a program header entry of {entry_size_bytes} bytes, smaller than a program header"
            ),
            Error::ProgramHeadersOffsetOverflow => {
                f.write_str("the program header table's offset or end does not fit the target")
            }
            Error::ProgramHeadersOutOfBounds { needed_bytes } => write!(
                f,
                "the program header table ends at byte {needed_bytes}, past the bytes given"
            ),
            Error::TooManyProgramHeaders { count } => {
                write!(f, "{count} program headers, more than the parser accepts")
            }
            Error::SegmentOutOfBounds { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment's file contents run off the end of the file"
            ),
            Error::SegmentOffsetOverflow { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment's file range does not fit the target"
            ),
            Error::MemorySmallerThanFile { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment claims less memory than it has bytes on disk"
            ),
            Error::MemorySizeZero { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment's memory size is 0"
            ),
            Error::WritableAndExecutable { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment is both writable and executable"
            ),
            Error::SegmentUnreachable { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment is neither readable nor executable"
            ),
            Error::SegmentsOverlap {
                index,
                offset,
                earlier_index,
            } => write!(
                f,
                "program header {index} at byte {offset}: the segment wants a page program header \
                 {earlier_index} has"
            ),
            Error::EntryNotExecutable => {
                f.write_str("the entry point is not inside an executable segment")
            }
            Error::VirtualAddressOverflow { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment's address range overflows"
            ),
            Error::PageRoundedEndOverflow { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment's end, rounded up to a page, overflows"
            ),
            Error::SegmentNotCongruent { index, offset } => write!(
                f,
                "program header {index} at byte {offset}: the segment's file offset and address differ within a page"
            ),
            Error::BadNoteSegmentAlignment { alignment } => write!(
                f,
                "a note segment's alignment is {alignment}, not 0, 1, 4 or 8"
            ),
            Error::NoteOutOfBounds { offset } => write!(
                f,
                "the note at byte {offset} of its segment runs past the segment's end"
            ),
            Error::DuplicateNote { offset } => write!(
                f,
                "the owner and type asked for appear more than once, again at byte {offset} of a \
                 note segment"
            ),
        }
    }
}

impl core::error::Error for Error {}
