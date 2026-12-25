// Derived from the ELF loader in Apache NuttX and changed for static_elf; see NOTICE.
//! **The parse**: the ELF64 header and program-header table, checked before anything is loaded,
//! and the little-endian reads it is built from.

use super::*;

/// `\x7fELF`.
pub(crate) const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

pub(crate) const ELFCLASS64: u8 = 2;

pub(crate) const ELFDATA2LSB: u8 = 1;

pub(crate) const EV_CURRENT: u8 = 1;

/// `e_type`: a **static executable**, loaded where it says. Only the fixed-address parses accept it.
pub(crate) const ET_EXEC: u16 = 2;

/// `e_type` for a position-independent executable or a shared object. The position-independent
/// parses accept it; the fixed-address parses refuse it as `NeedsRelocation`.
pub(crate) const ET_DYN: u16 = 3;

/// `p_type` of the dynamic linking information, which only a dynamic linker acts on.
pub(crate) const PT_DYNAMIC: u32 = 2;

/// `p_type` of the program interpreter's path, the dynamic linker that runs before the program.
pub(crate) const PT_INTERP: u32 = 3;

/// The most program headers a file may have (`e_phnum`): 64.
///
/// OpenBSD's `sys/kern/exec_elf.c` refuses more than `ELF_MAX_VALID_PHDR`, which is 32. This crate
/// allows twice that: the overlap check compares every pair of loadable segments, so the bound
/// keeps that work to a few thousand comparisons, and a linker script that page-aligns many
/// segments, each with its own permissions, still fits. A file with 65535 headers exists only to
/// make validation stall. The note reader walks the same bound.
///
/// Name: ratified 2026-12-09 (UTC).
#[doc(alias = "e_phnum")]
pub const MAXIMUM_PROGRAM_HEADERS: usize = 64;

/// 64 bytes of ELF64 header, then program headers of 56 bytes each.
pub(crate) const EHDR_SIZE_BYTES: usize = 64;

pub(crate) const PHDR_SIZE_BYTES: usize = 56;

/// A parsed, **fully validated** ELF64 executable.
///
/// Every parse checks everything before a loader maps a byte, so no bad program is half mapped.
///
/// # Examples
///
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    doc = "````ignore"
)]
/// ```
/// use static_elf::{Elf, NATIVE_MACHINE, READABLE, EXECUTABLE, PageBytes};
/// fn image(flags: u32, entry: u64) -> Vec<u8> {
///     const EHDR: usize = 64; const PHDR: usize = 56;
///     let mut v = vec![0u8; EHDR + PHDR + 16]; // 16 bytes of segment body
///     v[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
///     v[4] = 2; v[5] = 1; v[6] = 1; v[20] = 1; // ELFCLASS64, ELFDATA2LSB, EV_CURRENT, e_version
///     v[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
///     v[18..20].copy_from_slice(&NATIVE_MACHINE.to_le_bytes());
///     v[24..32].copy_from_slice(&entry.to_le_bytes()); // e_entry
///     v[32..40].copy_from_slice(&(EHDR as u64).to_le_bytes()); // e_phoff
///     v[54..56].copy_from_slice(&(PHDR as u16).to_le_bytes()); // e_phentsize
///     v[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
///     let p = EHDR;
///     v[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
///     v[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
///     v[p + 8..p + 16].copy_from_slice(&((EHDR + PHDR) as u64).to_le_bytes()); // p_offset
///     v[p + 16..p + 24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_vaddr
///     v[p + 24..p + 32].copy_from_slice(&0x40_0000u64.to_le_bytes()); // p_paddr, equal here
///     v[p + 32..p + 48].copy_from_slice(&[16u64.to_le_bytes(), 4096u64.to_le_bytes()].concat());
///     v
/// }
/// let bytes = image(READABLE | EXECUTABLE, 0x40_0000);
/// let elf = Elf::parse(&bytes).unwrap();
/// assert_eq!(elf.entry(), 0x40_0000);
/// let seg = elf.segments().next().unwrap();
/// assert!(seg.is_readable() && seg.is_executable() && !seg.is_writable());
/// assert_eq!(seg.page_range(PageBytes::FOUR_KIBIBYTES), 0x40_0000..0x40_1000);
///
/// // Equal here; a program loader maps at the virtual one, a boot loader places at the other.
/// assert_eq!(seg.physical_address(), seg.virtual_address());
/// ```
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    doc = "````"
)]
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Clone, Copy)]
pub struct Elf<'a> {
    pub(crate) bytes: &'a [u8],
    headers: Headers<'a>,
    /// Where execution begins: `e_entry` for a fixed-address file, and `base_address + e_entry`
    /// for a position-independent one.
    entry: u64,
    pub(crate) relocation_tables: RelocationTables,
}

impl core::fmt::Debug for Elf<'_> {
    /// Prints the length of the file and its entry point, never the file's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Elf")
            .field("file_size_bytes", &self.bytes.len())
            .field("entry", &self.entry)
            .field("program_headers", &self.headers.phnum)
            .finish()
    }
}

/// Whether a parse places a fixed-address executable at its own addresses, or a
/// position-independent one at a base address the caller names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placement {
    /// `ET_EXEC`, loaded where it says.
    Fixed,
    /// `ET_DYN`, placed at this base address.
    AtBase(u64),
}

/// What a validated [`Headers`] hands back besides passing: where execution begins and, for a
/// position-independent file, its relocation tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Validated {
    pub(crate) entry: u64,
    pub(crate) relocation_tables: RelocationTables,
}

/// What [`Headers::validate_at_base`] keeps across the program headers it walks.
struct AtBaseState {
    entry: u64,
    entry_ok: bool,
    earlier_pages: [Option<SegmentPages>; MAXIMUM_PROGRAM_HEADERS],
    dynamic: Option<DynamicSection>,
    loads: [LoadView; MAXIMUM_PROGRAM_HEADERS],
    load_count: usize,
}

impl AtBaseState {
    fn new(entry: u64) -> Self {
        AtBaseState {
            entry,
            entry_ok: false,
            earlier_pages: [None; MAXIMUM_PROGRAM_HEADERS],
            dynamic: None,
            loads: [LoadView {
                flags: 0,
                offset: 0,
                virtual_address: 0,
                file_size_bytes: 0,
                memory_size_bytes: 0,
            }; MAXIMUM_PROGRAM_HEADERS],
            load_count: 0,
        }
    }
}

impl<'a> Elf<'a> {
    /// Validate the whole file up front: header, program header table bounds, and every `PT_LOAD`
    /// segment's bounds, permissions and address arithmetic, and every `PT_NOTE` segment's file
    /// bounds. A `Ok(Elf)` has nothing left to check; every later accessor and
    /// [`segments`](Self::segments) iteration step trusts this pass completely.
    ///
    /// The file must be for this build's own machine, [`NATIVE_MACHINE`]; a file for any other
    /// machine is [`Error::WrongMachine`]. [`parse_for_machine`](Self::parse_for_machine) names the
    /// machine instead. No two segments may share a 4 KiB page;
    /// [`parse_with`](Self::parse_with) names the page size as well.
    ///
    /// It exists on `aarch64`, `riscv64` and `x86_64`. A build for another architecture has no
    /// machine of its own, and calls [`parse_for_machine`](Self::parse_for_machine).
    ///
    /// # Errors
    ///
    /// Every variant of [`Error`] except [`SegmentNotCongruent`](Error::SegmentNotCongruent), the
    /// three a note lookup returns ([`BadNoteSegmentAlignment`](Error::BadNoteSegmentAlignment),
    /// [`NoteOutOfBounds`](Error::NoteOutOfBounds) and [`DuplicateNote`](Error::DuplicateNote)) and
    /// those only the position-independent parses return, which
    /// [`parse_position_independent`](Self::parse_position_independent) lists. An `ET_DYN` file
    /// earns [`NeedsRelocation`](Error::NeedsRelocation).
    /// [`parse_for_machine`](Self::parse_for_machine) and [`parse_with`](Self::parse_with) return
    /// the same variants.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[cfg(any(
        target_arch = "riscv64",
        target_arch = "x86_64",
        target_arch = "aarch64"
    ))]
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        Self::parse_with(bytes, EXPECTED_MACHINE, PageBytes::FOUR_KIBIBYTES)
    }

    /// [`parse`](Self::parse), for a file built for `machine` rather than for this build's own.
    ///
    /// `machine` is an `e_machine` value, normally one of [`MACHINE_AARCH64`], [`MACHINE_RISCV64`] and
    /// [`MACHINE_X86_64`]. A tool on one machine that checks a program for another (a packager
    /// validating every member of an aarch64 package on an `x86_64` build host) calls this. Every
    /// other check is the same as `parse`'s.
    ///
    /// # Errors
    ///
    /// The variants [`parse`](Self::parse) returns.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use static_elf::{Elf, Error, MACHINE_AARCH64};
    ///
    /// # fn check(bytes: &[u8]) -> Result<(), Error> {
    /// // A packager on any host validates a program for an aarch64 target.
    /// let elf = Elf::parse_for_machine(bytes, MACHINE_AARCH64)?;
    /// # let _ = elf;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn parse_for_machine(bytes: &'a [u8], machine: u16) -> Result<Self, Error> {
        Self::parse_with(bytes, machine, PageBytes::FOUR_KIBIBYTES)
    }

    /// [`parse_for_machine`](Self::parse_for_machine), refusing two segments that share a page of
    /// `page_bytes` rather than of 4 KiB.
    ///
    /// A loader that maps in pages larger than 4 KiB passes its own page size. Two segments in
    /// different 4 KiB pages of one 16 KiB page pass `parse`, and a loader mapping 16 KiB pages
    /// then meets a page it has already mapped, after part of the program is in place.
    ///
    /// # Errors
    ///
    /// The variants [`parse`](Self::parse) returns.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use static_elf::{Elf, Error, MACHINE_X86_64, PageBytes};
    ///
    /// # fn check(bytes: &[u8]) -> Result<(), Error> {
    /// // A loader that maps 16 KiB pages asks the overlap check to round to them.
    /// // `PageBytes::new` refuses a size that is not a power of two; any `Error` stands in here.
    /// let pages = PageBytes::new(16384).ok_or(Error::TooSmall)?;
    /// let elf = Elf::parse_with(bytes, MACHINE_X86_64, pages)?;
    /// # let _ = elf;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn parse_with(bytes: &'a [u8], machine: u16, page_bytes: PageBytes) -> Result<Self, Error> {
        let headers = Headers::read(bytes, bytes.len(), machine, Placement::Fixed)?;
        let validated = headers.validate(page_bytes, Congruence::Unchecked, Placement::Fixed)?;
        Ok(Elf {
            bytes,
            headers,
            entry: validated.entry,
            relocation_tables: validated.relocation_tables,
        })
    }

    /// Accept a **static position-independent executable** (`ET_DYN`) placed at `base_address`.
    /// The entry point and each segment's [`virtual_address`](Segment::virtual_address) include
    /// the base; [`physical_address`](Segment::physical_address) and
    /// [`program_headers`](Self::program_headers) keep the raw fields.
    /// [`relocations`](Self::relocations) yields the entries to apply.
    ///
    /// It refuses `ET_EXEC` with [`Error::NotPositionIndependent`], every other `e_type` with
    /// [`Error::NotExecutable`], and a `PT_INTERP` header with [`Error::NeedsInterpreter`]. It
    /// accepts one `PT_DYNAMIC` header and reads it. The base must be a multiple of the 4 KiB page
    /// size and of the largest `p_align` of a loadable segment above 1, or the parse refuses it as
    /// [`Error::MisalignedBaseAddress`]; a loadable segment whose `p_align` is above 1 and is not a
    /// power of two earns [`Error::BadSegmentAlignment`]. Segments' file offsets need not agree
    /// with their addresses modulo the page size, and [`Error::SegmentNotCongruent`] never comes
    /// from here.
    ///
    /// A `PT_DYNAMIC` header without `DF_1_PIE` in `DT_FLAGS_1`, as a shared object has, is refused as
    /// [`Error::MissingPositionIndependentFlag`], unless an earlier check such as
    /// [`Error::NeedsLibrary`] refuses the file first. A file with no `PT_DYNAMIC` header is accepted
    /// when its `e_entry` lies in an executable segment; the caller must know it is a program.
    ///
    /// **Who relocates.** The output of `gcc -static-pie` and of Rust for
    /// `x86_64-unknown-linux-musl` (and `x86_64-unknown-linux-gnu` with `crt-static`) carries its
    /// own startup relocation code. Linux loads those files without applying any relocation, and a
    /// loader leaves their entries alone; in particular it does not call an `IRELATIVE` resolver
    /// before the program's startup code has run. Rust's `x86_64-unknown-none` output has no such
    /// startup code and does carry `RELATIVE` entries as soon as it holds a table of function
    /// pointers, so its loader must apply them. A [`Relocation::Relative`] entry says to write its
    /// [`value`](RelativeRelocation::value); a [`Relocation::IndirectRelative`] entry says to call
    /// its [`resolver_virtual_address`](IndirectRelativeRelocation::resolver_virtual_address) and
    /// write the result. The crate applies neither.
    ///
    /// It exists on `aarch64`, `riscv64` and `x86_64`, like [`parse`](Self::parse).
    ///
    /// # Errors
    ///
    /// Every variant of [`Error`] except the note lookup's three and the `ET_EXEC` parse's
    /// [`NeedsRelocation`](Error::NeedsRelocation), [`NeedsDynamicLinking`](Error::NeedsDynamicLinking)
    /// and [`SegmentNotCongruent`](Error::SegmentNotCongruent).
    ///
    /// Name: ratified 2026-12-25 (UTC).
    #[doc(alias = "parse_pie")]
    #[cfg(any(
        target_arch = "riscv64",
        target_arch = "x86_64",
        target_arch = "aarch64"
    ))]
    pub fn parse_position_independent(bytes: &'a [u8], base_address: u64) -> Result<Self, Error> {
        Self::parse_position_independent_with(
            bytes,
            EXPECTED_MACHINE,
            PageBytes::FOUR_KIBIBYTES,
            base_address,
        )
    }

    /// [`parse_position_independent`](Self::parse_position_independent), for a file built for
    /// `machine` rather than for this build's own.
    ///
    /// The entry point and each segment's [`virtual_address`](Segment::virtual_address) include
    /// the base; [`physical_address`](Segment::physical_address) and
    /// [`program_headers`](Self::program_headers) keep the raw fields.
    ///
    /// A `PT_DYNAMIC` header without `DF_1_PIE` in `DT_FLAGS_1`, as a shared object has, is refused as
    /// [`Error::MissingPositionIndependentFlag`], unless an earlier check such as
    /// [`Error::NeedsLibrary`] refuses the file first. A file with no `PT_DYNAMIC` header is accepted
    /// when its `e_entry` lies in an executable segment; the caller must know it is a program.
    ///
    /// The output of `gcc -static-pie` and of Rust for `x86_64-unknown-linux-musl` (and
    /// `x86_64-unknown-linux-gnu` with `crt-static`) relocates itself, and a loader leaves its
    /// entries alone; Rust's `x86_64-unknown-none` output does not, and its loader must apply
    /// them. The crate applies no relocation and calls no `IRELATIVE` resolver.
    ///
    /// # Errors
    ///
    /// The variants [`parse_position_independent`](Self::parse_position_independent) returns.
    ///
    /// Name: ratified 2026-12-25 (UTC).
    #[doc(alias = "parse_pie_for_machine")]
    pub fn parse_position_independent_for_machine(
        bytes: &'a [u8],
        machine: u16,
        base_address: u64,
    ) -> Result<Self, Error> {
        Self::parse_position_independent_with(
            bytes,
            machine,
            PageBytes::FOUR_KIBIBYTES,
            base_address,
        )
    }

    /// [`parse_position_independent_for_machine`](Self::parse_position_independent_for_machine) on
    /// pages of `page_bytes` rather than of 4 KiB: the overlap check rounds to them, and the base
    /// must be a multiple of them.
    ///
    /// The entry point and each segment's [`virtual_address`](Segment::virtual_address) include
    /// the base; [`physical_address`](Segment::physical_address) and
    /// [`program_headers`](Self::program_headers) keep the raw fields.
    ///
    /// A `PT_DYNAMIC` header without `DF_1_PIE` in `DT_FLAGS_1`, as a shared object has, is refused as
    /// [`Error::MissingPositionIndependentFlag`], unless an earlier check such as
    /// [`Error::NeedsLibrary`] refuses the file first. A file with no `PT_DYNAMIC` header is accepted
    /// when its `e_entry` lies in an executable segment; the caller must know it is a program.
    ///
    /// The output of `gcc -static-pie` and of Rust for `x86_64-unknown-linux-musl` (and
    /// `x86_64-unknown-linux-gnu` with `crt-static`) relocates itself, and a loader leaves its
    /// entries alone; Rust's `x86_64-unknown-none` output does not, and its loader must apply
    /// them. The crate applies no relocation and calls no `IRELATIVE` resolver.
    ///
    /// # Errors
    ///
    /// The variants [`parse_position_independent`](Self::parse_position_independent) returns.
    ///
    /// Name: ratified 2026-12-25 (UTC).
    #[doc(alias = "parse_pie_with")]
    pub fn parse_position_independent_with(
        bytes: &'a [u8],
        machine: u16,
        page_bytes: PageBytes,
        base_address: u64,
    ) -> Result<Self, Error> {
        let placement = Placement::AtBase(base_address);
        let headers = Headers::read(bytes, bytes.len(), machine, placement)?;
        let validated = headers.validate(page_bytes, Congruence::Unchecked, placement)?;
        Ok(Elf {
            bytes,
            headers,
            entry: validated.entry,
            relocation_tables: validated.relocation_tables,
        })
    }

    /// The `i`th program header, if it is a `PT_LOAD`, with its bytes.
    fn segment_at(&self, i: usize) -> Result<Option<Segment<'a>>, Error> {
        let Some(load) = self.headers.load_at(i)? else {
            return Ok(None);
        };
        let header = load.header;
        let offset = program_header_offset(
            self.headers.phoff,
            i,
            self.headers.phentsize,
            self.headers.table_end,
        )
        .ok_or(Error::ProgramHeadersOutOfBounds {
            needed_bytes: self.headers.table_end,
        })?;
        let virtual_address =
            rebased_virtual_address(self.headers.base_address, header.virtual_address)
                .ok_or(Error::VirtualAddressOverflow { index: i, offset })?;
        Ok(Some(Segment {
            virtual_address,
            physical_address: header.physical_address,
            memory_size_bytes: header.memory_size_bytes,
            flags: header.flags,
            offset: header.offset,
            alignment: header.alignment,
            data: &self.bytes[load.start..load.end],
        }))
    }

    /// Where execution begins. Validated to be inside the file bytes of an executable segment.
    /// For a position-independent executable this is `base_address + e_entry`.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// The segments to map, in file order.
    ///
    /// # Examples
    ///
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )),
        doc = "````ignore"
    )]
    /// ```no_run
    /// # use static_elf::{Elf, Error};
    /// # fn count(bytes: &[u8]) -> Result<usize, Error> {
    /// let elf = Elf::parse(bytes)?;
    /// # Ok(
    /// elf.segments().filter(|segment| segment.is_writable()).count()
    /// # )
    /// # }
    /// ```
    #[cfg_attr(
        not(any(
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "x86_64"
        )),
        doc = "````"
    )]
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn segments(&self) -> Segments<'a> {
        Segments {
            elf: *self,
            indices: 0..self.headers.phnum,
        }
    }

    /// Every program header in file order, whatever its type: the `PT_LOAD` segments
    /// [`segments`](Self::segments) yields, and also a `PT_TLS` or a `PT_GNU_STACK`, which a
    /// loader that sets up thread-local storage or the stack reads.
    ///
    /// A `PT_LOAD` header is checked in full, and a `PT_NOTE` header's `p_offset` and `p_filesz`
    /// are checked against the file's length. A header of another type reports the raw fields the
    /// file holds, and may name bytes past the end of the file.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    pub fn program_headers(&self) -> ProgramHeaders<'a> {
        self.headers.program_headers()
    }
}

/// Whether [`Headers::validate`] refuses a loadable segment whose file offset and address differ
/// modulo the page size.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Congruence {
    /// Refuse it, as [`Headers::parse`] does.
    Required,
    /// Pass it, as [`Elf::parse`] does: a reader that holds the whole file copies a segment's bytes
    /// from wherever they lie.
    Unchecked,
}

/// One `PT_LOAD` header that passed the bounds checks, and where its bytes lie in the file.
struct Load {
    header: ProgramHeader,
    start: usize,
    end: usize,
}

/// The pages a loadable header touches, kept by header index so a later header need not decode the
/// earlier ones again.
#[derive(Clone, Copy)]
struct SegmentPages {
    start: u64,
    end: u64,
}

/// **The ELF64 header and program header table of a file, checked from the file's first bytes and
/// its length**, for a reader that streams the file and never holds all of it.
///
/// [`Headers::parse`] runs every check [`Elf::parse`] runs that the headers alone can answer: the
/// header, the machine, the file type, the dynamic linking refusals, every loadable and `PT_NOTE`
/// segment's bounds against the length given, each loadable segment's permissions and address
/// arithmetic, the overlap check and the entry point. It adds one: each loadable segment's file
/// offset and virtual address must be equal modulo the page size, as the System V ABI requires.
/// That is what lets a reader take the file a page at a time and put each page where it belongs,
/// or map the file's pages, without holding a segment's bytes anywhere else first.
///
/// Every value it returns passed those checks, so a reader can trust where a segment's bytes lie.
/// It cannot check that the file has the length it was told; a reader that finds it shorter stops.
///
/// # Examples
///
/// A reader that holds only the first bytes asks for more when the table lies past them.
///
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    doc = "````ignore"
)]
/// ```no_run
/// use static_elf::{Error, Headers};
/// # fn plan(head: &[u8], file_size_bytes: u64) -> Result<(), Error> {
/// let headers = match Headers::parse(head, file_size_bytes) {
///     Err(Error::ProgramHeadersOutOfBounds { needed_bytes, .. }) => {
///         // Read the file up to `needed_bytes` and parse again.
/// #       let _ = needed_bytes;
///         return Ok(());
///     }
///     other => other?,
/// };
/// for header in headers.loadable_headers() {
///     // Bytes `header.offset()` to `header.offset() + header.file_size_bytes()` of the file go
///     // to `header.virtual_address()`; zero the rest of `header.memory_size_bytes()`.
/// #   let _ = header;
/// }
/// // Start the program at `headers.entry()` once every segment is in place.
/// # Ok(())
/// # }
/// ```
#[cfg_attr(
    not(any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )),
    doc = "````"
)]
///
/// Name: ratified 2026-12-23 (UTC).
#[derive(Clone, Copy)]
pub struct Headers<'a> {
    /// The file's first bytes, as many as the caller gave, cut to the file's length.
    head: &'a [u8],
    /// The file's length, or `usize::MAX` for a length the target cannot hold.
    file_size_bytes: usize,
    entry: u64,
    /// The base address the headers place the file at: 0 for `ET_EXEC`.
    base_address: u64,
    /// The `e_machine` the parse was asked for, which names a relocation type's machine.
    machine: u16,
    phoff: usize,
    phnum: usize,
    phentsize: usize,
    table_end: usize,
}

impl core::fmt::Debug for Headers<'_> {
    /// Prints the lengths and the entry point, never the file's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Headers")
            .field("head_bytes", &self.head.len())
            .field("file_size_bytes", &self.file_size_bytes)
            .field("entry", &self.entry)
            .field("program_headers", &self.phnum)
            .finish()
    }
}

impl<'a> Headers<'a> {
    /// Check the headers of a file `file_size_bytes` long from `head`, its first bytes (all of
    /// it, or as much as the caller holds), for this build's own machine on 4 KiB pages.
    ///
    /// `head` must reach the end of the program header table. A head too short says how much it
    /// needs, so a reader that streams the file can tell "read more" from "not an ELF file":
    /// [`Error::TooSmall`] under 64 bytes, and [`Error::ProgramHeadersOutOfBounds`], whose
    /// `needed_bytes` is where the table ends. Bytes of `head` past `file_size_bytes` are not read.
    ///
    /// It exists on `aarch64`, `riscv64` and `x86_64`, like [`Elf::parse`].
    ///
    /// # Errors
    ///
    /// The variants [`Elf::parse`] returns, and [`Error::SegmentNotCongruent`] for a loadable
    /// segment whose file offset and address differ modulo 4 KiB.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[cfg(any(
        target_arch = "riscv64",
        target_arch = "x86_64",
        target_arch = "aarch64"
    ))]
    pub fn parse(head: &'a [u8], file_size_bytes: u64) -> Result<Self, Error> {
        Self::parse_with(
            head,
            file_size_bytes,
            EXPECTED_MACHINE,
            PageBytes::FOUR_KIBIBYTES,
        )
    }

    /// [`parse`](Self::parse), for a file built for `machine` rather than for this build's own.
    ///
    /// # Errors
    ///
    /// The variants [`parse`](Self::parse) returns.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn parse_for_machine(
        head: &'a [u8],
        file_size_bytes: u64,
        machine: u16,
    ) -> Result<Self, Error> {
        Self::parse_with(head, file_size_bytes, machine, PageBytes::FOUR_KIBIBYTES)
    }

    /// [`parse_for_machine`](Self::parse_for_machine) on pages of `page_bytes` rather than of
    /// 4 KiB: the overlap check rounds to them, and a segment's file offset and address must agree
    /// modulo them.
    ///
    /// # Errors
    ///
    /// The variants [`parse`](Self::parse) returns.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn parse_with(
        head: &'a [u8],
        file_size_bytes: u64,
        machine: u16,
        page_bytes: PageBytes,
    ) -> Result<Self, Error> {
        // A length the target cannot hold is longer than any range a header can name on it.
        let file_size_bytes = usize::try_from(file_size_bytes).unwrap_or(usize::MAX);
        let head = &head[..head.len().min(file_size_bytes)];
        let headers = Self::read(head, file_size_bytes, machine, Placement::Fixed)?;
        headers.validate(page_bytes, Congruence::Required, Placement::Fixed)?;
        Ok(headers)
    }

    /// The header checks, and where the program header table lies, before any segment is read.
    fn read(
        head: &'a [u8],
        file_size_bytes: usize,
        machine: u16,
        placement: Placement,
    ) -> Result<Self, Error> {
        if head.len() < EHDR_SIZE_BYTES {
            return Err(Error::TooSmall);
        }

        if head[0..4] != MAGIC {
            return Err(Error::BadMagic);
        }
        if head[4] != ELFCLASS64 {
            return Err(Error::Not64Bit);
        }
        if head[5] != ELFDATA2LSB {
            return Err(Error::NotLittleEndian);
        }
        if head[6] != EV_CURRENT {
            return Err(Error::BadVersion);
        }
        if u32le(head, 20) != u32::from(EV_CURRENT) {
            return Err(Error::BadVersion);
        }

        let e_type = u16le(head, 16);
        let e_machine = u16le(head, 18);

        if e_machine != machine {
            return Err(Error::WrongMachine { machine: e_machine });
        }
        match (placement, e_type) {
            (Placement::Fixed, ET_EXEC) | (Placement::AtBase(_), ET_DYN) => {}
            (Placement::Fixed, ET_DYN) => return Err(Error::NeedsRelocation),
            (Placement::AtBase(_), ET_EXEC) => return Err(Error::NotPositionIndependent),
            (_, _) => return Err(Error::NotExecutable),
        }

        let entry = u64le(head, 24);
        let ProgramHeaderTable {
            phoff,
            phentsize,
            phnum,
            end: table_end,
        } = program_header_table(head)?;
        let base_address = match placement {
            Placement::Fixed => 0,
            Placement::AtBase(base_address) => base_address,
        };

        Ok(Headers {
            head,
            file_size_bytes,
            entry,
            base_address,
            machine,
            phoff,
            phnum,
            phentsize,
            table_end,
        })
    }

    /// Every check, before the caller maps a single page. [`Placement::Fixed`] keeps the
    /// `ET_EXEC` behavior; [`Placement::AtBase`] is the position-independent path.
    fn validate(
        &self,
        page_bytes: PageBytes,
        congruence: Congruence,
        placement: Placement,
    ) -> Result<Validated, Error> {
        match placement {
            Placement::Fixed => self.validate_fixed(page_bytes, congruence),
            Placement::AtBase(base_address) => self.validate_at_base(page_bytes, base_address),
        }
    }

    fn validate_fixed(
        &self,
        page_bytes: PageBytes,
        congruence: Congruence,
    ) -> Result<Validated, Error> {
        let mut entry_ok = false;
        let mut earlier_pages: [Option<SegmentPages>; MAXIMUM_PROGRAM_HEADERS] =
            [None; MAXIMUM_PROGRAM_HEADERS];

        for i in 0..self.phnum {
            // A dynamically linked program, which this loader does not run. The policy refusals of
            // `Error::NeedsInterpreter` and `Error::NeedsDynamicLinking`.
            if let Some(refusal) = self.dynamic_linking_at(i)? {
                return Err(refusal);
            }
            // A `PT_NOTE` whose file range lies past the file, refused before an accessor sees it.
            self.note_at(i)?;
            let Some(load) = self.load_at(i)? else {
                continue;
            };
            let seg = load.header;
            // `load_at` found the header, so `program_header_offset` gives its place.
            let offset = self.phoff + i * self.phentsize;

            let writable = seg.flags & WRITABLE != 0;
            let executable = seg.flags & EXECUTABLE != 0;
            let readable = seg.flags & READABLE != 0;
            if writable && executable {
                return Err(Error::WritableAndExecutable { index: i, offset });
            }
            if !readable && !executable {
                return Err(Error::SegmentUnreachable { index: i, offset });
            }
            // After this, `page_range` on the parse's own page size is exact. See
            // `Error::PageRoundedEndOverflow`.
            page_rounded_end(seg.virtual_address, seg.memory_size_bytes, page_bytes)
                .ok_or(Error::PageRoundedEndOverflow { index: i, offset })?;

            // See `Error::SegmentNotCongruent`.
            if congruence == Congruence::Required
                && !is_congruent(seg.offset, seg.virtual_address, page_bytes)
            {
                return Err(Error::SegmentNotCongruent { index: i, offset });
            }

            // The file's bytes, not `memory_size_bytes`: past them is the zero-filled tail, and a
            // program that starts there executes zeros. See `Error::EntryNotExecutable`.
            if executable
                && (self.entry >= seg.virtual_address
                    && self.entry - seg.virtual_address < seg.file_size_bytes)
            {
                entry_ok = true;
            }

            // No two segments may claim the same page. See `Error::SegmentsOverlap`.
            let ours = page_range(&seg, page_bytes);
            for (j, earlier) in earlier_pages[..i].iter().enumerate() {
                let Some(theirs) = earlier else {
                    continue;
                };
                if ours.start < theirs.end && theirs.start < ours.end {
                    return Err(Error::SegmentsOverlap {
                        index: i,
                        offset,
                        earlier_index: j,
                    });
                }
            }
            earlier_pages[i] = Some(SegmentPages {
                start: ours.start,
                end: ours.end,
            });
        }

        if !entry_ok {
            return Err(Error::EntryNotExecutable);
        }
        Ok(Validated {
            entry: self.entry,
            relocation_tables: RelocationTables::EMPTY,
        })
    }

    /// The position-independent checks, in the order a base address, the entry point, every
    /// rebased segment and then the dynamic section are validated.
    fn validate_at_base(
        &self,
        page_bytes: PageBytes,
        base_address: u64,
    ) -> Result<Validated, Error> {
        self.check_at_base_alignment(page_bytes, base_address)?;
        let entry = rebased_virtual_address(base_address, self.entry)
            .ok_or(Error::EntryVirtualAddressOverflow)?;
        let mut state = AtBaseState::new(entry);
        for i in 0..self.phnum {
            self.at_base_header(i, base_address, page_bytes, &mut state)?;
        }
        if !state.entry_ok {
            return Err(Error::EntryNotExecutable);
        }
        let relocation_tables = match state.dynamic {
            Some(dynamic) => parse_dynamic_section(
                self.head,
                dynamic,
                &state.loads,
                state.load_count,
                base_address,
                self.machine,
            )?,
            None => RelocationTables::new(base_address, self.machine),
        };
        Ok(Validated {
            entry,
            relocation_tables,
        })
    }

    /// Every loadable segment's `p_align` above 1 is a power of two, and the base address is a
    /// multiple of the page size and of the largest one.
    fn check_at_base_alignment(
        &self,
        page_bytes: PageBytes,
        base_address: u64,
    ) -> Result<(), Error> {
        let mut load_alignment = 0u64;
        for i in 0..self.phnum {
            let offset = program_header_offset(self.phoff, i, self.phentsize, self.table_end)
                .ok_or(Error::ProgramHeadersOutOfBounds {
                    needed_bytes: self.table_end,
                })?;
            let ph = &self.head[offset..offset + PHDR_SIZE_BYTES];
            if u32le(ph, 0) != PT_LOAD {
                continue;
            }
            let alignment = u64le(ph, 48);
            if alignment > 1 && !alignment.is_power_of_two() {
                return Err(Error::BadSegmentAlignment { index: i, offset });
            }
            load_alignment = load_alignment.max(alignment);
        }
        if let Some(alignment) = base_alignment_refusal(base_address, page_bytes, load_alignment) {
            return Err(Error::MisalignedBaseAddress {
                base_address,
                alignment,
            });
        }
        Ok(())
    }

    /// The checks one program header earns on the position-independent path, and the state the
    /// walk keeps across headers.
    fn at_base_header(
        &self,
        i: usize,
        base_address: u64,
        page_bytes: PageBytes,
        state: &mut AtBaseState,
    ) -> Result<(), Error> {
        let offset = program_header_offset(self.phoff, i, self.phentsize, self.table_end).ok_or(
            Error::ProgramHeadersOutOfBounds {
                needed_bytes: self.table_end,
            },
        )?;
        let ph = &self.head[offset..offset + PHDR_SIZE_BYTES];
        let kind = u32le(ph, 0);

        if kind == PT_INTERP {
            return Err(Error::NeedsInterpreter { index: i, offset });
        }
        if kind == PT_DYNAMIC {
            if state.dynamic.is_some() {
                return Err(Error::DuplicateDynamicSegment { index: i, offset });
            }
            let overflow = Error::SegmentOffsetOverflow { index: i, offset };
            let start = usize::try_from(u64le(ph, 8)).map_err(|_| overflow)?;
            let size = usize::try_from(u64le(ph, 32)).map_err(|_| overflow)?;
            let end = start.checked_add(size).ok_or(overflow)?;
            if end > self.file_size_bytes {
                return Err(Error::SegmentOutOfBounds { index: i, offset });
            }
            if size % DYNAMIC_ENTRY_SIZE_BYTES != 0 {
                return Err(Error::BadDynamicSegmentSize { index: i, offset });
            }
            state.dynamic = Some(DynamicSection {
                index: i,
                header_offset: offset,
                start,
                end,
            });
            return Ok(());
        }
        if kind == crate::note::PT_NOTE {
            return self.note_at(i);
        }
        let Some(load) = self.load_at(i)? else {
            return Ok(());
        };
        let seg = load.header;
        let writable = seg.flags & WRITABLE != 0;
        let executable = seg.flags & EXECUTABLE != 0;
        let readable = seg.flags & READABLE != 0;
        if writable && executable {
            return Err(Error::WritableAndExecutable { index: i, offset });
        }
        if !readable && !executable {
            return Err(Error::SegmentUnreachable { index: i, offset });
        }
        let Some((start, _end)) =
            rebased_segment_range(base_address, seg.virtual_address, seg.memory_size_bytes)
        else {
            return Err(Error::VirtualAddressOverflow { index: i, offset });
        };
        page_rounded_end(start, seg.memory_size_bytes, page_bytes)
            .ok_or(Error::PageRoundedEndOverflow { index: i, offset })?;
        if executable && state.entry >= start && state.entry - start < seg.file_size_bytes {
            state.entry_ok = true;
        }
        let rebased = Segment {
            virtual_address: start,
            physical_address: seg.physical_address,
            memory_size_bytes: seg.memory_size_bytes,
            flags: seg.flags,
            offset: seg.offset,
            alignment: seg.alignment,
            data: &[],
        };
        let ours = rebased.page_range(page_bytes);
        for (j, earlier) in state.earlier_pages[..i].iter().enumerate() {
            let Some(theirs) = earlier else {
                continue;
            };
            if ours.start < theirs.end && theirs.start < ours.end {
                return Err(Error::SegmentsOverlap {
                    index: i,
                    offset,
                    earlier_index: j,
                });
            }
        }
        state.earlier_pages[i] = Some(SegmentPages {
            start: ours.start,
            end: ours.end,
        });
        state.loads[state.load_count] = LoadView {
            flags: seg.flags,
            offset: seg.offset,
            virtual_address: seg.virtual_address,
            file_size_bytes: seg.file_size_bytes,
            memory_size_bytes: seg.memory_size_bytes,
        };
        state.load_count += 1;
        Ok(())
    }

    /// The refusal the `i`th program header earns if it is a `PT_INTERP` or a `PT_DYNAMIC`.
    fn dynamic_linking_at(&self, i: usize) -> Result<Option<Error>, Error> {
        let offset = program_header_offset(self.phoff, i, self.phentsize, self.table_end).ok_or(
            Error::ProgramHeadersOutOfBounds {
                needed_bytes: self.table_end,
            },
        )?;
        Ok(dynamic_linking_refusal(u32le(self.head, offset), i, offset))
    }

    /// The refusal the `i`th program header earns if it is a `PT_NOTE` whose file range runs past
    /// the file's length or does not fit a `usize`.
    fn note_at(&self, i: usize) -> Result<(), Error> {
        let off = program_header_offset(self.phoff, i, self.phentsize, self.table_end).ok_or(
            Error::ProgramHeadersOutOfBounds {
                needed_bytes: self.table_end,
            },
        )?;
        let ph = &self.head[off..off + PHDR_SIZE_BYTES];

        if u32le(ph, 0) != crate::note::PT_NOTE {
            return Ok(());
        }

        let offset = self.phoff + i * self.phentsize;
        let overflow = Error::SegmentOffsetOverflow { index: i, offset };
        let start = usize::try_from(u64le(ph, 8)).map_err(|_| overflow)?;
        let size = usize::try_from(u64le(ph, 32)).map_err(|_| overflow)?;
        let end = start.checked_add(size).ok_or(overflow)?;
        if end > self.file_size_bytes {
            return Err(Error::SegmentOutOfBounds { index: i, offset });
        }
        Ok(())
    }

    /// The `i`th program header, if it is a `PT_LOAD`, checked against the file's length.
    fn load_at(&self, i: usize) -> Result<Option<Load>, Error> {
        let off = program_header_offset(self.phoff, i, self.phentsize, self.table_end).ok_or(
            Error::ProgramHeadersOutOfBounds {
                needed_bytes: self.table_end,
            },
        )?;
        let ph = &self.head[off..off + PHDR_SIZE_BYTES];

        if u32le(ph, 0) != PT_LOAD {
            return Ok(None);
        }

        let raw_offset = u64le(ph, 8);
        let raw_filesz = u64le(ph, 32);
        let overflow = Error::SegmentOffsetOverflow {
            index: i,
            offset: off,
        };
        let p_offset = usize::try_from(raw_offset).map_err(|_| overflow)?;
        let filesz = usize::try_from(raw_filesz).map_err(|_| overflow)?;
        let header = ProgramHeader {
            kind: PT_LOAD,
            flags: u32le(ph, 4),
            offset: raw_offset,
            virtual_address: u64le(ph, 16),
            physical_address: u64le(ph, 24),
            file_size_bytes: raw_filesz,
            memory_size_bytes: u64le(ph, 40),
            alignment: u64le(ph, 48),
        };

        // Every check on the hostile fields; the caller's slice relies on its `end`.
        let end = check_segment_bounds(
            self.file_size_bytes,
            p_offset,
            filesz,
            header.virtual_address,
            header.memory_size_bytes,
        )
        .map_err(|cause| cause.at(i, off))?;

        Ok(Some(Load {
            header,
            start: p_offset,
            end,
        }))
    }

    /// Where execution begins. Validated to be inside the file bytes of an executable segment.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub fn entry(&self) -> u64 {
        self.entry
    }

    /// The length of the file, as the parse was told it. On a target whose `usize` cannot hold
    /// that length, `usize::MAX`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[must_use]
    pub fn file_size_bytes(&self) -> usize {
        self.file_size_bytes
    }

    /// The headers of the loadable segments, in file order: each one's file range, address, size
    /// and permissions, checked as [`Headers::parse`] says.
    ///
    /// Name: ratified 2026-12-23 (UTC).
    pub fn loadable_headers(&self) -> LoadableHeaders<'a> {
        LoadableHeaders {
            headers: *self,
            indices: 0..self.phnum,
        }
    }

    /// Every program header in file order, whatever its type, as
    /// [`Elf::program_headers`] gives them. A `PT_LOAD` header is checked in full, and a
    /// `PT_NOTE` header's `p_offset` and `p_filesz` are checked against the file's length.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    pub fn program_headers(&self) -> ProgramHeaders<'a> {
        ProgramHeaders {
            headers: *self,
            indices: 0..self.phnum,
        }
    }
}

/// Whether a segment at file offset `offset` and address `virtual_address` puts each byte at the
/// same place in its page, on pages of `page_bytes`. Loopless so the proofs reach it.
pub(crate) fn is_congruent(offset: u64, virtual_address: u64, page_bytes: PageBytes) -> bool {
    (offset ^ virtual_address) & (page_bytes.get() - 1) == 0
}

/// The pages the segment `header` names touches, on pages of `page_bytes`: what
/// [`Segment::page_range`] gives for it, whose arithmetic the proofs cover.
fn page_range(header: &ProgramHeader, page_bytes: PageBytes) -> core::ops::Range<u64> {
    Segment {
        virtual_address: header.virtual_address,
        physical_address: header.physical_address,
        memory_size_bytes: header.memory_size_bytes,
        flags: header.flags,
        offset: header.offset,
        alignment: header.alignment,
        data: &[],
    }
    .page_range(page_bytes)
}

/// The headers of the loadable segments of a [`Headers`]: what
/// [`Headers::loadable_headers`] returns.
///
/// Name: ratified 2026-12-23 (UTC).
#[derive(Clone)]
#[must_use = "iterators do nothing unless used"]
pub struct LoadableHeaders<'a> {
    headers: Headers<'a>,
    /// The headers not yet looked at.
    indices: core::ops::Range<usize>,
}

impl core::fmt::Debug for LoadableHeaders<'_> {
    /// Prints how far the walk has come, never the file's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoadableHeaders")
            .field("program_headers", &self.headers.phnum)
            .field("next", &self.indices.start)
            .finish()
    }
}

impl Iterator for LoadableHeaders<'_> {
    type Item = ProgramHeader;

    fn next(&mut self) -> Option<ProgramHeader> {
        // The parse validated every header, as for `Segments`.
        let headers = self.headers;
        self.indices
            .find_map(|i| headers.load_at(i).ok().flatten().map(|load| load.header))
    }
}

/// The `PT_LOAD` segments of an [`Elf`], in file order: what [`Elf::segments`] returns.
///
/// It borrows the file alone, not the [`Elf`] that made it, so it can sit in a struct field.
///
/// Name: ratified 2026-12-09 (UTC).
#[derive(Clone)]
#[must_use = "iterators do nothing unless used"]
pub struct Segments<'a> {
    elf: Elf<'a>,
    /// The headers not yet looked at.
    indices: core::ops::Range<usize>,
}

impl core::fmt::Debug for Segments<'_> {
    /// Prints how far the walk has come, never the file's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Segments")
            .field("program_headers", &self.elf.headers.phnum)
            .field("next", &self.indices.start)
            .finish()
    }
}

impl<'a> Iterator for Segments<'a> {
    type Item = Segment<'a>;

    fn next(&mut self) -> Option<Segment<'a>> {
        // `parse` validated every header, so `segment_at` has no error to discard here; a check
        // dropped from `validate` would make a segment vanish from this iterator, which the tests
        // that count segments catch.
        let elf = self.elf;
        self.indices.find_map(|i| elf.segment_at(i).ok().flatten())
    }
}

/// Every program header of an [`Elf`] or a [`Headers`], in file order: what
/// [`Elf::program_headers`] and [`Headers::program_headers`] return.
///
/// Name: ratified 2026-12-09 (UTC).
#[derive(Clone)]
#[must_use = "iterators do nothing unless used"]
pub struct ProgramHeaders<'a> {
    headers: Headers<'a>,
    /// The headers not yet looked at.
    indices: core::ops::Range<usize>,
}

impl core::fmt::Debug for ProgramHeaders<'_> {
    /// Prints how far the walk has come, never the file's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProgramHeaders")
            .field("program_headers", &self.headers.phnum)
            .field("next", &self.indices.start)
            .finish()
    }
}

impl Iterator for ProgramHeaders<'_> {
    type Item = ProgramHeader;

    fn next(&mut self) -> Option<ProgramHeader> {
        let i = self.indices.next()?;
        let headers = &self.headers;
        // The table was checked to lie inside the head, so the offset is always found.
        let offset = program_header_offset(headers.phoff, i, headers.phentsize, headers.table_end)?;
        let ph = &headers.head[offset..offset + PHDR_SIZE_BYTES];
        Some(ProgramHeader {
            kind: u32le(ph, 0),
            flags: u32le(ph, 4),
            offset: u64le(ph, 8),
            virtual_address: u64le(ph, 16),
            physical_address: u64le(ph, 24),
            file_size_bytes: u64le(ph, 32),
            memory_size_bytes: u64le(ph, 40),
            alignment: u64le(ph, 48),
        })
    }
}

/// One program header exactly as the file holds it, whatever its type (`Elf64_Phdr` in OpenBSD's
/// `sys/exec_elf.h`).
///
/// [`Elf::program_headers`] yields one for every header, among them the ones a loader acts on
/// besides `PT_LOAD`: `PT_TLS` and `PT_GNU_STACK`. The parse checks a `PT_LOAD` header in full and
/// the file range of a `PT_NOTE` header, and a value here for another type is the raw field, so a
/// header of another type may name bytes past the end of the file. Its fields are private behind
/// accessors, so a later version can carry more.
///
/// Name: ratified 2026-12-09 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "Elf64_Phdr")]
pub struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    virtual_address: u64,
    physical_address: u64,
    file_size_bytes: u64,
    memory_size_bytes: u64,
    alignment: u64,
}

impl ProgramHeader {
    /// `p_type` of a loadable segment, the headers [`Elf::segments`] yields. The value and the
    /// name `PT_LOAD` are OpenBSD's `sys/exec_elf.h`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "PT_LOAD")]
    pub const LOAD: u32 = PT_LOAD;
    /// `p_type` of the notes. [`NoteSegments`] lists these. The value and the name `PT_NOTE` are
    /// OpenBSD's `sys/exec_elf.h`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "PT_NOTE")]
    pub const NOTE: u32 = crate::note::PT_NOTE;
    /// `p_type` of the thread-local storage template. The value and the name `PT_TLS` are
    /// OpenBSD's `sys/exec_elf.h`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "PT_TLS")]
    pub const THREAD_LOCAL_STORAGE: u32 = 7;
    /// `p_type` of the stack's permissions: its [`flags`](Self::flags) say whether the stack may
    /// execute. The value and the name `PT_GNU_STACK` are FreeBSD's `sys/elf_common.h`; OpenBSD's
    /// `sys/exec_elf.h` has no such header.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "PT_GNU_STACK")]
    pub const GNU_STACK: u32 = 0x6474_e551;

    /// `p_type`: what the header describes. Compare it with [`LOAD`](Self::LOAD),
    /// [`NOTE`](Self::NOTE), [`THREAD_LOCAL_STORAGE`](Self::THREAD_LOCAL_STORAGE) and [`GNU_STACK`](Self::GNU_STACK).
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_type")]
    #[must_use]
    pub const fn kind(&self) -> u32 {
        self.kind
    }

    /// `p_flags`, as [`Segment::flags`] reads it.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_flags")]
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// `p_offset`: where the bytes the header describes start in the file.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_offset")]
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// `p_vaddr`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_vaddr")]
    #[must_use]
    pub const fn virtual_address(&self) -> u64 {
        self.virtual_address
    }

    /// `p_paddr`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_paddr")]
    #[must_use]
    pub const fn physical_address(&self) -> u64 {
        self.physical_address
    }

    /// `p_filesz`: how many bytes the header describes in the file.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_filesz")]
    #[must_use]
    pub const fn file_size_bytes(&self) -> u64 {
        self.file_size_bytes
    }

    /// `p_memsz`: how many bytes it occupies in memory.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_memsz")]
    #[must_use]
    pub const fn memory_size_bytes(&self) -> u64 {
        self.memory_size_bytes
    }

    /// `p_align`.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_align")]
    #[must_use]
    pub const fn alignment(&self) -> u64 {
        self.alignment
    }
}

/// Where the program header table lies in a file's first bytes, read from its header.
pub(crate) struct ProgramHeaderTable {
    pub(crate) phoff: usize,
    pub(crate) phentsize: usize,
    pub(crate) phnum: usize,
    /// Where the table ends, at or before the end of the bytes it was read from.
    pub(crate) end: usize,
}

/// The program header table of `bytes`, whose first 64 bytes are a header the caller has checked
/// for the magic, the class and the byte order. The parse and the note walk both call it, so the
/// two refuse a table the same way.
pub(crate) fn program_header_table(bytes: &[u8]) -> Result<ProgramHeaderTable, Error> {
    // A 64-bit offset the target cannot hold names nothing, rather than truncating onto
    // other bytes on a target whose `usize` is narrower.
    let phoff =
        usize::try_from(u64le(bytes, 32)).map_err(|_| Error::ProgramHeadersOffsetOverflow)?;
    let phentsize = u16le(bytes, 54) as usize;
    let phnum = u16le(bytes, 56) as usize;

    if phentsize < PHDR_SIZE_BYTES {
        return Err(Error::ProgramHeaderEntryTooSmall {
            entry_size_bytes: phentsize,
        });
    }
    if phnum > MAXIMUM_PROGRAM_HEADERS {
        return Err(Error::TooManyProgramHeaders { count: phnum });
    }

    // The bounds check on the program header table itself. `phoff` and `phnum` come out of the
    // file, so they are hostile input, and `phoff + phnum * phentsize` is exactly the kind of
    // arithmetic that wraps. `phnum <= 64` and `phentsize <= u16::MAX`, so the product cannot
    // wrap; the sum can.
    let end = phoff
        .checked_add(phnum * phentsize)
        .ok_or(Error::ProgramHeadersOffsetOverflow)?;
    if end > bytes.len() {
        return Err(Error::ProgramHeadersOutOfBounds { needed_bytes: end });
    }
    Ok(ProgramHeaderTable {
        phoff,
        phentsize,
        phnum,
        end,
    })
}

/// Where the `i`th program header starts, `phoff + i * phentsize`, when all `PHDR_SIZE_BYTES` bytes of it
/// end at or before `table_end`; otherwise `None`.
///
/// `parse` bounds the whole table before any header is read, so a valid index always fits. This
/// checks it again, as loopless arithmetic the proofs reach, so the slice each caller takes is in
/// bounds whatever the index and the fields. Both the parse and the note walk call it.
pub(crate) fn program_header_offset(
    phoff: usize,
    i: usize,
    phentsize: usize,
    table_end: usize,
) -> Option<usize> {
    let off = i.checked_mul(phentsize)?.checked_add(phoff)?;
    if off.checked_add(PHDR_SIZE_BYTES)? <= table_end {
        Some(off)
    } else {
        None
    }
}

/// The per-segment bounds and overflow checks, as pure loopless arithmetic over a program header's
/// raw fields and the file length, so Kani proves it panic-free and in bounds for every input.
///
/// Returns the exclusive end offset of the segment's file data, so `[p_offset, end)` lies within a
/// `file_len`-byte file, or the cause the fields earn: `MemorySmallerThanFile`, `MemorySizeZero`,
/// `SegmentOffsetOverflow`, `SegmentOutOfBounds`, then `VirtualAddressOverflow`, in that order.
/// Loopless so the proofs reach it, which the whole parse is not.
pub(crate) fn check_segment_bounds(
    file_len: usize,
    p_offset: usize,
    filesz: usize,
    vaddr: u64,
    memsz: u64,
) -> Result<usize, SegmentCause> {
    // The segment cannot claim less memory than it has bytes on disk.
    // A `memsz` too large for the target is larger than any `filesz` that fits it.
    if usize::try_from(memsz).is_ok_and(|memsz| memsz < filesz) {
        return Err(SegmentCause::MemorySmallerThanFile);
    }

    // A segment of no memory maps nothing. After the check above, `filesz` is 0 here too, so the
    // one refusal covers the header OpenBSD refuses.
    if memsz == 0 {
        return Err(SegmentCause::MemorySizeZero);
    }

    // The file range must lie within the file. `p_offset` and `filesz` are hostile, so the add is
    // checked rather than trusted.
    let end = p_offset
        .checked_add(filesz)
        .ok_or(SegmentCause::OffsetOverflow)?;
    if end > file_len {
        return Err(SegmentCause::OutOfBounds);
    }

    // The virtual range must not overflow: `vaddr + memsz` feeds the entry check and `page_range`,
    // and a near-`u64::MAX` memsz would wrap them, a PANIC under the dev profile's overflow checks,
    // i.e. a crafted binary halting the loader that was handed it.
    vaddr
        .checked_add(memsz)
        .ok_or(SegmentCause::VirtualAddressOverflow)?;

    Ok(end)
}

/// The refusal a program header of type `p_type` earns for asking for dynamic linking:
/// `NeedsInterpreter` for a `PT_INTERP`, `NeedsDynamicLinking` for a `PT_DYNAMIC`, and none for any
/// other type. Loopless so the proofs reach it.
pub(crate) fn dynamic_linking_refusal(p_type: u32, index: usize, offset: usize) -> Option<Error> {
    match p_type {
        PT_INTERP => Some(Error::NeedsInterpreter { index, offset }),
        PT_DYNAMIC => Some(Error::NeedsDynamicLinking { index, offset }),
        _ => None,
    }
}

/// Why [`check_segment_bounds`] refused a program header, before the caller adds its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SegmentCause {
    MemorySmallerThanFile,
    MemorySizeZero,
    OffsetOverflow,
    OutOfBounds,
    VirtualAddressOverflow,
}

impl SegmentCause {
    /// The refusal of program header `index`, which starts at byte `offset` of the file.
    pub(crate) fn at(self, index: usize, offset: usize) -> Error {
        match self {
            SegmentCause::MemorySmallerThanFile => Error::MemorySmallerThanFile { index, offset },
            SegmentCause::MemorySizeZero => Error::MemorySizeZero { index, offset },
            SegmentCause::OffsetOverflow => Error::SegmentOffsetOverflow { index, offset },
            SegmentCause::OutOfBounds => Error::SegmentOutOfBounds { index, offset },
            SegmentCause::VirtualAddressOverflow => Error::VirtualAddressOverflow { index, offset },
        }
    }
}

/// The end of a segment at `vaddr` of `memsz` bytes, rounded up to a page of `page_bytes`, or
/// `None` when that end does not fit a `u64`.
///
/// Loopless so the proofs reach it. A segment it passes has a page range whose end is exact on
/// that page size, never saturated.
pub(crate) fn page_rounded_end(vaddr: u64, memsz: u64, page_bytes: PageBytes) -> Option<u64> {
    vaddr
        .checked_add(memsz)?
        .checked_next_multiple_of(page_bytes.get())
}

pub(crate) fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

pub(crate) fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub(crate) fn u64le(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}
