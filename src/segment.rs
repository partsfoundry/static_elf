// Derived from the ELF loader in Apache NuttX and changed for static_elf; see NOTICE.
//! **A loadable segment**: its permission bits, and what the loader reads off one.

/// `p_type`: a segment the loader must actually put in memory. The only one we care about.
pub(crate) const PT_LOAD: u32 = 1;

/// `PF_X` in `p_flags`: the segment holds code.
///
/// Name: ratified 2026-11-21 (UTC).
#[doc(alias = "PF_X")]
pub const EXECUTABLE: u32 = 1;

/// `PF_W` in `p_flags`: the segment may be written.
///
/// Name: ratified 2026-11-21 (UTC).
#[doc(alias = "PF_W")]
pub const WRITABLE: u32 = 2;

/// `PF_R` in `p_flags`: the segment may be read.
///
/// Name: ratified 2026-11-21 (UTC).
#[doc(alias = "PF_R")]
pub const READABLE: u32 = 4;

/// One `PT_LOAD` segment: what to map, where, and how.
///
/// Only a parse makes one, so every value it holds passed every check. Its fields are private
/// behind accessors, so a later version can carry another header field without breaking a caller.
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    pub(crate) virtual_address: u64,
    pub(crate) physical_address: u64,
    pub(crate) memory_size_bytes: u64,
    pub(crate) flags: u32,
    pub(crate) offset: u64,
    pub(crate) alignment: u64,
    pub(crate) data: &'a [u8],
}

impl core::fmt::Debug for Segment<'_> {
    /// Prints the lengths of the segment's bytes, never the bytes themselves.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Segment")
            .field("virtual_address", &self.virtual_address)
            .field("physical_address", &self.physical_address)
            .field("memory_size_bytes", &self.memory_size_bytes)
            .field("flags", &self.flags)
            .field("offset", &self.offset)
            .field("alignment", &self.alignment)
            .field("file_size_bytes", &self.data.len())
            .finish()
    }
}

impl<'a> Segment<'a> {
    /// `p_vaddr`: the virtual address the program wants this at. Its choice, and the loader
    /// honors it or refuses. For a segment of a position-independent executable parsed at a base
    /// address this is `base_address + p_vaddr`, neither the program's chosen address nor the
    /// segment's own; the raw field stays in [`Elf::program_headers`](crate::Elf::program_headers).
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[doc(alias = "p_vaddr")]
    #[must_use]
    pub const fn virtual_address(&self) -> u64 {
        self.virtual_address
    }

    /// `p_paddr`: where the segment wants to sit in physical memory, for a loader that places an
    /// image at fixed physical addresses (a firmware loader, a bootloader).
    ///
    /// A loader mapping into a fresh address space wants
    /// [`virtual_address`](Self::virtual_address) and never this. Most linkers write the two equal
    /// for a user program, which is the trap: a loader that reads the wrong one works until it
    /// meets a kernel image, whose segments are linked high and loaded low with no fixed offset
    /// between the two. Nothing in the parse checks it, and the position-independent parse does
    /// not rebase it: this is the raw `p_paddr` the file holds, like every program-header field.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[doc(alias = "p_paddr")]
    #[must_use]
    pub const fn physical_address(&self) -> u64 {
        self.physical_address
    }

    /// `p_filesz`: how many bytes of the file the segment holds, the length of
    /// [`data`](Self::data). Never more than [`memory_size_bytes`](Self::memory_size_bytes).
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_filesz")]
    #[must_use]
    pub const fn file_size_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    /// `p_memsz`: how many bytes of **memory** it occupies. May exceed
    /// [`file_size_bytes`](Self::file_size_bytes).
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_memsz")]
    #[must_use]
    pub const fn memory_size_bytes(&self) -> u64 {
        self.memory_size_bytes
    }

    /// `p_flags`: [`READABLE`], [`WRITABLE`] and [`EXECUTABLE`], and any other bits the file set.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[doc(alias = "p_flags")]
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// `p_offset`: where the segment's bytes start in the file, the start of
    /// [`data`](Self::data).
    ///
    /// A loader that maps file pages rather than copying them needs the offset and
    /// [`virtual_address`](Self::virtual_address) equal modulo the page size. [`Elf::parse`](crate::Elf::parse) does
    /// not check that; [`Headers::parse`](crate::Headers::parse) does.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_offset")]
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// `p_align`: the alignment the file asks for, in bytes. 0 and 1 ask for none. The `ET_EXEC`
    /// parses do not check it. A position-independent parse refuses a loadable segment whose
    /// `p_align` is above 1 and is not a power of two, and requires the base address to be a
    /// multiple of the largest one.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_align")]
    #[must_use]
    pub const fn alignment(&self) -> u64 {
        self.alignment
    }

    /// The bytes from the file. Their count is `p_filesz`, which can be less than
    /// [`memory_size_bytes`](Self::memory_size_bytes); the loader must zero the tail, which is `.bss`.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[doc(alias = "p_filesz")]
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Whether [`READABLE`] is set in [`flags`](Self::flags).
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub fn is_readable(&self) -> bool {
        self.flags & READABLE != 0
    }
    /// Whether [`WRITABLE`] is set in [`flags`](Self::flags).
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.flags & WRITABLE != 0
    }
    /// Whether [`EXECUTABLE`] is set in [`flags`](Self::flags).
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.flags & EXECUTABLE != 0
    }

    /// The page-aligned range of virtual addresses this segment touches, in pages of
    /// `page_bytes`: `start` is the first page's address and `end` the address just past the last
    /// page. The parse refused a segment of no memory, so the range holds at least one page.
    ///
    /// The parse refused a segment whose end, rounded up to the page size it was given, overflows,
    /// so on that page size the end is exact. On a larger page size an end past `u64::MAX`
    /// saturates there, so the range is never inverted.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub fn page_range(&self, page_bytes: PageBytes) -> core::ops::Range<u64> {
        let page_bytes = page_bytes.get();
        let start = self.virtual_address & !(page_bytes - 1);
        // Saturating: a segment parsed on one page size may be asked about a larger one, where its
        // rounded end can pass `u64::MAX`. `PageBytes` rules out the zero and the non-power-of-two.
        let end = self
            .virtual_address
            .saturating_add(self.memory_size_bytes)
            .div_ceil(page_bytes)
            .saturating_mul(page_bytes);
        start..end
    }
}

/// The size of a page in bytes: a nonzero power of two, checked once when the value is made.
///
/// A page size of zero would divide by zero in [`Segment::page_range`], and one that is not a
/// power of two would return a range that is not page-aligned. Taking this type instead of a bare
/// `u64` makes both impossible without a check at every call.
///
/// ```
/// use static_elf::PageBytes;
/// const FRAME: PageBytes = PageBytes::new(16384).unwrap();
/// assert_eq!(FRAME.get(), 16384);
/// assert_eq!(PageBytes::new(0), None);
/// assert_eq!(PageBytes::new(3000), None);
/// ```
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PageBytes(u64);

impl PageBytes {
    /// A 4 KiB page, the smallest page each of `aarch64`, `riscv64` and `x86_64` maps.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub const FOUR_KIBIBYTES: PageBytes = PageBytes(4096);

    /// `bytes` as a page size, or `None` when it is zero or not a power of two.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub const fn new(bytes: u64) -> Option<Self> {
        if bytes.is_power_of_two() {
            Some(Self(bytes))
        } else {
            None
        }
    }

    /// The page size in bytes.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}
