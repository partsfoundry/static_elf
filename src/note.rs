//! Finding one ELF note by owner and type, through the program headers alone.
//!
//! The reader goes through the program headers, not the section headers, so a binary stripped of
//! its section headers (`strip --strip-section-headers`, `sstrip`) keeps its notes. A program that
//! carries a description of itself in a note, for a launcher to read before it runs the program, is
//! the case it was built for.
//!
//! Nothing here runs inside [`Elf::parse`]. A whole-image reader uses [`Elf::note`]; a streaming
//! reader uses [`NoteSegments::from_head`] and feeds each segment to one [`NoteSearch`], or lists a
//! segment's notes with [`NoteSegment::notes`] and its [`Notes`] iterator. Every one of them
//! refuses a malformed note the same way; a duplicate owner and type is yielded by the listing and
//! refused only by the lookup. The README has the format, the padding rule and the hostile cases.

use super::{
    EHDR_SIZE_BYTES, ELFCLASS64, ELFDATA2LSB, Elf, Error, MAGIC, PHDR_SIZE_BYTES,
    ProgramHeaderTable, program_header_offset, program_header_table, u32le, u64le,
};

/// `p_type` for a segment of notes.
pub(crate) const PT_NOTE: u32 = 4;

/// The three header words.
const NHDR_SIZE_BYTES: usize = 12;

/// **Where one `PT_NOTE` lies in its file.**
///
/// Only [`NoteSegments`] makes one. Its fields are private behind accessors, so a later version can
/// carry another header field without breaking a caller.
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteSegment {
    pub(crate) offset: u64,
    pub(crate) file_size_bytes: u64,
    pub(crate) alignment: u64,
    /// Which program header names the segment, counted from 0.
    pub(crate) header_index: usize,
    /// Where that program header starts in the file.
    pub(crate) header_offset: usize,
}

impl NoteSegment {
    /// `p_offset`: where the segment's bytes start in the file.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[doc(alias = "p_offset")]
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// `p_filesz`: how many bytes the segment has in the file.
    ///
    /// Name: ratified 2026-12-09 (UTC).
    #[doc(alias = "p_filesz")]
    #[must_use]
    pub const fn file_size_bytes(&self) -> u64 {
        self.file_size_bytes
    }

    /// `p_align`, which says how the notes inside are padded.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    #[doc(alias = "p_align")]
    #[must_use]
    pub const fn alignment(&self) -> u64 {
        self.alignment
    }

    /// The segment's bytes as a range of a file `file_size_bytes` long.
    ///
    /// # Errors
    ///
    /// [`Error::SegmentOffsetOverflow`] if the offset, the size or their sum does not fit a
    /// `usize`, and [`Error::SegmentOutOfBounds`] if any of the range lies past the end.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn range(&self, file_size_bytes: usize) -> Result<core::ops::Range<usize>, Error> {
        let (index, offset) = (self.header_index, self.header_offset);
        let overflow = Error::SegmentOffsetOverflow { index, offset };
        let start = usize::try_from(self.offset).map_err(|_| overflow)?;
        let size = usize::try_from(self.file_size_bytes).map_err(|_| overflow)?;
        let end = start.checked_add(size).ok_or(overflow)?;
        if end > file_size_bytes {
            return Err(Error::SegmentOutOfBounds { index, offset });
        }
        Ok(start..end)
    }
}

/// **Every `PT_NOTE` in a program header table**, read from a file's first bytes.
///
/// It checks only what it needs to find the table: the magic, 64-bit, little-endian, an entry size
/// of at least 56 bytes, at most 64 entries, and a table that lies wholly inside `head`. It does not
/// check the machine or the file type, because it does not load anything; [`Elf::parse`] does that
/// for the bytes that are run.
///
/// # Examples
///
/// ```no_run
/// use static_elf::{Error, NoteSegments};
///
/// # fn total(head: &[u8]) -> Result<u64, Error> {
/// let mut bytes = 0;
/// for segment in NoteSegments::from_head(head)? {
///     bytes += segment.file_size_bytes(); // a caller then reads `segment.offset()` onward
/// }
/// # Ok(bytes)
/// # }
/// ```
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Clone)]
#[must_use = "iterators do nothing unless used"]
pub struct NoteSegments<'a> {
    table: &'a [u8],
    /// Where `table` starts in the file.
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    /// The headers not yet looked at.
    indices: core::ops::Range<usize>,
}

impl core::fmt::Debug for NoteSegments<'_> {
    /// Prints where the table lies and how far the walk has come, never the table's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NoteSegments")
            .field("table_offset", &self.phoff)
            .field("entry_size_bytes", &self.phentsize)
            .field("entries", &self.phnum)
            .field("next", &self.indices.start)
            .finish()
    }
}

impl<'a> NoteSegments<'a> {
    /// Find the program header table in `head`, the first bytes of a file (all of it, or as much
    /// as the caller holds).
    ///
    /// # Errors
    ///
    /// A head too short to hold the header or the table is refused with the length it needs, so a
    /// reader that streams a file can tell "read more" from "not an ELF file":
    /// [`Error::TooSmall`] under 64 bytes, and [`Error::ProgramHeadersOutOfBounds`], whose
    /// `needed_bytes` is where the table ends. The other refusals are
    /// [`BadMagic`](Error::BadMagic), [`Not64Bit`](Error::Not64Bit),
    /// [`NotLittleEndian`](Error::NotLittleEndian),
    /// [`ProgramHeaderEntryTooSmall`](Error::ProgramHeaderEntryTooSmall),
    /// [`TooManyProgramHeaders`](Error::TooManyProgramHeaders) and
    /// [`ProgramHeadersOffsetOverflow`](Error::ProgramHeadersOffsetOverflow), each as
    /// [`Elf::parse`] answers it.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn from_head(head: &'a [u8]) -> Result<Self, Error> {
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
        let ProgramHeaderTable {
            phoff,
            phentsize,
            phnum,
            end,
        } = program_header_table(head)?;
        Ok(Self {
            table: &head[phoff..end],
            phoff,
            phentsize,
            phnum,
            indices: 0..phnum,
        })
    }
}

impl Iterator for NoteSegments<'_> {
    type Item = NoteSegment;

    fn next(&mut self) -> Option<NoteSegment> {
        for index in &mut self.indices {
            let off = program_header_offset(0, index, self.phentsize, self.table.len())?;
            let ph = &self.table[off..off + PHDR_SIZE_BYTES];
            if u32le(ph, 0) == PT_NOTE {
                return Some(NoteSegment {
                    offset: u64le(ph, 8),
                    file_size_bytes: u64le(ph, 32),
                    alignment: u64le(ph, 48),
                    header_index: index,
                    // `from_head` checked that the table ends inside the head, so this cannot wrap.
                    header_offset: self.phoff + off,
                });
            }
        }
        None
    }
}

/// Where one note's pieces lie, as offsets into its segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extent {
    name_start: usize,
    name_end: usize,
    desc_start: usize,
    desc_end: usize,
    /// Where the next note's header starts: this note's padded end.
    next: usize,
}

/// The arithmetic of one note, loopless, so it can be proved for every value a file can hold.
///
/// `at` is where the note's header starts in a segment of `len` bytes; the caller has already
/// checked `at + 12 <= len` and read `namesz` and `descsz`, which is why that check is repeated
/// here: the proof must not lean on the caller.
fn note_extent(
    len: usize,
    at: usize,
    namesz: u32,
    descsz: u32,
    align: usize,
) -> Result<Extent, Error> {
    let out_of_bounds = Error::NoteOutOfBounds { offset: at };
    let name_start = at.checked_add(NHDR_SIZE_BYTES).ok_or(out_of_bounds)?;
    if name_start > len {
        return Err(out_of_bounds);
    }
    let name_end = name_start
        .checked_add(namesz as usize)
        .ok_or(out_of_bounds)?;
    let desc_start = align_up(name_end, align).ok_or(out_of_bounds)?;
    let desc_end = desc_start
        .checked_add(descsz as usize)
        .ok_or(out_of_bounds)?;
    let next = align_up(desc_end, align).ok_or(out_of_bounds)?;
    if next > len {
        return Err(out_of_bounds);
    }
    Ok(Extent {
        name_start,
        name_end,
        desc_start,
        desc_end,
        next,
    })
}

/// `x` rounded up to a multiple of `align`, which is 4 or 8. `None` if that wraps.
fn align_up(x: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    Some(x.checked_add(mask)? & !mask)
}

/// `p_align` to note padding, by LLVM's rule (`ELFFile::notes_begin`): the gABI says 8-byte padding
/// for ELF64, toolchains write 4 except under `p_align` 8. LLVM accepts `p_align` 0, 1, 4 and 8 for
/// any segment and pads to the larger of `p_align` and 4, so 0 and 1 read as 4-byte padding there
/// and here.
fn padding(p_align: u64) -> Result<usize, Error> {
    match p_align {
        0 | 1 | 4 => Ok(4),
        8 => Ok(8),
        _ => Err(Error::BadNoteSegmentAlignment { alignment: p_align }),
    }
}

/// Walk one note segment and return the descriptor of the note owned by `owner` (compared with its
/// terminating NUL (null)) with type `kind`, refusing a malformed segment or a second match.
/// `seen` says a match was already found in an earlier segment, so a duplicate across segments is
/// caught too.
fn find_in_segment<'a>(
    seg: &'a [u8],
    align: usize,
    owner: &[u8],
    kind: u32,
    mut seen: bool,
) -> Result<Option<&'a [u8]>, Error> {
    let mut found = None;
    let mut at = 0;
    while let Some((note, next)) = note_at(seg, at, align)? {
        let name = note.name;
        if note.kind == kind
            && name.len() == owner.len() + 1
            && name[name.len() - 1] == 0
            && &name[..owner.len()] == owner
        {
            if seen {
                return Err(Error::DuplicateNote { offset: at });
            }
            seen = true;
            found = Some(note.descriptor);
        }
        at = next;
    }
    Ok(found)
}

/// **One lookup, fed a segment at a time.**
///
/// What [`Elf::note`] does over a whole image, for a reader that holds one segment at a time, such
/// as one streaming a file a page at a time. Every segment must be fed, in table order, for "the
/// same note twice" to be caught; a caller that stops at the first match has read a different rule.
///
/// # Examples
///
/// ```no_run
/// use static_elf::{Error, NoteSearch};
///
/// # fn build_id(segments: &[(&[u8], u64)]) -> Result<bool, Error> {
/// let mut search = NoteSearch::new(b"GNU", 3); // NT_GNU_BUILD_ID
/// let mut found = false;
/// for (bytes, alignment) in segments {
///     // Each pair is one `PT_NOTE` segment's bytes and its `p_align`, in table order.
///     found |= search.segment(bytes, *alignment)?.is_some();
/// }
/// # Ok(found)
/// # }
/// ```
///
/// Name: ratified 2026-11-21 (UTC).
#[derive(Debug, Clone)]
#[must_use = "a search finds nothing until it is fed a segment"]
pub struct NoteSearch<'o> {
    owner: &'o [u8],
    kind: u32,
    seen: bool,
}

impl<'o> NoteSearch<'o> {
    /// A search for the note owned by `owner` (without its NUL, `b"GNU"`) with type `kind`.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn new(owner: &'o [u8], kind: u32) -> Self {
        Self {
            owner,
            kind,
            seen: false,
        }
    }

    /// Walk one whole segment, whose header gave `alignment` as its `p_align`. The descriptor if
    /// this segment holds the note, `None` if it does not, and a refusal if the segment is
    /// malformed or holds a second copy of a note already found, here or in an earlier segment.
    ///
    /// # Errors
    ///
    /// [`Error::BadNoteSegmentAlignment`] for an `alignment` other than 0, 1, 4 or 8,
    /// [`Error::NoteOutOfBounds`] for a note that runs past the end of `segment`, and
    /// [`Error::DuplicateNote`] for a second copy. Each `offset` is a place in `segment`.
    ///
    /// Name: ratified 2026-11-21 (UTC).
    pub fn segment<'s>(
        &mut self,
        segment: &'s [u8],
        alignment: u64,
    ) -> Result<Option<&'s [u8]>, Error> {
        let found = find_in_segment(
            segment,
            padding(alignment)?,
            self.owner,
            self.kind,
            self.seen,
        )?;
        self.seen |= found.is_some();
        Ok(found)
    }
}

impl<'a> Elf<'a> {
    /// **The descriptor of the one note owned by `owner` with type `kind`**, or `None` if the file
    /// has no such note.
    ///
    /// `owner` is the name without its NUL (`b"GNU"`). Every `PT_NOTE` segment is walked in full,
    /// so a malformed note anywhere refuses the lookup, and so does a second copy of the one asked
    /// for. Two readers of one file that took different copies would disagree about what the file
    /// says, so the ambiguity is refused rather than resolved.
    ///
    /// [`Elf::parse`] and [`Headers::parse`](crate::Headers::parse) check every `PT_NOTE`
    /// segment's `p_offset` and `p_filesz` against the file's length, refusing one that runs past
    /// the end as [`Error::SegmentOutOfBounds`] or whose range does not fit as
    /// [`Error::SegmentOffsetOverflow`], so a parsed file needs no segment-bounds refusal here.
    ///
    /// # Errors
    ///
    /// [`Error::BadNoteSegmentAlignment`], [`Error::NoteOutOfBounds`] and
    /// [`Error::DuplicateNote`]. The header refusals of [`NoteSegments::from_head`] and the range
    /// refusals of [`NoteSegment::range`] cannot arise for a file the parse accepted.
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
    /// use static_elf::{Elf, Error};
    ///
    /// # fn build_id(bytes: &[u8]) -> Result<Option<&[u8]>, Error> {
    /// let elf = Elf::parse(bytes)?;
    /// let id = elf.note(b"GNU", 3)?; // NT_GNU_BUILD_ID
    /// # Ok(id)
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
    pub fn note(&self, owner: &[u8], kind: u32) -> Result<Option<&'a [u8]>, Error> {
        let bytes: &'a [u8] = self.bytes;
        let mut search = NoteSearch::new(owner, kind);
        let mut found = None;
        for seg in NoteSegments::from_head(bytes)? {
            let range = seg.range(bytes.len())?;
            if let Some(desc) = search.segment(&bytes[range], seg.alignment())? {
                found = Some(desc);
            }
        }
        Ok(found)
    }
}

/// The note at `at` in `segment`, or `None` when `at` is at the end.
fn note_at<'a>(
    segment: &'a [u8],
    at: usize,
    align: usize,
) -> Result<Option<(Note<'a>, usize)>, Error> {
    if at >= segment.len() {
        return Ok(None);
    }
    if segment.len() - at < NHDR_SIZE_BYTES {
        return Err(Error::NoteOutOfBounds { offset: at });
    }
    let namesz = u32le(segment, at);
    let descsz = u32le(segment, at + 4);
    let kind = u32le(segment, at + 8);
    let extent = note_extent(segment.len(), at, namesz, descsz, align)?;
    let note = Note {
        name: &segment[extent.name_start..extent.name_end],
        kind,
        descriptor: &segment[extent.desc_start..extent.desc_end],
    };
    Ok(Some((note, extent.next)))
}

/// **One note decoded from a segment.**
///
/// Only [`NoteSegment::notes`] makes one. Its fields are private behind accessors, so a later
/// version can carry another header word without breaking a caller. Equality compares the name as
/// stored, so a note whose name has a trailing NUL is not equal to one whose name does not, even
/// when `owner` returns equal bytes.
///
/// Name: ratified 2026-12-21 (UTC).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Note<'a> {
    name: &'a [u8],
    kind: u32,
    descriptor: &'a [u8],
}

impl core::fmt::Debug for Note<'_> {
    /// Prints the lengths and the type, never the bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Note")
            .field("name_size_bytes", &self.name.len())
            .field("kind", &self.kind)
            .field("descriptor_size_bytes", &self.descriptor.len())
            .finish()
    }
}

impl<'a> Note<'a> {
    /// The owner name, without the trailing NUL when the file carries one.
    ///
    /// [`Elf::note`] and [`NoteSearch`] match only a name stored with its terminating NUL, so a
    /// note listed without one is not found by the lookup.
    ///
    /// Name: ratified 2026-12-21 (UTC).
    #[must_use]
    pub const fn owner(&self) -> &'a [u8] {
        match self.name {
            [owner @ .., 0] => owner,
            name => name,
        }
    }

    /// The note type, `n_type`.
    ///
    /// Name: ratified 2026-12-21 (UTC).
    #[doc(alias = "n_type")]
    #[must_use]
    pub const fn kind(&self) -> u32 {
        self.kind
    }

    /// The descriptor bytes, without the padding that follows them.
    ///
    /// Name: ratified 2026-12-21 (UTC).
    #[must_use]
    pub const fn descriptor(&self) -> &'a [u8] {
        self.descriptor
    }
}

/// **The notes of one `PT_NOTE` segment**, in file order.
///
/// Only [`NoteSegment::notes`] makes one. It yields a duplicate owner and type pair rather than
/// refusing it: a listing shows every note, and only the lookup chooses one.
///
/// Name: ratified 2026-12-21 (UTC).
#[derive(Clone)]
#[must_use = "iterators do nothing unless used"]
pub struct Notes<'a> {
    segment: &'a [u8],
    alignment: usize,
    at: usize,
}

impl core::fmt::Debug for Notes<'_> {
    /// Prints the segment's length, the padding and the cursor, never the bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Notes")
            .field("segment_size_bytes", &self.segment.len())
            .field("alignment", &self.alignment)
            .field("next", &self.at)
            .finish()
    }
}

impl<'a> Iterator for Notes<'a> {
    type Item = Note<'a>;

    fn next(&mut self) -> Option<Note<'a>> {
        let (note, next) = note_at(self.segment, self.at, self.alignment)
            .ok()
            .flatten()?;
        self.at = next;
        Some(note)
    }
}

impl NoteSegment {
    /// **Every note of this segment, in file order**, read from `segment`, the bytes its
    /// [`range`](Self::range) names.
    ///
    /// The whole segment is read before the iterator is returned, so a malformed note anywhere
    /// refuses the listing with the error the lookup returns. A duplicate owner and type is
    /// yielded rather than refused: a listing shows every note, and only [`Elf::note`] and
    /// [`NoteSearch`] choose one.
    ///
    /// A slice shorter than the segment lists every complete note it holds and adds no refusal
    /// for the missing tail, though a cut inside a note still returns [`Error::NoteOutOfBounds`].
    ///
    /// # Errors
    ///
    /// [`Error::BadNoteSegmentAlignment`] for a `p_align` other than 0, 1, 4 or 8, and
    /// [`Error::NoteOutOfBounds`] for a cut header, a note that runs past the end of `segment`, or
    /// a missing final pad. Each `offset` is a place in `segment`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use static_elf::{Error, NoteSegments};
    ///
    /// # fn found(head: &[u8], bytes: &[u8]) -> Result<usize, Error> {
    /// let mut count = 0;
    /// for segment in NoteSegments::from_head(head)? {
    ///     let range = segment.range(bytes.len())?;
    ///     for note in segment.notes(&bytes[range])? {
    ///         if note.owner() == b"GNU" && note.kind() == 3 && !note.descriptor().is_empty() {
    ///             count += 1;
    ///         }
    ///     }
    /// }
    /// # Ok(count)
    /// # }
    /// ```
    ///
    /// Name: ratified 2026-12-21 (UTC).
    pub fn notes<'s>(&self, segment: &'s [u8]) -> Result<Notes<'s>, Error> {
        let alignment = padding(self.alignment)?;
        let mut at = 0;
        while let Some((_, next)) = note_at(segment, at, alignment)? {
            at = next;
        }
        Ok(Notes {
            segment,
            alignment,
            at: 0,
        })
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Falsification: replayable `falsifications/note.verification.note_extent_never_panics.patch`
    /// **The extent arithmetic never panics**, for any segment length, cursor, sizes and either
    /// padding. The fields come straight from the file.
    ///
    #[kani::proof]
    fn note_extent_never_panics() {
        let align: usize = if kani::any() { 4 } else { 8 };
        let _ = note_extent(kani::any(), kani::any(), kani::any(), kani::any(), align);
    }

    /// Falsification: replayable `falsifications/note.verification.a_passing_extent_is_inside_and_advances.patch`
    /// **A passing extent is ordered, inside the segment, and moves the cursor forward.** The
    /// ordering is what makes the two slices in `note_at` in bounds; `at < next` is what
    /// makes the walk end.
    ///
    #[kani::proof]
    fn a_passing_extent_is_inside_and_advances() {
        let len: usize = kani::any();
        let at: usize = kani::any();
        let align: usize = if kani::any() { 4 } else { 8 };
        if let Ok(e) = note_extent(len, at, kani::any(), kani::any(), align) {
            assert!(at < e.name_start);
            assert!(e.name_start <= e.name_end);
            assert!(e.name_end <= e.desc_start);
            assert!(e.desc_start <= e.desc_end);
            assert!(e.desc_end <= e.next);
            assert!(e.next <= len);
            assert!(e.next - at >= NHDR_SIZE_BYTES);
        }
    }

    /// Falsification: replayable `falsifications/note.verification.note_segments_from_a_head_never_panic.patch`
    /// **Finding the note headers in a file's first bytes never panics, and every segment it
    /// yields was read from inside them.** The head is hostile (a streaming reader takes it from a file
    /// anyone may have written), and `phoff` places the table at a symbolic position. 176 bytes is
    /// the header plus two program headers, so at most three entries of the smallest size fit; the
    /// unwind bound covers that and the four-byte magic comparison.
    ///
    #[kani::proof]
    #[kani::unwind(5)]
    fn note_segments_from_a_head_never_panic() {
        const LENGTH_BYTES: usize = EHDR_SIZE_BYTES + 2 * PHDR_SIZE_BYTES;
        let head: [u8; LENGTH_BYTES] = kani::any();
        let cut: usize = kani::any();
        kani::assume(cut <= LENGTH_BYTES);
        if let Ok(segs) = NoteSegments::from_head(&head[..cut]) {
            for seg in segs {
                let _ = seg.range(kani::any());
            }
        }
    }

    /// Falsification: replayable `falsifications/note.verification.a_note_segment_is_read_inside_itself.patch`
    /// **A note segment the solver chose is refused or read entirely inside itself**, walked by
    /// the real loop. 40 bytes holds at most three notes, so the loop runs at most three times and
    /// the owner comparison at most five bytes; the unwind bound covers both.
    ///
    #[kani::proof]
    #[kani::unwind(7)]
    fn a_note_segment_is_read_inside_itself() {
        const LENGTH_BYTES: usize = 40;
        let seg: [u8; LENGTH_BYTES] = kani::any();
        let align: usize = if kani::any() { 4 } else { 8 };
        if let Ok(Some(desc)) = find_in_segment(&seg, align, b"GNU", kani::any(), false) {
            let start = desc.as_ptr() as usize - seg.as_ptr() as usize;
            assert!(start + desc.len() <= LENGTH_BYTES);
        }
    }
}

#[cfg(test)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "x86_64"
))]
mod tests {
    use super::*;
    use crate::forge::Builder;
    use crate::{EXECUTABLE, READABLE};
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    /// One note, 4-byte padded.
    fn note(owner: &[u8], kind: u32, desc: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((owner.len() + 1) as u32).to_le_bytes());
        v.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        v.extend_from_slice(&kind.to_le_bytes());
        v.extend_from_slice(owner);
        v.push(0);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v.extend_from_slice(desc);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    /// A one-`PT_LOAD` ELF plus one `PT_NOTE` per entry of `notes`, each `(p_align, bytes)`.
    fn image(notes: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let mut forge = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
        for (alignment, bytes) in notes {
            forge = forge.note_segment(*alignment, bytes);
        }
        forge.build()
    }

    /// Every note of every `PT_NOTE` segment, as `(owner, kind, descriptor)`.
    type Listed = Vec<(Vec<u8>, u32, Vec<u8>)>;

    fn listed(bytes: &[u8]) -> Result<Listed, Error> {
        let mut out = Vec::new();
        for segment in NoteSegments::from_head(bytes)? {
            let range = segment.range(bytes.len())?;
            for note in segment.notes(&bytes[range])? {
                out.push((
                    note.owner().to_vec(),
                    note.kind(),
                    note.descriptor().to_vec(),
                ));
            }
        }
        Ok(out)
    }

    #[test]
    fn a_note_is_found_among_others() {
        let mut seg = note(b"GNU", 3, &[1; 20]);
        seg.extend(note(b"Test", 1, b"manifest bytes"));
        seg.extend(note(b"Test", 2, b"other type"));
        let bytes = image(&[(4, seg)]);
        let elf = Elf::parse(&bytes).expect("a PT_NOTE does not disturb the loader");
        assert_eq!(elf.note(b"Test", 1), Ok(Some(&b"manifest bytes"[..])));
        assert_eq!(elf.note(b"Test", 9), Ok(None));
        assert_eq!(elf.segments().count(), 1, "PT_NOTE is not a load segment");
    }

    /// The streaming path: the headers from the first bytes, each segment read on its own, one
    /// search across them. It must answer what [`Elf::note`] answers, including the refusal.
    fn streamed(bytes: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let mut search = NoteSearch::new(b"Test", 1);
        let mut found = None;
        for seg in NoteSegments::from_head(bytes)? {
            let r = seg.range(bytes.len())?;
            let copy = bytes[r].to_vec();
            if let Some(d) = search.segment(&copy, seg.alignment())? {
                found = Some(d.to_vec());
            }
        }
        Ok(found)
    }

    #[test]
    fn the_streaming_reader_agrees_with_the_whole_image_reader() {
        let cases = [
            image(&[(4, note(b"Test", 1, b"manifest bytes"))]),
            image(&[(4, note(b"GNU", 3, b"x"))]),
            image(&[(4, note(b"Test", 1, b"a")), (4, note(b"Test", 1, b"b"))]),
            image(&[(16, note(b"Test", 1, b"a"))]),
            image(&[(4, note(b"GNU", 3, b"x")), (4, note(b"Test", 1, b"second"))]),
        ];
        for bytes in cases {
            let whole = Elf::parse(&bytes)
                .unwrap()
                .note(b"Test", 1)
                .map(|d| d.map(|d| d.to_vec()));
            assert_eq!(streamed(&bytes), whole);
        }
    }

    #[test]
    fn the_notes_iterator_yields_every_note_of_a_segment_in_file_order() {
        let mut seg = note(b"GNU", 3, &[1; 20]);
        seg.extend(note(b"Test", 1, b"manifest bytes"));
        seg.extend(note(b"Test", 2, b"other type"));
        let bytes = image(&[(4, seg)]);
        assert_eq!(
            listed(&bytes),
            Ok(vec![
                (b"GNU".to_vec(), 3, vec![1; 20]),
                (b"Test".to_vec(), 1, b"manifest bytes".to_vec()),
                (b"Test".to_vec(), 2, b"other type".to_vec()),
            ])
        );
        let segment = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        let range = segment.range(bytes.len()).unwrap();
        let notes = segment.notes(&bytes[range]).unwrap();
        assert_eq!(notes.clone().count(), 3);

        let mut bare = note(b"GNU", 3, &[]);
        bare[0..4].copy_from_slice(&3u32.to_le_bytes());
        let bytes = image(&[(4, bare)]);
        let segment = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        let range = segment.range(bytes.len()).unwrap();
        let mut notes = segment.notes(&bytes[range]).unwrap();
        let only = notes.next().unwrap();
        assert_eq!(only.owner(), b"GNU");
        assert!(notes.next().is_none());
        assert_eq!(Elf::parse(&bytes).unwrap().note(b"GNU", 3), Ok(None));

        let bytes = image(&[(4, vec![0u8; 12])]);
        let segment = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        let range = segment.range(bytes.len()).unwrap();
        let mut notes = segment.notes(&bytes[range]).unwrap();
        let only = notes.next().unwrap();
        assert_eq!(only.owner(), b"");
        assert!(notes.next().is_none());
    }

    #[test]
    fn the_notes_iterator_refuses_what_the_lookup_refuses() {
        let bytes = image(&[(16, note(b"Test", 1, b"a"))]);
        assert_eq!(
            listed(&bytes),
            Err(Error::BadNoteSegmentAlignment { alignment: 16 })
        );

        let mut seg = note(b"Test", 1, b"abcd");
        seg[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let bytes = image(&[(4, seg)]);
        assert_eq!(listed(&bytes), Err(Error::NoteOutOfBounds { offset: 0 }));
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::NoteOutOfBounds { offset: 0 })
        );

        let mut seg = note(b"Test", 1, b"abc"); // descriptor 3 bytes, padded to 4
        seg.pop();
        let bytes = image(&[(4, seg)]);
        assert_eq!(listed(&bytes), Err(Error::NoteOutOfBounds { offset: 0 }));
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::NoteOutOfBounds { offset: 0 })
        );

        let mut seg = note(b"Test", 1, b"abcd");
        seg.extend_from_slice(&[0; 8]);
        let bytes = image(&[(4, seg)]);
        assert_eq!(listed(&bytes), Err(Error::NoteOutOfBounds { offset: 24 }));
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::NoteOutOfBounds { offset: 24 })
        );

        let bytes = image(&[(4, Vec::new())]);
        assert_eq!(listed(&bytes), Ok(Vec::new()));
    }

    #[test]
    fn the_notes_iterator_yields_duplicates_that_the_lookup_refuses() {
        let mut seg = note(b"Test", 1, b"a");
        seg.extend(note(b"Test", 1, b"b"));
        let bytes = image(&[(4, seg)]);
        assert_eq!(
            listed(&bytes),
            Ok(vec![
                (b"Test".to_vec(), 1, b"a".to_vec()),
                (b"Test".to_vec(), 1, b"b".to_vec()),
            ])
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::DuplicateNote { offset: 24 })
        );
    }

    #[test]
    fn the_notes_iterator_agrees_with_the_whole_image_reader() {
        let bytes = image(&[(4, note(b"Test", 1, b"manifest bytes"))]);
        assert_eq!(
            listed(&bytes),
            Ok(vec![(b"Test".to_vec(), 1, b"manifest bytes".to_vec())])
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Ok(Some(&b"manifest bytes"[..]))
        );

        let bytes = image(&[(4, note(b"GNU", 3, b"x"))]);
        assert_eq!(
            listed(&bytes),
            Ok(vec![(b"GNU".to_vec(), 3, b"x".to_vec())])
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"GNU", 3),
            Ok(Some(&b"x"[..]))
        );

        let bytes = image(&[(4, note(b"Test", 1, b"a")), (4, note(b"Test", 1, b"b"))]);
        assert_eq!(
            listed(&bytes),
            Ok(vec![
                (b"Test".to_vec(), 1, b"a".to_vec()),
                (b"Test".to_vec(), 1, b"b".to_vec()),
            ])
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::DuplicateNote { offset: 0 })
        );

        let bytes = image(&[(16, note(b"Test", 1, b"a"))]);
        assert_eq!(
            listed(&bytes),
            Err(Error::BadNoteSegmentAlignment { alignment: 16 })
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::BadNoteSegmentAlignment { alignment: 16 })
        );

        let bytes = image(&[(4, note(b"GNU", 3, b"x")), (4, note(b"Test", 1, b"second"))]);
        assert_eq!(
            listed(&bytes),
            Ok(vec![
                (b"GNU".to_vec(), 3, b"x".to_vec()),
                (b"Test".to_vec(), 1, b"second".to_vec()),
            ])
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"GNU", 3),
            Ok(Some(&b"x"[..]))
        );
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Ok(Some(&b"second"[..]))
        );
    }

    #[test]
    fn the_note_types_print_lengths_and_not_bytes() {
        extern crate std;
        use std::format;
        let bytes = image(&[(4, note(&[0xcc; 300], 3, &[0xdd; 300]))]);
        let segment = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        let range = segment.range(bytes.len()).unwrap();
        let mut notes = segment.notes(&bytes[range]).unwrap();
        let notes_text = format!("{notes:?}");
        assert_eq!(
            notes_text,
            "Notes { segment_size_bytes: 616, alignment: 4, next: 0 }"
        );
        let note = notes.next().unwrap();
        let note_text = format!("{note:?}");
        assert_eq!(
            note_text,
            "Note { name_size_bytes: 301, kind: 3, descriptor_size_bytes: 300 }"
        );
        for text in [notes_text, note_text] {
            assert!(text.len() < 250, "{text}");
            assert!(!text.contains("204, 204"), "no byte of the file: {text}");
            assert!(!text.contains("221, 221"), "no byte of the file: {text}");
        }
    }

    #[test]
    fn a_head_that_does_not_hold_the_header_table_says_how_long_it_must_be() {
        let bytes = image(&[(4, note(b"Test", 1, b"a"))]);
        let table_end = 64 + 2 * 56;
        assert!(NoteSegments::from_head(&bytes[..table_end]).is_ok());
        assert_eq!(
            NoteSegments::from_head(&bytes[..table_end - 1]).err(),
            Some(Error::ProgramHeadersOutOfBounds {
                needed_bytes: table_end
            })
        );
        let mut not_elf = bytes.clone();
        not_elf[0] = 0;
        assert_eq!(
            NoteSegments::from_head(&not_elf).err(),
            Some(Error::BadMagic)
        );
    }

    /// A table offset whose end does not fit a `usize` is not a head to read further into.
    #[test]
    fn a_table_end_that_overflows_is_refused_apart_from_a_short_head() {
        let mut head = head_with_table(2, 1, 56, 1, 56);
        head[32..40].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
        assert_eq!(
            NoteSegments::from_head(&head).err(),
            Some(Error::ProgramHeadersOffsetOverflow)
        );
    }

    #[test]
    fn an_owner_that_is_a_prefix_is_not_a_match() {
        let bytes = image(&[(4, note(b"Test0", 1, b"x"))]);
        assert_eq!(Elf::parse(&bytes).unwrap().note(b"Test", 1), Ok(None));
    }

    #[test]
    fn the_same_note_twice_is_refused_within_and_across_segments() {
        let mut seg = note(b"Test", 1, b"a");
        seg.extend(note(b"Test", 1, b"b"));
        let bytes = image(&[(4, seg)]);
        // The first note is 12 header bytes, "Test\0" padded to 8, and one descriptor byte
        // padded to 4: the second starts at 24.
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::DuplicateNote { offset: 24 })
        );

        let bytes = image(&[(4, note(b"Test", 1, b"a")), (4, note(b"Test", 1, b"b"))]);
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::DuplicateNote { offset: 0 })
        );
    }

    #[test]
    fn a_descriptor_that_runs_past_its_segment_is_refused() {
        let mut seg = note(b"Test", 1, b"abcd");
        seg[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let bytes = image(&[(4, seg)]);
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::NoteOutOfBounds { offset: 0 })
        );
    }

    #[test]
    fn a_missing_final_pad_is_refused() {
        let mut seg = note(b"Test", 1, b"abc"); // descriptor 3 bytes, padded to 4
        seg.pop();
        let bytes = image(&[(4, seg)]);
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::NoteOutOfBounds { offset: 0 })
        );
    }

    #[test]
    fn a_header_cut_short_is_refused() {
        let mut seg = note(b"Test", 1, b"abcd");
        seg.extend_from_slice(&[0; 8]);
        let bytes = image(&[(4, seg)]);
        // The whole note takes 24 bytes, so the eight that follow are where the cut header starts.
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::NoteOutOfBounds { offset: 24 })
        );
    }

    #[test]
    fn eight_byte_padding_follows_p_align() {
        // `.note.gnu.property`'s padding. With "GNU\0" (namesz 4) the name ends on 16, which is
        // 8-aligned already, so the rule is invisible; a 5-byte owner shows the difference.
        let mut seg = Vec::new();
        seg.extend_from_slice(&5u32.to_le_bytes());
        seg.extend_from_slice(&3u32.to_le_bytes());
        seg.extend_from_slice(&1u32.to_le_bytes());
        seg.extend_from_slice(b"Test\0\0\0\0\0\0\0\0"); // 12 + 5 pads to 24 under 8, to 20 under 4
        seg.extend_from_slice(b"abc\0\0\0\0\0");
        let bytes = image(&[(8, seg.clone())]);
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Ok(Some(&b"abc"[..]))
        );
        assert_eq!(
            listed(&bytes),
            Ok(vec![(b"Test".to_vec(), 1, b"abc".to_vec())])
        );
        // Read with 4-byte padding, the same bytes put the descriptor at 20 and read the padding.
        let bytes = image(&[(4, seg)]);
        assert_ne!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Ok(Some(&b"abc"[..]))
        );
    }

    #[test]
    fn an_alignment_that_is_not_four_or_eight_is_refused() {
        let bytes = image(&[(16, note(b"Test", 1, b"a"))]);
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Err(Error::BadNoteSegmentAlignment { alignment: 16 })
        );
    }

    #[test]
    fn a_note_segment_outside_the_file_is_refused() {
        let ph = 64 + 56;
        let mut bytes = image(&[(4, note(b"Test", 1, b"a"))]);
        let past_the_end = bytes.len() as u64;
        bytes[ph + 8..ph + 16].copy_from_slice(&past_the_end.to_le_bytes());
        assert_eq!(
            Elf::parse(&bytes).err(),
            Some(Error::SegmentOutOfBounds {
                index: 1,
                offset: ph
            })
        );
        let seg = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        assert_eq!(
            seg.range(bytes.len()),
            Err(Error::SegmentOutOfBounds {
                index: 1,
                offset: ph
            })
        );
        bytes[ph + 8..ph + 16].copy_from_slice(&(u64::MAX - 2).to_le_bytes());
        assert_eq!(
            Elf::parse(&bytes).err(),
            Some(Error::SegmentOffsetOverflow {
                index: 1,
                offset: ph
            })
        );
        let seg = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        assert_eq!(
            seg.range(bytes.len()),
            Err(Error::SegmentOffsetOverflow {
                index: 1,
                offset: ph
            })
        );
    }

    /// A note segment keeps its header's three fields, read back through its accessors.
    #[test]
    fn a_note_segment_reads_back_its_header() {
        let bytes = image(&[(8, note(b"Test", 1, b"a"))]);
        let seg = NoteSegments::from_head(&bytes).unwrap().next().unwrap();
        assert_eq!(seg.alignment(), 8);
        assert_eq!(seg.file_size_bytes(), 24);
        assert_eq!(seg.range(bytes.len()).unwrap().len(), 24);
        assert_eq!(seg.offset() as usize + 24, bytes.len());
    }

    #[test]
    fn an_empty_note_segment_has_no_note() {
        let bytes = image(&[(4, Vec::new())]);
        assert_eq!(Elf::parse(&bytes).unwrap().note(b"Test", 1), Ok(None));
    }

    /// A bare ELF header (64 bytes) that claims `phnum` program headers of `phentsize` bytes at
    /// offset 64, followed by `tail` zero bytes. Mutation-survivor triage helper; provisional name.
    fn head_with_table(class: u8, data: u8, phentsize: u16, phnum: u16, tail: usize) -> Vec<u8> {
        let mut v = vec![0u8; 64 + tail];
        v[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        v[4] = class;
        v[5] = data;
        v[32..40].copy_from_slice(&64u64.to_le_bytes());
        v[54..56].copy_from_slice(&phentsize.to_le_bytes());
        v[56..58].copy_from_slice(&phnum.to_le_bytes());
        v
    }

    /// Each of the three identity checks refuses on its own: a head wrong in exactly one of magic,
    /// class or data encoding, with a table that would otherwise fit, is not readable.
    #[test]
    fn each_identity_byte_is_checked_on_its_own() {
        assert!(NoteSegments::from_head(&head_with_table(2, 1, 56, 1, 56)).is_ok());
        assert_eq!(
            NoteSegments::from_head(&head_with_table(1, 1, 56, 1, 56)).err(),
            Some(Error::Not64Bit),
            "32-bit class"
        );
        assert_eq!(
            NoteSegments::from_head(&head_with_table(2, 2, 56, 1, 56)).err(),
            Some(Error::NotLittleEndian),
            "big-endian data"
        );
        let mut bad_magic = head_with_table(2, 1, 56, 1, 56);
        bad_magic[3] = b'G';
        assert_eq!(
            NoteSegments::from_head(&bad_magic).err(),
            Some(Error::BadMagic)
        );
    }

    /// The header is 64 bytes: 64 is enough for an empty table, every shorter prefix is refused
    /// without reading past its end.
    #[test]
    fn a_head_is_readable_from_exactly_one_header_long() {
        let full = head_with_table(2, 1, 56, 0, 0);
        assert_eq!(NoteSegments::from_head(&full).unwrap().count(), 0);
        for cut in 0..64 {
            assert_eq!(
                NoteSegments::from_head(&full[..cut]).err(),
                Some(Error::TooSmall),
                "{cut} bytes"
            );
        }
    }

    /// Entry size 56 is the least that holds a program header; 55 is refused even when the table
    /// would fit, and a larger entry size is fine.
    #[test]
    fn a_program_header_entry_smaller_than_a_header_is_refused() {
        assert_eq!(
            NoteSegments::from_head(&head_with_table(2, 1, 55, 1, 200)).err(),
            Some(Error::ProgramHeaderEntryTooSmall {
                entry_size_bytes: 55
            })
        );
        assert!(NoteSegments::from_head(&head_with_table(2, 1, 56, 1, 200)).is_ok());
        assert!(NoteSegments::from_head(&head_with_table(2, 1, 64, 1, 200)).is_ok());
    }

    /// 64 entries is the most read; 65 is refused even when the head is long enough to hold them.
    #[test]
    fn at_most_sixty_four_program_headers_are_read() {
        assert_eq!(
            NoteSegments::from_head(&head_with_table(2, 1, 56, 64, 64 * 56))
                .unwrap()
                .count(),
            0,
            "64 all-zero entries are none of them PT_NOTE"
        );
        assert_eq!(
            NoteSegments::from_head(&head_with_table(2, 1, 56, 65, 65 * 56)).err(),
            Some(Error::TooManyProgramHeaders { count: 65 })
        );
    }

    /// A note with no name and no descriptor is exactly its 12-byte header, and a segment holding
    /// just that is whole, not past the segment's end.
    #[test]
    fn a_bare_note_header_filling_the_segment_is_not_out_of_bounds() {
        assert!(note_extent(12, 0, 0, 0, 4).is_ok());
        assert_eq!(
            note_extent(11, 0, 0, 0, 4),
            Err(Error::NoteOutOfBounds { offset: 0 }),
            "one byte short of the header"
        );
        let bytes = image(&[(4, vec![0u8; 12])]);
        assert_eq!(Elf::parse(&bytes).unwrap().note(b"Test", 1), Ok(None));
    }

    #[test]
    fn an_empty_descriptor_is_found_and_empty() {
        let bytes = image(&[(4, note(b"Test", 1, b""))]);
        assert_eq!(
            Elf::parse(&bytes).unwrap().note(b"Test", 1),
            Ok(Some(&b""[..]))
        );
    }
}
