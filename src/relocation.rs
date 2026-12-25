//! **A static position-independent executable's relocations**: the two kinds it may carry, the
//! list an [`Elf`] yields, and the dynamic-section parsing and arithmetic the parse checks before
//! it hands the list back.

use crate::parse::u64le;
use crate::segment::{EXECUTABLE, WRITABLE};
use crate::{
    Elf, Error, MACHINE_AARCH64, MACHINE_RISCV64, MACHINE_X86_64, MAXIMUM_PROGRAM_HEADERS,
    PageBytes,
};

/// `DT_NULL`: the dynamic section ends here.
const DT_NULL: i64 = 0;
/// `DT_NEEDED`: a needed library's string-table offset.
const DT_NEEDED: i64 = 1;
/// `DT_PLTRELSZ`: the procedure-linkage relocation table's size.
const DT_PLTRELSZ: i64 = 2;
/// `DT_RELA`: the relocation table's address.
const DT_RELA: i64 = 7;
/// `DT_RELASZ`: the relocation table's size.
const DT_RELASZ: i64 = 8;
/// `DT_RELAENT`: the relocation entry's size.
const DT_RELAENT: i64 = 9;
/// `DT_PLTREL`: the procedure-linkage table's relocation format.
const DT_PLTREL: i64 = 20;
/// `DT_JMPREL`: the procedure-linkage relocation table's address.
const DT_JMPREL: i64 = 23;
/// `DT_FLAGS_1`: the dynamic flags word, which carries `DF_1_PIE`.
const DT_FLAGS_1: i64 = 0x6fff_fffb;
/// `DF_1_PIE`: the file is a position-independent executable.
const DF_1_PIE: u64 = 0x0800_0000;
/// `DT_RELA` as `DT_PLTREL` names it.
const DT_RELA_FORMAT: u64 = 7;
/// The size of an `Elf64_Rela` entry.
const RELA_SIZE_BYTES: u64 = 24;
/// The size of a dynamic entry.
pub(crate) const DYNAMIC_ENTRY_SIZE_BYTES: usize = 16;

/// Every dynamic tag that names a relocation table in a format the crate does not read. Ignoring
/// one would hide relocations behind an empty list.
const UNSUPPORTED_DYNAMIC_TAGS: [i64; 14] = [
    17,          // DT_REL
    18,          // DT_RELSZ
    19,          // DT_RELENT
    35,          // DT_RELRSZ
    36,          // DT_RELR
    37,          // DT_RELRENT
    0x4000_0026, // DT_CREL
    0x6000_000f, // DT_ANDROID_REL
    0x6000_0010, // DT_ANDROID_RELSZ
    0x6000_0011, // DT_ANDROID_RELA
    0x6000_0012, // DT_ANDROID_RELASZ
    0x6fff_e000, // DT_ANDROID_RELR
    0x6fff_e001, // DT_ANDROID_RELRSZ
    0x6fff_e003, // DT_ANDROID_RELRENT
];

/// The three dynamic tags the `AArch64` processor range names, which mean other things on every
/// other machine.
const UNSUPPORTED_AARCH64_DYNAMIC_TAGS: [i64; 3] = [
    0x7000_0011, // DT_AARCH64_AUTH_RELRSZ
    0x7000_0012, // DT_AARCH64_AUTH_RELR
    0x7000_0013, // DT_AARCH64_AUTH_RELRENT
];

/// What a relocation carries.
///
/// Name: provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RelocationKind {
    /// ELF `RELATIVE`. Aliases: `RELATIVE`, `R_X86_64_RELATIVE`, `R_AARCH64_RELATIVE`,
    /// `R_RISCV_RELATIVE`.
    ///
    /// Name: provisional.
    #[doc(alias = "RELATIVE")]
    #[doc(alias = "R_X86_64_RELATIVE")]
    #[doc(alias = "R_AARCH64_RELATIVE")]
    #[doc(alias = "R_RISCV_RELATIVE")]
    Relative,
    /// ELF `IRELATIVE`. Aliases: `IRELATIVE`, `R_X86_64_IRELATIVE`, `R_AARCH64_IRELATIVE`,
    /// `R_RISCV_IRELATIVE`.
    ///
    /// Name: provisional.
    #[doc(alias = "IRELATIVE")]
    #[doc(alias = "R_X86_64_IRELATIVE")]
    #[doc(alias = "R_AARCH64_IRELATIVE")]
    #[doc(alias = "R_RISCV_IRELATIVE")]
    IndirectRelative,
}

/// One relocation, with the base address already added to both addresses.
///
/// The two arms expose only their own number: a `RELATIVE` entry gives a value to write, an
/// `IRELATIVE` entry gives a resolver to call. No expression can read one as the other.
///
/// Name: provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Relocation {
    /// A `RELATIVE` entry: write [`RelativeRelocation::value`] at
    /// [`RelativeRelocation::virtual_address`].
    ///
    /// Name: provisional.
    Relative(RelativeRelocation),
    /// An `IRELATIVE` entry: call [`IndirectRelativeRelocation::resolver_address`] and write the
    /// result at [`IndirectRelativeRelocation::virtual_address`].
    ///
    /// Name: provisional.
    IndirectRelative(IndirectRelativeRelocation),
}

impl Relocation {
    /// Which kind this relocation is.
    ///
    /// Name: provisional.
    #[must_use]
    pub fn kind(&self) -> RelocationKind {
        match *self {
            Relocation::Relative(_) => RelocationKind::Relative,
            Relocation::IndirectRelative(_) => RelocationKind::IndirectRelative,
        }
    }

    /// `base_address + r_offset`: the address the caller writes at, whichever arm this is. The
    /// address might not be a multiple of 8: write through it with `core::ptr::write_unaligned`.
    ///
    /// Name: provisional.
    #[doc(alias = "r_offset")]
    #[must_use]
    pub fn virtual_address(&self) -> u64 {
        match *self {
            Relocation::Relative(relocation) => relocation.virtual_address(),
            Relocation::IndirectRelative(relocation) => relocation.virtual_address(),
        }
    }
}

/// A `RELATIVE` relocation. Fields are private.
///
/// Name: provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelativeRelocation {
    virtual_address: u64,
    value: u64,
}

impl RelativeRelocation {
    /// `base_address + r_offset`, the address the caller writes [`value`](Self::value) to. The
    /// parse checked that the eight bytes at `r_offset` lie inside a writable loadable segment.
    /// The address might not be a multiple of 8: write through it with
    /// `core::ptr::write_unaligned`.
    ///
    /// Name: provisional.
    #[doc(alias = "r_offset")]
    #[must_use]
    pub const fn virtual_address(&self) -> u64 {
        self.virtual_address
    }

    /// `base_address + r_addend`, the number the caller writes. The parse does not check that this
    /// number is a valid address.
    ///
    /// Name: provisional.
    #[doc(alias = "r_addend")]
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.value
    }
}

/// An `IRELATIVE` relocation. Fields are private.
///
/// Name: provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndirectRelativeRelocation {
    virtual_address: u64,
    resolver_address: u64,
}

impl IndirectRelativeRelocation {
    /// `base_address + r_offset`, the address the caller writes the resolver's result to. The parse
    /// checked that the eight bytes at `r_offset` lie inside a writable loadable segment. The
    /// address might not be a multiple of 8: write through it with `core::ptr::write_unaligned`.
    ///
    /// Name: provisional.
    #[doc(alias = "r_offset")]
    #[must_use]
    pub const fn virtual_address(&self) -> u64 {
        self.virtual_address
    }

    /// `base_address + r_addend`, the address of the resolver function to call. The parse checked
    /// that `r_addend` lies inside the file bytes of an executable loadable segment.
    ///
    /// Name: provisional.
    #[doc(alias = "r_addend")]
    #[must_use]
    pub const fn resolver_address(&self) -> u64 {
        self.resolver_address
    }
}

/// The relocations of an [`Elf`], in file order: what [`Elf::relocations`] returns.
///
/// It borrows the file alone, not the [`Elf`] that made it, so it can sit in a struct field. It
/// yields the `DT_RELA` table's entries first, in file order, then the `DT_JMPREL` table's.
///
/// Apply every `Relative` entry before calling any resolver: the file order does not promise
/// that.
///
/// Name: provisional.
#[derive(Clone)]
#[must_use = "iterators do nothing unless used"]
pub struct Relocations<'a> {
    bytes: &'a [u8],
    tables: [RelocationTable; 2],
    base_address: u64,
    machine: u16,
    table: usize,
    entry: usize,
    entries: usize,
    yielded: usize,
}

impl core::fmt::Debug for Relocations<'_> {
    /// Prints how far the walk has come, never the file's bytes.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Relocations")
            .field("entries", &self.entries)
            .field("next", &self.yielded)
            .finish()
    }
}

impl Iterator for Relocations<'_> {
    type Item = Relocation;

    fn next(&mut self) -> Option<Relocation> {
        while self.table < self.tables.len() {
            let table = self.tables[self.table];
            if self.entry >= table.count {
                self.table += 1;
                self.entry = 0;
                continue;
            }
            let offset = table
                .start
                .checked_add(self.entry.checked_mul(RELA_SIZE_BYTES as usize)?)?;
            self.entry += 1;
            self.yielded += 1;
            return decode_relocation(self.bytes, offset, self.machine, self.base_address);
        }
        None
    }
}

/// `r_offset`, `r_info` and `r_addend` of the `Elf64_Rela` entry at `offset`, as a [`Relocation`].
fn decode_relocation(
    bytes: &[u8],
    offset: usize,
    machine: u16,
    base_address: u64,
) -> Option<Relocation> {
    let r_offset = u64le(bytes, offset);
    let r_info = u64le(bytes, offset + 8);
    let addend = i64::from_le_bytes([
        bytes[offset + 16],
        bytes[offset + 17],
        bytes[offset + 18],
        bytes[offset + 19],
        bytes[offset + 20],
        bytes[offset + 21],
        bytes[offset + 22],
        bytes[offset + 23],
    ]);
    let virtual_address = rebased_virtual_address(base_address, r_offset)?;
    let number = rebased_relocation_number(base_address, addend)?;
    match relocation_kind(machine, r_info as u32)? {
        RelocationKind::Relative => Some(Relocation::Relative(RelativeRelocation {
            virtual_address,
            value: number,
        })),
        RelocationKind::IndirectRelative => {
            Some(Relocation::IndirectRelative(IndirectRelativeRelocation {
                virtual_address,
                resolver_address: number,
            }))
        }
    }
}

/// One validated relocation table: where its first entry starts in the file, and how many it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelocationTable {
    start: usize,
    count: usize,
}

impl RelocationTable {
    /// A table of no entries.
    pub(crate) const EMPTY: RelocationTable = RelocationTable { start: 0, count: 0 };
}

/// The two tables a parsed file carries, with the base address and machine the entries are read
/// against. An `ET_EXEC` parse carries no table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelocationTables {
    pub(crate) base_address: u64,
    pub(crate) machine: u16,
    pub(crate) tables: [RelocationTable; 2],
}

impl RelocationTables {
    /// No table, as an `ET_EXEC` parse has.
    pub(crate) const EMPTY: RelocationTables = RelocationTables {
        base_address: 0,
        machine: 0,
        tables: [RelocationTable::EMPTY; 2],
    };

    /// This file's tables, read by an [`Elf`] that has `base_address` and `machine`.
    pub(crate) const fn new(base_address: u64, machine: u16) -> Self {
        RelocationTables {
            base_address,
            machine,
            tables: [RelocationTable::EMPTY; 2],
        }
    }

    /// The iterator over the entries of both tables.
    pub(crate) fn iterator<'a>(self, bytes: &'a [u8]) -> Relocations<'a> {
        let mut entries = 0usize;
        for table in self.tables {
            entries += table.count;
        }
        Relocations {
            bytes,
            tables: self.tables,
            base_address: self.base_address,
            machine: self.machine,
            table: 0,
            entry: 0,
            entries,
            yielded: 0,
        }
    }
}

/// A `PT_LOAD` header as the relocation checks read it: raw, link-time fields.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LoadView {
    pub(crate) flags: u32,
    pub(crate) offset: u64,
    pub(crate) virtual_address: u64,
    pub(crate) file_size_bytes: u64,
    pub(crate) memory_size_bytes: u64,
}

/// The one `PT_DYNAMIC` header a position-independent file may carry, with its file range.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DynamicSection {
    pub(crate) index: usize,
    pub(crate) header_offset: usize,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

/// Parse a dynamic section and both relocation tables, and validate every entry, so
/// [`Relocations::next`] never meets an unchecked addition.
///
/// `loads` is every `PT_LOAD` header the parse passed, in table order, and `head` is the whole
/// file the dynamic section's `p_offset` names.
pub(crate) fn parse_dynamic_section(
    head: &[u8],
    dynamic: DynamicSection,
    loads: &[LoadView; MAXIMUM_PROGRAM_HEADERS],
    load_count: usize,
    base_address: u64,
    machine: u16,
) -> Result<RelocationTables, Error> {
    let loads = &loads[..load_count];
    let mut tables = RelocationTables::new(base_address, machine);
    let mut rela: Option<(u64, usize)> = None;
    let mut relasz: Option<(u64, usize)> = None;
    let mut jmprel: Option<(u64, usize)> = None;
    let mut pltrelsz: Option<(u64, usize)> = None;
    let mut flags_1: Option<u64> = None;

    let mut offset = dynamic.start;
    let mut terminated = false;
    while dynamic.end.saturating_sub(offset) >= DYNAMIC_ENTRY_SIZE_BYTES {
        let tag = i64::from_le_bytes([
            head[offset],
            head[offset + 1],
            head[offset + 2],
            head[offset + 3],
            head[offset + 4],
            head[offset + 5],
            head[offset + 6],
            head[offset + 7],
        ]);
        let value = u64le(head, offset + 8);
        let entry_index = (offset - dynamic.start) / DYNAMIC_ENTRY_SIZE_BYTES;
        match tag {
            DT_NULL => {
                terminated = true;
                break;
            }
            DT_NEEDED => {
                return Err(Error::NeedsLibrary {
                    index: entry_index,
                    offset,
                });
            }
            DT_PLTREL if value != DT_RELA_FORMAT => {
                return Err(Error::UnsupportedRelocationFormat { value, offset });
            }
            DT_RELAENT if value != RELA_SIZE_BYTES => {
                return Err(Error::BadRelocationEntrySize {
                    entry_size_bytes: value,
                    offset,
                });
            }
            DT_RELA => rela = Some((value, offset)),
            DT_RELASZ => relasz = Some((value, offset)),
            DT_JMPREL => jmprel = Some((value, offset)),
            DT_PLTRELSZ => pltrelsz = Some((value, offset)),
            DT_FLAGS_1 => flags_1 = Some(value),
            _ if is_unsupported_dynamic_tag(tag, machine) => {
                return Err(Error::UnsupportedDynamicEntry { tag, offset });
            }
            _ => {}
        }
        offset += DYNAMIC_ENTRY_SIZE_BYTES;
    }
    if !terminated {
        return Err(Error::UnterminatedDynamicSegment {
            index: dynamic.index,
            offset: dynamic.header_offset,
        });
    }
    if flags_1.is_none_or(|flags_1| flags_1 & DF_1_PIE == 0) {
        return Err(Error::MissingPositionIndependentFlag {
            index: dynamic.index,
            offset: dynamic.header_offset,
        });
    }

    tables.tables[0] = relocation_table(rela, relasz, loads)?;
    tables.tables[1] = relocation_table(jmprel, pltrelsz, loads)?;
    for table in tables.tables {
        validate_relocation_entries(head, table, loads, base_address, machine)?;
    }
    Ok(tables)
}

/// Whether `tag` names a relocation table the crate does not read: the list every machine carries,
/// and, on `MACHINE_AARCH64` alone, the three the processor range names.
pub(crate) fn is_unsupported_dynamic_tag(tag: i64, machine: u16) -> bool {
    UNSUPPORTED_DYNAMIC_TAGS.contains(&tag)
        || (machine == MACHINE_AARCH64 && UNSUPPORTED_AARCH64_DYNAMIC_TAGS.contains(&tag))
}

/// One table's validated file span, from its address and size dynamic entries.
fn relocation_table(
    table_virtual_address_entry: Option<(u64, usize)>,
    size: Option<(u64, usize)>,
    loads: &[LoadView],
) -> Result<RelocationTable, Error> {
    let (table_virtual_address, table_entry_offset, size_value, size_offset) =
        match (table_virtual_address_entry, size) {
            (
                Some((table_virtual_address, table_entry_offset)),
                Some((size_value, size_offset)),
            ) => (
                table_virtual_address,
                table_entry_offset,
                size_value,
                size_offset,
            ),
            (Some((_, table_entry_offset)), None) => {
                return Err(Error::RelocationTableOutOfBounds {
                    offset: table_entry_offset,
                });
            }
            (None, Some((size_value, size_offset))) => {
                if size_value == 0 {
                    return Ok(RelocationTable::EMPTY);
                }
                if size_value % RELA_SIZE_BYTES != 0 {
                    return Err(Error::BadRelocationTableSize {
                        size_bytes: size_value,
                        offset: size_offset,
                    });
                }
                return Err(Error::RelocationTableOutOfBounds {
                    offset: size_offset,
                });
            }
            (None, None) => return Ok(RelocationTable::EMPTY),
        };
    if size_value == 0 {
        return Ok(RelocationTable::EMPTY);
    }
    if size_value % RELA_SIZE_BYTES != 0 {
        return Err(Error::BadRelocationTableSize {
            size_bytes: size_value,
            offset: size_offset,
        });
    }
    let table_end = relocation_table_end(table_virtual_address, size_value).ok_or(
        Error::RelocationTableOffsetOverflow {
            offset: table_entry_offset,
        },
    )?;

    for load in loads {
        let Some(segment_file_size) = u64_to_usize(load.file_size_bytes) else {
            continue;
        };
        let Some(segment_file_start) = u64_to_usize(load.offset) else {
            continue;
        };
        let Some(segment_file_end) = segment_file_start.checked_add(segment_file_size) else {
            continue;
        };
        let Some((start, _end)) = relocation_table_file_range(
            table_virtual_address,
            table_end,
            load.virtual_address,
            load.file_size_bytes,
            segment_file_start,
            segment_file_end,
        ) else {
            continue;
        };
        let count = usize::try_from(size_value / RELA_SIZE_BYTES).unwrap_or(usize::MAX);
        return Ok(RelocationTable { start, count });
    }
    Err(Error::RelocationTableOutOfBounds {
        offset: table_entry_offset,
    })
}

/// `value` as a `usize`, or `None` when the target cannot hold it.
fn u64_to_usize(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}

/// Validate every entry of `table`, in file order, with the checks the parse promises.
fn validate_relocation_entries(
    head: &[u8],
    table: RelocationTable,
    loads: &[LoadView],
    base_address: u64,
    machine: u16,
) -> Result<(), Error> {
    for entry in 0..table.count {
        let Some(offset) = entry
            .checked_mul(RELA_SIZE_BYTES as usize)
            .and_then(|delta| table.start.checked_add(delta))
        else {
            return Err(Error::RelocationTableOutOfBounds {
                offset: table.start,
            });
        };
        let r_offset = u64le(head, offset);
        let r_info = u64le(head, offset + 8);
        let addend = i64::from_le_bytes([
            head[offset + 16],
            head[offset + 17],
            head[offset + 18],
            head[offset + 19],
            head[offset + 20],
            head[offset + 21],
            head[offset + 22],
            head[offset + 23],
        ]);
        let kind = r_info as u32;
        let symbol_index = (r_info >> 32) as u32;

        let Some(relocation_kind) = relocation_kind(machine, kind) else {
            return Err(Error::UnsupportedRelocation { kind, offset });
        };
        if symbol_index != 0 {
            return Err(Error::RelocationWithSymbol {
                offset,
                symbol_index,
            });
        }
        if rebased_virtual_address(base_address, r_offset).is_none()
            || rebased_relocation_number(base_address, addend).is_none()
        {
            return Err(Error::RelocationVirtualAddressOverflow { offset });
        }
        let target_ok = loads.iter().any(|load| {
            load.flags & WRITABLE != 0
                && relocation_target_is_inside(
                    r_offset,
                    load.virtual_address,
                    load.memory_size_bytes,
                )
        });
        if !target_ok {
            return Err(Error::RelocationTargetOutOfBounds { offset });
        }
        if relocation_kind == RelocationKind::IndirectRelative {
            let resolver = u64::try_from(addend).ok();
            let resolver_ok = resolver.is_some_and(|resolver| {
                loads.iter().any(|load| {
                    load.flags & EXECUTABLE != 0
                        && resolver_is_inside(resolver, load.virtual_address, load.file_size_bytes)
                })
            });
            if !resolver_ok {
                return Err(Error::RelocationResolverNotExecutable { offset });
            }
        }
    }
    Ok(())
}

/// The machine's relocation type for `kind`, or `None` when the crate does not read it.
pub(crate) fn relocation_kind(machine: u16, kind: u32) -> Option<RelocationKind> {
    match (machine, kind) {
        (MACHINE_X86_64, 8) | (MACHINE_AARCH64, 1027) | (MACHINE_RISCV64, 3) => {
            Some(RelocationKind::Relative)
        }
        (MACHINE_X86_64, 37) | (MACHINE_AARCH64, 1032) | (MACHINE_RISCV64, 58) => {
            Some(RelocationKind::IndirectRelative)
        }
        _ => None,
    }
}

/// Whether the resolver's virtual address lies in the half-open range
/// `[start, start + size_bytes)`. A `size_bytes` that overflows the sum holds nothing.
pub(crate) fn resolver_is_inside(
    resolver_virtual_address: u64,
    start: u64,
    size_bytes: u64,
) -> bool {
    resolver_virtual_address >= start
        && start
            .checked_add(size_bytes)
            .is_some_and(|end| resolver_virtual_address < end)
}

/// `base_address + offset`, or `None` when that overflows. Loopless so the proofs reach it.
pub(crate) fn rebased_virtual_address(base_address: u64, offset: u64) -> Option<u64> {
    base_address.checked_add(offset)
}

/// `rebased_virtual_address` for a segment's address, then that plus its memory size: the rebased
/// segment's start and end, or `None` when either addition overflows.
pub(crate) fn rebased_segment_range(
    base_address: u64,
    virtual_address: u64,
    memory_size_bytes: u64,
) -> Option<(u64, u64)> {
    let start = rebased_virtual_address(base_address, virtual_address)?;
    let end = start.checked_add(memory_size_bytes)?;
    Some((start, end))
}

/// `base_address` plus a signed relocation addend, or `None` when the sum lies outside
/// `0..=u64::MAX`. Loopless so the proofs reach it.
pub(crate) fn rebased_relocation_number(base_address: u64, addend: i64) -> Option<u64> {
    if addend >= 0 {
        base_address.checked_add(addend as u64)
    } else {
        base_address.checked_sub(addend.unsigned_abs())
    }
}

/// The refusal of a base address that does not meet the page size or a loadable segment's
/// alignment, as the alignment it missed. Loopless so the proofs reach it.
pub(crate) fn base_alignment_refusal(
    base_address: u64,
    page_bytes: PageBytes,
    load_alignment: u64,
) -> Option<u64> {
    if base_address % page_bytes.get() != 0 {
        Some(page_bytes.get())
    } else if load_alignment > 1 && base_address % load_alignment != 0 {
        Some(load_alignment)
    } else {
        None
    }
}

/// `table_virtual_address + size`, or `None` when that overflows.
pub(crate) fn relocation_table_end(table_virtual_address: u64, size: u64) -> Option<u64> {
    table_virtual_address.checked_add(size)
}

/// Where a table's `[table_virtual_address, table_end)` lies in a segment's file bytes, as
/// `(start, end)`, or `None` when it does not lie inside them.
///
/// The segment is named by its raw `p_vaddr`, `p_filesz` and its file range. Loopless so the
/// proofs reach it.
pub(crate) fn relocation_table_file_range(
    table_virtual_address: u64,
    table_end: u64,
    segment_virtual_address: u64,
    segment_file_size: u64,
    segment_file_start: usize,
    segment_file_end: usize,
) -> Option<(usize, usize)> {
    let table_size = table_end.checked_sub(table_virtual_address)?;
    if table_virtual_address < segment_virtual_address {
        return None;
    }
    let segment_virtual_end = segment_virtual_address.checked_add(segment_file_size)?;
    if table_end > segment_virtual_end {
        return None;
    }
    let delta = usize::try_from(table_virtual_address - segment_virtual_address).ok()?;
    let start = segment_file_start.checked_add(delta)?;
    let end = start.checked_add(usize::try_from(table_size).ok()?)?;
    if end > segment_file_end {
        return None;
    }
    Some((start, end))
}

/// Whether the eight bytes a relocation writes at `r_offset` lie inside
/// `[segment_virtual_address, segment_virtual_address + memory_size_bytes)`. Both sums are taken
/// in `u128`, so no input wraps. Loopless so the proofs reach it.
pub(crate) fn relocation_target_is_inside(
    r_offset: u64,
    segment_virtual_address: u64,
    memory_size_bytes: u64,
) -> bool {
    r_offset >= segment_virtual_address
        && u128::from(r_offset) + 8
            <= u128::from(segment_virtual_address) + u128::from(memory_size_bytes)
}

impl<'a> Elf<'a> {
    /// The relocations of a static position-independent executable, in file order: the `DT_RELA`
    /// table's entries, then the `DT_JMPREL` table's.
    ///
    /// Empty for a file [`Elf::parse`], [`Elf::parse_for_machine`] or [`Elf::parse_with`]
    /// accepted, because those parse an `ET_EXEC` with no dynamic section. The dynamic section is
    /// read at its `p_offset`, not at its `p_vaddr`.
    ///
    /// A [`Relocation::Relative`] entry says to write its [`value`](RelativeRelocation::value) at
    /// its [`virtual_address`](RelativeRelocation::virtual_address); a
    /// [`Relocation::IndirectRelative`] entry says to call its
    /// [`resolver_address`](IndirectRelativeRelocation::resolver_address) and write the result
    /// there. The crate applies neither: it does not call an `IRELATIVE` resolver or apply any
    /// relocation. Who relocates depends on the file: `gcc -static-pie` and Rust for
    /// `x86_64-unknown-linux-musl` (or `x86_64-unknown-linux-gnu` with `crt-static`) carry their
    /// own startup code and a loader leaves the entries alone, while Rust's
    /// `x86_64-unknown-none` output leaves them to the loader.
    ///
    /// A `PT_DYNAMIC` header without `DF_1_PIE` in `DT_FLAGS_1`, as a shared object has, is refused as
    /// [`Error::MissingPositionIndependentFlag`], unless an earlier check such as
    /// [`Error::NeedsLibrary`] refuses the file first. A file with no `PT_DYNAMIC` header is accepted
    /// when its `e_entry` lies in an executable segment; the caller must know it is a program.
    ///
    /// Apply every `Relative` entry before calling any `IndirectRelative` resolver: the table's
    /// file order does not promise that. When `DT_RELA`, `DT_RELASZ`, `DT_JMPREL`, `DT_PLTRELSZ` or
    /// `DT_FLAGS_1` repeats, its last value counts; every `DT_RELAENT` and `DT_PLTREL` must hold the
    /// supported value.
    ///
    /// Name: provisional.
    pub fn relocations(&self) -> Relocations<'a> {
        self.relocation_tables.iterator(self.bytes)
    }
}
