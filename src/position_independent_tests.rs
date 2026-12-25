//! Forged-file tests of the position-independent parse: every new refusal with its exact fields,
//! both relocation tables and their order, every machine's relocation numbers, the alignment
//! rule, and the rebased segment, entry and relocation arithmetic.

use super::*;
use crate::forge::Builder;
extern crate std;
use std::vec::Vec;

/// The base every test parses at: a multiple of 64 KiB and 2 MiB, so no forged `p_align` on the
/// usual segments refuses it.
const BASE: u64 = 0x4000_0000;
const CODE_VADDR: u64 = 0x40_0000;
const DATA_VADDR: u64 = 0x41_0000;
const CODE_BYTES: [u8; 16] = [0xaa; 16];
const PAGE: PageBytes = PageBytes::FOUR_KIBIBYTES;
const PT_DYNAMIC_TYPE: u32 = 2;
const PT_INTERP_TYPE: u32 = 3;

/// A dynamic entry: `(tag, value)`.
type DynamicEntry = (i64, u64);
/// A relocation: `(r_offset, kind, symbol_index, r_addend)`.
type RelaEntry = (u64, u32, u32, i64);

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_PLTRELSZ: i64 = 2;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;

const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_IRELATIVE: u32 = 37;
const R_X86_64_NONE: u32 = 0;
const R_AARCH64_RELATIVE: u32 = 1027;

fn dynamic_section(entries: &[DynamicEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, value) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&DT_NULL.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out
}

fn unterminated_dynamic_section(entries: &[DynamicEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (tag, value) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

fn rela_table(entries: &[RelaEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for (r_offset, kind, symbol_index, r_addend) in entries {
        out.extend_from_slice(&r_offset.to_le_bytes());
        let r_info = u64::from(*kind) | (u64::from(*symbol_index) << 32);
        out.extend_from_slice(&r_info.to_le_bytes());
        out.extend_from_slice(&r_addend.to_le_bytes());
    }
    out
}

/// An `ET_DYN` file for `machine`: executable code at [`CODE_VADDR`], a writable segment holding
/// `table` at [`DATA_VADDR`], and one dynamic section.
fn pie_for(machine: u16, table: &[u8], dynamic: &[u8]) -> Vec<u8> {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = machine;
    builder.entry = CODE_VADDR;
    builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .seg(
            READABLE | WRITABLE,
            DATA_VADDR,
            table,
            (table.len().max(1)) as u64,
        )
        .other_header(PT_DYNAMIC_TYPE, dynamic)
        .build()
}

/// The usual file, for `x86_64`, with a dynamic section and a table at [`DATA_VADDR`].
fn pie(table: &[u8], entries: &[DynamicEntry]) -> Vec<u8> {
    let mut entries = entries.to_vec();
    entries.push((DT_FLAGS_1, DF_1_PIE));
    pie_for(MACHINE_X86_64, table, &dynamic_section(&entries))
}

/// A file with no `PT_DYNAMIC` at all.
fn pie_without_dynamic() -> Vec<u8> {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .build()
}

fn parse_pie(bytes: &[u8]) -> Result<Elf<'_>, Error> {
    Elf::parse_position_independent_for_machine(bytes, MACHINE_X86_64, BASE)
}

fn parse_pie_at(bytes: &[u8], base_address: u64) -> Result<Elf<'_>, Error> {
    Elf::parse_position_independent_for_machine(bytes, MACHINE_X86_64, base_address)
}

/// The file offset of the `index`th program header's `p_offset`, which the builder wrote.
fn segment_file_offset(bytes: &[u8], index: usize) -> usize {
    let phoff = usize::try_from(u64le(bytes, 32)).unwrap();
    let phentsize = usize::from(u16le(bytes, 54));
    let ph = phoff + index * phentsize;
    usize::try_from(u64le(bytes, ph + 8)).unwrap()
}

fn program_header_offset_of(bytes: &[u8], index: usize) -> usize {
    let phoff = usize::try_from(u64le(bytes, 32)).unwrap();
    let phentsize = usize::from(u16le(bytes, 54));
    phoff + index * phentsize
}

/// A file whose only relocation is one `RELATIVE` entry, for the usual `x86_64` machine.
fn one_relative() -> Vec<u8> {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0x1234)]);
    pie(
        &table,
        &[(DT_RELA, DATA_VADDR), (DT_RELASZ, table.len() as u64)],
    )
}

#[test]
fn a_relative_entry_gives_the_rebased_value_and_virtual_address() {
    let bytes = one_relative();
    let elf = parse_pie(&bytes).expect("a static PIE parses");
    let entries: Vec<_> = elf.relocations().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind(), RelocationKind::Relative);
    assert_eq!(entries[0].virtual_address(), BASE + DATA_VADDR);
    match entries[0] {
        Relocation::Relative(relocation) => {
            assert_eq!(relocation.virtual_address(), BASE + DATA_VADDR);
            assert_eq!(relocation.value(), BASE + 0x1234);
        }
        Relocation::IndirectRelative(_) => panic!("a RELATIVE entry is not IRELATIVE"),
    }
}

#[test]
fn an_indirect_relative_entry_gives_the_resolver_virtual_address() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_IRELATIVE, 0, CODE_VADDR as i64)]);
    let bytes = pie(
        &table,
        &[(DT_RELA, DATA_VADDR), (DT_RELASZ, table.len() as u64)],
    );
    let elf = parse_pie(&bytes).expect("an IRELATIVE entry with an executable resolver parses");
    let entries: Vec<_> = elf.relocations().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind(), RelocationKind::IndirectRelative);
    match entries[0] {
        Relocation::IndirectRelative(relocation) => {
            assert_eq!(relocation.virtual_address(), BASE + DATA_VADDR);
            assert_eq!(relocation.resolver_address(), BASE + CODE_VADDR);
        }
        Relocation::Relative(_) => panic!("an IRELATIVE entry is not RELATIVE"),
    }
}

#[test]
fn the_rela_table_is_yielded_before_the_jmprel_table() {
    let first = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 1)]);
    let jmprel_table = rela_table(&[(DATA_VADDR + 24, R_X86_64_RELATIVE, 0, 2)]);
    let mut table = first.clone();
    table.extend_from_slice(&jmprel_table);
    let bytes = pie(
        &table,
        &[
            (DT_RELA, DATA_VADDR),
            (DT_RELASZ, first.len() as u64),
            (DT_JMPREL, DATA_VADDR + first.len() as u64),
            (DT_PLTRELSZ, jmprel_table.len() as u64),
            (DT_PLTREL, 7),
        ],
    );
    let elf = parse_pie(&bytes).expect("both tables parse");
    let values: Vec<u64> = elf
        .relocations()
        .map(|relocation| match relocation {
            Relocation::Relative(relative) => relative.value(),
            Relocation::IndirectRelative(_) => 0,
        })
        .collect();
    assert_eq!(values, [BASE + 1, BASE + 2]);
}

#[test]
fn a_negative_addend_that_stays_in_range_is_the_exact_signed_sum() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, -0x40_0000)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    let elf = parse_pie(&bytes).expect("a negative addend in range parses");
    let relocation = elf.relocations().next().expect("one entry");
    match relocation {
        Relocation::Relative(relative) => assert_eq!(relative.value(), BASE - 0x40_0000),
        Relocation::IndirectRelative(_) => panic!("a RELATIVE entry"),
    }
}

#[test]
fn a_negative_addend_below_zero_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, -0x5000)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie_at(&bytes, 0x4000).err(),
        Some(Error::RelocationVirtualAddressOverflow {
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn the_base_plus_a_relocation_virtual_address_overflowing_is_refused() {
    let table = rela_table(&[(u64::MAX - 1, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie_at(&bytes, 0x1000).err(),
        Some(Error::RelocationVirtualAddressOverflow {
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn every_machines_relocation_numbers_are_read() {
    let cases = [
        (MACHINE_X86_64, R_X86_64_RELATIVE, R_X86_64_IRELATIVE),
        (MACHINE_AARCH64, 1027, 1032),
        (MACHINE_RISCV64, 3, 58),
    ];
    for (machine, relative, indirect) in cases {
        for kind in [relative, indirect] {
            let table = rela_table(&[(DATA_VADDR, kind, 0, CODE_VADDR as i64)]);
            let bytes = pie_for(
                machine,
                &table,
                &dynamic_section(&[
                    (DT_RELA, DATA_VADDR),
                    (DT_RELASZ, 24),
                    (DT_FLAGS_1, DF_1_PIE),
                ]),
            );
            let elf = Elf::parse_position_independent_for_machine(&bytes, machine, BASE)
                .expect("the named machine reads its own relocation numbers");
            assert_eq!(
                elf.relocations().count(),
                1,
                "machine {machine}, kind {kind}"
            );
        }
    }
}

#[test]
fn another_machines_relocation_number_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_AARCH64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::UnsupportedRelocation {
            kind: R_AARCH64_RELATIVE,
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn relocation_type_zero_asks_for_nothing_and_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_NONE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::UnsupportedRelocation {
            kind: R_X86_64_NONE,
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn a_relocation_that_names_a_symbol_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 3, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationWithSymbol {
            offset: segment_file_offset(&bytes, 1),
            symbol_index: 3,
        })
    );
}

#[test]
fn a_relocation_target_outside_a_writable_segment_is_refused() {
    let table = rela_table(&[(CODE_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTargetOutOfBounds {
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn a_relocation_target_crossing_the_memory_size_is_refused() {
    let table = rela_table(&[(DATA_VADDR + 20, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTargetOutOfBounds {
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn a_resolver_outside_the_executable_segment_is_refused() {
    // The resolver lies inside the writable segment, so only the executable-flag check can refuse
    // it; a mutated flag test would accept it.
    let table = rela_table(&[(DATA_VADDR, R_X86_64_IRELATIVE, 0, DATA_VADDR as i64)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationResolverNotExecutable {
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn a_dynamic_entry_tag_naming_an_unread_table_is_refused() {
    let unsupported = [
        17i64,
        18,
        19,
        35,
        36,
        37,
        0x4000_0026,
        0x6000_000f,
        0x6000_0010,
        0x6000_0011,
        0x6000_0012,
        0x6fff_e000,
        0x6fff_e001,
        0x6fff_e003,
    ];
    for tag in unsupported {
        let bytes = pie(&[], &[(tag, 0)]);
        let dynamic_offset = segment_file_offset(&bytes, 2);
        assert_eq!(
            parse_pie(&bytes).err(),
            Some(Error::UnsupportedDynamicEntry {
                tag,
                offset: dynamic_offset,
            }),
            "tag {tag}"
        );
    }
}

#[test]
fn an_aarch64_authenticated_tag_is_ignored_on_another_machine() {
    let bytes = pie(&[], &[(0x7000_0012, 0)]);
    parse_pie(&bytes).expect("the AArch64 range means nothing on x86_64");
}

#[test]
fn an_aarch64_authenticated_tag_is_refused_on_aarch64() {
    let bytes = pie_for(MACHINE_AARCH64, &[], &dynamic_section(&[(0x7000_0012, 0)]));
    assert_eq!(
        Elf::parse_position_independent_for_machine(&bytes, MACHINE_AARCH64, BASE).err(),
        Some(Error::UnsupportedDynamicEntry {
            tag: 0x7000_0012,
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_needed_library_is_refused_with_its_entry_index() {
    let bytes = pie(&[], &[(DT_NEEDED, 0)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::NeedsLibrary {
            index: 0,
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_procedure_linkage_format_other_than_rela_is_refused() {
    let bytes = pie(&[], &[(DT_PLTREL, 17)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::UnsupportedRelocationFormat {
            value: 17,
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_relocation_entry_size_other_than_twenty_four_is_refused() {
    let bytes = pie(&[], &[(DT_RELAENT, 25)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::BadRelocationEntrySize {
            entry_size_bytes: 25,
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_relocation_table_that_is_not_whole_entries_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 25)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::BadRelocationTableSize {
            size_bytes: 25,
            offset: segment_file_offset(&bytes, 2) + 16,
        })
    );
}

#[test]
fn a_relocation_table_past_the_end_of_its_segment_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 48)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOutOfBounds {
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_relocation_table_virtual_address_outside_every_segment_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, 0x99_0000), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOutOfBounds {
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_relocation_table_virtual_address_whose_end_overflows_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, u64::MAX - 3), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOffsetOverflow {
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_virtual_address_entry_with_no_size_entry_is_refused_at_the_virtual_address() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOutOfBounds {
            offset: segment_file_offset(&bytes, 2),
        })
    );

    let bytes = pie(&table, &[(DT_JMPREL, DATA_VADDR)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOutOfBounds {
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_size_entry_with_no_virtual_address_entry_is_refused_at_the_size() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOutOfBounds {
            offset: segment_file_offset(&bytes, 2),
        })
    );
    let bytes = pie(&table, &[(DT_PLTRELSZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationTableOutOfBounds {
            offset: segment_file_offset(&bytes, 2),
        })
    );
}

#[test]
fn a_size_entry_of_zero_yields_no_entries() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_RELATIVE, 0, 0)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 0)]);
    let elf = parse_pie(&bytes).expect("a zero size is an empty table");
    assert_eq!(elf.relocations().count(), 0);
}

#[test]
fn a_dynamic_section_without_relocations_yields_nothing() {
    let bytes = pie(&[], &[]);
    let elf = parse_pie(&bytes).expect("an empty dynamic section parses");
    assert_eq!(elf.relocations().count(), 0);
}

#[test]
fn a_file_without_a_dynamic_section_yields_nothing() {
    let bytes = pie_without_dynamic();
    let elf = parse_pie(&bytes).expect("no dynamic section is an empty list");
    assert_eq!(elf.relocations().count(), 0);
}

#[test]
fn a_duplicate_dynamic_segment_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .other_header(PT_DYNAMIC_TYPE, &dynamic_section(&[]))
        .other_header(PT_DYNAMIC_TYPE, &dynamic_section(&[]))
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::DuplicateDynamicSegment {
            index: 2,
            offset: program_header_offset_of(&bytes, 2),
        })
    );
}

#[test]
fn a_dynamic_segment_that_is_not_whole_entries_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .other_header(PT_DYNAMIC_TYPE, &[0u8; 8])
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::BadDynamicSegmentSize {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
        })
    );
}

#[test]
fn a_dynamic_segment_with_no_null_entry_is_refused() {
    let dynamic = unterminated_dynamic_section(&[(DT_RELA, 0)]);
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .other_header(PT_DYNAMIC_TYPE, &dynamic)
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::UnterminatedDynamicSegment {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
        })
    );
}

#[test]
fn a_dynamic_segment_outside_the_file_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let mut bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .other_header(PT_DYNAMIC_TYPE, &dynamic_section(&[]))
        .build();
    let ph = program_header_offset_of(&bytes, 1);
    let file_len = bytes.len() as u64;
    bytes[ph + 8..ph + 16].copy_from_slice(&file_len.to_le_bytes());
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::SegmentOutOfBounds {
            index: 1,
            offset: ph,
        })
    );
}

#[test]
fn a_dynamic_segment_offset_that_overflows_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let mut bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .other_header(PT_DYNAMIC_TYPE, &dynamic_section(&[]))
        .build();
    let ph = program_header_offset_of(&bytes, 1);
    bytes[ph + 8..ph + 16].copy_from_slice(&(u64::MAX - 2).to_le_bytes());
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::SegmentOffsetOverflow {
            index: 1,
            offset: ph,
        })
    );
}

#[test]
fn an_interpreter_header_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .other_header(PT_INTERP_TYPE, b"/lib/ld.so\0")
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::NeedsInterpreter {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
        })
    );
}

#[test]
fn a_position_independent_entry_point_refuses_an_executable() {
    let mut builder = Builder::new();
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .build();
    assert_eq!(parse_pie(&bytes).err(), Some(Error::NotPositionIndependent));
}

#[test]
fn a_relocatable_or_core_file_is_not_an_executable() {
    for e_type in [1u16, 4] {
        let mut builder = Builder::new();
        builder.e_type = e_type;
        builder.e_machine = MACHINE_X86_64;
        builder.entry = CODE_VADDR;
        let bytes = builder
            .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
            .build();
        assert_eq!(parse_pie(&bytes).err(), Some(Error::NotExecutable));
    }
}

#[test]
fn the_elf_parse_still_refuses_a_position_independent_file() {
    let bytes = one_relative();
    assert_eq!(
        Elf::parse_for_machine(&bytes, MACHINE_X86_64).err(),
        Some(Error::NeedsRelocation)
    );
}

#[test]
fn a_file_without_a_dynamic_section_is_accepted_without_the_flag() {
    let bytes = pie_without_dynamic();
    let elf = parse_pie(&bytes).expect("a file without PT_DYNAMIC has nowhere to carry DF_1_PIE");
    assert_eq!(elf.entry(), BASE + CODE_VADDR);
}

#[test]
fn a_dynamic_section_without_a_flags_1_entry_is_refused() {
    let bytes = pie_for(MACHINE_X86_64, &[], &dynamic_section(&[]));
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::MissingPositionIndependentFlag {
            index: 2,
            offset: program_header_offset_of(&bytes, 2),
        })
    );
}

#[test]
fn a_dynamic_section_whose_flags_1_lacks_df_1_pie_is_refused() {
    for value in [0u64, 1] {
        let bytes = pie_for(
            MACHINE_X86_64,
            &[],
            &dynamic_section(&[(DT_FLAGS_1, value)]),
        );
        assert_eq!(
            parse_pie(&bytes).err(),
            Some(Error::MissingPositionIndependentFlag {
                index: 2,
                offset: program_header_offset_of(&bytes, 2),
            }),
            "flags_1 {value}"
        );
    }
}

#[test]
fn a_repeated_flags_1_entry_counts_its_last_value() {
    let accepted = pie_for(
        MACHINE_X86_64,
        &[],
        &dynamic_section(&[(DT_FLAGS_1, 0), (DT_FLAGS_1, DF_1_PIE)]),
    );
    parse_pie(&accepted).expect("the last flags_1 value sets DF_1_PIE");

    let refused = pie_for(
        MACHINE_X86_64,
        &[],
        &dynamic_section(&[(DT_FLAGS_1, DF_1_PIE), (DT_FLAGS_1, 0)]),
    );
    assert_eq!(
        parse_pie(&refused).err(),
        Some(Error::MissingPositionIndependentFlag {
            index: 2,
            offset: program_header_offset_of(&refused, 2),
        })
    );
}

#[test]
fn the_base_must_be_page_aligned() {
    let bytes = one_relative();
    assert_eq!(
        parse_pie_at(&bytes, 0x4000_0800).err(),
        Some(Error::MisalignedBaseAddress {
            base_address: 0x4000_0800,
            alignment: PAGE.get(),
        })
    );
}

#[test]
fn a_base_misaligned_for_a_sixteen_kibibyte_page_is_refused() {
    let bytes = one_relative();
    let sixteen_kibibytes = PageBytes::new(16_384).unwrap();
    assert_eq!(
        Elf::parse_position_independent_with(&bytes, MACHINE_X86_64, sixteen_kibibytes, 0x1000)
            .err(),
        Some(Error::MisalignedBaseAddress {
            base_address: 0x1000,
            alignment: 16_384,
        })
    );
}

#[test]
fn segments_in_one_sixteen_kibibyte_page_are_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .seg(READABLE | WRITABLE, CODE_VADDR + 0x1000, &[0xbb; 8], 8)
        .build();
    let sixteen_kibibytes = PageBytes::new(16_384).unwrap();
    assert_eq!(
        Elf::parse_position_independent_with(&bytes, MACHINE_X86_64, sixteen_kibibytes, BASE).err(),
        Some(Error::SegmentsOverlap {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
            earlier_index: 0,
        })
    );
}

#[test]
fn the_base_must_meet_a_loadable_segments_alignment() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg_aligned(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16, 0x2000)
        .build();
    assert_eq!(
        parse_pie_at(&bytes, 0x1000).err(),
        Some(Error::MisalignedBaseAddress {
            base_address: 0x1000,
            alignment: 0x2000,
        })
    );
    parse_pie_at(&bytes, 0x2000).expect("the base meets the segment alignment");
}

#[test]
fn a_loadable_segments_alignment_not_a_power_of_two_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg_aligned(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16, 3)
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::BadSegmentAlignment {
            index: 0,
            offset: program_header_offset_of(&bytes, 0),
        })
    );
}

#[test]
fn the_entry_point_is_rebased_and_checked() {
    let bytes = one_relative();
    let elf = parse_pie(&bytes).expect("parses");
    assert_eq!(elf.entry(), BASE + CODE_VADDR);
}

#[test]
fn a_rebased_entry_point_outside_the_code_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR + 0x10;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .build();
    assert_eq!(parse_pie(&bytes).err(), Some(Error::EntryNotExecutable));
}

#[test]
fn a_base_plus_entry_that_overflows_is_refused() {
    let bytes = pie_without_dynamic();
    assert_eq!(
        parse_pie_at(&bytes, !0xfff).err(),
        Some(Error::EntryVirtualAddressOverflow)
    );
}

#[test]
fn a_base_plus_segment_range_that_overflows_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = 0x1000;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, 0x1000, &CODE_BYTES, 16)
        .seg(READABLE | WRITABLE, 0x4000, &[0xbb; 8], 8)
        .build();
    assert_eq!(
        parse_pie_at(&bytes, 0xFFFF_FFFF_FFFF_D000).err(),
        Some(Error::VirtualAddressOverflow {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
        })
    );
}

#[test]
fn a_rebased_segments_page_rounded_end_that_overflows_is_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = 0x1000;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, 0x1000, &CODE_BYTES, 16)
        .seg(READABLE | WRITABLE, 0x2000, &[0xbb; 8], 8)
        .build();
    assert_eq!(
        parse_pie_at(&bytes, 0xFFFF_FFFF_FFFF_D000).err(),
        Some(Error::PageRoundedEndOverflow {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
        })
    );
}

#[test]
fn the_rebased_segments_report_the_base_plus_the_raw_virtual_addresses() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg_at_paddr(READABLE | EXECUTABLE, CODE_VADDR, 0x8000, &CODE_BYTES, 16)
        .seg(READABLE | WRITABLE, DATA_VADDR, &[0xbb; 8], 8)
        .build();
    let elf = parse_pie(&bytes).expect("parses");
    let segments: Vec<_> = elf.segments().collect();
    assert_eq!(segments[0].virtual_address(), BASE + CODE_VADDR);
    assert_eq!(segments[0].physical_address(), 0x8000);
    assert_eq!(segments[1].virtual_address(), BASE + DATA_VADDR);
    let headers: Vec<_> = elf.program_headers().collect();
    assert_eq!(headers[0].virtual_address(), CODE_VADDR);
    assert_eq!(headers[0].physical_address(), 0x8000);
    assert_eq!(headers[1].virtual_address(), DATA_VADDR);
}

#[test]
fn the_relocations_iterator_debug_clone_and_lifetime() {
    use std::format;
    let bytes = one_relative();
    let relocations = {
        let elf = parse_pie(&bytes).expect("parses");
        elf.relocations()
    };
    let clone = relocations.clone();
    assert_eq!(
        format!("{relocations:?}"),
        "Relocations { entries: 1, next: 0 }"
    );
    assert_eq!(relocations.count(), 1);
    assert_eq!(clone.count(), 1);
}

#[test]
fn a_loadable_segment_with_no_flags_is_unreachable() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .seg(0, DATA_VADDR, &[0xbb; 8], 8)
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::SegmentUnreachable {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
        })
    );
}

#[test]
fn overlapping_rebased_segments_are_refused() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .seg(READABLE | WRITABLE, CODE_VADDR + 0x800, &[0xbb; 8], 8)
        .build();
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::SegmentsOverlap {
            index: 1,
            offset: program_header_offset_of(&bytes, 1),
            earlier_index: 0,
        })
    );
}

#[test]
fn adjacent_rebased_pages_are_accepted() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .seg(READABLE | WRITABLE, CODE_VADDR + 0x1000, &[0xbb; 8], 8)
        .build();
    parse_pie(&bytes).expect("adjacent pages share only an edge");
}

#[test]
fn the_iterator_yields_each_entry_once() {
    let table = rela_table(&[
        (DATA_VADDR, R_X86_64_RELATIVE, 0, 1),
        (DATA_VADDR + 24, R_X86_64_RELATIVE, 0, 2),
    ]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 48)]);
    let elf = parse_pie(&bytes).expect("two entries parse");
    let mut relocations = elf.relocations();
    let first = relocations.next().expect("the first entry");
    assert_eq!(
        std::format!("{relocations:?}"),
        "Relocations { entries: 2, next: 1 }"
    );
    let following = relocations.next().expect("the entry after it");
    assert_ne!(first, following);
    assert!(relocations.next().is_none());
}

#[test]
fn a_needed_library_after_another_entry_reports_its_index() {
    let bytes = pie(&[], &[(DT_RELA, 0), (DT_RELASZ, 0), (DT_NEEDED, 0)]);
    let dynamic_offset = segment_file_offset(&bytes, 2);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::NeedsLibrary {
            index: 2,
            offset: dynamic_offset + 32,
        })
    );
}

#[test]
fn a_resolver_at_the_end_of_its_segment_is_refused() {
    let table = rela_table(&[(DATA_VADDR, R_X86_64_IRELATIVE, 0, (CODE_VADDR + 16) as i64)]);
    let bytes = pie(&table, &[(DT_RELA, DATA_VADDR), (DT_RELASZ, 24)]);
    assert_eq!(
        parse_pie(&bytes).err(),
        Some(Error::RelocationResolverNotExecutable {
            offset: segment_file_offset(&bytes, 1),
        })
    );
}

#[test]
fn adjacent_rebased_pages_in_descending_order_are_accepted() {
    let mut builder = Builder::new();
    builder.e_type = ET_DYN;
    builder.e_machine = MACHINE_X86_64;
    builder.entry = CODE_VADDR;
    let bytes = builder
        .seg(READABLE | WRITABLE, CODE_VADDR + 0x1000, &[0xbb; 8], 8)
        .seg(READABLE | EXECUTABLE, CODE_VADDR, &CODE_BYTES, 16)
        .build();
    parse_pie(&bytes).expect("adjacent pages share only an edge, either order");
}

#[test]
fn a_repeated_dynamic_tag_counts_its_last_value() {
    let table = rela_table(&[
        (DATA_VADDR, R_X86_64_RELATIVE, 0, 1),
        (DATA_VADDR + 24, R_X86_64_RELATIVE, 0, 2),
    ]);
    for (tag, size) in [(DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)] {
        let bytes = pie(
            &table,
            &[
                (tag, 0x99_0000),
                (size, 48),
                (tag, DATA_VADDR + 24),
                (size, 24),
            ],
        );
        let elf = parse_pie(&bytes).expect("the last address and size name one entry");
        let targets: Vec<u64> = elf.relocations().map(|r| r.virtual_address()).collect();
        assert_eq!(targets, [BASE + DATA_VADDR + 24]);
    }
}
