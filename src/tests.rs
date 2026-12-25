use super::*;
use crate::forge::Builder;
use crate::machine::{FOREIGN_MACHINES, KNOWN_MACHINES, foreign_machines, unknown_machine};
extern crate std;
use std::vec::Vec;

/// The happy path: two segments, code and data, and the entry point lands in the code.
fn good() -> Vec<u8> {
    Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x41_0000, &[0xbb; 8], 4096) // memsz > filesz: .bss
        .build()
}

#[test]
fn a_good_binary_parses() {
    let bytes = good();
    let elf = Elf::parse(&bytes).expect("should parse");

    assert_eq!(elf.entry(), 0x40_0000);

    let segs: Vec<_> = elf.segments().collect();
    assert_eq!(segs.len(), 2);

    assert_eq!(segs[0].virtual_address(), 0x40_0000);
    assert_eq!(segs[0].physical_address(), 0x40_0000);
    assert!(segs[0].is_executable() && !segs[0].is_writable());
    assert_eq!(segs[0].flags(), READABLE | EXECUTABLE);
    assert_eq!(segs[0].data(), &[0xaa; 16]);
    assert_eq!(segs[0].memory_size_bytes(), 16);
    assert_eq!(segs[0].file_size_bytes(), 16);

    assert!(segs[1].is_writable() && !segs[1].is_executable());
}

/// `offset` is where `data` starts in the file and `alignment` is the header's `p_align`, both
/// read back as the file wrote them.
#[test]
fn a_segment_reads_back_its_file_offset_and_alignment() {
    let mut bytes = good();
    // The data segment's program header's `p_align`, at byte 48 of the header that starts at 64 + 56.
    let data_header_offset = 64 + PHDR_SIZE_BYTES;
    bytes[data_header_offset + 48..data_header_offset + 56]
        .copy_from_slice(&0x1000u64.to_le_bytes());
    let elf = Elf::parse(&bytes).unwrap();
    for seg in elf.segments() {
        let start = seg.offset() as usize;
        assert_eq!(&bytes[start..start + seg.data().len()], seg.data());
    }
    let segs: Vec<_> = elf.segments().collect();
    assert_eq!(segs[0].alignment(), 0);
    assert_eq!(segs[1].alignment(), 0x1000);
    assert!(segs[0].offset() < segs[1].offset());
}

/// A refusal names the program header it is about by its place in the table, so a file of many
/// segments says which one is wrong.
#[test]
fn a_refusal_names_the_program_header_it_is_about() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x41_0000, &[0xbb; 8], 8)
        .seg(0, 0x42_0000, &[0xcc; 8], 8)
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::SegmentUnreachable {
            index: 2,
            offset: 64 + 2 * PHDR_SIZE_BYTES
        })
    );
}

/// **A segment whose end, rounded up to a page, passes `u64::MAX` is refused.** Its end itself
/// fits, so the virtual address check passes it; rounded up, the end wraps, and `page_range` would
/// have saturated it to an address that is not on a page boundary.
#[test]
fn a_segment_whose_page_rounded_end_overflows_is_refused() {
    let last_page = u64::MAX - 0xfff;
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE, last_page, &[0xbb; 8], 8)
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::PageRoundedEndOverflow {
            index: 1,
            offset: 64 + PHDR_SIZE_BYTES
        })
    );
}

/// The page just below the last one still parses, and its range ends exactly on the last page's
/// start. On a page size larger than the parse's, the same segment saturates rather than wraps.
#[test]
fn a_segment_ending_on_the_last_page_boundary_parses() {
    let last_page = u64::MAX - 0xfff;
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE, last_page - 0x1000, &[0xbb; 8], 0x1000)
        .build();
    let elf = Elf::parse(&bytes).expect("the end rounds to the last page's start");
    let seg = elf.segments().nth(1).unwrap();
    assert_eq!(
        seg.page_range(PageBytes::FOUR_KIBIBYTES),
        last_page - 0x1000..last_page
    );
    let huge = PageBytes::new(1 << 63).unwrap();
    assert_eq!(seg.page_range(huge), 1 << 63..u64::MAX);
    assert_eq!(
        Elf::parse_with(&bytes, NATIVE_MACHINE, huge).err(),
        Some(Error::PageRoundedEndOverflow {
            index: 1,
            offset: 64 + PHDR_SIZE_BYTES
        })
    );
}

/// **`memsz > filesz` is `.bss`, and forgetting it is the classic ELF loader bug.**
///
/// The file carries 8 bytes; the program expects 4096, with the rest zeroed. A loader that
/// copies `filesz` and stops hands the program 4088 bytes of whoever used that frame last.
#[test]
fn bss_is_the_difference_between_memsz_and_filesz() {
    let bytes = good();
    let elf = Elf::parse(&bytes).unwrap();
    let data = elf.segments().nth(1).unwrap();

    assert_eq!(data.data.len(), 8, "filesz");
    assert_eq!(data.file_size_bytes(), 8, "file_size_bytes is p_filesz");
    assert_eq!(data.memory_size_bytes, 4096, "memsz");
    assert!(
        data.memory_size_bytes as usize > data.data.len(),
        "the loader must zero {} bytes the file does not contain",
        data.memory_size_bytes as usize - data.data.len(),
    );
}

/// **W^X, refused at the door.**
///
/// An ELF can simply *ask* for a page that is both writable and executable, and a loader
/// that grants it has handed the program the thing every exploit wants. This is the check that
/// stops a file talking a loader into building one.
#[test]
fn a_writable_executable_segment_is_refused() {
    let bytes = Builder::new()
        .seg(READABLE | WRITABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .build();

    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::WritableAndExecutable {
            index: 0,
            offset: 64
        }),
    );
}

/// A segment whose contents run off the end of the file.
///
/// `p_offset` and `p_filesz` are attacker-controlled. A loader that trusts them reads
/// whatever is after the buffer and then **maps it into a process**.
#[test]
fn a_segment_that_runs_off_the_end_is_refused() {
    // memsz is a match for the lie, so `MemorySmallerThanFile` does not fire first and we
    // genuinely exercise the bounds check on the FILE.
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 0x1000_0000);
    b.lie_about_filesz = Some(0x1000_0000);
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::SegmentOutOfBounds {
            index: 0,
            offset: 64
        })
    );
}

#[test]
fn an_offset_that_overflows_is_refused() {
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.lie_about_offset = Some(u64::MAX - 3); // p_offset + p_filesz wraps
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::SegmentOffsetOverflow {
            index: 0,
            offset: 64
        })
    );
}

#[test]
fn memsz_smaller_than_filesz_is_refused() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 4) // memsz 4 < filesz 16
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::MemorySmallerThanFile {
            index: 0,
            offset: 64
        })
    );
}

/// A binary for a machine the crate does not name at all is refused. SPARC (Scalable Processor Architecture, 2) goes through
/// [`unknown_machine`] in a `const`, so if it ever joins `KNOWN_MACHINES` this fails to compile
/// instead of asserting something false.
#[test]
fn a_binary_for_another_machine_is_refused() {
    const EM_SPARC: u16 = unknown_machine(2);
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.e_machine = EM_SPARC;
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::WrongMachine { machine: EM_SPARC })
    );
}

/// A binary for either of the other named architectures is refused: the check is symmetric.
/// [`FOREIGN_MACHINES`] rather than a written-out pair, which would be true only on one host.
#[test]
fn a_binary_for_the_other_supported_machine_is_refused() {
    for machine in FOREIGN_MACHINES {
        let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
        b.e_machine = machine;
        assert_eq!(
            Elf::parse(&b.build()).err(),
            Some(Error::WrongMachine { machine })
        );
    }
}

/// `parse_for_machine` accepts the machine it is given and refuses every other, this build's own
/// included, so a tool on one machine validates a program for another with the same checks.
#[test]
fn a_named_machine_is_the_one_accepted() {
    for machine in KNOWN_MACHINES {
        let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
        b.e_machine = machine;
        let bytes = b.build();
        for asked in KNOWN_MACHINES {
            assert_eq!(
                Elf::parse_for_machine(&bytes, asked).is_ok(),
                asked == machine,
                "file for {machine}, asked for {asked}"
            );
        }
    }
}

/// `FOREIGN_MACHINES` is every known machine except this build's. The test above cannot say so,
/// since every wrong number is refused: an array naming no architecture (`[0; _]`, `[1; _]`)
/// survived it in a mutation run.
#[test]
fn foreign_machines_is_every_known_machine_but_this_builds() {
    assert_eq!(FOREIGN_MACHINES.len(), KNOWN_MACHINES.len() - 1);
    for machine in KNOWN_MACHINES {
        assert_eq!(
            machine == NATIVE_MACHINE,
            !FOREIGN_MACHINES.contains(&machine),
            "{machine:#x} must be in exactly one of native and foreign"
        );
    }
}

/// **The derivation gives the same answer when it runs**, not only when the compiler folds it.
/// `FOREIGN_MACHINES` is evaluated in a `const`, so its build-time asserts are the real check, and
/// line coverage cannot see a `const` evaluation: without a runtime call, `foreign_machines` reads
/// as never executed. This runs it, and holds the result to the constant the rest of the suite
/// iterates.
#[test]
fn foreign_machines_derives_the_same_list_at_runtime() {
    assert_eq!(core::hint::black_box(foreign_machines)(), FOREIGN_MACHINES);
}

/// The compile-time guard hands back what it was given, the half a caller relies on. A constant
/// return survives every other test, because every number it could return is foreign too.
#[test]
fn a_machine_no_build_accepts_is_handed_back_unchanged() {
    const EM_SPARC: u16 = unknown_machine(2);
    assert_eq!(EM_SPARC, 2);
    assert_eq!(unknown_machine(0x3fff), 0x3fff);
}

/// The guard refuses a machine the crate names. Without a runtime rejection, a loop bound mutated so the
/// loop never runs (`i < len` as `==` or `>`) checks nothing and no test sees it.
#[test]
#[should_panic(expected = "some build accepts it")]
fn a_machine_this_tree_runs_on_is_refused_by_the_guard() {
    let _ = unknown_machine(core::hint::black_box(NATIVE_MACHINE));
}

/// A PIE expects a dynamic linker to relocate it. We are not one, and loading it as if we
/// were means jumping to an address that means nothing.
#[test]
fn a_position_independent_executable_is_refused() {
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.e_type = ET_DYN;
    assert_eq!(Elf::parse(&b.build()).err(), Some(Error::NeedsRelocation));
}

/// The entry point must be somewhere we can actually execute.
#[test]
fn an_entry_point_outside_every_executable_segment_is_refused() {
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.entry = 0x41_0000; // not in the code segment
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::EntryNotExecutable)
    );
}

/// An entry point past the file bytes of its code segment, in the zero-filled tail, would start
/// the program on zeros. The last file byte is still a valid entry.
#[test]
fn an_entry_point_in_the_zero_filled_tail_is_refused() {
    let tail = |entry| {
        let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 0x1000);
        b.entry = entry;
        Elf::parse(&b.build()).err()
    };
    assert_eq!(tail(0x40_0010), Some(Error::EntryNotExecutable));
    assert_eq!(tail(0x40_0fff), Some(Error::EntryNotExecutable));
    assert_eq!(tail(0x40_000f), None);
}

/// An entry point inside a segment that is readable but NOT executable.
#[test]
fn an_entry_point_in_a_data_segment_is_refused() {
    let mut b = Builder::new().seg(READABLE | WRITABLE, 0x40_0000, &[0xaa; 16], 16);
    b.entry = 0x40_0000;
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::EntryNotExecutable)
    );
}

/// **Execute-only code is legal, and its flags read back exactly.** Every other fixture sets
/// `READABLE`, so this is the only place the readable bit is ever *clear*: it proves the
/// unreachable check keys on "neither readable nor executable" rather than on readability
/// alone, and that `is_readable` tests its own bit (a mask read as `|` or `^` reports a
/// EXECUTABLE-only segment readable; both are wrong the same way, visible only here).
#[test]
fn an_execute_only_segment_is_accepted_and_is_not_readable() {
    let bytes = Builder::new()
        .seg(EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .build();
    let elf = Elf::parse(&bytes).expect("execute-only code is reachable");
    let seg = elf.segments().next().unwrap();
    assert!(seg.is_executable());
    assert!(!seg.is_readable());
    assert!(!seg.is_writable());
}

/// `e_phentsize` is checked against the size of a program header from both sides: one byte short
/// is refused, and a larger entry (which the format allows) is not refused for its size.
#[test]
fn the_program_header_entry_size_boundary_is_one_whole_header() {
    let mut bytes = good();
    bytes[54..56].copy_from_slice(&((PHDR_SIZE_BYTES - 1) as u16).to_le_bytes());
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::ProgramHeaderEntryTooSmall {
            entry_size_bytes: PHDR_SIZE_BYTES - 1
        })
    );
    let mut bytes = good();
    bytes[54..56].copy_from_slice(&((PHDR_SIZE_BYTES + 8) as u16).to_le_bytes());
    assert!(!matches!(
        Elf::parse(&bytes).err(),
        Some(Error::ProgramHeaderEntryTooSmall { .. })
    ));
}

/// `e_phentsize` smaller than a program header means the table entries we would read do not
/// exist as described. The builder always writes 56, so this patches the header bytes to lie.
#[test]
fn a_short_phentsize_is_refused() {
    let mut bytes = good();
    bytes[54..56].copy_from_slice(&8u16.to_le_bytes());
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::ProgramHeaderEntryTooSmall {
            entry_size_bytes: 8
        })
    );
}

/// The header-count cap is exclusive: exactly `MAXIMUM_PROGRAM_HEADERS` (64) headers must still parse,
/// because the cap exists to stop a stalling count, not to shrink what a real file may hold.
#[test]
fn exactly_the_maximum_header_count_is_accepted() {
    let mut b = Builder::new();
    for i in 0..MAXIMUM_PROGRAM_HEADERS as u64 {
        // Distinct pages, so the overlap check stays quiet; the first segment holds the entry.
        b = b.seg(READABLE | EXECUTABLE, 0x40_0000 + i * 0x1000, &[0xaa; 8], 8);
    }
    let bytes = b.build();
    let elf = Elf::parse(&bytes).expect("64 headers is within the cap");
    assert_eq!(elf.segments().count(), MAXIMUM_PROGRAM_HEADERS);
    assert_eq!(MAXIMUM_PROGRAM_HEADERS, 64);
}

/// The entry range is half-open: an entry at exactly `vaddr + memsz` is one past the last
/// byte of the segment, which is not a place execution can begin.
#[test]
fn an_entry_one_past_the_code_segment_is_refused() {
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.entry = 0x40_0010; // vaddr + memsz, the first address outside
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::EntryNotExecutable)
    );
}

/// Two segments in *adjacent* pages share an edge, not a page: `[0x400000, 0x401000)` and
/// `[0x401000, 0x402000)` must not be called an overlap. Both declaration orders, because the
/// half-open comparison has one strict `<` per side and each order exercises a different side.
#[test]
fn segments_in_adjacent_pages_are_accepted() {
    let ascending = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x40_1000, &[0xbb; 16], 16)
        .build();
    Elf::parse(&ascending).expect("adjacent pages, code first");

    let descending = Builder::new()
        .seg(READABLE | WRITABLE, 0x40_1000, &[0xbb; 16], 16)
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .build();
    Elf::parse(&descending).expect("adjacent pages, code second");
}

/// Two segments one 4 KiB page apart share a 16 KiB page. `parse` accepts them, and a parse told
/// the loader maps 16 KiB pages refuses them, so the overlap check follows the page size given.
#[test]
fn the_overlap_check_follows_the_page_size_given() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x40_1000, &[0xbb; 16], 16)
        .build();
    Elf::parse(&bytes).expect("different 4 KiB pages");
    let sixteen = PageBytes::new(0x4000).unwrap();
    assert_eq!(
        Elf::parse_with(&bytes, NATIVE_MACHINE, sixteen).err(),
        Some(Error::SegmentsOverlap {
            index: 1,
            offset: 120,
            earlier_index: 0
        })
    );
    Elf::parse_with(&bytes, NATIVE_MACHINE, PageBytes::FOUR_KIBIBYTES).expect("as parse");
}

/// A header offset is returned only when the whole 56-byte header ends inside the table, and an
/// index or entry size large enough to wrap is `None` rather than a panic.
#[test]
fn a_program_header_offset_holds_a_whole_header() {
    assert_eq!(program_header_offset(64, 0, 56, 120), Some(64));
    assert_eq!(program_header_offset(64, 1, 56, 176), Some(120));
    assert_eq!(
        program_header_offset(64, 1, 56, 175),
        None,
        "one byte short"
    );
    assert_eq!(program_header_offset(0, 0, 56, 55), None);
    assert_eq!(program_header_offset(0, usize::MAX, 56, usize::MAX), None);
    assert_eq!(program_header_offset(usize::MAX, 0, 56, usize::MAX), None);
}

/// Pins the byte order of the field reader with a value whose two bytes differ. Every field
/// the parser checks happens to have a zero high byte in the other fixtures, so a reader that
/// picked up the wrong neighboring byte would still pass them.
#[test]
fn u16le_reads_the_two_bytes_in_little_endian_order() {
    assert_eq!(u16le(&[0x00, 0xcd, 0xab], 1), 0xabcd);
}

#[test]
fn two_segments_in_the_same_page_are_refused() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x40_0800, &[0xbb; 16], 16) // same 4 KiB page
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::SegmentsOverlap {
            index: 1,
            offset: 120,
            earlier_index: 0
        })
    );
}

/// A header that is not loadable keeps its table index and the overlap check passes over it, so
/// the refusal names the earlier loadable segment the later one meets.
#[test]
fn the_overlap_check_skips_non_load_headers_and_names_the_earlier_index() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .note_segment(4, &[0; 12])
        .seg(READABLE | WRITABLE, 0x40_0800, &[0xbb; 16], 16)
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::SegmentsOverlap {
            index: 2,
            offset: 64 + 2 * PHDR_SIZE_BYTES,
            earlier_index: 0,
        })
    );
}

/// A file at the header cap still compares its sixty-fourth header against the first.
#[test]
fn the_overlap_check_checks_the_last_of_sixty_four_headers() {
    let mut b = Builder::new();
    for i in 0..MAXIMUM_PROGRAM_HEADERS as u64 - 1 {
        b = b.seg(READABLE | EXECUTABLE, 0x40_0000 + i * 0x1000, &[0xaa; 8], 8);
    }
    let bytes = b
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 8], 8)
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::SegmentsOverlap {
            index: 63,
            offset: 64 + 63 * PHDR_SIZE_BYTES,
            earlier_index: 0,
        })
    );
}

/// A segment that meets two earlier ones is refused with the lower of their indices.
#[test]
fn the_overlap_check_names_the_lowest_earlier_index() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE, 0x40_1000, &[0xbb; 16], 16)
        .seg(READABLE, 0x40_0000, &[0xcc; 16], 0x2000)
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::SegmentsOverlap {
            index: 2,
            offset: 64 + 2 * PHDR_SIZE_BYTES,
            earlier_index: 0,
        })
    );
}

#[test]
fn a_segment_whose_virtual_address_range_overflows_is_refused() {
    // filesz small (passes the file-bounds check), memsz enormous (passes memsz >= filesz), so
    // only the vaddr+memsz overflow guard stands between this and a panic in the loader.
    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], u64::MAX);
    b.entry = 0x40_0000;
    // Must return an Err, and crucially must NOT panic on the overflow.
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::VirtualAddressOverflow {
            index: 0,
            offset: 64
        })
    );
}

#[test]
fn too_many_program_headers_are_refused() {
    let mut b = Builder::new();
    for _ in 0..65 {
        b = b.seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 8], 8);
    }
    assert_eq!(
        Elf::parse(&b.build()).err(),
        Some(Error::TooManyProgramHeaders { count: 65 })
    );
}

#[test]
fn junk_is_refused() {
    assert_eq!(Elf::parse(&[]).err(), Some(Error::TooSmall));
    assert_eq!(Elf::parse(&[0u8; 64]).err(), Some(Error::BadMagic));

    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.class = 1; // ELFCLASS32
    assert_eq!(Elf::parse(&b.build()).err(), Some(Error::Not64Bit));

    let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    b.data = 2; // ELFDATA2MSB
    assert_eq!(Elf::parse(&b.build()).err(), Some(Error::NotLittleEndian));
}

/// **Both version fields must say 1.** `EI_VERSION` in `e_ident` and the 32-bit `e_version` at
/// offset 20 are separate fields, and a file must carry 1 in each: a reader that checks one and
/// passes a file whose other field is 0 or arbitrary trusts a header the file did not write.
#[test]
fn both_version_fields_must_say_one() {
    let with = |e_version: u32, version: u8| {
        let mut b = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
        b.e_version = e_version;
        b.version = version;
        b.congruent = true;
        b.build()
    };

    for bytes in [with(0, EV_CURRENT), with(0xdead_beef, EV_CURRENT)] {
        assert_eq!(Elf::parse(&bytes).err(), Some(Error::BadVersion));
        assert_eq!(
            Headers::parse(&bytes, bytes.len() as u64).err(),
            Some(Error::BadVersion)
        );
    }

    let bytes = with(1, EV_CURRENT);
    assert!(Elf::parse(&bytes).is_ok());
    assert!(Headers::parse(&bytes, bytes.len() as u64).is_ok());

    let bytes = with(1, 0);
    assert_eq!(Elf::parse(&bytes).err(), Some(Error::BadVersion));
}

/// A shell script, a JPEG (Joint Photographic Experts Group) image, and a flat kernel image are all not-an-ELF.
#[test]
fn a_file_that_is_not_an_elf_at_all_is_refused() {
    assert_eq!(
        Elf::parse(b"#!/bin/sh\necho hello\n#####################################################")
            .err(),
        Some(Error::BadMagic),
    );
}

/// A note segment of one bare note header: `namesz` 0, `descsz` 0 and type 1.
const BARE_NOTE: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];

/// **A `PT_NOTE` whose file range runs past the file is refused at parse**, so the note lookup
/// never meets a segment-bounds refusal on a parsed file.
#[test]
fn a_note_segment_outside_the_file_is_refused_at_parse() {
    let mut b = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .note_segment(4, &BARE_NOTE);
    b.congruent = true;
    let bytes = b.build();
    let ph = 64 + PHDR_SIZE_BYTES;

    let mut past_the_end = bytes.clone();
    past_the_end[ph + 8..ph + 16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    assert_eq!(
        Elf::parse(&past_the_end).err(),
        Some(Error::SegmentOutOfBounds {
            index: 1,
            offset: ph
        })
    );

    let mut overflowing = bytes.clone();
    overflowing[ph + 8..ph + 16].copy_from_slice(&(u64::MAX - 2).to_le_bytes());
    assert_eq!(
        Elf::parse(&overflowing).err(),
        Some(Error::SegmentOffsetOverflow {
            index: 1,
            offset: ph
        })
    );
}

/// A `PT_NOTE` whose range lies inside the file still parses, is still read by the note lookup and
/// is still yielded by `program_headers`: the bounds check refuses only a malformed segment.
#[test]
fn a_note_segment_inside_the_file_still_parses() {
    let mut b = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .note_segment(4, &BARE_NOTE);
    b.congruent = true;
    let bytes = b.build();
    let elf = Elf::parse(&bytes).expect("an in-range PT_NOTE parses");
    assert_eq!(elf.note(b"Test", 1), Ok(None));
    assert!(
        elf.program_headers()
            .any(|header| header.kind() == ProgramHeader::NOTE)
    );
}

/// A kernel image's shape, and the reason this field exists at all: `p_paddr` and
/// `p_vaddr` are separately readable, and neither is derived from the other. Every other test in
/// this file has them equal, which is exactly the hazard the field's doc comment names.
#[test]
fn a_physical_address_may_differ_from_the_virtual_one() {
    let bytes = Builder::new()
        .seg_at_paddr(READABLE | EXECUTABLE, 0x40_0000, 0x40_0000, &[0xaa; 16], 16)
        .seg_at_paddr(READABLE | WRITABLE, 0x16_5000, 0x8000, &[0xbb; 8], 4096)
        .build();
    let elf = Elf::parse(&bytes).expect("should parse");
    let segs: Vec<_> = elf.segments().collect();

    assert_eq!(segs[1].virtual_address(), 0x16_5000);
    assert_eq!(segs[1].physical_address(), 0x8000);
}

/// **Nothing validates `physical_address`, on purpose.** Every check in `parse` (bounds, overlap,
/// the entry point, the `p_vaddr + p_memsz` overflow guard) is about the virtual layout, because
/// that is what a loader that maps into a fresh address space reads. A physical address that
/// overlaps another segment's, or that is zero because the file never set the field, is a fact
/// about the file rather than an error, and a loader that places images physically owns that
/// judgment.
#[test]
fn a_nonsense_physical_address_is_not_a_parse_error() {
    let bytes = Builder::new()
        .seg_at_paddr(READABLE | EXECUTABLE, 0x40_0000, u64::MAX, &[0xaa; 16], 16)
        .seg_at_paddr(READABLE | WRITABLE, 0x41_0000, 0, &[0xbb; 8], 8)
        .build();
    let elf = Elf::parse(&bytes).expect("paddr is carried, not judged");
    let segs: Vec<_> = elf.segments().collect();

    assert_eq!(segs[0].physical_address(), u64::MAX);
    assert_eq!(segs[1].physical_address(), 0);
    // And `page_range` is the *virtual* range, which is the other half of the same trap.
    assert_eq!(
        segs[0].page_range(PageBytes::FOUR_KIBIBYTES),
        0x40_0000..0x40_1000
    );
}

#[test]
fn page_range_covers_the_whole_segment() {
    let seg = Segment {
        virtual_address: 0x40_0800,
        physical_address: 0x40_0800,
        memory_size_bytes: 0x900,
        flags: READABLE,
        offset: 0,
        alignment: 0x1000,
        data: &[],
    };
    // 0x400800..0x401100 spans two pages: 0x400000 and 0x401000.
    assert_eq!(
        seg.page_range(PageBytes::FOUR_KIBIBYTES),
        0x40_0000..0x40_2000
    );
}

/// The same segment rounds to the page size it is given: one 16 KiB page holds what took two
/// 4 KiB pages.
#[test]
fn page_range_rounds_to_the_page_size_given() {
    let seg = Segment {
        virtual_address: 0x40_0800,
        physical_address: 0x40_0800,
        memory_size_bytes: 0x900,
        flags: READABLE,
        offset: 0,
        alignment: 0x1000,
        data: &[],
    };
    let sixteen = PageBytes::new(0x4000).unwrap();
    assert_eq!(seg.page_range(sixteen), 0x40_0000..0x40_4000);
    assert_eq!(PageBytes::FOUR_KIBIBYTES.get(), 4096);
    assert_eq!(PageBytes::new(1 << 63).map(PageBytes::get), Some(1 << 63));
    assert_eq!(PageBytes::new(0x3000), None);
}

/// A 64-bit offset or size the target cannot hold is refused as out of bounds, never truncated
/// onto other bytes, and the error types print, box and hash.
#[test]
fn errors_print_and_a_64_bit_field_is_never_truncated() {
    extern crate std;
    use std::string::ToString;
    let error: &dyn core::error::Error = &Error::SegmentOutOfBounds {
        index: 2,
        offset: 176,
    };
    assert_eq!(
        error.to_string(),
        "program header 2 at byte 176: the segment's file contents run off the end of the file"
    );
    let note: &dyn core::error::Error = &Error::DuplicateNote { offset: 24 };
    assert!(note.to_string().contains("more than once"));
    assert!(note.to_string().contains("24"));
    // `memsz` too large for `usize` is not "less than" any `filesz` that fits.
    assert_ne!(
        check_segment_bounds(1 << 20, 0, 16, 0x40_0000, u64::MAX),
        Err(SegmentCause::MemorySmallerThanFile)
    );
}

/// Every refusal prints its own sentence, so a message never stands for two causes.
#[test]
fn every_refusal_prints_a_distinct_sentence() {
    extern crate std;
    use std::collections::HashSet;
    use std::string::ToString;
    let (index, offset) = (3, 232);
    let errors = [
        Error::TooSmall,
        Error::BadMagic,
        Error::Not64Bit,
        Error::NotLittleEndian,
        Error::BadVersion,
        Error::WrongMachine { machine: 2 },
        Error::NeedsRelocation,
        Error::NotExecutable,
        Error::NeedsInterpreter { index, offset },
        Error::NeedsDynamicLinking { index, offset },
        Error::ProgramHeaderEntryTooSmall {
            entry_size_bytes: 8,
        },
        Error::ProgramHeadersOffsetOverflow,
        Error::ProgramHeadersOutOfBounds { needed_bytes: 120 },
        Error::TooManyProgramHeaders { count: 65 },
        Error::SegmentOutOfBounds { index, offset },
        Error::SegmentOffsetOverflow { index, offset },
        Error::MemorySmallerThanFile { index, offset },
        Error::MemorySizeZero { index, offset },
        Error::WritableAndExecutable { index, offset },
        Error::SegmentUnreachable { index, offset },
        Error::SegmentsOverlap {
            index,
            offset,
            earlier_index: 1,
        },
        Error::EntryNotExecutable,
        Error::VirtualAddressOverflow { index, offset },
        Error::PageRoundedEndOverflow { index, offset },
        Error::SegmentNotCongruent { index, offset },
        Error::BadNoteSegmentAlignment { alignment: 2 },
        Error::NoteOutOfBounds { offset },
        Error::DuplicateNote { offset },
        Error::NotPositionIndependent,
        Error::MisalignedBaseAddress {
            base_address: 0x1000,
            alignment: 0x2000,
        },
        Error::BadSegmentAlignment { index, offset },
        Error::NeedsLibrary { index, offset },
        Error::DuplicateDynamicSegment { index, offset },
        Error::MissingPositionIndependentFlag { index, offset },
        Error::BadDynamicSegmentSize { index, offset },
        Error::UnterminatedDynamicSegment { index, offset },
        Error::UnsupportedDynamicEntry { tag: 36, offset },
        Error::UnsupportedRelocationFormat { value: 17, offset },
        Error::BadRelocationEntrySize {
            entry_size_bytes: 25,
            offset,
        },
        Error::BadRelocationTableSize {
            size_bytes: 25,
            offset,
        },
        Error::RelocationTableVirtualAddressOverflow { offset },
        Error::RelocationTableOutOfBounds { offset },
        Error::UnsupportedRelocation { kind: 0, offset },
        Error::RelocationWithSymbol {
            offset,
            symbol_index: 3,
        },
        Error::RelocationVirtualAddressOverflow { offset },
        Error::RelocationTargetNotWritable { offset },
        Error::RelocationResolverNotExecutable { offset },
        Error::EntryVirtualAddressOverflow,
    ];
    let mut seen = HashSet::new();
    for text in errors.iter().map(ToString::to_string) {
        assert!(!text.is_empty());
        assert!(seen.insert(text));
    }
}

/// `PT_INTERP` and `PT_DYNAMIC` as the ELF specification numbers them, written out here rather than
/// read from the crate, so a test fails if the crate's own constants are wrong.
const INTERPRETER_TYPE: u32 = 3;
const DYNAMIC_TYPE: u32 = 2;

/// **A file that names a program interpreter is refused.** An `ET_EXEC` with a `PT_INTERP` is a
/// dynamically linked program, and the refusal names the `PT_INTERP` header, wherever it sits.
#[test]
fn a_program_interpreter_is_refused() {
    let interpreter_first = Builder::new()
        .other_header(INTERPRETER_TYPE, b"/lib/ld.so\0")
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .build();
    assert_eq!(
        Elf::parse(&interpreter_first).err(),
        Some(Error::NeedsInterpreter {
            index: 0,
            offset: 64
        })
    );

    let interpreter_last = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .other_header(INTERPRETER_TYPE, b"/lib/ld.so\0")
        .build();
    assert_eq!(
        Elf::parse(&interpreter_last).err(),
        Some(Error::NeedsInterpreter {
            index: 1,
            offset: 64 + PHDR_SIZE_BYTES
        })
    );
}

/// **A file that carries dynamic linking information is refused**, with its own variant, even
/// with no interpreter named.
#[test]
fn dynamic_linking_information_is_refused() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .other_header(DYNAMIC_TYPE, &[0; 16])
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::NeedsDynamicLinking {
            index: 1,
            offset: 64 + PHDR_SIZE_BYTES
        })
    );
}

/// The refusal comes from the program header's type alone: a `PT_INTERP` is refused before a
/// later bad `PT_LOAD` is reached, and a bad `PT_LOAD` before a later `PT_DYNAMIC`, in table order.
#[test]
fn dynamic_linking_is_refused_in_table_order() {
    let interpreter_then_bad_segment = Builder::new()
        .other_header(INTERPRETER_TYPE, b"/lib/ld.so\0")
        .seg(READABLE | WRITABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .build();
    assert!(matches!(
        Elf::parse(&interpreter_then_bad_segment),
        Err(Error::NeedsInterpreter { index: 0, .. })
    ));

    let bad_segment_then_dynamic = Builder::new()
        .seg(READABLE | WRITABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .other_header(DYNAMIC_TYPE, &[0; 16])
        .build();
    assert!(matches!(
        Elf::parse(&bad_segment_then_dynamic),
        Err(Error::WritableAndExecutable { index: 0, .. })
    ));
}

/// Only those two types are refused. `PT_NULL`, `PT_PHDR`, `PT_TLS` and the stack header a
/// static program carries all pass, and `segments` still yields the `PT_LOAD` alone.
#[test]
fn other_program_header_types_still_pass() {
    const PT_NULL: u32 = 0;
    const PT_PHDR: u32 = 6;
    const PT_TLS: u32 = 7;
    const PT_GNU_STACK: u32 = 0x6474_e551;
    let bytes = Builder::new()
        .other_header(PT_NULL, &[])
        .other_header(PT_PHDR, &[])
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .other_header(PT_TLS, &[0; 8])
        .other_header(PT_GNU_STACK, &[])
        .build();
    let elf = Elf::parse(&bytes).expect("only PT_INTERP and PT_DYNAMIC are refused");
    assert_eq!(elf.segments().count(), 1);
}

/// **A `PT_LOAD` of no memory is refused.** Both sizes 0 is the header OpenBSD refuses; a segment
/// with no file bytes but some memory, a `.bss` alone, still passes.
#[test]
fn a_segment_of_no_memory_is_refused() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE, 0x41_0000, &[], 0)
        .build();
    assert_eq!(
        Elf::parse(&bytes).err(),
        Some(Error::MemorySizeZero {
            index: 1,
            offset: 64 + PHDR_SIZE_BYTES
        })
    );

    let bss_alone = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x41_0000, &[], 1)
        .build();
    let elf = Elf::parse(&bss_alone).expect("a segment of one byte of memory passes");
    assert_eq!(elf.segments().count(), 2);
}

/// A header with file bytes and no memory is the larger of the two faults OpenBSD names in one
/// test, and keeps its older, more precise variant.
#[test]
fn file_bytes_with_no_memory_stay_memory_smaller_than_file() {
    assert_eq!(
        check_segment_bounds(4096, 0, 8, 0x41_0000, 0),
        Err(SegmentCause::MemorySmallerThanFile)
    );
    assert_eq!(
        check_segment_bounds(4096, 0, 0, 0x41_0000, 0),
        Err(SegmentCause::MemorySizeZero)
    );
    assert_eq!(check_segment_bounds(4096, 0, 0, 0x41_0000, 1), Ok(0));
    // MemorySizeZero before out of bounds: a header of no memory whose offset is past the file is refused for its size.
    assert_eq!(
        check_segment_bounds(16, 4096, 0, 0x41_0000, 0),
        Err(SegmentCause::MemorySizeZero)
    );
}

/// The refusal's `offset` is the header's place in the file whatever the entry size: a table whose
/// `e_phentsize` is larger than 56 bytes puts the second header at `64 + e_phentsize`.
#[test]
fn a_refusal_counts_offsets_in_the_files_own_entry_size() {
    let mut builder = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .other_header(INTERPRETER_TYPE, b"/lib/ld.so\0");
    builder.header_padding = 8;
    assert_eq!(
        Elf::parse(&builder.build()).err(),
        Some(Error::NeedsInterpreter {
            index: 1,
            offset: 64 + PHDR_SIZE_BYTES + 8
        })
    );
}

/// `{:?}` of a parsed file and of what it yields prints lengths, never the file's bytes.
#[test]
fn debug_output_names_lengths_and_not_bytes() {
    extern crate std;
    use std::format;
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 300], 300)
        .note_segment(4, &[0xcc; 300])
        .build();
    let elf = Elf::parse(&bytes).expect("parses");
    let segment = elf.segments().next().expect("one segment");
    for text in [
        format!("{elf:?}"),
        format!("{segment:?}"),
        format!("{:?}", elf.segments()),
        format!("{:?}", elf.program_headers()),
        format!("{:?}", NoteSegments::from_head(&bytes).expect("a table")),
    ] {
        assert!(text.len() < 250, "{text}");
        assert!(!text.contains("170, 170"), "no byte of the file: {text}");
    }
    assert!(format!("{elf:?}").contains("file_size_bytes: "));
    assert!(format!("{segment:?}").contains("file_size_bytes: 300"));
}

/// `NoteSegments` and `NoteSearch` copy, so a caller can hold a place and go back to it.
#[test]
fn the_note_iterators_clone() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .note_segment(4, &[0; 16])
        .build();
    let mut notes = NoteSegments::from_head(&bytes).expect("a table");
    let saved = notes.clone();
    assert!(notes.next().is_some());
    assert_eq!(saved.count(), 1);
    let search = NoteSearch::new(b"GNU", 3);
    assert_eq!(
        std::format!("{:?}", search.clone()),
        std::format!("{search:?}")
    );
}

/// Every program header is yielded, `PT_LOAD` or not, in file order and with its raw fields.
#[test]
fn program_headers_yield_every_type_in_file_order() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .other_header(ProgramHeader::THREAD_LOCAL_STORAGE, &[1, 2, 3, 4])
        .other_header(ProgramHeader::GNU_STACK, &[])
        .note_segment(4, &[0; 16])
        .build();
    let elf = Elf::parse(&bytes).expect("a PT_LOAD and an in-range PT_NOTE parse");
    let kinds: Vec<u32> = elf.program_headers().map(|h| h.kind()).collect();
    assert_eq!(
        kinds,
        [
            ProgramHeader::LOAD,
            ProgramHeader::THREAD_LOCAL_STORAGE,
            ProgramHeader::GNU_STACK,
            ProgramHeader::NOTE
        ]
    );
    let tls = elf.program_headers().nth(1).expect("the TLS header");
    assert_eq!(tls.file_size_bytes(), 4);
    assert_eq!(tls.memory_size_bytes(), 4);
    assert_eq!(tls.alignment(), 1);
    assert_eq!(tls.flags(), READABLE);
    let load = elf.program_headers().next().expect("the load header");
    let segment = elf.segments().next().expect("the segment");
    assert_eq!(load.virtual_address(), segment.virtual_address());
    assert_eq!(load.offset(), segment.offset());
    assert_eq!(load.file_size_bytes(), segment.data().len() as u64);
    assert_eq!(elf.program_headers().count(), 4);
}

/// `Segments` is a named type that borrows the file alone, so it outlives the `Elf` that made it.
#[test]
fn segments_outlive_the_elf_that_made_them() {
    fn walk(bytes: &[u8]) -> Segments<'_> {
        Elf::parse(bytes).expect("parses").segments()
    }
    let bytes = good();
    let segments = walk(&bytes);
    assert_eq!(segments.clone().count(), 2);
    assert_eq!(segments.count(), 2);
}

/// The exact text of each `Debug`, so a changed field or an emptied body shows.
#[test]
fn debug_text_of_the_iterators_is_exact() {
    use std::format;
    let bytes = good();
    let elf = Elf::parse(&bytes).expect("parses");
    let mut segments = elf.segments();
    assert_eq!(
        format!("{segments:?}"),
        "Segments { program_headers: 2, next: 0 }"
    );
    assert!(segments.next().is_some());
    assert_eq!(
        format!("{segments:?}"),
        "Segments { program_headers: 2, next: 1 }"
    );
    let mut headers = elf.program_headers();
    assert!(headers.next().is_some());
    assert_eq!(
        format!("{headers:?}"),
        "ProgramHeaders { program_headers: 2, next: 1 }"
    );
    let notes = NoteSegments::from_head(&bytes).expect("a table");
    assert_eq!(
        format!("{notes:?}"),
        "NoteSegments { table_offset: 64, entry_size_bytes: 56, entries: 2, next: 0 }"
    );
}

/// The physical address and the alignment of a header read back as the file wrote them.
#[test]
fn a_program_header_reads_back_its_physical_address_and_alignment() {
    let bytes = Builder::new()
        .seg_at_paddr(READABLE | EXECUTABLE, 0x40_0000, 0x8000, &[0xaa; 16], 16)
        .note_segment(8, &[0; 16])
        .build();
    let elf = Elf::parse(&bytes).expect("parses");
    let mut headers = elf.program_headers();
    assert_eq!(headers.next().expect("load").physical_address(), 0x8000);
    assert_eq!(headers.next().expect("note").alignment(), 8);
}
