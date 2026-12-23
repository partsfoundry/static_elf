//! Tests of [`Headers`], the parse from a file's first bytes and its length.

use super::*;
use crate::forge::Builder;
extern crate std;
use std::format;
use std::vec::Vec;

/// Code and data, each body placed so its offset equals its address modulo 4 KiB.
fn congruent() -> Vec<u8> {
    let mut builder = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE | WRITABLE, 0x41_0123, &[0xbb; 8], 4096);
    builder.congruent = true;
    builder.build()
}

/// Where the program header table of a forged image ends: two headers after the file header.
const TABLE_END: usize = 64 + 2 * 56;

#[test]
fn the_headers_alone_give_what_the_whole_file_gives() {
    let bytes = congruent();
    let elf = Elf::parse(&bytes).expect("the whole file parses");
    let headers =
        Headers::parse(&bytes[..TABLE_END], bytes.len() as u64).expect("the headers parse");

    assert_eq!(headers.entry(), elf.entry());
    assert_eq!(headers.file_size_bytes(), bytes.len());
    let ours: Vec<_> = headers.loadable_headers().collect();
    let theirs: Vec<_> = elf.segments().collect();
    assert_eq!(ours.len(), 2);
    for (header, segment) in ours.iter().zip(&theirs) {
        assert_eq!(header.kind(), ProgramHeader::LOAD);
        assert_eq!(header.offset(), segment.offset());
        assert_eq!(header.virtual_address(), segment.virtual_address());
        assert_eq!(header.file_size_bytes(), segment.file_size_bytes());
        assert_eq!(header.memory_size_bytes(), segment.memory_size_bytes());
        assert_eq!(header.flags(), segment.flags());
        let start = header.offset() as usize;
        let end = start + header.file_size_bytes() as usize;
        assert_eq!(&bytes[start..end], segment.data());
    }
    assert_eq!(ours[1].offset() % 4096, 0x123);
    assert!(headers.program_headers().eq(elf.program_headers()));
}

/// A file laid out with each segment's bytes straight after the table parses whole, and is
/// refused from its headers, naming the first segment.
#[test]
fn a_segment_whose_offset_and_virtual_address_differ_in_the_page_is_refused() {
    let bytes = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .build();
    assert!(Elf::parse(&bytes).is_ok());
    assert_eq!(
        Headers::parse(&bytes, bytes.len() as u64).err(),
        Some(Error::SegmentNotCongruent {
            index: 0,
            offset: 64
        })
    );
}

/// Offsets congruent modulo 4 KiB but not 16 KiB pass on 4 KiB pages and are refused on 16 KiB.
#[test]
fn congruence_follows_the_page_size_given() {
    let bytes = congruent();
    let len = bytes.len() as u64;
    let sixteen = PageBytes::new(16384).unwrap();
    assert!(Headers::parse_with(&bytes, len, NATIVE_MACHINE, PageBytes::FOUR_KIBIBYTES).is_ok());
    assert_eq!(
        Headers::parse_with(&bytes, len, NATIVE_MACHINE, sixteen).err(),
        Some(Error::SegmentNotCongruent {
            index: 0,
            offset: 64
        })
    );
}

#[test]
fn congruent_compares_the_offset_within_the_page() {
    let four = PageBytes::FOUR_KIBIBYTES;
    assert!(crate::parse::is_congruent(0x1234, 0x40_1234, four));
    assert!(crate::parse::is_congruent(0x5234, 0x40_1234, four));
    assert!(!crate::parse::is_congruent(0x1234, 0x40_0235, four));
    assert!(!crate::parse::is_congruent(0x1000, 0x40_0800, four));
    assert!(crate::parse::is_congruent(0x1000, 0x40_0000, four));
    assert!(!crate::parse::is_congruent(
        0x1000,
        0x40_0000,
        PageBytes::new(16384).unwrap()
    ));
    assert!(crate::parse::is_congruent(0, 0, PageBytes::new(1).unwrap()));
}

/// A head that stops short of the table says where the table ends; one that reaches it parses.
#[test]
fn a_short_head_says_how_much_it_needs() {
    let bytes = congruent();
    let len = bytes.len() as u64;
    assert_eq!(
        Headers::parse(&bytes[..63], len).err(),
        Some(Error::TooSmall)
    );
    assert_eq!(
        Headers::parse(&bytes[..TABLE_END - 1], len).err(),
        Some(Error::ProgramHeadersOutOfBounds {
            needed_bytes: TABLE_END
        })
    );
    assert!(Headers::parse(&bytes[..TABLE_END], len).is_ok());
}

/// The segments are checked against the length given, not against the head.
#[test]
fn a_segment_past_the_length_given_is_refused() {
    let bytes = congruent();
    let len = bytes.len() as u64;
    assert_eq!(
        Headers::parse(&bytes[..TABLE_END], len - 1).err(),
        Some(Error::SegmentOutOfBounds {
            index: 1,
            offset: 64 + 56
        })
    );
    // A file longer than its segments need is fine.
    assert!(Headers::parse(&bytes[..TABLE_END], len + 4096).is_ok());
}

/// Bytes of the head past the length given are not the file's, so a table that lies past that
/// length is out of bounds even when the head holds it.
#[test]
fn a_head_longer_than_the_file_is_cut_to_the_file() {
    let bytes = congruent();
    assert_eq!(
        Headers::parse(&bytes, TABLE_END as u64 - 1).err(),
        Some(Error::ProgramHeadersOutOfBounds {
            needed_bytes: TABLE_END
        })
    );
}

/// The refusals the whole-file parse makes from the headers, the headers alone make too.
#[test]
fn the_header_refusals_are_the_whole_file_parses() {
    let mut writable_code =
        Builder::new().seg(READABLE | WRITABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    writable_code.congruent = true;
    let mut no_entry = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    no_entry.entry = 0x50_0000;
    no_entry.congruent = true;
    let mut position_independent =
        Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    position_independent.e_type = 3;
    let mut overlapping = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .seg(READABLE, 0x40_0800, &[0xbb; 16], 16);
    overlapping.congruent = true;
    for builder in [writable_code, no_entry, position_independent, overlapping] {
        let bytes = builder.build();
        let whole = Elf::parse(&bytes).err();
        assert!(whole.is_some());
        assert_eq!(Headers::parse(&bytes, bytes.len() as u64).err(), whole);
    }
}

#[test]
fn a_named_machine_is_the_one_the_headers_accept() {
    let mut builder = Builder::new().seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16);
    let other = if NATIVE_MACHINE == MACHINE_X86_64 {
        MACHINE_AARCH64
    } else {
        MACHINE_X86_64
    };
    builder.e_machine = other;
    builder.congruent = true;
    let bytes = builder.build();
    let len = bytes.len() as u64;
    assert_eq!(
        Headers::parse(&bytes, len).err(),
        Some(Error::WrongMachine { machine: other })
    );
    assert!(Headers::parse_for_machine(&bytes, len, other).is_ok());
}

#[test]
fn debug_text_of_the_headers_is_exact() {
    let bytes = congruent();
    let headers = Headers::parse(&bytes, bytes.len() as u64).unwrap();
    let file = bytes.len();
    assert_eq!(
        format!("{headers:?}"),
        format!(
            "Headers {{ head_bytes: {file}, file_size_bytes: {file}, entry: 4194304, \
             program_headers: 2 }}"
        )
    );
    let mut loadable_headers = headers.loadable_headers();
    loadable_headers.next();
    assert_eq!(
        format!("{loadable_headers:?}"),
        "LoadableHeaders { program_headers: 2, next: 1 }"
    );
}

/// The loadable headers skip every other type, in file order.
#[test]
fn the_loadable_headers_skip_the_others() {
    let mut builder = Builder::new().note_segment(4, &[0; 12]).seg(
        READABLE | EXECUTABLE,
        0x40_0000,
        &[0xaa; 16],
        16,
    );
    builder.congruent = true;
    let bytes = builder.build();
    let headers = Headers::parse(&bytes, bytes.len() as u64).unwrap();
    assert_eq!(headers.program_headers().count(), 2);
    let loads: Vec<_> = headers.loadable_headers().collect();
    assert_eq!(loads.len(), 1);
    assert_eq!(loads[0].virtual_address(), 0x40_0000);
}

/// A `PT_NOTE` of one bare note header: `namesz` 0, `descsz` 0 and type 1.
const BARE_NOTE: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];

/// A `PT_NOTE` whose range runs past the file is refused from the headers alone, as the whole file
/// refuses it, and an in-range one parses beside the `PT_LOAD`.
#[test]
fn a_note_segment_outside_the_file_is_refused_by_the_headers() {
    let mut builder = Builder::new()
        .seg(READABLE | EXECUTABLE, 0x40_0000, &[0xaa; 16], 16)
        .note_segment(4, &BARE_NOTE);
    builder.congruent = true;
    let bytes = builder.build();
    let len = bytes.len() as u64;
    let ph = 64 + PHDR_SIZE_BYTES;

    let headers = Headers::parse(&bytes, len).expect("an in-range PT_NOTE parses");
    let kinds: Vec<u32> = headers.program_headers().map(|h| h.kind()).collect();
    assert_eq!(kinds, [ProgramHeader::LOAD, ProgramHeader::NOTE]);

    let mut past_the_end = bytes.clone();
    past_the_end[ph + 8..ph + 16].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    assert_eq!(
        Headers::parse(&past_the_end, len).err(),
        Some(Error::SegmentOutOfBounds {
            index: 1,
            offset: ph
        })
    );

    let mut overflowing = bytes.clone();
    overflowing[ph + 8..ph + 16].copy_from_slice(&(u64::MAX - 2).to_le_bytes());
    assert_eq!(
        Headers::parse(&overflowing, len).err(),
        Some(Error::SegmentOffsetOverflow {
            index: 1,
            offset: ph
        })
    );
}
