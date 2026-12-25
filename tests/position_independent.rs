//! The position-independent parse against real toolchain output.
//!
//! Each file under `tests/fixtures/position-independent/` was produced by a real compiler or
//! linker, and every relocation the parse reports is compared with the file's own table:
//!
//! | fixture | command |
//! |---|---|
//! | `rust_none_x86_64.elf` | `rustc --edition 2024 -C panic=abort --target x86_64-unknown-none none.rs` |
//! | `rust_musl_x86_64.elf` | `rustc --edition 2024 -C panic=abort --target x86_64-unknown-linux-musl -C link-self-contained=no -C linker=rust-lld -C link-arg=-nostdlib small.rs` |
//! | `rust_gnu_static_x86_64.elf` | `rustc --edition 2024 -C panic=abort --target x86_64-unknown-linux-gnu -C target-feature=+crt-static -C link-arg=-nostdlib -C link-arg=-nostartfiles small.rs` |
//! | `gcc_static_pie_x86_64.elf` | `gcc -static-pie -nostdlib -Wl,-e,_start gcc.c` |
//! | `gcc_shared_x86_64.elf` | `gcc -shared -Wl,-e,_start shared.c` |
//!
//! The Rust sources are `#![no_std] #![no_main]` programs: `none.rs` holds a `#[used]` table of
//! three function pointers, and `small.rs` (used by the musl and crt-static builds) a table of two.
//! `gcc.c` holds an `ifunc` resolver beside a table, so the file carries an `IRELATIVE` entry.
//! `shared.c` defines `void _start(void) {}` so the shared object has an entry point.
//!
//! Written on 2026-12-24 (UTC) with `rustc 1.100.1 (20ddd0171 2026-11-25)` and
//! `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0`; `gcc_shared_x86_64.elf` uses the same `gcc`.

use static_elf::{Elf, Error, MACHINE_X86_64, Relocation};

/// A multiple of 64 KiB and 2 MiB, so no fixture's `p_align` refuses it.
const BASE: u64 = 0x4000_0000;

const RUST_NONE: &[u8] = include_bytes!("fixtures/position-independent/rust_none_x86_64.elf");
const RUST_MUSL: &[u8] = include_bytes!("fixtures/position-independent/rust_musl_x86_64.elf");
const RUST_GNU: &[u8] = include_bytes!("fixtures/position-independent/rust_gnu_static_x86_64.elf");
const GCC: &[u8] = include_bytes!("fixtures/position-independent/gcc_static_pie_x86_64.elf");
const GCC_SHARED: &[u8] = include_bytes!("fixtures/position-independent/gcc_shared_x86_64.elf");

const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_IRELATIVE: u32 = 37;

/// `(r_offset, kind, r_addend)` of every entry in the file's `DT_RELA` table, read from the file's
/// own bytes, so the test does not take the crate's word for what the file holds.
fn raw_relocations(bytes: &[u8]) -> Vec<(u64, u32, i64)> {
    fn u16le(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at], bytes[at + 1]])
    }
    fn u32le(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }
    fn u64le(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ])
    }
    let phoff = usize::try_from(u64le(bytes, 32)).unwrap();
    let phentsize = usize::from(u16le(bytes, 54));
    let phnum = usize::from(u16le(bytes, 56));
    let mut loads = Vec::new();
    let mut dynamic = None;
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        let kind = u32le(bytes, ph);
        let offset = u64le(bytes, ph + 8);
        let virtual_address = u64le(bytes, ph + 16);
        let file_size = u64le(bytes, ph + 32);
        match kind {
            1 => loads.push((offset, virtual_address, file_size)),
            2 => dynamic = Some((offset, file_size)),
            _ => {}
        }
    }
    let Some((dynamic_offset, dynamic_size)) = dynamic else {
        return Vec::new();
    };
    let mut rela_virtual_address = None;
    let mut rela_size = 0u64;
    let mut at = usize::try_from(dynamic_offset).unwrap();
    let end = at + usize::try_from(dynamic_size).unwrap();
    while at + 16 <= end {
        let tag = i64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ]);
        let value = u64le(bytes, at + 8);
        match tag {
            0 => break,
            7 => rela_virtual_address = Some(value),
            8 => rela_size = value,
            _ => {}
        }
        at += 16;
    }
    let Some(rela_virtual_address) = rela_virtual_address else {
        return Vec::new();
    };
    let Some((file_offset, load_virtual_address, _size)) =
        loads.iter().copied().find(|(_, vaddr, size)| {
            rela_virtual_address >= *vaddr && rela_virtual_address + rela_size <= vaddr + size
        })
    else {
        panic!("the DT_RELA table lies in no PT_LOAD");
    };
    let start =
        usize::try_from(file_offset + (rela_virtual_address - load_virtual_address)).unwrap();
    let mut out = Vec::new();
    for i in 0..(rela_size / 24) {
        let entry = start + usize::try_from(i).unwrap() * 24;
        let r_offset = u64le(bytes, entry);
        let r_info = u64le(bytes, entry + 8);
        let addend = i64::from_le_bytes([
            bytes[entry + 16],
            bytes[entry + 17],
            bytes[entry + 18],
            bytes[entry + 19],
            bytes[entry + 20],
            bytes[entry + 21],
            bytes[entry + 22],
            bytes[entry + 23],
        ]);
        out.push((r_offset, r_info as u32, addend));
    }
    out
}

/// The index and file offset of the `PT_DYNAMIC` program header, read from the file's own bytes.
fn dynamic_header(bytes: &[u8]) -> (usize, usize) {
    fn u16le(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at], bytes[at + 1]])
    }
    fn u32le(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }
    fn u64le(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ])
    }
    let phoff = usize::try_from(u64le(bytes, 32)).unwrap();
    let phentsize = usize::from(u16le(bytes, 54));
    let phnum = usize::from(u16le(bytes, 56));
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        if u32le(bytes, ph) == 2 {
            return (i, ph);
        }
    }
    panic!("no PT_DYNAMIC program header");
}

/// Every claim the tests make about one fixture.
fn check(bytes: &[u8], expected_relative_at_least: usize, expected_indirect: bool) {
    let elf = Elf::parse_position_independent_for_machine(bytes, MACHINE_X86_64, BASE)
        .expect("a real static PIE parses");

    let raw_entry = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    assert_eq!(elf.entry(), BASE + raw_entry);

    let segments: Vec<_> = elf.segments().collect();
    let headers: Vec<_> = elf.program_headers().collect();
    let loads: Vec<_> = headers
        .iter()
        .filter(|header| header.kind() == static_elf::ProgramHeader::LOAD)
        .collect();
    assert_eq!(segments.len(), loads.len());
    for (segment, header) in segments.iter().zip(loads) {
        assert_eq!(segment.virtual_address(), BASE + header.virtual_address());
        assert_eq!(segment.physical_address(), header.physical_address());
        assert_eq!(segment.offset(), header.offset());
        assert_eq!(segment.file_size_bytes(), header.file_size_bytes());
        assert_eq!(segment.memory_size_bytes(), header.memory_size_bytes());
        assert_eq!(segment.alignment(), header.alignment());
    }

    let raw = raw_relocations(bytes);
    let parsed: Vec<_> = elf.relocations().collect();
    assert_eq!(parsed.len(), raw.len(), "every entry is reported");
    let mut relative = 0usize;
    let mut indirect = 0usize;
    for (relocation, (r_offset, kind, addend)) in parsed.iter().zip(&raw) {
        assert_eq!(relocation.virtual_address(), BASE + r_offset);
        match relocation {
            Relocation::Relative(entry) => {
                assert_eq!(*kind, R_X86_64_RELATIVE);
                assert_eq!(entry.virtual_address(), BASE + r_offset);
                assert_eq!(entry.value(), BASE.checked_add_signed(*addend).unwrap());
                relative += 1;
            }
            Relocation::IndirectRelative(entry) => {
                assert_eq!(*kind, R_X86_64_IRELATIVE);
                assert_eq!(entry.virtual_address(), BASE + r_offset);
                assert_eq!(
                    entry.resolver_virtual_address(),
                    BASE.checked_add_signed(*addend).unwrap()
                );
                indirect += 1;
            }
            _ => panic!("a kind this test does not know"),
        }
    }
    assert!(
        relative >= expected_relative_at_least,
        "relative {relative}"
    );
    assert_eq!(indirect > 0, expected_indirect, "indirect {indirect}");

    // The ET_EXEC parse keeps refusing the same file.
    assert_eq!(
        Elf::parse_for_machine(bytes, MACHINE_X86_64).err(),
        Some(Error::NeedsRelocation)
    );
}

#[test]
fn the_rust_none_fixture_parses() {
    check(RUST_NONE, 3, false);
}

#[test]
fn the_rust_musl_fixture_parses() {
    check(RUST_MUSL, 1, false);
}

#[test]
fn the_rust_gnu_crt_static_fixture_parses() {
    check(RUST_GNU, 1, false);
}

#[test]
fn the_gcc_static_pie_fixture_has_an_irelative_entry() {
    check(GCC, 1, true);
}

#[test]
fn a_gcc_shared_object_with_an_entry_is_refused() {
    let (index, offset) = dynamic_header(GCC_SHARED);
    assert!(matches!(
        Elf::parse_position_independent_for_machine(GCC_SHARED, MACHINE_X86_64, BASE),
        Err(Error::MissingPositionIndependentFlag { index: i, offset: o, .. })
            if (i, o) == (index, offset)
    ));
}

#[test]
fn a_base_of_two_kibibytes_is_refused_for_these_files() {
    // The files' `p_align` is 0x1000, so a 2 KiB base is refused for the page alone.
    assert!(matches!(
        Elf::parse_position_independent_for_machine(RUST_NONE, MACHINE_X86_64, 0x800),
        Err(Error::MisalignedBaseAddress { .. })
    ));
}

#[test]
fn every_fixture_is_smaller_than_twenty_kibibytes() {
    for file in [RUST_NONE, RUST_MUSL, RUST_GNU, GCC, GCC_SHARED] {
        assert!(file.len() < 20 * 1024, "{} bytes", file.len());
    }
}
