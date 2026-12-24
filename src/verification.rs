use super::*;

/// Falsification: replayable `falsifications/verification.check_segment_bounds_never_panics.patch`
/// **The per-segment bounds check never panics.** `check_segment_bounds` does the arithmetic a
/// hostile program header weaponizes (`offset + filesz`, `vaddr + memsz`). This proves it never
/// panics or overflows, for any file length and any field values. This is the leaf of the
/// parser's panic surface, factored out of the loop so bounded model checking can reach it (the
/// whole-parse proof cannot).
#[kani::proof]
fn check_segment_bounds_never_panics() {
    let _ = check_segment_bounds(
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
}

/// Falsification: replayable `falsifications/verification.a_passing_check_yields_an_in_bounds_range.patch`
/// **A passing check yields a valid, in-file range.** If `check_segment_bounds` returns
/// `Ok(end)` then `p_offset <= end <= file_len`, so the caller's slice `bytes[p_offset..end]` is
/// in bounds. This is the guarantee that makes `segment_at`'s slice safe, proved for every input,
/// which is what the intractable whole-parse totality proof was really reaching for.
#[kani::proof]
fn a_passing_check_yields_an_in_bounds_range() {
    let file_len: usize = kani::any();
    let p_offset: usize = kani::any();
    if let Ok(end) = check_segment_bounds(file_len, p_offset, kani::any(), kani::any(), kani::any())
    {
        assert!(p_offset <= end);
        assert!(end <= file_len);
    }
}

/// Falsification: replayable `falsifications/verification.a_passing_check_has_no_virtual_address_overflow.patch`
/// **A passing check guarantees the virtual range does not overflow.** If it returns `Ok`, then
/// `vaddr + memsz` did not wrap, so the later unchecked `seg.virtual_address + seg.memory_size_bytes`
/// in `validate` cannot panic. This proves the cross-function invariant by hand-off through the
/// type.
#[kani::proof]
fn a_passing_check_has_no_virtual_address_overflow() {
    let vaddr: u64 = kani::any();
    let memsz: u64 = kani::any();
    if check_segment_bounds(kani::any(), kani::any(), kani::any(), vaddr, memsz).is_ok() {
        assert!(vaddr.checked_add(memsz).is_some());
    }
}

/// Falsification: replayable `falsifications/verification.page_range_is_panic_free_and_ordered.patch`
/// **`page_range` is panic-free and ordered for any segment and any page size.** A segment parsed
/// on one page size may be asked about another, where `parse`'s guarantee does not hold. For every
/// `virtual_address` and `memory_size_bytes`, including the near-`u64::MAX` values a hostile file
/// names, and every page size a `PageBytes` can hold (each power of two from 1 to 2^63), the
/// saturating arithmetic neither panics nor returns an inverted range.
#[kani::proof]
fn page_range_is_panic_free_and_ordered() {
    let seg = Segment {
        virtual_address: kani::any(),
        physical_address: kani::any(),
        memory_size_bytes: kani::any(),
        flags: kani::any(),
        offset: kani::any(),
        alignment: kani::any(),
        data: &[],
    };
    let page_bytes = PageBytes::new(1 << (kani::any::<u8>() % 64)).unwrap();
    let range = seg.page_range(page_bytes);
    assert!(range.start <= range.end);
}

/// Falsification: replayable `falsifications/verification.a_program_header_offset_is_a_whole_header_inside_the_table.patch`
/// **A program header offset that passes is a whole header inside the table.** If
/// `program_header_offset` returns `Some(off)`, then `off + PHDR_SIZE_BYTES` does not wrap and is at most
/// `table_end`, so the slice `segment_at`, `ProgramHeaders::next` and the note walk take is in bounds. For every offset,
/// index, entry size and table end, with no precondition from `parse`.
#[kani::proof]
fn a_program_header_offset_is_a_whole_header_inside_the_table() {
    let table_end: usize = kani::any();
    if let Some(off) = program_header_offset(kani::any(), kani::any(), kani::any(), table_end) {
        assert!(
            off.checked_add(PHDR_SIZE_BYTES)
                .is_some_and(|end| end <= table_end)
        );
    }
}

/// Falsification: replayable `falsifications/verification.a_page_rounded_end_that_passes_is_exact.patch`
/// **A segment whose page-rounded end passes has an exact page range on that page size.** If
/// `page_rounded_end` returns `Some(end)`, the rounding did not wrap: `end` is a whole number of
/// pages, it holds the segment, and `page_range` on the same page size ends there rather than at a
/// saturated `u64::MAX`. For every address, size and page size, so the check in `validate` is what
/// keeps the overlap check off saturated ranges.
#[kani::proof]
fn a_page_rounded_end_that_passes_is_exact() {
    let seg = Segment {
        virtual_address: kani::any(),
        physical_address: 0,
        memory_size_bytes: kani::any(),
        flags: 0,
        offset: 0,
        alignment: 0,
        data: &[],
    };
    let page_bytes = PageBytes::new(1 << (kani::any::<u8>() % 64)).unwrap();
    if let Some(end) = page_rounded_end(seg.virtual_address, seg.memory_size_bytes, page_bytes) {
        assert!(end % page_bytes.get() == 0);
        assert!(end - seg.virtual_address >= seg.memory_size_bytes);
        assert!(seg.page_range(page_bytes).end == end);
    }
}

/// Falsification: replayable `falsifications/verification.a_passing_check_has_memory.patch`
/// **A passing check names a segment of some memory.** If `check_segment_bounds` returns `Ok`,
/// then `memsz` is not 0, so no `PT_LOAD` that `parse` passes has a memory size of 0, and every one has a page
/// range of at least one page. For every file length and field values.
#[kani::proof]
fn a_passing_check_has_memory() {
    let memsz: u64 = kani::any();
    if check_segment_bounds(kani::any(), kani::any(), kani::any(), kani::any(), memsz).is_ok() {
        assert!(memsz != 0);
    }
}

/// Falsification: replayable `falsifications/verification.only_interpreter_and_dynamic_headers_are_refused.patch`
/// **Exactly two program header types ask for dynamic linking.** `dynamic_linking_refusal`
/// refuses a `PT_INTERP` as `NeedsInterpreter` and a `PT_DYNAMIC` as `NeedsDynamicLinking`, each
/// naming the header it was given, and passes every other type. For every `p_type`, index and
/// offset.
#[kani::proof]
fn only_interpreter_and_dynamic_headers_are_refused() {
    let p_type: u32 = kani::any();
    let index: usize = kani::any();
    let offset: usize = kani::any();
    let refusal = dynamic_linking_refusal(p_type, index, offset);
    match p_type {
        PT_INTERP => assert!(refusal == Some(Error::NeedsInterpreter { index, offset })),
        PT_DYNAMIC => assert!(refusal == Some(Error::NeedsDynamicLinking { index, offset })),
        _ => assert!(refusal.is_none()),
    }
}

/// Falsification: replayable `falsifications/verification.base_alignment_refusal_is_exact.patch`
/// **The base-alignment refusal is exact.** Under `base_alignment_refusal`, `None` means the base
/// is a multiple of the page size and of `load_alignment` when that is above 1, and `Some(a)`
/// means `a` is one of those two values and the base is not a multiple of it. For every base and
/// every power-of-two page size and load alignment.
#[kani::proof]
fn base_alignment_refusal_is_exact() {
    let base_address: u64 = kani::any();
    let page_shift: u8 = kani::any();
    let load_shift: u8 = kani::any();
    kani::assume(page_shift < 64);
    kani::assume(load_shift < 64);
    let page_bytes = PageBytes::new(1u64 << page_shift).unwrap();
    let load_alignment = 1u64 << load_shift;
    match base_alignment_refusal(base_address, page_bytes, load_alignment) {
        None => {
            assert_eq!(base_address % page_bytes.get(), 0);
            assert!(load_alignment <= 1 || base_address % load_alignment == 0);
        }
        Some(alignment) => {
            assert!(alignment == page_bytes.get() || alignment == load_alignment);
            assert_ne!(base_address % alignment, 0);
        }
    }
}

/// Falsification: replayable `falsifications/verification.rebased_virtual_address_is_the_checked_sum.patch`
/// **A rebased address is the checked sum.** `Some(v)` is `base_address + offset`, and `None` is
/// an addition that overflows.
#[kani::proof]
fn rebased_virtual_address_is_the_checked_sum() {
    let base_address: u64 = kani::any();
    let offset: u64 = kani::any();
    match rebased_virtual_address(base_address, offset) {
        Some(value) => assert_eq!(Some(value), base_address.checked_add(offset)),
        None => assert!(base_address.checked_add(offset).is_none()),
    }
}

/// Falsification: replayable `falsifications/verification.rebased_segment_range_is_the_checked_sum.patch`
/// **A rebased segment range is the checked sum.** `Some((start, end))` is `base_address +
/// virtual_address` and that plus `memory_size_bytes`, and `None` means one of those additions
/// overflows.
#[kani::proof]
fn rebased_segment_range_is_the_checked_sum() {
    let base_address: u64 = kani::any();
    let virtual_address: u64 = kani::any();
    let memory_size_bytes: u64 = kani::any();
    match rebased_segment_range(base_address, virtual_address, memory_size_bytes) {
        Some((start, end)) => {
            assert_eq!(Some(start), base_address.checked_add(virtual_address));
            assert_eq!(Some(end), start.checked_add(memory_size_bytes));
        }
        None => assert!(
            base_address.checked_add(virtual_address).is_none()
                || base_address
                    .checked_add(virtual_address)
                    .and_then(|start| start.checked_add(memory_size_bytes))
                    .is_none()
        ),
    }
}

/// Falsification: replayable `falsifications/verification.rebased_relocation_number_is_the_signed_sum.patch`
/// **A rebased relocation number is the exact signed sum.** `Some(v)` is `base_address + r_addend`
/// within `0..=u64::MAX`, and `None` is a sum outside that range.
#[kani::proof]
fn rebased_relocation_number_is_the_signed_sum() {
    let base_address: u64 = kani::any();
    let addend: i64 = kani::any();
    let expected = u64::try_from(i128::from(base_address) + i128::from(addend)).ok();
    assert_eq!(rebased_relocation_number(base_address, addend), expected);
}

/// Falsification: replayable `falsifications/verification.relocation_table_end_is_the_checked_sum.patch`
/// **A relocation table's end is the checked sum.** `Some(end)` is `table_virtual_address + size`,
/// and `None` is an addition that overflows.
#[kani::proof]
fn relocation_table_end_is_the_checked_sum() {
    let table_virtual_address: u64 = kani::any();
    let size: u64 = kani::any();
    match relocation_table_end(table_virtual_address, size) {
        Some(end) => assert_eq!(Some(end), table_virtual_address.checked_add(size)),
        None => assert!(table_virtual_address.checked_add(size).is_none()),
    }
}

/// Falsification: replayable `falsifications/verification.a_relocation_table_in_a_segment_has_an_in_bounds_file_range.patch`
/// **A table mapped into a segment's file bytes is inside them.** When
/// `relocation_table_file_range` returns `Some((start, end))`, the table lies inside the segment's
/// file-backed virtual range, `start` is the segment's file start plus the delta, `end - start` is
/// the table size, and both lie within the segment's file range.
#[kani::proof]
fn a_relocation_table_in_a_segment_has_an_in_bounds_file_range() {
    let table_virtual_address: u64 = kani::any();
    let table_end: u64 = kani::any();
    let segment_virtual_address: u64 = kani::any();
    let segment_file_size: u64 = kani::any();
    let segment_file_start: usize = kani::any();
    let segment_file_end: usize = kani::any();
    if let Some((start, end)) = relocation_table_file_range(
        table_virtual_address,
        table_end,
        segment_virtual_address,
        segment_file_size,
        segment_file_start,
        segment_file_end,
    ) {
        assert!(table_virtual_address >= segment_virtual_address);
        let segment_virtual_end = segment_virtual_address
            .checked_add(segment_file_size)
            .unwrap();
        assert!(table_end <= segment_virtual_end);
        let delta = usize::try_from(table_virtual_address - segment_virtual_address).unwrap();
        assert_eq!(Some(start), segment_file_start.checked_add(delta));
        let table_size = usize::try_from(table_end - table_virtual_address).unwrap();
        assert_eq!(Some(end), start.checked_add(table_size));
        assert!(start >= segment_file_start);
        assert!(end <= segment_file_end);
    }
}

/// Falsification: replayable `falsifications/verification.a_relocation_target_is_eight_bytes_inside_its_segment.patch`
/// **The eight-byte target test is exact.** The helper returns true exactly when `r_offset >=
/// segment_virtual_address` and `r_offset + 8 <= segment_virtual_address + memory_size_bytes`,
/// with both sums taken in `u128`; it returns false otherwise.
#[kani::proof]
fn a_relocation_target_is_eight_bytes_inside_its_segment() {
    let r_offset: u64 = kani::any();
    let segment_virtual_address: u64 = kani::any();
    let memory_size_bytes: u64 = kani::any();
    let expected = r_offset >= segment_virtual_address
        && u128::from(r_offset) + 8
            <= u128::from(segment_virtual_address) + u128::from(memory_size_bytes);
    assert_eq!(
        relocation_target_is_inside(r_offset, segment_virtual_address, memory_size_bytes),
        expected
    );
}
