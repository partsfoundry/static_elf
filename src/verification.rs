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
