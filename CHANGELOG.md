# Changelog

Dates are UTC. One line per release, what changed and why, so a reader of the diff has the
sentence beside it.

## Unreleased

- First version.
- `Segment::page_range` answers a `core::ops::Range<u64>` rather than a `(u64, u64)` pair, so
  the end is plainly exclusive and the range works with `contains` and the standard library's
  other range methods.
- The parse refuses a dynamically linked program, one with a `PT_INTERP` or `PT_DYNAMIC` program
  header (`NeedsInterpreter`, `NeedsDynamicLinking`), so a loader no longer looks for those headers
  itself. It also refuses a `PT_LOAD` whose `p_memsz` is 0 (`EmptySegment`), as OpenBSD's program
  loader does.

## BUGS

- The template's lag check guards the CI pin, not this file; a change that matters to a user of
  the crate belongs in a release line here.
