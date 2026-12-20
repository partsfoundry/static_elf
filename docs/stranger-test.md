# The stranger cadence

The release's whole claim is that a stranger, given this repository and nothing else, can build
the crate and run its proofs from the README alone. A real agent runs that check on a
cadence, and the weekly `stranger cadence` job fails when the
last run is past 28 days.

What a run is:

1. Clone the repository fresh.
2. Follow the README and nothing else: build, test, and run the proofs.
   The README must name the build and test commands (with any feature a test target needs), the
   bare-metal build with `rustup target add`, the Kani install before the first `cargo kani`, how
   long the proofs take and how to run one harness, what a passing run prints that looks alarming,
   how to run and revert one falsification patch, and how to check the minimum Rust version.
   Each one it lacks is a finding.
3. Note every place the README lied, omitted, or assumed. Those are findings against the README,
   not against the stranger.
4. Record the date on the line below.

Last run: 2026-12-01

Result of that run, the first, on version 0.1.0 at `5eb09ec` before any tag: the stranger reached a
passing build, the three bare-metal builds, 55 unit tests, the fixture test and 3 documentation
tests, all 9 Kani proofs in about three minutes at `-j 3`, one falsification patch failing its
harness, the minimum Rust version, and a program of its own run over 30 real and altered Executable and Linkable Format (ELF) files,
without opening a source file. It found four false statements: the README said the parse refuses a
file that names an interpreter, and at that commit it did not; `BadVersion` named `e_version` and checks
`EI_VERSION`; the policy table left out `SegmentUnreachable`; and the README had each falsification
record fail at its own assertion, and the one tried fails at an overflow check. The same pull
request corrects all four and fills the gaps it found. The questions about behavior are answered in
[the run appendix](stranger-test-run-2026-12-01.md), each with its citation. The test passes. That
appendix is the full record.
