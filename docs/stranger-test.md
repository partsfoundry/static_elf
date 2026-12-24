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
4. The maintainer who runs the check records the date on the line below and commits the report as
   `docs/stranger-test-run-<date>.md`.

Last run: 2026-12-24

Result of that run, on version 0.1.0-pre.3 at `69dbcc6`: the stranger reached a passing build.
It built the three bare-metal targets, passed 97 unit tests, the two fixture tests and 12
documentation tests, verified all 12 Kani harnesses in 282 seconds (225 seconds at `-j 3`), and
applied all 12 falsification records so each failed its harness. It checked the minimum Rust
version and the example program, and built a consumer crate from a git dependency. The stranger
installed a C linker that `README.md` did not name. It found 13 findings. Findings 1, 2, 4, 5, 11
and 12 are [#54](https://github.com/partsfoundry/static_elf/issues/54),
[#55](https://github.com/partsfoundry/static_elf/issues/55),
[#56](https://github.com/partsfoundry/static_elf/issues/56),
[#57](https://github.com/partsfoundry/static_elf/issues/57),
[#58](https://github.com/partsfoundry/static_elf/issues/58) and
[#59](https://github.com/partsfoundry/static_elf/issues/59). Finding 9 is also in
[#54](https://github.com/partsfoundry/static_elf/issues/54). Pull request
[#53](https://github.com/partsfoundry/static_elf/pull/53) corrects findings 3, 6, 7, 8 and 13.
Finding 10 is on the cleanup issue [#48](https://github.com/partsfoundry/static_elf/issues/48).
The test passes. The full record is [the run appendix](stranger-test-run-2026-12-24.md).
The earlier run is [the 2026-12-01 appendix](stranger-test-run-2026-12-01.md).
