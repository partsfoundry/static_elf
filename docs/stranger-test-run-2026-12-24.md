# Stranger run, 2026-12-24

The repository is `https://github.com/partsfoundry/static_elf`, a parser for static Executable and
Linkable Format (ELF) executables. The stranger cloned `main` at
`69dbcc69cf8e5e465adc2a325d807cc97f431dd9` (version 0.1.0-pre.3, tag `v0.1.0-pre.3`) into a clean
Ubuntu 24.04.5 `x86_64` container as root. The build, the tests, all 12 proofs and the README
falsification example passed after the stranger installed a C linker that the README says it does
not need.

## How it was run

- A fresh agent session, model Claude Sonnet 5.6, ran in a clean Ubuntu 24.04 container under
  rootless podman with a 16 GiB memory cap, from a clone of `main` at `69dbcc6`. A contamination
  probe before the run ended CLEAN, and the debrief reported no project instruction, memory,
  skill or setting in the agent's context.
- Its guides were `README.md` and `docs/stranger-test.md`. It also read `Cargo.toml`,
  `docs/compared-crates.toml`, `docs/stranger-test-run-2026-12-01.md`, `NOTICE`,
  `CONTRIBUTING.md`, `fuzz/README.md`, `SECURITY.md`, `CHANGELOG.md`, the crate documentation in
  `src/lib.rs` and `examples/parse_static_executable.rs`. Later it checked `src/error.rs`, parts of
  `.github/workflows/proofs.yml`, `src/parse.rs` and `src/verification.rs` where compiler or proof
  output pointed.
- Through GitHub's public interface it read the repository record, every issue and pull request
  title, the open pull requests, the releases, the tags, the newest `check` and `proofs` runs on
  `main`, the bodies of issues #52, #48, #43, #37 and #31, and the comments on #52, #48 and #37.
  It read the crates.io and docs.rs pages of `static_elf`, the crates.io records of the compared
  crates and of `elfldr`, and it ran one web search.
- On the host at the start were `git` and `curl`. It installed `rustup` 1.29.4 with stable `rustc`
  and `cargo` 1.100.1, `build-essential` with `cc` 13.3.0, the three bare-metal targets,
  `kani-verifier` 0.68.0 with its model checker and `nightly-2026-08-21`, and toolchains 1.85 and
  1.84.
- It left the clone unchanged and pushed nothing.

## Result

| Measure | Outcome |
|---|---|
| Clone | passed, `git clone https://github.com/partsfoundry/static_elf` |
| Build | passed, `cargo build`, no warnings |
| Tests | failed on the clean host with ``error: linker `cc` not found``; passed after installing `build-essential` (a guess): 97 unit tests, 2 tests in `tests/fuzz_seed.rs`, 12 documentation tests |
| Bare-metal builds | passed, `rustup target add ...` and the three `cargo build --lib --target ...` commands |
| Kani install | passed, `cargo install --locked kani-verifier --version 0.68.0` in 5 seconds and `cargo kani setup` in 30 seconds |
| All proofs | passed, `cargo kani`, `Complete - 12 successfully verified harnesses, 0 failures, 12 total.`, 282 seconds |
| All proofs in parallel | passed, `cargo kani -j 3 --output-format=terse`, 12 of 12, 225 seconds |
| `-j` alone refused | as the README says, `cargo kani -j 3` exited 2 |
| One harness | passed, `cargo kani --harness verification::check_segment_bounds_never_panics --exact` in 2 seconds, and `note::verification::note_extent_never_panics` in 3 seconds |
| Warnings in a passing run | as the README says: `use of an unstable feature` and `Found the following unsupported constructs` |
| Falsification example | passed, `git apply`, the harness failed with `0 successfully verified harnesses, 1 failures, 1 total`, and `git checkout -- src` restored the tree |
| All 12 falsification records | passed, each applied and made its harness fail |
| Falsification outside a git checkout | passed with `patch -p1` and `patch -R -p1`; a `src/parse.rs.orig` file remained |
| Minimum Rust version | passed, `rustup toolchain install 1.85`, `cargo +1.85 build` and `cargo +1.85 test`; 1.84 fails to read the manifest |
| Example program | passed, `cargo run --example parse_static_executable -- <file>` |
| README names every item in `docs/stranger-test.md` | yes |
| Using the crate from another crate | passed with a git dependency (a guess); the four README snippets compile once the file length is a `u64` |
| Publishing page and hosted documentation | not reached: the crate is on neither crates.io nor docs.rs |

## Verdict

The test passes. The stranger reached a passing build, tests, documentation, all 12 proofs, the
falsification examples, the bare-metal targets, the minimum Rust version and a consumer crate. It
found 13 findings on the README, one falsification record and the test's own step 4.

## Findings, and what happens to each

1. **Wrong error variant.** `README.md` said a program header table past its end or entries
   shorter than 56 bytes both earn `ProgramHeadersOutOfBounds`. A copy of
   `tests/fixtures/minimal_rx_x86_64.elf` with `e_phentsize` set to 32 returns
   `ProgramHeaderEntryTooSmall { entry_size_bytes: 32 }` from both `Elf` and `Headers`.
   `docs/stranger-test-run-2026-12-01.md` item 5 repeats the wrong cause. Issue #54 corrects the
   README and that record.
2. **The C linker.** `README.md` said `cargo build` and `cargo test` need no setup beyond a Rust
   toolchain. On a clean Ubuntu host `cargo test` exited 101 with ``error: linker `cc` not found``
   until the stranger installed `build-essential`. Issue #55 corrects the README.
3. **The Kani setup and `rustup`.** `README.md` said `cargo kani setup` does not touch your
   `rustup` toolchains. Its log says `Installing rust toolchain version: nightly-2026-08-21`, and
   `rustup toolchain list -v` shows that toolchain beside `stable`. This pull request corrects the
   README.
4. **No dependency line and no word of the unpublished crate.** `README.md` gives no dependency
   line and does not say the crate has no release yet. `Cargo.toml` sets `publish = false`, crates.io
   has no `static_elf` crate, and `https://docs.rs/static_elf` answers 404. Issue #56 decides and
   states how a caller depends on the crate, that it has no release yet, and how to read its API
   documentation until a docs.rs page exists.
5. **No working build command.** `README.md` shows no compiler command for an accepted static
   `ET_EXEC` and no linker script. The stranger found `gcc -static -no-pie` and `rustc -C
   target-feature=+crt-static -C relocation-model=static` accepted at 4 KiB pages, while default
   `gcc`, default `rustc`, `gcc -static-pie` and `gcc -no-pie` failed. Issue #57 adds a working
   command and a linker script or flags.
6. **The page size.** Ordinary static `x86_64` files linked for the default 4 KiB page are refused
   at 16 and 64 KiB pages, and the README did not warn of it. `gcc` output earns `SegmentsOverlap`
   from both parses; `rustc` output earns `SegmentsOverlap` from `Elf` and `SegmentNotCongruent`
   from `Headers`. Measured after the run: files linked with `-z max-page-size=65536` pass at all
   three sizes. This pull request records the refusal and the cause in `README.md` `BUGS` as the
   2026-12-24 ruling asks. Issue #57 covers a working build command and names the linker setting.
7. **The comparison.** The comparison omitted `elfldr` 0.1.1, first released 2026-11-28, and
   called `elfloader` the closest to this crate's job. This pull request adds `elfldr` to the
   comparison and `docs/compared-crates.toml`, and says `elfloader` is also close.
8. **Proof timing.** `README.md` said eleven harnesses finish in seconds. In this run
   `note::verification::note_segments_from_a_head_never_panic` took 162 seconds,
   `note::verification::a_note_segment_is_read_inside_itself` took 56 seconds and
   `verification::a_page_rounded_end_that_passes_is_exact` took 33 seconds; the README's 4 minutes
   28 seconds is from an earlier run. This pull request corrects the README.
9. **Two missing error variants.** `README.md` did not name `ProgramHeadersOffsetOverflow` or
   `PageRoundedEndOverflow`. Issue #54 adds them with the corrected variant names.
10. **Falsification records and `patch`.** `patch -p1` on
    `falsifications/verification.check_segment_bounds_never_panics.patch` reported its hunk 12
    lines from the recorded line. Measured after the run: eight of the twelve records apply 12
    lines from their recorded lines, and `patch -R -p1` left `src/parse.rs.orig`. The falsification
    check still holds because the region anchor matches; the report asks for the records or the
    README to say so. The cleanup issue #48 carries the line.
11. **Untyped examples.** The `README.md` snippets carry `rust,ignore`, so `cargo test` does
    not compile them, and they give no types. A `usize` length, the natural choice beside a byte
    slice, fails `Headers::parse` with `error[E0308]: mismatched types`; it needs a `u64`. Issue
    #58 states the types and makes the examples compile.
12. **No way to install Rust.** `README.md` names no installer; the stranger used
    `https://sh.rustup.rs`. Issue #59 adds a link to `rustup`.
13. **The test's own step 4.** `docs/stranger-test.md` told the runner to record the date on its
    line, which needs a write to the repository, while the runner may only read. This pull request
    gives that step to the maintainer who runs the check and names the record file.

## Questions, from its write-up

1. Is a git dependency on a tag the intended way to use the crate before 0.1.0 ships? Issue
   #56 answers it.
2. Which linker settings or script make an executable pass at 16 and 64 KiB pages?
   Measured after the run: `-z max-page-size=65536` passes at all three sizes; issue #57 adds a
   working build command.
3. Does `build-essential` count as an assumed prerequisite, or should `cargo test` work without
   it? Issue #55 names the C linker and its Ubuntu package.
4. Who records the date in step 4 of the stranger test? This pull request gives that step to the
   maintainer who runs the check.
5. Should `elfldr` join the comparison, and does `elfloader` remain the closest? This pull request
   adds `elfldr` and says `elfloader` is also close.
